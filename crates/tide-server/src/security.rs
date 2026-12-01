use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write as IoWrite;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

#[derive(Debug, Clone)]
pub struct CorsPolicy {
    allowed_origins: Vec<String>,
    allow_any: bool,
}

impl CorsPolicy {
    pub fn new(allowed_origins: Vec<String>, allow_any: bool) -> Self {
        Self {
            allowed_origins,
            allow_any,
        }
    }

    pub fn origin_for(&self, request_origin: Option<&str>) -> String {
        if self.allowed_origins.is_empty() {
            return if self.allow_any {
                "*".to_string()
            } else {
                "null".to_string()
            };
        }
        let Some(origin) = request_origin else {
            return "null".to_string();
        };
        if self.allowed_origins.iter().any(|allowed| allowed == origin) {
            origin.to_string()
        } else {
            "null".to_string()
        }
    }
}

pub struct RateLimiter {
    state: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, key: &str, limit: u32, window: Duration) -> bool {
        if limit == 0 {
            return true;
        }
        let now = Instant::now();
        let mut state = self.state.lock();
        if state.len() > 4096 {
            state.retain(|_, entries| {
                while entries
                    .front()
                    .is_some_and(|instant| now.duration_since(*instant) > window)
                {
                    entries.pop_front();
                }
                !entries.is_empty()
            });
        }
        let entries = state.entry(key.to_string()).or_default();
        while entries
            .front()
            .is_some_and(|instant| now.duration_since(*instant) > window)
        {
            entries.pop_front();
        }
        if entries.len() as u32 >= limit {
            false
        } else {
            entries.push_back(now);
            true
        }
    }
}

#[derive(Debug, Clone)]
struct AuthFailureState {
    failures: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

pub struct AuthGuard {
    state: Mutex<HashMap<String, AuthFailureState>>,
    max_failures: u32,
    lockout: Duration,
}

impl AuthGuard {
    pub fn new(max_failures: u32, lockout_seconds: u64) -> Self {
        Self {
            state: Mutex::new(HashMap::new()),
            max_failures: max_failures.max(1),
            lockout: Duration::from_secs(lockout_seconds),
        }
    }

    fn key(ip: IpAddr, account: &str) -> String {
        format!("{ip}|{}", account.to_ascii_lowercase())
    }

    fn sweep(&self, state: &mut HashMap<String, AuthFailureState>) {
        if state.len() <= 4096 {
            return;
        }
        let now = Instant::now();
        state.retain(|_, entry| {
            entry.locked_until.is_some_and(|until| until > now)
                || now.duration_since(entry.last_seen) < Duration::from_secs(3600)
        });
    }

    pub fn is_allowed(&self, ip: IpAddr, account: &str) -> bool {
        let key = Self::key(ip, account);
        let state = self.state.lock();
        if let Some(entry) = state.get(&key) {
            if let Some(until) = entry.locked_until {
                if Instant::now() < until {
                    return false;
                }
            }
        }
        true
    }

    pub fn record_failure(&self, ip: IpAddr, account: &str) {
        let key = Self::key(ip, account);
        let mut state = self.state.lock();
        self.sweep(&mut state);
        let entry = state.entry(key).or_insert(AuthFailureState {
            failures: 0,
            locked_until: None,
            last_seen: Instant::now(),
        });
        entry.last_seen = Instant::now();
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.max_failures {
            entry.locked_until = Some(Instant::now() + self.lockout);
            entry.failures = 0;
        }
    }

    pub fn record_success(&self, ip: IpAddr, account: &str) {
        let key = Self::key(ip, account);
        self.state.lock().remove(&key);
    }
}

pub struct AuditLog {
    path: PathBuf,
    enabled: bool,
}

impl AuditLog {
    pub fn new(path: Option<PathBuf>, enabled: bool, fallback_file: PathBuf) -> Self {
        let path = path.unwrap_or(fallback_file);
        Self { path, enabled }
    }

    pub fn record(&self, event: &str, details: &str) {
        if !self.enabled {
            return;
        }
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let timestamp = crate::auth::now_millis();
        let line = format!(
            "{{\"ts\":{},\"event\":\"{}\",\"details\":\"{}\"}}\n",
            timestamp,
            escape_json(event),
            escape_json(details)
        );
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

fn escape_json(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

pub struct SecurityState {
    pub rate_limiter: Arc<RateLimiter>,
    pub auth_guard: Arc<AuthGuard>,
    pub cors: CorsPolicy,
    pub audit: Option<Arc<AuditLog>>,
    pub enabled: bool,
    pub http_rpm: u32,
    pub smtp_cpm: u32,
    pub smtp_commands_pm: u32,
    pub smtp_auth_pm: u32,
    pub sync_fpm: u32,
}

impl SecurityState {
    pub fn new(config: &crate::config::ServerSettings) -> Arc<Self> {
        let audit = if config.audit_log_enabled {
            Some(Arc::new(AuditLog::new(
                config.audit_log_path.clone(),
                true,
                config.data_path.with_file_name("audit.jsonl"),
            )))
        } else {
            None
        };
        Arc::new(Self {
            rate_limiter: Arc::new(RateLimiter::new()),
            auth_guard: Arc::new(AuthGuard::new(
                config.auth_failures_before_lockout,
                config.auth_lockout_seconds,
            )),
            cors: CorsPolicy::new(config.cors_allowed_origins.clone(), config.cors_allow_any),
            audit,
            enabled: config.rate_limit_enabled,
            http_rpm: config.http_requests_per_minute,
            smtp_cpm: config.smtp_connections_per_minute,
            smtp_commands_pm: config.smtp_commands_per_minute,
            smtp_auth_pm: config.smtp_auth_attempts_per_minute,
            sync_fpm: config.sync_frames_per_minute,
        })
    }
}
