use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write as IoWrite;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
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

    pub fn origin_for(&self, request_origin: Option<&str>) -> Option<String> {
        if self.allowed_origins.is_empty() {
            return if self.allow_any {
                Some("*".to_string())
            } else {
                None
            };
        }
        let origin = request_origin?;
        if self.allowed_origins.iter().any(|allowed| allowed == origin) {
            Some(origin.to_string())
        } else {
            None
        }
    }
}

const MAX_TRACKED_KEYS: usize = 4096;
const MAX_AUTH_KEYS: usize = 4096;

pub struct RateLimiter {
    state: Mutex<HashMap<String, VecDeque<Instant>>>,
    byte_state: Mutex<HashMap<String, (Instant, u64)>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(HashMap::new()),
            byte_state: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, key: &str, limit: u32, window: Duration) -> bool {
        if limit == 0 {
            return true;
        }
        let now = Instant::now();
        let mut state = self.state.lock();
        if !state.contains_key(key) && state.len() >= MAX_TRACKED_KEYS {
            state.retain(|_, entries| {
                while entries
                    .front()
                    .is_some_and(|instant| now.duration_since(*instant) > window)
                {
                    entries.pop_front();
                }
                !entries.is_empty()
            });
            if state.len() >= MAX_TRACKED_KEYS {
                if let Some(oldest) = state
                    .iter()
                    .filter_map(|(key, entries)| {
                        entries.back().map(|instant| (key.clone(), *instant))
                    })
                    .min_by_key(|(_, instant)| *instant)
                    .map(|(key, _)| key)
                {
                    state.remove(&oldest);
                }
            }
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

    pub fn allow_bytes(&self, key: &str, bytes: u64, limit_bytes: u64, window: Duration) -> bool {
        if limit_bytes == 0 {
            return true;
        }
        if bytes > limit_bytes {
            return false;
        }
        let now = Instant::now();
        let mut state = self.byte_state.lock();
        if !state.contains_key(key) && state.len() >= MAX_TRACKED_KEYS {
            state.retain(|_, (instant, _)| now.duration_since(*instant) <= window);
            if state.len() >= MAX_TRACKED_KEYS {
                if let Some(oldest) = state
                    .iter()
                    .min_by_key(|(_, (instant, _))| *instant)
                    .map(|(key, _)| key.clone())
                {
                    state.remove(&oldest);
                }
            }
        }
        let entry = state.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) > window {
            *entry = (now, 0);
        }
        if entry.1.saturating_add(bytes) > limit_bytes {
            false
        } else {
            entry.1 = entry.1.saturating_add(bytes);
            true
        }
    }

    #[cfg(test)]
    fn tracked_keys(&self) -> usize {
        self.state.lock().len()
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
        let bounded = crate::auth::truncate_utf8(account, crate::auth::MAX_ACCOUNT_ID_LEN);
        let normalized = crate::auth::normalize_email(bounded);
        let normalized = crate::auth::truncate_utf8(&normalized, crate::auth::MAX_ACCOUNT_ID_LEN);
        format!("{ip}|{normalized}")
    }

    fn sweep(&self, state: &mut HashMap<String, AuthFailureState>) {
        if state.len() < MAX_AUTH_KEYS {
            return;
        }
        let now = Instant::now();
        state.retain(|_, entry| {
            entry.locked_until.is_some_and(|until| until > now)
                || now.duration_since(entry.last_seen) < Duration::from_secs(3600)
        });
        while state.len() >= MAX_AUTH_KEYS {
            let Some(oldest) = state
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            state.remove(&oldest);
        }
    }

    #[cfg(test)]
    fn tracked_keys(&self) -> usize {
        self.state.lock().len()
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
        let event = crate::auth::truncate_utf8(event, MAX_AUDIT_EVENT_LEN);
        let details = crate::auth::truncate_utf8(details, MAX_AUDIT_DETAILS_LEN);
        let line = format!(
            "{{\"ts\":{},\"event\":\"{}\",\"details\":\"{}\"}}\n",
            timestamp,
            escape_json(event),
            escape_json(details)
        );
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
        {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

const MAX_AUDIT_EVENT_LEN: usize = 64;
const MAX_AUDIT_DETAILS_LEN: usize = 1024;

fn escape_json(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            other if other.is_control() => {
                use std::fmt::Write;
                let _ = write!(escaped, "\\u{:04x}", other as u32);
            }
            other => escaped.push(other),
        }
    }
    escaped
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
    pub smtp_data_bytes_pm: u64,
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
            smtp_data_bytes_pm: u64::from(config.smtp_data_bytes_per_minute),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn cors_origin_is_omitted_when_closed() {
        let closed = CorsPolicy::new(Vec::new(), false);
        assert_eq!(closed.origin_for(Some("https://evil.example")), None);
        assert_eq!(closed.origin_for(None), None);
        let any = CorsPolicy::new(Vec::new(), true);
        assert_eq!(any.origin_for(None).as_deref(), Some("*"));
        let listed = CorsPolicy::new(vec!["https://mail.example".into()], false);
        assert_eq!(
            listed.origin_for(Some("https://mail.example")).as_deref(),
            Some("https://mail.example")
        );
        assert_eq!(listed.origin_for(Some("https://evil.example")), None);
        assert_eq!(listed.origin_for(None), None);
    }

    #[test]
    fn rate_limiter_bounds_tracked_keys() {
        let limiter = RateLimiter::new();
        let window = Duration::from_secs(60);
        for index in 0..(MAX_TRACKED_KEYS + 500) {
            assert!(limiter.allow(&format!("k{index}"), 5, window));
        }
        assert!(limiter.tracked_keys() <= MAX_TRACKED_KEYS);
        assert!(limiter.allow("k0", 5, window));
        assert!(limiter.tracked_keys() <= MAX_TRACKED_KEYS);
    }

    #[test]
    fn byte_rate_limiter_enforces_budget() {
        let limiter = RateLimiter::new();
        let window = Duration::from_secs(60);
        assert!(limiter.allow_bytes("k", 60, 100, window));
        assert!(limiter.allow_bytes("k", 40, 100, window));
        assert!(!limiter.allow_bytes("k", 1, 100, window));
        assert!(!limiter.allow_bytes("k2", 101, 100, window));
        assert!(limiter.allow_bytes("k", 100, 0, window));
    }

    #[test]
    fn audit_log_uses_private_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let log = AuditLog::new(Some(path.clone()), true, path.clone());
        log.record("event", "details");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn auth_guard_bounds_keys_and_normalizes_account() {
        let guard = AuthGuard::new(1, 300);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        guard.record_failure(ip, "ALICE@Example.com");
        assert!(!guard.is_allowed(ip, "alice@example.com"));
        guard.record_success(ip, "alice@example.com");
        assert!(guard.is_allowed(ip, "ALICE@example.com"));

        for index in 0..(MAX_AUTH_KEYS + 500) {
            guard.record_failure(ip, &format!("user{index}@example.com"));
        }
        assert!(guard.tracked_keys() <= MAX_AUTH_KEYS);

        let huge = "a".repeat(1024 * 1024);
        guard.record_failure(ip, &huge);
        assert!(guard.tracked_keys() <= MAX_AUTH_KEYS);
        for key in guard.state.lock().keys() {
            assert!(key.len() <= 64 + crate::auth::MAX_ACCOUNT_ID_LEN);
        }
    }

    #[test]
    fn audit_log_limits_line_and_escapes_control_characters() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let log = AuditLog::new(Some(path.clone()), true, path.clone());
        let details = format!("a\"b\\c\n\u{0001}{}", "x".repeat(100_000));
        log.record("event\nname", &details);
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 1);
        assert!(content.len() < 2048);
        assert!(!content.contains('\u{0001}'));
        assert!(content.contains("\\u0001"));
        assert!(content.contains("\\n"));
    }
}
