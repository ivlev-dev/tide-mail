use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerSettings,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default)]
    pub accounts: Vec<AccountConfig>,
    #[serde(default)]
    pub email_auth: EmailAuthSettings,
    #[serde(default)]
    pub dkim: DkimSettings,
    #[serde(default)]
    pub spam: SpamSettings,
    #[serde(default)]
    pub antivirus: AntivirusSettings,
    #[serde(default)]
    pub blob: BlobSettings,
    #[serde(default)]
    pub burl: BurlSettings,
    #[serde(default)]
    pub outbound: OutboundSettings,
    #[serde(default)]
    pub replica: ReplicaSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    pub hostname: String,
    pub data_path: PathBuf,
    #[serde(default)]
    pub blob_dir: Option<PathBuf>,
    pub data_lanes: u16,
    pub lane_capacity_mb: u64,
    pub workers: usize,
    pub http_addr: String,
    #[serde(default)]
    pub http_tls: bool,
    pub smtp_addr: Option<String>,
    #[serde(default)]
    pub smtps_addr: Option<String>,
    #[serde(default)]
    pub lmtp_addr: Option<String>,
    #[serde(default)]
    pub report_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub dmarc_reports: bool,
    #[serde(default = "default_true")]
    pub tls_rpt: bool,
    pub submission_addr: Option<String>,
    pub sync_addr: Option<String>,
    pub token_ttl_hours: u64,
    pub outbound_enabled: bool,
    #[serde(default = "default_true")]
    pub outbound_tls: bool,
    #[serde(default)]
    pub outbound_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub dsn_enabled: bool,
    #[serde(default = "default_true")]
    pub mta_sts: bool,
    #[serde(default)]
    pub dane: bool,
    #[serde(default = "default_snapshot_interval")]
    pub snapshot_interval_secs: u64,
    #[serde(default)]
    pub admin_token: Option<String>,
    #[serde(default)]
    pub backup_dir: Option<PathBuf>,
    #[serde(default)]
    pub standby: bool,
    #[serde(default = "default_standby_retry")]
    pub standby_retry_secs: u64,
    #[serde(default = "default_blob_gc_grace")]
    pub blob_gc_grace_secs: u64,
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
    #[serde(default)]
    pub cors_allow_any: bool,
    #[serde(default)]
    pub admin_token_env: Option<String>,
    #[serde(default = "default_true")]
    pub rate_limit_enabled: bool,
    #[serde(default = "default_http_rpm")]
    pub http_requests_per_minute: u32,
    #[serde(default = "default_smtp_cpm")]
    pub smtp_connections_per_minute: u32,
    #[serde(default = "default_smtp_commands_pm")]
    pub smtp_commands_per_minute: u32,
    #[serde(default = "default_smtp_auth_pm")]
    pub smtp_auth_attempts_per_minute: u32,
    #[serde(default = "default_sync_fpm")]
    pub sync_frames_per_minute: u32,
    #[serde(default = "default_auth_failures")]
    pub auth_failures_before_lockout: u32,
    #[serde(default = "default_auth_lockout")]
    pub auth_lockout_seconds: u64,
    #[serde(default = "default_true")]
    pub audit_log_enabled: bool,
    #[serde(default)]
    pub audit_log_path: Option<PathBuf>,
    #[serde(default)]
    pub fencing_path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub metrics_enabled: bool,
    #[serde(default = "default_true")]
    pub metrics_require_auth: bool,
    #[serde(default = "default_true")]
    pub require_tls: bool,
    #[serde(default)]
    pub allow_plaintext_sync: bool,
    #[serde(default = "default_tls_handshake_timeout")]
    pub tls_handshake_timeout_secs: u64,
    #[serde(default = "default_smtp_data_bytes_pm")]
    pub smtp_data_bytes_per_minute: u32,
}

fn default_true() -> bool {
    true
}

fn default_standby_retry() -> u64 {
    2
}

fn default_blob_gc_grace() -> u64 {
    3600
}

fn default_http_rpm() -> u32 {
    1200
}

fn default_smtp_cpm() -> u32 {
    120
}

fn default_smtp_commands_pm() -> u32 {
    2400
}

fn default_smtp_auth_pm() -> u32 {
    10
}

fn default_sync_fpm() -> u32 {
    12000
}

fn default_auth_failures() -> u32 {
    5
}

fn default_auth_lockout() -> u64 {
    300
}

fn default_snapshot_interval() -> u64 {
    300
}

fn default_tls_handshake_timeout() -> u64 {
    10
}

fn default_smtp_data_bytes_pm() -> u32 {
    64 * 1024 * 1024
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            hostname: "mail.local".into(),
            data_path: PathBuf::from("./data/mail.tide"),
            blob_dir: None,
            data_lanes: 8,
            lane_capacity_mb: 512,
            workers: std::thread::available_parallelism()
                .map(|value| value.get().min(8))
                .unwrap_or(2),
            http_addr: "127.0.0.1:8080".into(),
            http_tls: false,
            smtp_addr: Some("127.0.0.1:2525".into()),
            smtps_addr: None,
            lmtp_addr: None,
            report_dir: None,
            dmarc_reports: true,
            tls_rpt: true,
            submission_addr: Some("127.0.0.1:5870".into()),
            sync_addr: Some("127.0.0.1:9093".into()),
            token_ttl_hours: 24 * 7,
            outbound_enabled: false,
            outbound_tls: true,
            outbound_dir: None,
            dsn_enabled: true,
            mta_sts: true,
            dane: false,
            snapshot_interval_secs: 300,
            admin_token: None,
            backup_dir: None,
            standby: false,
            standby_retry_secs: default_standby_retry(),
            blob_gc_grace_secs: default_blob_gc_grace(),
            cors_allowed_origins: Vec::new(),
            cors_allow_any: false,
            admin_token_env: None,
            rate_limit_enabled: true,
            http_requests_per_minute: default_http_rpm(),
            smtp_connections_per_minute: default_smtp_cpm(),
            smtp_commands_per_minute: default_smtp_commands_pm(),
            smtp_auth_attempts_per_minute: default_smtp_auth_pm(),
            sync_frames_per_minute: default_sync_fpm(),
            auth_failures_before_lockout: default_auth_failures(),
            auth_lockout_seconds: default_auth_lockout(),
            audit_log_enabled: true,
            audit_log_path: None,
            fencing_path: None,
            metrics_enabled: true,
            metrics_require_auth: true,
            require_tls: true,
            allow_plaintext_sync: false,
            tls_handshake_timeout_secs: default_tls_handshake_timeout(),
            smtp_data_bytes_per_minute: default_smtp_data_bytes_pm(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailAuthSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub reject_spf_fail: bool,
    #[serde(default)]
    pub reject_dmarc_fail: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BurlSettings {
    #[serde(default)]
    pub imap_enabled: bool,
    #[serde(default)]
    pub imap_hosts: Vec<String>,
    #[serde(default)]
    pub imap_user: String,
    #[serde(default)]
    pub imap_password: String,
    #[serde(default = "default_imap_port")]
    pub imap_port: u16,
    #[serde(default)]
    pub imap_starttls: bool,
}

fn default_imap_port() -> u16 {
    993
}

impl Default for BurlSettings {
    fn default() -> Self {
        Self {
            imap_enabled: false,
            imap_hosts: Vec::new(),
            imap_user: String::new(),
            imap_password: String::new(),
            imap_port: 993,
            imap_starttls: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DkimSettings {
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub selector: String,
    #[serde(default)]
    pub private_key_path: Option<PathBuf>,
    #[serde(default)]
    pub arc: bool,
    #[serde(default)]
    pub arc_selector: String,
    #[serde(default)]
    pub dkim2: bool,
    #[serde(default)]
    pub dkim2_selector: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpamSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_spam_threshold")]
    pub threshold: f32,
    #[serde(default = "default_reject_threshold")]
    pub reject_threshold: f32,
    #[serde(default)]
    pub dnsbl_zones: Vec<String>,
    #[serde(default)]
    pub external_command: Option<String>,
}

fn default_spam_threshold() -> f32 {
    5.0
}

fn default_reject_threshold() -> f32 {
    15.0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntivirusSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub async_scan: bool,
    #[serde(default)]
    pub clamav_addr: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default = "default_quarantine_folder")]
    pub quarantine_folder: String,
    #[serde(default = "default_infected_folder")]
    pub infected_folder: String,
}

fn default_quarantine_folder() -> String {
    "Quarantine".into()
}

fn default_infected_folder() -> String {
    "Virus".into()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobSettings {
    #[serde(default)]
    pub backend: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret_access_key: Option<String>,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub allow_http: bool,
}

impl Default for SpamSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: default_spam_threshold(),
            reject_threshold: default_reject_threshold(),
            dnsbl_zones: Vec::new(),
            external_command: None,
        }
    }
}

impl DkimSettings {
    pub fn is_enabled(&self) -> bool {
        !self.domain.is_empty() && !self.selector.is_empty() && self.private_key_path.is_some()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundSettings {
    #[serde(default)]
    pub auth_user: String,
    #[serde(default)]
    pub auth_password: String,
    #[serde(default)]
    pub relay_host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaSettings {
    #[serde(default)]
    pub primary_url: String,
    #[serde(default)]
    pub admin_token: Option<String>,
    #[serde(default = "default_replica_poll")]
    pub poll_interval_ms: u64,
    #[serde(default = "default_true")]
    pub auto_promote: bool,
    #[serde(default = "default_promote_after")]
    pub promote_after_secs: u64,
    #[serde(default)]
    pub fencing_path: Option<PathBuf>,
    #[serde(default)]
    pub allow_http: bool,
    #[serde(default = "default_true")]
    pub replicate_blobs: bool,
}

fn default_replica_poll() -> u64 {
    1000
}

fn default_promote_after() -> u64 {
    30
}

impl Default for ReplicaSettings {
    fn default() -> Self {
        Self {
            primary_url: String::new(),
            admin_token: None,
            poll_interval_ms: 1000,
            auto_promote: true,
            promote_after_secs: 30,
            fencing_path: None,
            allow_http: false,
            replicate_blobs: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSettings {
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub self_signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConfig {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub name: String,
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)?;
        if let Some(warning) = permission_warning(path) {
            eprintln!("{warning}");
        }
        let mut config: Self = toml::from_str(&text)?;
        config.normalize();
        config.validate()?;
        Ok(config)
    }

    fn normalize(&mut self) {
        self.server.http_addr = self.server.http_addr.trim().to_string();
        if self.server.smtp_addr.as_deref() == Some("") {
            self.server.smtp_addr = None;
        }
        if self.server.lmtp_addr.as_deref() == Some("") {
            self.server.lmtp_addr = None;
        }
        if self.server.smtps_addr.as_deref() == Some("") {
            self.server.smtps_addr = None;
        }
        if self.server.submission_addr.as_deref() == Some("") {
            self.server.submission_addr = None;
        }
        if self.server.sync_addr.as_deref() == Some("") {
            self.server.sync_addr = None;
        }
        if let Some(host) = self.outbound.relay_host.as_mut() {
            *host = host.trim().to_string();
        }
    }

    pub fn load_or_create(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        if !path.exists() {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(SAMPLE_CONFIG.as_bytes())?;
            file.sync_all()?;
            return Err(ConfigError::Created(path.display().to_string()));
        }
        Self::load(path)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.server.hostname.trim().is_empty() {
            return Err(ConfigError::Invalid("hostname is empty".into()));
        }
        if self
            .server
            .hostname
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(ConfigError::Invalid(
                "hostname must not contain whitespace or control characters".into(),
            ));
        }
        if self.server.data_lanes == 0 || self.server.data_lanes > 128 {
            return Err(ConfigError::Invalid("data_lanes must be 1..=128".into()));
        }
        if !(4..=65536).contains(&self.server.lane_capacity_mb) {
            return Err(ConfigError::Invalid(
                "lane_capacity_mb must be 4..=65536".into(),
            ));
        }
        if self.server.workers == 0 || self.server.workers > 1024 {
            return Err(ConfigError::Invalid("workers must be 1..=1024".into()));
        }
        if !(1..=8760).contains(&self.server.token_ttl_hours) {
            return Err(ConfigError::Invalid(
                "token_ttl_hours must be 1..=8760".into(),
            ));
        }
        if !(1..=300).contains(&self.server.tls_handshake_timeout_secs) {
            return Err(ConfigError::Invalid(
                "tls_handshake_timeout_secs must be 1..=300".into(),
            ));
        }
        if let Some(token) = self.server.admin_token.as_deref() {
            validate_admin_token(token, "admin_token")?;
        }
        if let Some(token) = self.replica.admin_token.as_deref() {
            validate_admin_token(token, "replica.admin_token")?;
        }
        if self
            .server
            .admin_token_env
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            return Err(ConfigError::Invalid(
                "admin_token_env must not be empty when set".into(),
            ));
        }
        let mut addresses: Vec<&str> = Vec::new();
        if !self.server.http_addr.is_empty() {
            validate_address(&self.server.http_addr, "http_addr")?;
            addresses.push(self.server.http_addr.as_str());
        }
        for (name, address) in [
            ("smtp_addr", self.server.smtp_addr.as_deref()),
            ("smtps_addr", self.server.smtps_addr.as_deref()),
            ("lmtp_addr", self.server.lmtp_addr.as_deref()),
            ("submission_addr", self.server.submission_addr.as_deref()),
            ("sync_addr", self.server.sync_addr.as_deref()),
        ] {
            if let Some(address) = address {
                validate_address(address, name)?;
                addresses.push(address);
            }
        }
        if addresses.is_empty() {
            return Err(ConfigError::Invalid(
                "at least one listener address must be enabled".into(),
            ));
        }
        for (index, address) in addresses.iter().enumerate() {
            if addresses[index + 1..].iter().any(|other| other == address) {
                return Err(ConfigError::Invalid(format!(
                    "listener address {address} is used more than once"
                )));
            }
        }
        if self.server.http_tls
            && !self.tls.self_signed
            && (self.tls.cert_path.is_none() || self.tls.key_path.is_none())
        {
            return Err(ConfigError::Invalid(
                "http_tls requires cert_path and key_path or self_signed".into(),
            ));
        }
        if self.tls.cert_path.is_some() != self.tls.key_path.is_some() {
            return Err(ConfigError::Invalid(
                "cert_path and key_path must be set together".into(),
            ));
        }
        let tls_configured =
            self.tls.self_signed || (self.tls.cert_path.is_some() && self.tls.key_path.is_some());
        if self.server.sync_addr.is_some() && !tls_configured && !self.server.allow_plaintext_sync {
            return Err(ConfigError::Invalid(
                "sync_addr requires TLS; set allow_plaintext_sync = true only for development"
                    .into(),
            ));
        }
        if self.tls.self_signed
            && !self.server.http_tls
            && !self.server.http_addr.is_empty()
            && !address_is_loopback(&self.server.http_addr)
        {
            return Err(ConfigError::Invalid(
                "self_signed HTTP requires http_tls = true for a non-loopback http_addr".into(),
            ));
        }
        if self.spam.enabled {
            if !self.spam.threshold.is_finite() || self.spam.threshold < 0.0 {
                return Err(ConfigError::Invalid(
                    "spam.threshold must be a finite non-negative number".into(),
                ));
            }
            if !self.spam.reject_threshold.is_finite()
                || self.spam.reject_threshold < self.spam.threshold
            {
                return Err(ConfigError::Invalid(
                    "spam.reject_threshold must be finite and >= threshold".into(),
                ));
            }
        }
        if self.antivirus.enabled
            && self.antivirus.clamav_addr.is_none()
            && self.antivirus.command.is_none()
        {
            return Err(ConfigError::Invalid(
                "antivirus.enabled requires clamav_addr or command".into(),
            ));
        }
        if self.blob.backend.eq_ignore_ascii_case("s3")
            && (self.blob.bucket.is_empty() || self.blob.region.is_empty())
        {
            return Err(ConfigError::Invalid(
                "blob.backend=s3 requires bucket and region".into(),
            ));
        }
        if self.burl.imap_enabled
            && (self.burl.imap_hosts.is_empty()
                || self.burl.imap_user.is_empty()
                || self.burl.imap_password.is_empty())
        {
            return Err(ConfigError::Invalid(
                "burl.imap_enabled requires imap_hosts, imap_user and imap_password".into(),
            ));
        }
        if self.server.outbound_enabled
            && self.outbound.auth_user.is_empty() != self.outbound.auth_password.is_empty()
        {
            return Err(ConfigError::Invalid(
                "outbound.auth_user and outbound.auth_password must be set together".into(),
            ));
        }
        if let Some(host) = self.outbound.relay_host.as_deref() {
            let trimmed = host.trim();
            if trimmed.is_empty()
                || trimmed.len() > 253
                || trimmed
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(ConfigError::Invalid(
                    "outbound.relay_host must be a valid hostname".into(),
                ));
            }
        }
        if (!self.outbound.auth_user.is_empty() || !self.outbound.auth_password.is_empty())
            && self
                .outbound
                .relay_host
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(ConfigError::Invalid(
                "outbound.relay_host is required when outbound AUTH credentials are set".into(),
            ));
        }
        if !self.replica.primary_url.is_empty() {
            if !(self.replica.primary_url.starts_with("http://")
                || self.replica.primary_url.starts_with("https://"))
            {
                return Err(ConfigError::Invalid(
                    "replica.primary_url must start with http:// or https://".into(),
                ));
            }
            if self.replica.primary_url.starts_with("http://") && !self.replica.allow_http {
                return Err(ConfigError::Invalid(
                    "replica.allow_http must be true for http:// primary_url".into(),
                ));
            }
            if self.replica.auto_promote
                && self.replica.fencing_path.is_none()
                && self.server.fencing_path.is_none()
            {
                return Err(ConfigError::Invalid(
                    "replica.auto_promote requires replica.fencing_path or server.fencing_path"
                        .into(),
                ));
            }
        }
        if self.dkim.is_enabled()
            && self
                .dkim
                .private_key_path
                .as_ref()
                .is_some_and(|path| !path.exists())
        {
            return Err(ConfigError::Invalid(
                "DKIM private key does not exist".into(),
            ));
        }
        let mut emails = std::collections::HashSet::new();
        for account in &self.accounts {
            let email = account.email.trim().to_lowercase();
            if !email.contains('@') || account.password.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "invalid account {}",
                    account.email
                )));
            }
            if is_placeholder_password(&account.password) {
                return Err(ConfigError::Invalid(format!(
                    "account {} uses a placeholder password",
                    account.email
                )));
            }
            if !emails.insert(email) {
                return Err(ConfigError::Invalid(format!(
                    "duplicate account {}",
                    account.email
                )));
            }
        }
        Ok(())
    }
}

const PLACEHOLDER_PASSWORDS: &[&str] = &[
    "change-me",
    "changeme",
    "change_me",
    "password",
    "admin",
    "replace_with_strong_password",
];

const PLACEHOLDER_ADMIN_TOKENS: &[&str] = &["change-admin-token", "change-me", "changeme"];

fn is_placeholder_password(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase();
    PLACEHOLDER_PASSWORDS.contains(&normalized.as_str())
}

fn is_placeholder_admin_token(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase();
    PLACEHOLDER_ADMIN_TOKENS.contains(&normalized.as_str())
}

fn permission_warning(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Some(format!(
                "warning: {} has mode {:o}; set chmod 600 to protect credentials",
                path.display(),
                mode
            ));
        }
    }
    None
}

fn address_is_loopback(address: &str) -> bool {
    let Some((host, _)) = address.rsplit_once(':') else {
        return false;
    };
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

fn validate_admin_token(token: &str, name: &str) -> Result<(), ConfigError> {
    if token.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{name} must not be empty when set"
        )));
    }
    if token.len() < 8 {
        return Err(ConfigError::Invalid(format!(
            "{name} must be at least 8 bytes"
        )));
    }
    if is_placeholder_admin_token(token) {
        return Err(ConfigError::Invalid(format!(
            "{name} must not use a placeholder value"
        )));
    }
    if token
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(ConfigError::Invalid(format!(
            "{name} must not contain whitespace or control characters"
        )));
    }
    Ok(())
}

fn validate_address(address: &str, name: &str) -> Result<(), ConfigError> {
    let Some((host, port)) = address.rsplit_once(':') else {
        return Err(ConfigError::Invalid(format!("{name} must be host:port")));
    };
    if host.trim().is_empty() {
        return Err(ConfigError::Invalid(format!("{name} has empty host")));
    }
    let Ok(port) = port.parse::<u16>() else {
        return Err(ConfigError::Invalid(format!("{name} has invalid port")));
    };
    if port == 0 {
        return Err(ConfigError::Invalid(format!("{name} port must be >= 1")));
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("ошибка файла конфигурации: {0}")]
    Io(#[from] std::io::Error),
    #[error("ошибка TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("некорректная конфигурация: {0}")]
    Invalid(String),
    #[error("создан пример конфигурации {0}; заполните аккаунты и запустите снова")]
    Created(String),
}

pub const SAMPLE_CONFIG: &str = r#"# Tide Mail configuration
# Скопируйте файл, задайте надежные пароли и токены, затем запустите сервер.
# Не используйте примерные значения паролей и токенов в production.
[server]
hostname = "mail.local"
data_path = "./data/mail.tide"
# blob_dir = "./data/blobs"
data_lanes = 8
lane_capacity_mb = 512
workers = 2
http_addr = "127.0.0.1:8080"
http_tls = false
smtp_addr = "127.0.0.1:2525"
# smtps_addr = "127.0.0.1:4650"
# lmtp_addr = "127.0.0.1:2424"
# report_dir = "./data/reports"
submission_addr = "127.0.0.1:5870"
sync_addr = "127.0.0.1:9093"
token_ttl_hours = 168
outbound_enabled = false
outbound_tls = true
dsn_enabled = true
mta_sts = true
dane = false
# outbound_dir = "./data/outbound"
snapshot_interval_secs = 300
# admin_token = "ВСТАВЬТЕ_СЛУЧАЙНЫЙ_ТОКЕН_ДЛИНОЙ_32+_СИМВОЛА"
# admin_token_env = "TIDE_ADMIN_TOKEN"
# backup_dir = "./backups"
blob_gc_grace_secs = 3600
standby = false
standby_retry_secs = 2
require_tls = true
allow_plaintext_sync = false
tls_handshake_timeout_secs = 10
smtp_data_bytes_per_minute = 67108864

[tls]
# Для production укажите cert_path и key_path. self_signed допустим только
# для loopback HTTP или http_tls.
self_signed = true
# cert_path = "./certs/fullchain.pem"
# key_path = "./certs/privkey.pem"

[email_auth]
enabled = false
reject_spf_fail = false
reject_dmarc_fail = false

[blob]
backend = "local"
# bucket = "tide-mail"
# region = "us-east-1"
# endpoint = "https://s3.example.com"
# access_key_id = "..."
# secret_access_key = "..."
# prefix = "blobs"
# allow_http = false

[antivirus]
enabled = false
async_scan = false
# clamav_addr = "127.0.0.1:3310"
# command = "clamdscan"

[spam]
enabled = false
threshold = 5.0
reject_threshold = 15.0
# dnsbl_zones = ["zen.spamhaus.org"]
# external_command = "spamassassin"

[burl]
# imap_enabled = false
# imap_hosts = ["imap.example.com"]
# imap_user = "submit"
# imap_password = "ВСТАВЬТЕ_СЛУЧАЙНЫЙ_ПАРОЛЬ"
# imap_port = 993
# imap_starttls = false

[dkim]
# domain = "mail.local"
# selector = "default"
# private_key_path = "./certs/dkim.key"
# arc = true
# arc_selector = "arc"
# dkim2 = true
# dkim2_selector = "dkim2"

# Раскомментируйте и замените пароль на надежный перед запуском:
# [[accounts]]
# email = "alice@mail.local"
# password = "REPLACE_WITH_STRONG_PASSWORD"
# name = "Alice"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Result<Config, ConfigError> {
        let mut config: Config = toml::from_str(text)?;
        config.normalize();
        config.validate()?;
        Ok(config)
    }

    fn minimal() -> String {
        r#"
[server]
hostname = "mail.local"
data_path = "./data/mail.tide"
data_lanes = 8
lane_capacity_mb = 512
workers = 2
http_addr = "127.0.0.1:8080"
smtp_addr = "127.0.0.1:2525"
token_ttl_hours = 168
outbound_enabled = false

[[accounts]]
email = "alice@mail.local"
password = "secret"
"#
        .to_string()
    }

    #[test]
    fn accepts_minimal_config() {
        assert!(config(&minimal()).is_ok());
    }

    #[test]
    fn deploy_config_is_valid() {
        let text = include_str!("../../../deploy/tide.toml");
        assert!(config(text).is_ok());
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = minimal().replace("workers = 2", "workers = 2\nunknown = true");
        assert!(config(&text).is_err());
    }

    #[test]
    fn rejects_empty_or_short_admin_token() {
        let text = minimal().replace(
            "outbound_enabled = false",
            "outbound_enabled = false\nadmin_token = \"\"",
        );
        assert!(config(&text).is_err());
        let text = minimal().replace(
            "outbound_enabled = false",
            "outbound_enabled = false\nadmin_token = \"admin\"",
        );
        assert!(config(&text).is_err());
        let text = minimal().replace(
            "outbound_enabled = false",
            "outbound_enabled = false\nadmin_token = \"long-admin-token\"",
        );
        assert!(config(&text).is_ok());
    }

    #[test]
    fn accepts_sample_config_and_rejects_placeholders() {
        assert!(config(SAMPLE_CONFIG).is_ok());
        let text = minimal().replace("password = \"secret\"", "password = \"change-me\"");
        assert!(config(&text).is_err());
        for password in [
            "changeme",
            "password",
            "admin",
            "REPLACE_WITH_STRONG_PASSWORD",
        ] {
            let text = minimal().replace(
                "password = \"secret\"",
                &format!("password = \"{password}\""),
            );
            assert!(config(&text).is_err(), "password {password}");
        }
        let text = minimal().replace(
            "outbound_enabled = false",
            "outbound_enabled = false\nadmin_token = \"change-admin-token\"",
        );
        assert!(config(&text).is_err());
        let text = minimal().replace(
            "outbound_enabled = false",
            "outbound_enabled = false\nadmin_token = \"change-me\"",
        );
        assert!(config(&text).is_err());
    }

    #[test]
    fn validates_tls_requirements_and_relay_host() {
        let text = minimal().replace(
            "outbound_enabled = false",
            "outbound_enabled = false\nsync_addr = \"127.0.0.1:9093\"",
        );
        assert!(config(&text).is_err());
        let text = minimal().replace(
            "outbound_enabled = false",
            "outbound_enabled = false\nsync_addr = \"127.0.0.1:9093\"\nallow_plaintext_sync = true",
        );
        assert!(config(&text).is_ok());
        let non_loopback = minimal().replace("127.0.0.1:8080", "0.0.0.0:8080");
        let text = format!("{}\n[tls]\nself_signed = true\n", non_loopback);
        assert!(config(&text).is_err());
        let text = format!(
            "{}\n[tls]\nself_signed = true\n",
            minimal().replace(
                "outbound_enabled = false",
                "outbound_enabled = false\nhttp_tls = true"
            )
        );
        assert!(config(&text).is_ok());
        let text = minimal().replace(
            "outbound_enabled = false",
            "outbound_enabled = false\ntls_handshake_timeout_secs = 0",
        );
        assert!(config(&text).is_err());
        let text = minimal().replace(
            "outbound_enabled = false",
            "outbound_enabled = false\ntls_handshake_timeout_secs = 301",
        );
        assert!(config(&text).is_err());
        let with_auth = format!(
            "{}\n[outbound]\nauth_user = \"relay\"\nauth_password = \"relay-secret\"\n",
            minimal().replace("outbound_enabled = false", "outbound_enabled = true")
        );
        assert!(config(&with_auth).is_err());
        let with_relay = format!(
            "{}\n[outbound]\nrelay_host = \"relay.example.com\"\nauth_user = \"relay\"\nauth_password = \"relay-secret\"\n",
            minimal().replace("outbound_enabled = false", "outbound_enabled = true")
        );
        assert!(config(&with_relay).is_ok());
        let bad_relay = format!("{}\n[outbound]\nrelay_host = \"bad host\"\n", minimal());
        assert!(config(&bad_relay).is_err());
        assert!(super::address_is_loopback("127.0.0.1:8080"));
        assert!(super::address_is_loopback("localhost:8080"));
        assert!(super::address_is_loopback("[::1]:8080"));
        assert!(!super::address_is_loopback("0.0.0.0:8080"));
    }

    #[test]
    fn rejects_duplicate_accounts() {
        let text = format!(
            "{}\n[[accounts]]\nemail = \"ALICE@mail.local\"\npassword = \"other\"\n",
            minimal()
        );
        assert!(config(&text).is_err());
    }

    #[test]
    fn rejects_invalid_listener_port() {
        let text = minimal().replace("127.0.0.1:2525", "127.0.0.1:0");
        assert!(config(&text).is_err());
    }

    #[test]
    fn rejects_unpaired_tls_certificate() {
        let text = format!("{}\n[tls]\ncert_path = \"./cert.pem\"\n", minimal());
        assert!(config(&text).is_err());
    }

    #[test]
    fn rejects_enabled_antivirus_without_backend() {
        let text = format!("{}\n[antivirus]\nenabled = true\n", minimal());
        assert!(config(&text).is_err());
    }

    #[test]
    fn rejects_auto_promote_without_fencing() {
        let text = format!(
            "{}\n[replica]\nprimary_url = \"http://127.0.0.1:8080\"\nauto_promote = true\nallow_http = true\n",
            minimal()
        );
        assert!(config(&text).is_err());
        let text = format!(
            "{}\n[replica]\nprimary_url = \"http://127.0.0.1:8080\"\nauto_promote = true\nallow_http = true\nfencing_path = \"/tmp/tide.fence\"\n",
            minimal()
        );
        assert!(config(&text).is_ok());
    }

    #[test]
    fn reports_world_readable_config_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tide.toml");
        std::fs::write(&path, minimal()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(permission_warning(&path).is_none());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(permission_warning(&path).is_some());
    }

    #[test]
    fn creates_config_with_private_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tide.toml");
        assert!(matches!(
            Config::load_or_create(&path),
            Err(ConfigError::Created(_))
        ));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
