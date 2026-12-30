use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs;
use std::io::Write as IoWrite;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use crossbeam_channel::{Sender, unbounded};
use mail_auth::MessageAuthenticator;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use tide_smtp::SmtpClient;
use uuid::Uuid;

use crate::config::DkimSettings;
use crate::reporting::Reports;
use crate::tls_policy::{DaneLookup, MtaStsCache, MtaStsMode};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundJob {
    pub id: String,
    pub from: String,
    pub to: String,
    pub raw: Vec<u8>,
    #[serde(default)]
    pub message_id: String,
    #[serde(default)]
    pub dsn: bool,
    #[serde(default)]
    pub require_tls: bool,
    #[serde(default)]
    pub dsn_ret: Option<String>,
    #[serde(default)]
    pub envid: Option<String>,
    #[serde(default)]
    pub notify: Option<String>,
    #[serde(default)]
    pub orcpt: Option<String>,
    #[serde(default)]
    pub future_release: Option<String>,
    #[serde(default)]
    pub deliver_by: Option<String>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub remote_mta: Option<String>,
    #[serde(default)]
    pub last_attempt_at: Option<i64>,
    #[serde(default)]
    pub final_log_id: Option<String>,
    #[serde(default)]
    pub will_retry_until: Option<i64>,
    #[serde(default)]
    pub last_local_ip: Option<String>,
    #[serde(default)]
    pub attempts: u32,
}

struct ScheduledJob {
    at: Instant,
    seq: u64,
    job: OutboundJob,
}

impl PartialEq for ScheduledJob {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.seq == other.seq
    }
}

impl Eq for ScheduledJob {}

impl PartialOrd for ScheduledJob {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledJob {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .at
            .cmp(&self.at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

#[derive(Clone)]
struct DelayScheduler {
    tx: Sender<(Instant, OutboundJob)>,
}

impl DelayScheduler {
    fn start(outbound: Sender<OutboundJob>) -> Self {
        let (tx, rx) = unbounded::<(Instant, OutboundJob)>();
        let counter = Arc::new(AtomicU64::new(0));
        std::thread::Builder::new()
            .name("tide-outbound-delay".into())
            .spawn(move || {
                let mut heap = BinaryHeap::new();
                loop {
                    let timeout = heap
                        .peek()
                        .map(|item: &ScheduledJob| {
                            item.at.saturating_duration_since(Instant::now())
                        })
                        .unwrap_or(Duration::from_secs(60));
                    match rx.recv_timeout(timeout) {
                        Ok((at, job)) => {
                            let seq = counter.fetch_add(1, AtomicOrdering::Relaxed);
                            heap.push(ScheduledJob { at, seq, job });
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                            let now = Instant::now();
                            while heap.peek().is_some_and(|item| item.at <= now) {
                                if let Some(item) = heap.pop() {
                                    let _ = outbound.send(item.job);
                                }
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .expect("outbound delay worker");
        Self { tx }
    }

    fn schedule(&self, job: OutboundJob, delay: Duration) {
        let at = Instant::now() + delay;
        let _ = self.tx.send((at, job));
    }
}

#[derive(Clone)]
pub struct OutboundQueue {
    tx: Sender<OutboundJob>,
    dir: PathBuf,
}

impl OutboundQueue {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        dir: impl Into<PathBuf>,
        hostname: String,
        dkim: Option<DkimSettings>,
        tls: bool,
        dsn_enabled: bool,
        mta_sts: Arc<MtaStsCache>,
        dane: bool,
        reports: Option<Arc<Reports>>,
        authenticator: Option<Arc<MessageAuthenticator>>,
        auth: Option<Arc<(String, String)>>,
    ) -> Arc<Self> {
        let dir = dir.into();
        let _ = fs::create_dir_all(&dir);
        let (tx, rx) = unbounded::<OutboundJob>();
        let workdir = dir.clone();
        let policy = Arc::clone(&mta_sts);
        let delays = DelayScheduler::start(tx.clone());
        let mut initial = Vec::new();
        for entry in fs::read_dir(&workdir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("bin") {
                continue;
            }
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(job) = bincode::deserialize::<OutboundJob>(&bytes) {
                    initial.push(job);
                }
            }
        }
        for job in initial {
            let _ = tx.send(job);
        }
        for index in 0..4 {
            let rx = rx.clone();
            let sender = tx.clone();
            let hostname = hostname.clone();
            let dkim = dkim.clone();
            let policy = Arc::clone(&policy);
            let reports = reports.clone();
            let authenticator = authenticator.clone();
            let auth = auth.clone();
            let workdir = workdir.clone();
            let delays = delays.clone();
            std::thread::Builder::new()
                .name(format!("tide-outbound-{index}"))
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        deliver_with_retry(
                            &hostname,
                            dkim.as_ref(),
                            tls,
                            dsn_enabled,
                            &workdir,
                            &sender,
                            &policy,
                            dane,
                            reports.as_ref(),
                            authenticator.as_ref(),
                            auth.as_ref().map(|value| value.as_ref()),
                            &delays,
                            &job,
                        );
                    }
                })
                .expect("outbound worker");
        }
        Arc::new(Self { tx, dir })
    }

    pub fn enqueue(&self, mut job: OutboundJob) -> bool {
        if job.id.is_empty() {
            job.id = Uuid::new_v4().to_string();
        }
        let Some(job) = write_job(&self.dir, job) else {
            return false;
        };
        self.tx.send(job).is_ok()
    }

    pub fn queued(&self) -> usize {
        self.tx.len()
    }

    pub fn job(from: impl Into<String>, to: impl Into<String>, raw: Vec<u8>) -> OutboundJob {
        OutboundJob {
            id: String::new(),
            from: from.into(),
            to: to.into(),
            raw,
            message_id: String::new(),
            dsn: false,
            require_tls: false,
            dsn_ret: None,
            envid: None,
            notify: None,
            orcpt: None,
            future_release: None,
            deliver_by: None,
            created_at: now_secs(),
            remote_mta: None,
            last_attempt_at: None,
            final_log_id: None,
            will_retry_until: None,
            last_local_ip: None,
            attempts: 0,
        }
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn release_at(job: &OutboundJob) -> Option<i64> {
    let value = job.future_release.as_deref()?;
    if let Some(seconds) = value.strip_prefix("for;") {
        let seconds = seconds.parse::<i64>().ok()?;
        let base = if job.created_at > 0 {
            job.created_at
        } else {
            now_secs()
        };
        return Some(base.saturating_add(seconds));
    }
    if let Some(epoch) = value.strip_prefix("until;") {
        return epoch.parse::<i64>().ok();
    }
    let seconds = value
        .split_whitespace()
        .next()
        .and_then(|token| token.parse::<u64>().ok())?;
    let base = if job.created_at > 0 {
        job.created_at
    } else {
        now_secs()
    };
    Some(base.saturating_add(seconds as i64))
}

fn deliver_deadline(job: &OutboundJob) -> Option<i64> {
    let value = job.deliver_by.as_deref()?;
    let seconds = value
        .split(';')
        .next()
        .and_then(|token| token.parse::<i64>().ok())?;
    let base = if job.created_at > 0 {
        job.created_at
    } else {
        now_secs()
    };
    Some(base.saturating_add(seconds))
}

fn deliver_by_mode(job: &OutboundJob) -> char {
    job.deliver_by
        .as_deref()
        .and_then(|value| value.split(';').nth(1))
        .and_then(|mode| mode.chars().next())
        .map(|mode| mode.to_ascii_uppercase())
        .unwrap_or('R')
}

const MAX_JOB_AGE_SECS: i64 = 5 * 24 * 3600;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const DELAYED_DSN_ATTEMPT: u32 = 8;

fn retry_delay_secs(attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(8);
    (60u64 << shift).min(4 * 3600)
}

fn next_attempt_at(job: &OutboundJob) -> Option<i64> {
    if job.attempts == 0 {
        return None;
    }
    let last = job.last_attempt_at?;
    Some(last.saturating_add(retry_delay_secs(job.attempts) as i64))
}

fn retry_until(job: &OutboundJob) -> Option<i64> {
    let created = if job.created_at > 0 {
        job.created_at
    } else {
        now_secs()
    };
    let limit = created.saturating_add(MAX_JOB_AGE_SECS);
    Some(match deliver_deadline(job) {
        Some(deadline) => deadline.min(limit),
        None => limit,
    })
}

fn is_permanent_reply(code: u16) -> bool {
    (500..600).contains(&code)
}

fn policy_type_for(dane: bool, mta_sts: MtaStsMode) -> &'static str {
    if dane {
        return "tlsa";
    }
    match mta_sts {
        MtaStsMode::Enforce => "sts",
        MtaStsMode::Testing => "sts-testing",
        MtaStsMode::None => "smtp-tls",
    }
}

#[allow(clippy::too_many_arguments)]
fn deliver_with_retry(
    hostname: &str,
    dkim: Option<&DkimSettings>,
    tls: bool,
    dsn_enabled: bool,
    dir: &Path,
    sender: &Sender<OutboundJob>,
    policy: &Arc<MtaStsCache>,
    dane: bool,
    reports: Option<&Arc<Reports>>,
    authenticator: Option<&Arc<MessageAuthenticator>>,
    auth: Option<&(String, String)>,
    delays: &DelayScheduler,
    job: &OutboundJob,
) {
    let now = now_secs();
    if let Some(next) = next_attempt_at(job) {
        if now < next {
            delays.schedule(job.clone(), Duration::from_secs((next - now).max(1) as u64));
            return;
        }
    }
    if let Some(release) = release_at(job) {
        if now < release {
            delays.schedule(
                job.clone(),
                Duration::from_secs((release - now).max(1) as u64),
            );
            return;
        }
    }
    if let Some(deadline) = deliver_deadline(job) {
        if now >= deadline && deliver_by_mode(job) == 'R' {
            fail_permanently(
                hostname,
                dsn_enabled,
                dir,
                sender,
                job,
                "delivery time expired",
                "5.4.7",
            );
            return;
        }
    }
    let raw = match dkim {
        Some(settings) => match crate::email_auth::sign_outbound(
            settings,
            hostname,
            &job.from,
            std::slice::from_ref(&job.to),
            &job.raw,
            authenticator,
        ) {
            Ok(signed) => signed,
            Err(error) => {
                eprintln!("outbound signing {} -> {}: {error}", job.from, job.to);
                let reason = format!("message signing failed: {error}");
                fail_permanently(hostname, dsn_enabled, dir, sender, job, &reason, "5.7.0");
                return;
            }
        },
        None => job.raw.clone(),
    };
    let attempt = job.attempts.saturating_add(1);
    if let Some(deadline) = deliver_deadline(job) {
        if now_secs() >= deadline {
            if deliver_by_mode(job) == 'R' {
                fail_permanently(
                    hostname,
                    dsn_enabled,
                    dir,
                    sender,
                    job,
                    "delivery time expired",
                    "5.4.7",
                );
                return;
            }
            if dsn_enabled
                && !job.dsn
                && !job.from.is_empty()
                && !crate::dsn::is_auto_submitted(&job.raw)
            {
                let mut delayed_job = job.clone();
                delayed_job.last_attempt_at = Some(now_secs());
                delayed_job.final_log_id = Some(delayed_job.id.clone());
                delayed_job.will_retry_until = deliver_deadline(job);
                send_dsn(
                    dir,
                    sender,
                    &delayed_job,
                    crate::dsn::build_delayed_dsn(&delayed_job, hostname),
                );
            }
        }
    }
    match deliver_once(hostname, tls, policy, dane, reports, auth, job, &raw) {
        Ok(host) => {
            eprintln!("outbound {} -> {}: delivered", job.from, job.to);
            let mut delivered_job = job.clone();
            delivered_job.remote_mta = Some(host);
            delivered_job.last_attempt_at = Some(now_secs());
            delivered_job.final_log_id = Some(delivered_job.id.clone());
            let wants_success = job
                .notify
                .as_deref()
                .is_some_and(|notify| notify.split(',').any(|value| value == "SUCCESS"));
            if wants_success
                && dsn_enabled
                && !job.dsn
                && !job.from.is_empty()
                && !crate::dsn::is_auto_submitted(&job.raw)
            {
                send_dsn(
                    dir,
                    sender,
                    &delivered_job,
                    crate::dsn::build_success_dsn(&delivered_job, hostname),
                );
            }
            let _ = fs::remove_file(dir.join(format!("{}.bin", job.id)));
            sync_dir(dir);
        }
        Err(failure) => {
            eprintln!(
                "outbound {} -> {} attempt {attempt}: {}",
                job.from, job.to, failure.message
            );
            let created = if job.created_at > 0 {
                job.created_at
            } else {
                now_secs()
            };
            let age = now_secs().saturating_sub(created);
            let mut attempted = job.clone();
            attempted.attempts = attempt;
            attempted.remote_mta = Some(failure.host.clone());
            attempted.last_local_ip = Some(failure.local_ip.clone());
            attempted.last_attempt_at = Some(now_secs());
            attempted.final_log_id = Some(attempted.id.clone());
            attempted.will_retry_until = retry_until(job);
            if let Some(reports) = reports {
                record_tls_failure(reports, &attempted, &failure.message, failure.policy_type);
            }
            if !failure.permanent && age < MAX_JOB_AGE_SECS {
                let notify = job.notify.as_deref().unwrap_or("");
                let suppress_dsn = notify.split(',').any(|value| value == "NEVER")
                    || (!notify.is_empty() && !notify.split(',').any(|value| value == "FAILURE"));
                if attempt == DELAYED_DSN_ATTEMPT
                    && dsn_enabled
                    && !job.dsn
                    && !job.from.is_empty()
                    && !suppress_dsn
                    && !crate::dsn::is_auto_submitted(&job.raw)
                {
                    send_dsn(
                        dir,
                        sender,
                        &attempted,
                        crate::dsn::build_delayed_dsn(&attempted, hostname),
                    );
                }
                let retry = match write_job(dir, attempted.clone()) {
                    Some(job) => job,
                    None => {
                        eprintln!("outbound {}: cannot persist retry state", job.id);
                        attempted
                    }
                };
                delays.schedule(retry, Duration::from_secs(retry_delay_secs(attempt)));
                return;
            }
            let reason = if failure.permanent {
                failure.message.as_str()
            } else {
                "delivery attempt failed"
            };
            fail_permanently(
                hostname,
                dsn_enabled,
                dir,
                sender,
                &attempted,
                reason,
                "5.0.0",
            );
        }
    }
}

fn send_dsn(dir: &Path, sender: &Sender<OutboundJob>, job: &OutboundJob, raw: Vec<u8>) {
    let dsn_job = OutboundJob {
        id: String::new(),
        from: String::new(),
        to: job.from.clone(),
        raw,
        message_id: job.message_id.clone(),
        dsn: true,
        require_tls: false,
        dsn_ret: None,
        envid: job.envid.clone(),
        notify: None,
        orcpt: None,
        future_release: None,
        deliver_by: None,
        created_at: now_secs(),
        remote_mta: None,
        last_attempt_at: job.last_attempt_at,
        final_log_id: job.final_log_id.clone(),
        will_retry_until: job.will_retry_until,
        last_local_ip: job.last_local_ip.clone(),
        attempts: 0,
    };
    if let Some(dsn_job) = write_job(dir, dsn_job) {
        let _ = sender.send(dsn_job);
    }
}

fn record_tls_success(
    reports: &Reports,
    job: &OutboundJob,
    host: &str,
    policy_type: &str,
    local_ip: &str,
) {
    let Some(domain) = job.to.rsplit_once('@').map(|(_, domain)| domain) else {
        return;
    };
    let Some(rua) = crate::tls_policy::tls_rpt_policy(domain) else {
        return;
    };
    let destinations = rua
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    reports.record_tls_success(domain, &destinations, policy_type, local_ip, host);
}

fn record_tls_failure(
    reports: &Reports,
    job: &OutboundJob,
    error: &str,
    policy_type: &'static str,
) {
    let lower = error.to_ascii_lowercase();
    let (policy_type, result_type) = if lower.contains("mta-sts") {
        ("sts", "sts-policy-fetch-error")
    } else if lower.contains("starttls is not offered") {
        (policy_type, "starttls-not-supported")
    } else if lower.contains("certificate") {
        (policy_type, "certificate-error")
    } else if lower.contains("tls") || lower.contains("handshake") || lower.contains("dane") {
        (policy_type, "tls-connection-failure")
    } else {
        return;
    };
    let Some(domain) = job.to.rsplit_once('@').map(|(_, domain)| domain) else {
        return;
    };
    let Some(rua) = crate::tls_policy::tls_rpt_policy(domain) else {
        return;
    };
    let destinations = rua
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    let reason_code = if lower.contains("expired") {
        Some("certificate-expired")
    } else if lower.contains("certificate") {
        Some("x509-certificate-error")
    } else {
        None
    };
    reports.record_tls_failure(
        domain,
        &destinations,
        policy_type,
        result_type,
        job.last_local_ip.as_deref().unwrap_or(""),
        job.remote_mta.as_deref().unwrap_or(""),
        reason_code,
    );
}

#[allow(clippy::too_many_arguments)]
fn fail_permanently(
    hostname: &str,
    dsn_enabled: bool,
    dir: &Path,
    sender: &Sender<OutboundJob>,
    job: &OutboundJob,
    reason: &str,
    status: &str,
) {
    let notify = job.notify.as_deref().unwrap_or("");
    let suppress_dsn = notify.split(',').any(|value| value == "NEVER")
        || (!notify.is_empty() && !notify.split(',').any(|value| value == "FAILURE"));
    if dsn_enabled
        && !job.dsn
        && !job.from.is_empty()
        && !suppress_dsn
        && !crate::dsn::is_auto_submitted(&job.raw)
    {
        let dsn = crate::dsn::build_failure_dsn_with_status(job, hostname, reason, status);
        let dsn_job = OutboundJob {
            id: String::new(),
            from: String::new(),
            to: job.from.clone(),
            raw: dsn,
            message_id: job.message_id.clone(),
            dsn: true,
            require_tls: false,
            dsn_ret: None,
            envid: job.envid.clone(),
            notify: None,
            orcpt: None,
            future_release: None,
            deliver_by: None,
            created_at: now_secs(),
            remote_mta: job.remote_mta.clone(),
            last_attempt_at: job.last_attempt_at,
            final_log_id: job.final_log_id.clone(),
            will_retry_until: job.will_retry_until,
            last_local_ip: job.last_local_ip.clone(),
            attempts: 0,
        };
        if let Some(dsn_job) = write_job(dir, dsn_job) {
            let _ = sender.send(dsn_job);
        }
    }
    let _ = fs::remove_file(dir.join(format!("{}.bin", job.id)));
    sync_dir(dir);
}

fn sync_dir(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

fn write_job(dir: &Path, mut job: OutboundJob) -> Option<OutboundJob> {
    if job.id.is_empty() {
        job.id = Uuid::new_v4().to_string();
    }
    let path = dir.join(format!("{}.bin", job.id));
    let temp = dir.join(format!("{}.tmp", job.id));
    let bytes = bincode::serialize(&job).ok()?;
    {
        let mut file = fs::File::create(&temp).ok()?;
        file.write_all(&bytes).ok()?;
        file.sync_all().ok()?;
    }
    fs::rename(&temp, &path).ok()?;
    sync_dir(dir);
    Some(job)
}

#[derive(Clone)]
struct DeliverFailure {
    host: String,
    local_ip: String,
    message: String,
    permanent: bool,
    policy_type: &'static str,
}

impl DeliverFailure {
    fn new(host: &str, local_ip: &str, message: impl Into<String>) -> Self {
        Self {
            host: host.to_string(),
            local_ip: local_ip.to_string(),
            message: message.into(),
            permanent: false,
            policy_type: "smtp-tls",
        }
    }

    fn reply(host: &str, local_ip: &str, code: u16, message: impl Into<String>) -> Self {
        Self {
            permanent: is_permanent_reply(code),
            ..Self::new(host, local_ip, message)
        }
    }

    fn with_policy_type(mut self, policy_type: &'static str) -> Self {
        self.policy_type = policy_type;
        self
    }

    fn from_send(host: &str, local_ip: &str, error: SendError) -> Self {
        Self {
            permanent: error.permanent,
            ..Self::new(host, local_ip, error.message)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn deliver_once(
    hostname: &str,
    tls: bool,
    policy: &Arc<MtaStsCache>,
    dane: bool,
    reports: Option<&Arc<Reports>>,
    auth: Option<&(String, String)>,
    job: &OutboundJob,
    raw: &[u8],
) -> Result<String, DeliverFailure> {
    let domain = job
        .to
        .rsplit_once('@')
        .map(|(_, domain)| domain)
        .ok_or_else(|| DeliverFailure::new("", "", "recipient has no domain"))?;
    let mut hosts = resolve_mx(domain).map_err(|error| DeliverFailure::new(domain, "", error))?;
    let mta_sts = policy.policy_mode(domain, &hosts, tls).map_err(|error| {
        DeliverFailure::new(domain, "", format!("MTA-STS policy error: {error}"))
            .with_policy_type("sts")
    })?;
    if let Some(authorized) = policy.enforce_mx(domain).map_err(|error| {
        DeliverFailure::new(domain, "", format!("MTA-STS policy error: {error}"))
            .with_policy_type("sts")
    })? {
        hosts.retain(|host| crate::tls_policy::matches_mx(&authorized, host));
        if hosts.is_empty() {
            return Err(DeliverFailure::new(
                domain,
                "",
                "MTA-STS enforce policy has no authorized MX hosts",
            )
            .with_policy_type("sts"));
        }
    }
    let require_tls = mta_sts == MtaStsMode::Enforce || job.require_tls;
    if job.require_tls && !tls {
        return Err(DeliverFailure::new(
            domain,
            "",
            "REQUIRETLS is set, but outbound TLS is disabled",
        ));
    }
    let mut last: Option<DeliverFailure> = None;
    let mut retryable: Option<DeliverFailure> = None;
    for host in hosts {
        match deliver_host(
            hostname,
            tls,
            dane,
            require_tls,
            mta_sts,
            reports,
            &host,
            job,
            raw,
            auth,
        ) {
            Ok(()) => return Ok(host),
            Err(error) => {
                if !error.permanent {
                    retryable = Some(error.clone());
                }
                last = Some(error);
            }
        }
    }
    Err(retryable
        .or(last)
        .unwrap_or_else(|| DeliverFailure::new(domain, "", "no MX hosts")))
}

#[allow(clippy::too_many_arguments)]
fn deliver_host(
    hostname: &str,
    tls: bool,
    dane: bool,
    require_tls: bool,
    mta_sts: MtaStsMode,
    reports: Option<&Arc<Reports>>,
    host: &str,
    job: &OutboundJob,
    raw: &[u8],
    auth: Option<&(String, String)>,
) -> Result<(), DeliverFailure> {
    let mut local_ip = String::new();
    let mut last_error = String::new();
    let mut connected = None;
    let addresses = (host, 25u16)
        .to_socket_addrs()
        .map_err(|error| DeliverFailure::new(host, &local_ip, error.to_string()))?
        .take(32)
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(DeliverFailure::new(
            host,
            &local_ip,
            format!("host {host} has no addresses"),
        ));
    }
    if addresses
        .iter()
        .any(|address| crate::tls_policy::blocked_ip(address.ip()))
    {
        let mut failure = DeliverFailure::new(
            host,
            &local_ip,
            format!("host {host} resolves to a blocked address"),
        );
        failure.permanent = true;
        return Err(failure);
    }
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    let stream = connected.ok_or_else(|| DeliverFailure::new(host, &local_ip, last_error))?;
    local_ip = stream
        .local_addr()
        .map(|address| address.ip().to_string())
        .unwrap_or_default();
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|error| DeliverFailure::new(host, &local_ip, error.to_string()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(60)))
        .map_err(|error| DeliverFailure::new(host, &local_ip, error.to_string()))?;
    let mut client = SmtpClient::new(stream);
    let greeting = client
        .read_reply()
        .map_err(|error| DeliverFailure::new(host, &local_ip, error.to_string()))?;
    if greeting.code != 220 {
        return Err(DeliverFailure::reply(
            host,
            &local_ip,
            greeting.code,
            format!("unexpected greeting: {greeting}"),
        ));
    }
    let ehlo = send_ehlo(&mut client, hostname)
        .map_err(|error| DeliverFailure::from_send(host, &local_ip, error))?;
    let offers_starttls = ehlo
        .lines
        .iter()
        .any(|line| line.eq_ignore_ascii_case("STARTTLS"));
    let records = if dane {
        match crate::tls_policy::lookup_dane(host) {
            Ok(DaneLookup::Records(records)) => records,
            Ok(DaneLookup::NoRecords) => Vec::new(),
            Ok(DaneLookup::NxDomain) => {
                return Err(DeliverFailure::new(
                    host,
                    &local_ip,
                    format!("DANE lookup failed: host {host} does not exist"),
                )
                .with_policy_type("tlsa"));
            }
            Err(error) => {
                return Err(DeliverFailure::new(
                    host,
                    &local_ip,
                    format!("DANE lookup failed: {error}"),
                )
                .with_policy_type("tlsa"));
            }
        }
    } else {
        Vec::new()
    };
    let policy_type = policy_type_for(!records.is_empty(), mta_sts);
    if (require_tls || !records.is_empty()) && !offers_starttls {
        return Err(DeliverFailure::new(
            host,
            &local_ip,
            format!("TLS is required for {host}, but STARTTLS is not offered"),
        )
        .with_policy_type(policy_type));
    }
    if !records.is_empty() && !tls {
        return Err(
            DeliverFailure::new(host, &local_ip, format!("DANE for {host} requires TLS"))
                .with_policy_type(policy_type),
        );
    }
    if tls && offers_starttls {
        let reply = client
            .command("STARTTLS")
            .map_err(|error| DeliverFailure::new(host, &local_ip, error.to_string()))?;
        if reply.code == 220 {
            let stream = client.into_inner();
            let tls_stream = tls_stream(stream, host, &records).map_err(|error| {
                DeliverFailure::new(host, &local_ip, error).with_policy_type(policy_type)
            })?;
            if let Some(reports) = reports {
                record_tls_success(reports, job, host, policy_type, &local_ip);
            }
            let mut client = SmtpClient::new(tls_stream);
            if let Some((user, password)) = auth {
                client.auth_login(user, password).map_err(|error| {
                    DeliverFailure::new(host, &local_ip, format!("SMTP AUTH failed: {error}"))
                })?;
            }
            return send_with_client(client, hostname, job, raw)
                .map_err(|error| DeliverFailure::from_send(host, &local_ip, error));
        }
        if require_tls || !records.is_empty() {
            return Err(DeliverFailure::reply(
                host,
                &local_ip,
                reply.code,
                format!("STARTTLS failed for {host}: {reply}"),
            )
            .with_policy_type(policy_type));
        }
    }
    send_with_client(client, hostname, job, raw)
        .map_err(|error| DeliverFailure::from_send(host, &local_ip, error))
}

fn headers_need_smtputf8(raw: &[u8]) -> bool {
    let end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|window| window == b"\n\n"))
        .unwrap_or(raw.len());
    raw[..end].iter().any(|byte| *byte >= 0x80)
}

fn downgrade_headers(raw: &[u8]) -> Option<Vec<u8>> {
    let (header_end, separator) =
        if let Some(position) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            (position, "\r\n\r\n")
        } else if let Some(position) = raw.windows(2).position(|window| window == b"\n\n") {
            (position, "\n\n")
        } else {
            (raw.len(), "")
        };
    let headers = std::str::from_utf8(&raw[..header_end]).ok()?;
    let newline = if headers.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut out = String::new();
    for line in headers.split(newline) {
        if line.starts_with(' ') || line.starts_with('\t') {
            if !line.is_ascii() {
                return None;
            }
            out.push_str(line);
            out.push_str(newline);
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            out.push_str(line);
            out.push_str(newline);
            continue;
        };
        if value.is_ascii() {
            out.push_str(line);
            out.push_str(newline);
            continue;
        }
        let encoded = encode_header_value(name, value.trim())?;
        out.push_str(name);
        out.push_str(": ");
        out.push_str(&encoded);
        out.push_str(newline);
    }
    let mut out = out.into_bytes();
    out.extend_from_slice(separator.as_bytes());
    out.extend_from_slice(&raw[header_end + separator.len()..]);
    Some(out)
}

fn is_address_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "from"
            | "to"
            | "cc"
            | "bcc"
            | "reply-to"
            | "sender"
            | "resent-from"
            | "resent-to"
            | "resent-cc"
            | "resent-bcc"
            | "resent-sender"
    )
}

fn encode_header_value(name: &str, value: &str) -> Option<String> {
    if is_address_header(name) {
        let mut parts = Vec::new();
        for address in value.split(',') {
            let address = address.trim();
            if address.is_ascii() {
                parts.push(address.to_string());
                continue;
            }
            let (display, mailbox) = if let Some(open) = address.find('<') {
                let close = address.rfind('>')?;
                (&address[..open], &address[open..=close])
            } else {
                ("", address)
            };
            if !mailbox.is_ascii() {
                return None;
            }
            if display.trim().is_empty() {
                parts.push(mailbox.to_string());
            } else {
                parts.push(format!("{} {}", encode_words(display.trim()), mailbox));
            }
        }
        Some(parts.join(", "))
    } else {
        Some(encode_words(value))
    }
}

fn encode_words(value: &str) -> String {
    use base64::Engine as _;
    let mut words = Vec::new();
    let mut chunk = String::new();
    for character in value.chars() {
        if chunk.len() + character.len_utf8() > 45 && !chunk.is_empty() {
            words.push(format!(
                "=?UTF-8?B?{}?=",
                base64::engine::general_purpose::STANDARD.encode(chunk.as_bytes())
            ));
            chunk.clear();
        }
        chunk.push(character);
    }
    if !chunk.is_empty() {
        words.push(format!(
            "=?UTF-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(chunk.as_bytes())
        ));
    }
    words.join(" ")
}

struct SendError {
    message: String,
    permanent: bool,
}

impl SendError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            permanent: false,
        }
    }

    fn reply(message: impl Into<String>, code: u16) -> Self {
        Self {
            message: message.into(),
            permanent: is_permanent_reply(code),
        }
    }
}

fn send_ehlo<S: std::io::Read + std::io::Write>(
    client: &mut SmtpClient<S>,
    hostname: &str,
) -> Result<tide_smtp::Reply, SendError> {
    let reply = client
        .command(&format!("EHLO {hostname}"))
        .map_err(|error| SendError::new(error.to_string()))?;
    if reply.code == 250 {
        Ok(reply)
    } else {
        Err(SendError::reply(
            format!("EHLO rejected: {reply}"),
            reply.code,
        ))
    }
}

fn send_with_client<S: std::io::Read + std::io::Write>(
    mut client: SmtpClient<S>,
    hostname: &str,
    job: &OutboundJob,
    raw: &[u8],
) -> Result<(), SendError> {
    let ehlo = send_ehlo(&mut client, hostname)?;
    let chunking = ehlo
        .lines
        .iter()
        .any(|line| line.eq_ignore_ascii_case("CHUNKING"));
    let binarymime = ehlo
        .lines
        .iter()
        .any(|line| line.eq_ignore_ascii_case("BINARYMIME"));
    let eightbit = ehlo
        .lines
        .iter()
        .any(|line| line.eq_ignore_ascii_case("8BITMIME"));
    let smtputf8 = ehlo
        .lines
        .iter()
        .any(|line| line.eq_ignore_ascii_case("SMTPUTF8"));
    let size_supported = ehlo.lines.iter().any(|line| {
        line.eq_ignore_ascii_case("SIZE")
            || line
                .get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("SIZE "))
    });
    let envelope_utf8 = !job.from.is_ascii() || !job.to.is_ascii();
    let headers_utf8 = headers_need_smtputf8(raw);
    if envelope_utf8 && !smtputf8 {
        return Err(SendError::new("recipient does not support SMTPUTF8"));
    }
    let mut message = raw.to_vec();
    if headers_utf8 && !smtputf8 {
        message = downgrade_headers(raw)
            .ok_or_else(|| SendError::new("message headers cannot be downgraded for SMTPUTF8"))?;
    }
    let needs_smtputf8 = envelope_utf8 || (headers_utf8 && smtputf8);
    let binary = message.contains(&0);
    if binary && !binarymime {
        return Err(SendError::new("recipient does not support BINARYMIME"));
    }
    let mut mail = format!("MAIL FROM:<{}>", job.from);
    if size_supported {
        mail.push_str(&format!(" SIZE={}", job.raw.len()));
    }
    if needs_smtputf8 {
        mail.push_str(" SMTPUTF8");
    }
    if let Some(ret) = &job.dsn_ret {
        mail.push_str(&format!(" RET={ret}"));
    }
    if let Some(envid) = &job.envid {
        mail.push_str(&format!(" ENVID={envid}"));
    }
    if job.require_tls {
        mail.push_str(" REQUIRETLS");
    }
    if let Some(release) = release_at(job) {
        let remaining = release.saturating_sub(now_secs());
        if remaining > 0 {
            mail.push_str(&format!(" HOLDFOR={remaining}"));
        }
    }
    if let Some(deadline) = deliver_deadline(job) {
        let remaining = deadline.saturating_sub(now_secs());
        mail.push_str(&format!(" BY={remaining};{}", deliver_by_mode(job)));
    }
    if binary {
        mail.push_str(" BODY=BINARYMIME");
    } else if eightbit && message.iter().any(|byte| *byte >= 0x80) {
        mail.push_str(" BODY=8BITMIME");
    }
    let reply = client
        .command(&mail)
        .map_err(|error| SendError::new(error.to_string()))?;
    if reply.code != 250 {
        return Err(SendError::reply(
            format!("MAIL rejected: {reply}"),
            reply.code,
        ));
    }
    let mut rcpt = format!("RCPT TO:<{}>", job.to);
    if let Some(notify) = &job.notify {
        rcpt.push_str(&format!(" NOTIFY={notify}"));
    }
    if let Some(orcpt) = &job.orcpt {
        rcpt.push_str(&format!(" ORCPT={orcpt}"));
    }
    let reply = client
        .command(&rcpt)
        .map_err(|error| SendError::new(error.to_string()))?;
    if !(250..260).contains(&reply.code) {
        return Err(SendError::reply(
            format!("RCPT rejected: {reply}"),
            reply.code,
        ));
    }
    if chunking {
        let reply = client
            .send_bdat_chunk(message.len(), true, &message)
            .map_err(|error| SendError::new(error.to_string()))?;
        if reply.code != 250 {
            return Err(SendError::reply(
                format!("BDAT rejected: {reply}"),
                reply.code,
            ));
        }
    } else {
        let reply = client
            .command("DATA")
            .map_err(|error| SendError::new(error.to_string()))?;
        if reply.code != 354 {
            return Err(SendError::reply(
                format!("DATA rejected: {reply}"),
                reply.code,
            ));
        }
        client
            .write_data(&message)
            .map_err(|error| SendError::new(error.to_string()))?;
        let reply = client
            .read_reply()
            .map_err(|error| SendError::new(error.to_string()))?;
        if reply.code != 250 {
            return Err(SendError::reply(
                format!("message rejected: {reply}"),
                reply.code,
            ));
        }
    }
    let _ = client.quit();
    Ok(())
}

fn resolve_mx(domain: &str) -> Result<Vec<String>, String> {
    resolve_mx_inner(domain).map(|mut hosts| {
        hosts.truncate(20);
        hosts
    })
}

fn resolve_mx_inner(domain: &str) -> Result<Vec<String>, String> {
    let resolver = crate::runtime::resolver();
    let lookup = match crate::runtime::shared().block_on(resolver.mx_lookup(domain)) {
        Ok(lookup) => lookup,
        Err(error) if error.is_nx_domain() => {
            return Err(format!("MX lookup failed for {domain}: NXDOMAIN"));
        }
        Err(error) if error.is_no_records_found() => {
            return select_mx_hosts(domain, Vec::new());
        }
        Err(error) => {
            return Err(format!("MX lookup failed for {domain}: {error}"));
        }
    };
    let records = lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            hickory_resolver::proto::rr::RData::MX(mx) => Some((
                mx.preference,
                mx.exchange.to_string().trim_end_matches('.').to_string(),
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    select_mx_hosts(domain, records)
}

fn select_mx_hosts(domain: &str, mut records: Vec<(u16, String)>) -> Result<Vec<String>, String> {
    if records.iter().any(|(_, host)| host.is_empty()) {
        return Err(format!(
            "domain {domain} publishes a null MX and accepts no mail"
        ));
    }
    records.sort_by_key(|(preference, _)| *preference);
    let mut hosts = records
        .into_iter()
        .map(|(_, host)| host)
        .collect::<Vec<_>>();
    if hosts.is_empty() {
        hosts.push(domain.to_string());
    }
    Ok(hosts)
}

fn tls_stream(
    stream: TcpStream,
    host: &str,
    records: &[crate::tls_policy::DaneRecord],
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let config = crate::tls_policy::client_config(records)?;
    let server_name = ServerName::try_from(host.to_string()).map_err(|error| error.to_string())?;
    let connection =
        ClientConnection::new(Arc::new(config), server_name).map_err(|error| error.to_string())?;
    let mut stream_owned = StreamOwned::new(connection, stream);
    stream_owned
        .conn
        .complete_io(&mut stream_owned.sock)
        .map_err(|error| error.to_string())?;
    Ok(stream_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job() -> OutboundJob {
        OutboundJob {
            id: "job".into(),
            from: "alice@example.com".into(),
            to: "bob@example.com".into(),
            raw: Vec::new(),
            message_id: String::new(),
            dsn: false,
            require_tls: false,
            dsn_ret: None,
            envid: None,
            notify: None,
            orcpt: None,
            future_release: None,
            deliver_by: None,
            created_at: 1000,
            remote_mta: None,
            last_attempt_at: None,
            final_log_id: None,
            will_retry_until: None,
            last_local_ip: None,
            attempts: 0,
        }
    }

    #[test]
    fn retry_backoff_grows_and_caps() {
        assert_eq!(retry_delay_secs(1), 60);
        assert_eq!(retry_delay_secs(2), 120);
        assert_eq!(retry_delay_secs(3), 240);
        assert_eq!(retry_delay_secs(8), 7680);
        assert_eq!(retry_delay_secs(9), 4 * 3600);
        assert_eq!(retry_delay_secs(100), 4 * 3600);
    }

    #[test]
    fn classifies_replies_as_permanent_or_retryable() {
        assert!(!is_permanent_reply(421));
        assert!(!is_permanent_reply(450));
        assert!(is_permanent_reply(530));
        assert!(is_permanent_reply(550));
        assert!(is_permanent_reply(554));
        assert!(!SendError::reply("temporary", 451).permanent);
        assert!(SendError::reply("permanent", 551).permanent);
    }

    #[test]
    fn persists_retry_state_to_disk() {
        let dir = tempfile::tempdir().unwrap();
        let mut job = job();
        job.attempts = 4;
        job.remote_mta = Some("mx.example.com".into());
        job.last_attempt_at = Some(2000);
        job.final_log_id = Some("job".into());
        job.will_retry_until = Some(9000);
        let stored = write_job(dir.path(), job).unwrap();
        let bytes = std::fs::read(dir.path().join(format!("{}.bin", stored.id))).unwrap();
        let loaded: OutboundJob = bincode::deserialize(&bytes).unwrap();
        assert_eq!(loaded.attempts, 4);
        assert_eq!(loaded.remote_mta.as_deref(), Some("mx.example.com"));
        assert_eq!(loaded.last_attempt_at, Some(2000));
        assert_eq!(loaded.final_log_id.as_deref(), Some("job"));
        assert_eq!(loaded.will_retry_until, Some(9000));
    }

    #[test]
    fn restores_retry_delay_after_restart() {
        let mut job = job();
        assert_eq!(next_attempt_at(&job), None);
        job.attempts = 3;
        job.last_attempt_at = Some(1000);
        assert_eq!(next_attempt_at(&job), Some(1240));
    }

    #[test]
    fn rejects_null_mx_and_falls_back_without_mx() {
        assert!(select_mx_hosts("example.com", vec![(0, String::new())]).is_err());
        assert_eq!(
            select_mx_hosts("example.com", Vec::new()).unwrap(),
            vec!["example.com".to_string()]
        );
        assert_eq!(
            select_mx_hosts(
                "example.com",
                vec![
                    (20, "b.example.com".to_string()),
                    (10, "a.example.com".to_string())
                ]
            )
            .unwrap(),
            vec!["a.example.com".to_string(), "b.example.com".to_string()]
        );
    }

    #[test]
    fn maps_tls_rpt_policy_types() {
        assert_eq!(policy_type_for(true, MtaStsMode::Enforce), "tlsa");
        assert_eq!(policy_type_for(false, MtaStsMode::Enforce), "sts");
        assert_eq!(policy_type_for(false, MtaStsMode::Testing), "sts-testing");
        assert_eq!(policy_type_for(false, MtaStsMode::None), "smtp-tls");
    }

    #[test]
    fn removes_dsn_jobs_on_permanent_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, rx) = unbounded();
        let mut job = job();
        job.dsn = true;
        let stored = write_job(dir.path(), job).unwrap();
        let path = dir.path().join(format!("{}.bin", stored.id));
        assert!(path.exists());
        fail_permanently(
            "mail.local",
            true,
            dir.path(),
            &tx,
            &stored,
            "failed",
            "5.0.0",
        );
        assert!(!path.exists());
        assert!(rx.try_recv().is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn removes_jobs_when_dsn_is_suppressed() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, rx) = unbounded();
        let mut job = job();
        job.notify = Some("NEVER".into());
        let stored = write_job(dir.path(), job).unwrap();
        let path = dir.path().join(format!("{}.bin", stored.id));
        fail_permanently(
            "mail.local",
            true,
            dir.path(),
            &tx,
            &stored,
            "failed",
            "5.0.0",
        );
        assert!(!path.exists());
        assert!(rx.try_recv().is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn computes_release_and_deadline() {
        let mut job = job();
        job.future_release = Some("for;3600".into());
        assert_eq!(release_at(&job), Some(4600));
        job.deliver_by = Some("86400;R".into());
        assert_eq!(deliver_deadline(&job), Some(87400));
        assert_eq!(deliver_by_mode(&job), 'R');
    }

    #[test]
    fn ignores_invalid_deadlines() {
        let mut job = job();
        job.future_release = Some("soon".into());
        job.deliver_by = Some("".into());
        assert_eq!(release_at(&job), None);
        assert_eq!(deliver_deadline(&job), None);
    }

    #[test]
    fn orders_scheduled_jobs_by_time() {
        let now = Instant::now();
        let mut heap = BinaryHeap::new();
        heap.push(ScheduledJob {
            at: now + Duration::from_secs(2),
            seq: 1,
            job: job(),
        });
        heap.push(ScheduledJob {
            at: now + Duration::from_secs(1),
            seq: 2,
            job: job(),
        });
        assert_eq!(heap.pop().unwrap().seq, 2);
    }

    #[test]
    fn detects_smtputf8_headers() {
        assert!(headers_need_smtputf8(
            "Subject: Привет\r\n\r\nbody".as_bytes()
        ));
        assert!(!headers_need_smtputf8(
            "Subject: hi\r\n\r\nПривет".as_bytes()
        ));
    }

    #[test]
    fn downgrades_utf8_headers() {
        let raw = "From: Иван <ivan@example.com>\r\nSubject: Привет\r\n\r\nbody".as_bytes();
        let downgraded = downgrade_headers(raw).unwrap();
        let text = String::from_utf8(downgraded).unwrap();
        assert!(text.contains("=?UTF-8?B?"));
        assert!(text.contains("<ivan@example.com>"));
        assert!(text.contains("\r\n\r\nbody"));
    }

    #[test]
    fn rejects_non_ascii_envelope_in_headers() {
        let raw = "To: ivan@пример.рф\r\nSubject: hi\r\n\r\nbody".as_bytes();
        assert!(downgrade_headers(raw).is_none());
    }
}
