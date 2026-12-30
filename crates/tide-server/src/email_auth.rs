use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use rand_core::{OsRng, RngCore};

use parking_lot::Mutex;

use crate::config::DkimSettings;
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;
use mail_auth::{
    AuthenticatedMessage, AuthenticationResults, DmarcResult, MessageAuthenticator, SpfResult,
    crypto::{RsaKey, Sha256},
    dkim::{DkimResult, DkimSigner},
    dmarc::verify::DmarcParameters,
    headers::HeaderWriter,
    spf::verify::SpfParameters,
};

pub struct Verification {
    pub header: String,
    pub spf_fail: bool,
    pub spf_temp_error: bool,
    pub spf_perm_error: bool,
    pub dkim_fail: bool,
    pub dmarc_fail: bool,
    pub dmarc_temp_error: bool,
    pub dmarc_perm_error: bool,
    pub dmarc: Option<DmarcInfo>,
}

#[derive(Debug, Clone, Default)]
pub struct DmarcInfo {
    pub domain: String,
    pub rua: Vec<String>,
    pub ruf: Vec<String>,
    pub policy: String,
    pub adkim: String,
    pub aspf: String,
    pub disposition: String,
    pub dkim: String,
    pub spf: String,
    pub header_from: String,
    pub pct: u8,
    pub sampled_out: bool,
    pub envelope_from: Option<String>,
    pub dkim_domain: Option<String>,
    pub spf_domain: Option<String>,
    pub sp: Option<String>,
    pub np: Option<String>,
    pub t: Option<String>,
    pub fo: Option<String>,
}

pub fn verify(
    authenticator: Arc<MessageAuthenticator>,
    hostname: String,
    peer: IpAddr,
    helo: String,
    mail_from: String,
    recipients: Vec<String>,
    raw: Vec<u8>,
) -> Result<Verification, String> {
    crate::runtime::shared().block_on(async move {
        let resolver = crate::runtime::resolver().clone();
        let message =
            AuthenticatedMessage::parse(&raw).ok_or_else(|| "message parse failed".to_string())?;
        let dkim = authenticator.verify_dkim(&message).await;
        let spf_params = SpfParameters::mail_from(peer, &helo, &hostname, &mail_from);
        let spf = authenticator.verify_spf(spf_params).await;
        let mail_from_domain = mail_from
            .rsplit_once('@')
            .map(|(_, domain)| domain)
            .unwrap_or(helo.as_str());
        let arc = authenticator.verify_arc(&message).await;
        let dkim2 = authenticator
            .verify_dkim2(
                &message,
                mail_auth::dkim2::Envelope::new(mail_from.clone(), recipients),
            )
            .await;
        let dmarc = if mail_from_domain.is_empty() {
            None
        } else {
            Some(
                authenticator
                    .verify_dmarc(
                        DmarcParameters::new(&message, &dkim, mail_from_domain, &spf)
                            .with_dkim2_output(&dkim2),
                    )
                    .await,
            )
        };
        let mut header = AuthenticationResults::new(&hostname)
            .with_dkim_results(&dkim, message.first_from_address())
            .with_spf_result(&spf, &spf_params);
        header = header.with_arc_result(&arc, peer);
        let dkim2_label = match dkim2.result() {
            mail_auth::dkim2::output::Dkim2Result::Pass => "pass",
            mail_auth::dkim2::output::Dkim2Result::Fail(_) => "fail",
            mail_auth::dkim2::output::Dkim2Result::PermError(_) => "permerror",
            mail_auth::dkim2::output::Dkim2Result::TempError(_) => "temperror",
            mail_auth::dkim2::output::Dkim2Result::None => "none",
        };
        let mut dmarc_info = None;
        if let Some(output) = dmarc.as_ref() {
            if let Some(record) = output.record() {
                let policy_domain = output.domain();
                let header_from = message
                    .first_from_address()
                    .rsplit_once('@')
                    .map(|(_, domain)| domain.to_string())
                    .unwrap_or_else(|| mail_from_domain.to_string());
                let author_domain = output.domain();
                let pct = dmarc_pct(&resolver, author_domain).await;
                let enforce = policy_applies(pct);
                let failed = matches!(output.result(), DmarcResult::Fail(_));
                let policy = output.policy().to_string();
                let disposition = match (failed, enforce) {
                    (true, true) => policy.clone(),
                    (true, false) if policy == "reject" => "quarantine".to_string(),
                    _ => "none".to_string(),
                };
                let rua = authorized_destinations(
                    &resolver,
                    policy_domain,
                    record.rua.iter().map(|uri| uri.uri().to_string()),
                )
                .await;
                let ruf = authorized_destinations(
                    &resolver,
                    policy_domain,
                    record.ruf.iter().map(|uri| uri.uri().to_string()),
                )
                .await;
                let dkim_domain = dkim
                    .iter()
                    .find_map(|entry| entry.signature().map(|signature| signature.d.clone()));
                dmarc_info = Some(DmarcInfo {
                    domain: policy_domain.to_string(),
                    rua,
                    ruf,
                    policy,
                    adkim: record.adkim.to_string(),
                    aspf: record.aspf.to_string(),
                    disposition,
                    dkim: result_label(output.dkim_result()),
                    spf: result_label(output.spf_result()),
                    header_from,
                    pct,
                    sampled_out: failed && !enforce,
                    envelope_from: Some(mail_from.clone()),
                    dkim_domain,
                    spf_domain: Some(spf.domain().to_string()),
                    sp: Some(record.sp.to_string()),
                    np: Some(record.np.to_string()),
                    t: Some(if record.t {
                        "y".to_string()
                    } else {
                        "n".to_string()
                    }),
                    fo: Some(failure_options_label(&record.fo)),
                });
            }
        }

        if let Some(dmarc) = dmarc.as_ref() {
            header = header.with_dmarc_result(dmarc);
        }
        let mut rendered = header.to_header();
        if dkim2_label != "none" {
            rendered.push_str(&format!("\r\nAuthentication-Results-DKIM2: {dkim2_label}"));
        }
        Ok(Verification {
            header: rendered,
            spf_fail: matches!(spf.result(), SpfResult::Fail | SpfResult::SoftFail),
            spf_temp_error: matches!(spf.result(), SpfResult::TempError),
            spf_perm_error: matches!(spf.result(), SpfResult::PermError),
            dkim_fail: !dkim
                .iter()
                .any(|output| matches!(output.result(), DkimResult::Pass)),
            dmarc_fail: dmarc_info
                .as_ref()
                .is_some_and(|info| info.disposition == "reject"),
            dmarc_temp_error: dmarc
                .as_ref()
                .is_some_and(|output| matches!(output.result(), DmarcResult::TempError(_))),
            dmarc_perm_error: dmarc
                .as_ref()
                .is_some_and(|output| matches!(output.result(), DmarcResult::PermError(_))),
            dmarc: dmarc_info,
        })
    })
}

pub fn sign_outbound(
    settings: &DkimSettings,
    hostname: &str,
    from: &str,
    recipients: &[String],
    raw: &[u8],
    authenticator: Option<&Arc<MessageAuthenticator>>,
) -> Result<Vec<u8>, String> {
    let from_domain = AuthenticatedMessage::parse(raw)
        .map(|message| message.first_from_address().to_string())
        .and_then(|address| {
            address
                .rsplit_once('@')
                .map(|(_, domain)| domain.to_string())
        });
    let signable = settings.is_enabled()
        && from_domain
            .as_deref()
            .is_some_and(|domain| domain.eq_ignore_ascii_case(&settings.domain));
    if !signable {
        return Ok(raw.to_vec());
    }
    let mut signed =
        sign_dkim(settings, raw).map_err(|error| format!("DKIM signing failed: {error}"))?;
    if settings.arc {
        signed = sign_arc(settings, hostname, &signed, authenticator)
            .map_err(|error| format!("ARC sealing failed: {error}"))?;
    }
    if settings.dkim2 {
        signed = sign_dkim2(settings, from, recipients, &signed, authenticator)
            .map_err(|error| format!("DKIM2 signing failed: {error}"))?;
    }
    Ok(signed)
}

struct CachedKey {
    modified: Option<std::time::SystemTime>,
    len: u64,
    bytes: Arc<Vec<u8>>,
}

fn key_bytes(path: &PathBuf) -> Result<Arc<Vec<u8>>, String> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedKey>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let metadata = std::fs::metadata(path).map_err(|error| error.to_string())?;
    let modified = metadata.modified().ok();
    let len = metadata.len();
    let mut guard = cache.lock();
    if let Some(entry) = guard.get(path) {
        if entry.modified == modified && entry.len == len {
            return Ok(Arc::clone(&entry.bytes));
        }
    }
    let bytes = Arc::new(std::fs::read(path).map_err(|error| error.to_string())?);
    guard.insert(
        path.clone(),
        CachedKey {
            modified,
            len: bytes.len() as u64,
            bytes: Arc::clone(&bytes),
        },
    );
    Ok(bytes)
}

fn signing_key(settings: &DkimSettings) -> Result<RsaKey<Sha256>, String> {
    let key_path = settings
        .private_key_path
        .as_ref()
        .ok_or_else(|| "private key is not configured".to_string())?;
    let bytes = key_bytes(key_path)?;
    let mut reader = bytes.as_slice();
    let key = rustls_pemfile::private_key(&mut reader)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "no private key in PEM".to_string())?;
    RsaKey::<Sha256>::from_key_der(key).map_err(|error| error.to_string())
}

fn sign_arc(
    settings: &DkimSettings,
    hostname: &str,
    raw: &[u8],
    authenticator: Option<&Arc<MessageAuthenticator>>,
) -> Result<Vec<u8>, String> {
    use mail_auth::arc::{ArcOutput, ArcSealer};
    use mail_auth::headers::HeaderWriter;
    let selector = if settings.arc_selector.is_empty() {
        &settings.selector
    } else {
        &settings.arc_selector
    };
    let message =
        AuthenticatedMessage::parse(raw).ok_or_else(|| "message parse failed".to_string())?;
    let results = AuthenticationResults::new(hostname);
    let arc_output = if has_header(raw, b"arc-seal:") {
        let authenticator = authenticator
            .ok_or_else(|| "ARC verifier is not configured for chain continuation".to_string())?;
        crate::runtime::shared().block_on(authenticator.verify_arc(&message))
    } else {
        ArcOutput::default()
    };
    if !arc_output.can_be_sealed() {
        return Err("incoming ARC chain cannot be sealed".into());
    }
    let sealed = ArcSealer::from_key(signing_key(settings)?)
        .domain(&settings.domain)
        .selector(selector)
        .headers([
            "From",
            "To",
            "Cc",
            "Subject",
            "Date",
            "Message-ID",
            "MIME-Version",
            "Content-Type",
            "DKIM-Signature",
        ])
        .seal(&message, &results, &arc_output)
        .map_err(|error| error.to_string())?;
    let mut out = sealed.to_header().into_bytes();
    out.extend_from_slice(raw);
    Ok(out)
}

fn sign_dkim2(
    settings: &DkimSettings,
    from: &str,
    recipients: &[String],
    raw: &[u8],
    authenticator: Option<&Arc<MessageAuthenticator>>,
) -> Result<Vec<u8>, String> {
    use mail_auth::dkim2::output::Dkim2Result;
    use mail_auth::dkim2::{Dkim2Signer, Envelope, Hop};
    let selector = if settings.dkim2_selector.is_empty() {
        &settings.selector
    } else {
        &settings.dkim2_selector
    };
    let signer = Dkim2Signer::from_key(mail_auth::crypto::DkimKey::from(signing_key(settings)?))
        .domain(&settings.domain)
        .selector(selector);
    let signed = if has_header(raw, b"dkim2-signature:") {
        let authenticator = authenticator
            .ok_or_else(|| "DKIM2 verifier is not configured for chain continuation".to_string())?;
        let message =
            AuthenticatedMessage::parse(raw).ok_or_else(|| "message parse failed".to_string())?;
        let output = crate::runtime::shared()
            .block_on(authenticator.verify_dkim2(&message, Envelope::new(from, recipients)));
        if !matches!(output.result(), Dkim2Result::Pass) {
            return Err("incoming DKIM2 chain did not verify".into());
        }
        signer
            .sign(raw, Hop::real(from, recipients), Some(&output))
            .map_err(|error| error.to_string())?
    } else {
        signer
            .sign(raw, Hop::real(from, recipients), None)
            .map_err(|error| error.to_string())?
    };
    let mut out = signed.to_header().into_bytes();
    out.extend_from_slice(raw);
    Ok(out)
}

fn has_header(raw: &[u8], name: &[u8]) -> bool {
    raw.split(|byte| *byte == b'\n').any(|line| {
        line.get(..name.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(name))
    })
}

pub fn sign_dkim(settings: &DkimSettings, raw: &[u8]) -> Result<Vec<u8>, String> {
    let key = signing_key(settings)?;
    let signature = DkimSigner::from_key(key)
        .domain(&settings.domain)
        .selector(&settings.selector)
        .headers([
            "From",
            "To",
            "Cc",
            "Subject",
            "Date",
            "Message-ID",
            "MIME-Version",
            "Content-Type",
        ])
        .sign(raw)
        .map_err(|error| error.to_string())?;
    let mut signed = signature.to_header().into_bytes();
    signed.extend_from_slice(raw);
    Ok(signed)
}

async fn txt_records(resolver: &TokioResolver, name: &str) -> Vec<String> {
    let Ok(lookup) = resolver.txt_lookup(name).await else {
        return Vec::new();
    };
    lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::TXT(value) => Some(
                value
                    .txt_data
                    .iter()
                    .map(|part| String::from_utf8_lossy(part).to_string())
                    .collect::<Vec<_>>()
                    .join(""),
            ),
            _ => None,
        })
        .collect()
}

async fn dmarc_pct(resolver: &TokioResolver, author_domain: &str) -> u8 {
    let normalized = author_domain.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return 100;
    }
    let mut candidates = vec![normalized.clone()];
    let org = organizational_domain(&normalized);
    if org != normalized {
        candidates.push(org);
    }
    for domain in candidates {
        let name = format!("_dmarc.{domain}");
        for record in txt_records(resolver, &name).await {
            let lower = record.to_ascii_lowercase();
            if !lower.starts_with("v=dmarc1") {
                continue;
            }
            for tag in record.split(';') {
                let Some((key, value)) = tag.split_once('=') else {
                    continue;
                };
                if key.trim().eq_ignore_ascii_case("pct") {
                    if let Ok(pct) = value.trim().parse::<u8>() {
                        return pct.min(100);
                    }
                }
            }
            return 100;
        }
    }
    100
}

async fn authorized_destinations(
    resolver: &TokioResolver,
    policy_domain: &str,
    destinations: impl Iterator<Item = String>,
) -> Vec<String> {
    let mut allowed = Vec::new();
    for destination in destinations {
        if let Some((_, destination_domain)) = destination.rsplit_once('@') {
            allowed.extend(
                authorize_destination(resolver, policy_domain, &destination, destination_domain)
                    .await,
            );
        }
    }
    allowed
}

async fn authorize_destination(
    resolver: &TokioResolver,
    policy_domain: &str,
    destination: &str,
    destination_domain: &str,
) -> Vec<String> {
    let policy = policy_domain.trim_end_matches('.').to_ascii_lowercase();
    let destination_host = destination_domain
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if destination_host == policy
        || destination_host
            .strip_suffix(&policy)
            .is_some_and(|prefix| prefix.ends_with('.'))
    {
        return vec![destination.to_string()];
    }
    let name = format!("{policy_domain}._report._dmarc.{destination_domain}");
    let records = txt_records(resolver, &name).await;
    let allowed = authorize_dmarc_records(&records, destination, destination_domain);
    if !allowed.is_empty() || !records.is_empty() {
        return allowed;
    }
    let wildcard = format!("*._report._dmarc.{destination_domain}");
    let records = txt_records(resolver, &wildcard).await;
    authorize_dmarc_records(&records, destination, destination_domain)
}

fn authorize_dmarc_records(
    records: &[String],
    destination: &str,
    destination_domain: &str,
) -> Vec<String> {
    for record in records {
        let normalized = record.trim_start();
        if !normalized.to_ascii_lowercase().starts_with("v=dmarc1") {
            continue;
        }
        let overrides = override_destinations(normalized);
        if overrides.is_empty() {
            return vec![destination.to_string()];
        }
        if overrides.iter().all(|uri| {
            uri.rsplit_once('@')
                .is_some_and(|(_, host)| host.eq_ignore_ascii_case(destination_domain))
        }) {
            return overrides;
        }
        return Vec::new();
    }
    Vec::new()
}

fn organizational_domain(domain: &str) -> String {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    psl::domain_str(&domain).unwrap_or(&domain).to_string()
}

fn override_destinations(record: &str) -> Vec<String> {
    let mut result = Vec::new();
    for tag in record.split(';') {
        let tag = tag.trim();
        let value = tag
            .strip_prefix("rua=")
            .or_else(|| tag.strip_prefix("ruf="));
        let Some(value) = value else {
            continue;
        };
        for uri in value.split(',') {
            let uri = uri.trim();
            let Some(address) = uri.strip_prefix("mailto:") else {
                continue;
            };
            let address = address.split('!').next().unwrap_or(address).trim();
            if address.contains('@') {
                result.push(address.to_string());
            }
        }
    }
    result
}

fn policy_applies(pct: u8) -> bool {
    if pct >= 100 {
        return true;
    }
    if pct == 0 {
        return false;
    }
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let value = u64::from_le_bytes(bytes) % 100;
    value < u64::from(pct)
}

fn failure_options_label(options: &mail_auth::dmarc::FailureOptions) -> String {
    match options {
        mail_auth::dmarc::FailureOptions::All => "0",
        mail_auth::dmarc::FailureOptions::Any => "1",
        mail_auth::dmarc::FailureOptions::Dkim => "d",
        mail_auth::dmarc::FailureOptions::Spf => "s",
        mail_auth::dmarc::FailureOptions::DkimSpf => "d:s",
    }
    .to_string()
}

fn result_label(result: &DmarcResult) -> String {
    match result {
        DmarcResult::Pass => "pass".to_string(),
        DmarcResult::Fail(_) => "fail".to_string(),
        DmarcResult::TempError(_) => "temperror".to_string(),
        DmarcResult::PermError(_) => "permerror".to_string(),
        DmarcResult::None => "none".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DkimSettings;

    #[test]
    fn reloads_dkim_private_key_when_file_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dkim.key");
        let first = std::fs::read("tests/data/dkim_test.key").unwrap();
        std::fs::write(&path, &first).unwrap();
        let cached = key_bytes(&path).unwrap();
        assert_eq!(cached.as_slice(), first.as_slice());
        let mut second = first.clone();
        second.extend_from_slice(b"\n");
        std::fs::write(&path, &second).unwrap();
        let reloaded = key_bytes(&path).unwrap();
        assert_eq!(reloaded.as_slice(), second.as_slice());
    }

    #[test]
    fn signs_message_with_dkim() {
        let settings = DkimSettings {
            domain: "mail.local".into(),
            selector: "default".into(),
            private_key_path: Some(
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/data/dkim_test.key"),
            ),
            arc: false,
            arc_selector: String::new(),
            dkim2: false,
            dkim2_selector: String::new(),
        };
        let raw = b"From: alice@mail.local\r\nTo: bob@example.com\r\nSubject: DKIM\r\nDate: Tue, 25 Nov 2025 12:00:00 +0000\r\nMessage-ID: <dkim@mail.local>\r\n\r\nHello\r\n";
        let signed = sign_dkim(&settings, raw).unwrap();
        let text = String::from_utf8_lossy(&signed);
        assert!(text.starts_with("DKIM-Signature:"));
        assert!(text.contains("d=mail.local"));
        assert!(text.ends_with("Hello\r\n"));
    }

    fn signing_settings() -> DkimSettings {
        DkimSettings {
            domain: "mail.local".into(),
            selector: "default".into(),
            private_key_path: Some(
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/data/dkim_test.key"),
            ),
            arc: true,
            arc_selector: "arc".into(),
            dkim2: true,
            dkim2_selector: "dkim2".into(),
        }
    }

    #[test]
    fn resolves_organizational_domains() {
        assert_eq!(organizational_domain("mail.example.co.uk"), "example.co.uk");
        assert_eq!(organizational_domain("example.com"), "example.com");
        assert_eq!(organizational_domain("a.b.example.com."), "example.com");
    }

    #[test]
    fn parses_external_report_overrides() {
        let record = "v=DMARC1; rua=mailto:one@reports.example,mailto:two@reports.example";
        assert_eq!(
            override_destinations(record),
            vec![
                "one@reports.example".to_string(),
                "two@reports.example".to_string()
            ]
        );
        assert!(override_destinations("v=DMARC1; p=reject").is_empty());
    }

    #[test]
    fn authorizes_dmarc_records() {
        let records = vec!["v=DMARC1; p=none".to_string()];
        assert_eq!(
            authorize_dmarc_records(&records, "reports@example.net", "example.net"),
            vec!["reports@example.net".to_string()]
        );
        let overrides =
            vec!["v=DMARC1; rua=mailto:one@example.net,mailto:two@other.net".to_string()];
        assert!(
            authorize_dmarc_records(&overrides, "reports@example.net", "example.net").is_empty()
        );
    }

    #[test]
    fn applies_pct_sampling() {
        assert!(policy_applies(100));
        assert!(!policy_applies(0));
        let sampled = (0..1000).filter(|_| policy_applies(50)).count();
        assert!((350..650).contains(&sampled));
    }

    #[test]
    fn detects_existing_arc_and_dkim2_headers() {
        assert!(has_header(b"ARC-Seal: i=1\r\n", b"arc-seal:"));
        assert!(has_header(b"DKIM2-Signature: i=1\r\n", b"dkim2-signature:"));
        assert!(!has_header(b"X-Other: 1\r\n", b"arc-seal:"));
    }

    #[test]
    fn refuses_chain_continuation_without_verifier() {
        let raw = b"ARC-Seal: i=1; a=rsa-sha256; d=mail.local; s=arc; cv=none; b=x\r\nFrom: alice@mail.local\r\n\r\nHello\r\n";
        assert!(sign_arc(&signing_settings(), "mail.local", raw, None).is_err());
        let raw = b"DKIM2-Signature: i=1; m=1; d=mail.local; s=dkim2; b=x\r\nFrom: alice@mail.local\r\n\r\nHello\r\n";
        assert!(
            sign_dkim2(
                &signing_settings(),
                "alice@mail.local",
                &["bob@example.com".to_string()],
                raw,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn refuses_unsigned_delivery_for_configured_domain() {
        let settings = DkimSettings {
            domain: "mail.local".into(),
            selector: "default".into(),
            private_key_path: Some(std::path::PathBuf::from("/nonexistent/tide-dkim.key")),
            arc: false,
            arc_selector: String::new(),
            dkim2: false,
            dkim2_selector: String::new(),
        };
        let raw = b"From: alice@mail.local\r\nTo: bob@example.com\r\nSubject: x\r\n\r\nHello\r\n";
        assert!(
            sign_outbound(
                &settings,
                "mail.local",
                "alice@mail.local",
                &["bob@example.com".to_string()],
                raw,
                None
            )
            .is_err()
        );
        let foreign =
            b"From: alice@other.com\r\nTo: bob@example.com\r\nSubject: x\r\n\r\nHello\r\n";
        let unsigned = sign_outbound(
            &settings,
            "mail.local",
            "alice@other.com",
            &["bob@example.com".to_string()],
            foreign,
            None,
        )
        .unwrap();
        assert_eq!(unsigned, foreign.to_vec());
    }

    #[test]
    fn refuses_arc_failure_for_configured_domain() {
        let raw = b"ARC-Seal: i=1; a=rsa-sha256; d=mail.local; s=arc; cv=none; b=x\r\nFrom: alice@mail.local\r\n\r\nHello\r\n";
        assert!(
            sign_outbound(
                &signing_settings(),
                "mail.local",
                "alice@mail.local",
                &["bob@example.com".to_string()],
                raw,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn seals_message_with_arc() {
        let raw = b"From: alice@mail.local\r\nTo: bob@example.com\r\nSubject: ARC\r\nDate: Tue, 25 Nov 2025 12:00:00 +0000\r\nMessage-ID: <arc@mail.local>\r\n\r\nHello\r\n";
        let signed = sign_outbound(
            &signing_settings(),
            "mail.local",
            "alice@mail.local",
            &["bob@example.com".to_string()],
            raw,
            None,
        )
        .unwrap();
        let text = String::from_utf8_lossy(&signed);
        assert!(text.contains("ARC-Seal:"));
        assert!(text.contains("ARC-Message-Signature:"));
        assert!(text.contains("ARC-Authentication-Results:"));
        assert!(text.ends_with("Hello\r\n"));
    }

    #[test]
    fn signs_message_with_dkim2() {
        let raw = b"From: alice@mail.local\r\nTo: bob@example.com\r\nSubject: DKIM2\r\nDate: Tue, 25 Nov 2025 12:00:00 +0000\r\nMessage-ID: <dkim2@mail.local>\r\n\r\nHello\r\n";
        let signed = sign_outbound(
            &signing_settings(),
            "mail.local",
            "alice@mail.local",
            &["bob@example.com".to_string()],
            raw,
            None,
        )
        .unwrap();
        let text = String::from_utf8_lossy(&signed);
        assert!(text.contains("DKIM2-Signature:"));
        assert!(text.contains("Message-Instance:"));
        assert!(text.ends_with("Hello\r\n"));
    }
}
