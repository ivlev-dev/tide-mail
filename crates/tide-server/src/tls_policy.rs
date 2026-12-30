use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::rr::RData;
use hickory_resolver::proto::rr::RecordType;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MtaStsMode {
    Enforce,
    Testing,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Policy {
    mode: MtaStsMode,
    mx: Vec<String>,
    expires_at: i64,
}

pub struct MtaStsCache {
    enabled: bool,
    policies: RwLock<HashMap<String, Policy>>,
    cache_dir: Option<PathBuf>,
}

impl MtaStsCache {
    pub fn new(enabled: bool, cache_dir: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            enabled,
            policies: RwLock::new(HashMap::new()),
            cache_dir,
        })
    }

    pub fn policy_mode(
        &self,
        domain: &str,
        mx_hosts: &[String],
        tls: bool,
    ) -> Result<MtaStsMode, String> {
        if !self.enabled {
            return Ok(MtaStsMode::None);
        }
        let Some(policy) = self.policy(domain)? else {
            return Ok(MtaStsMode::None);
        };
        if policy.mode == MtaStsMode::None {
            return Ok(MtaStsMode::None);
        }
        if !tls && policy.mode == MtaStsMode::Enforce {
            return Err(format!("MTA-STS policy for {domain} requires TLS"));
        }
        if policy.mode == MtaStsMode::Enforce
            && !mx_hosts.iter().any(|host| matches_mx(&policy.mx, host))
        {
            return Err(format!(
                "MTA-STS policy for {domain} does not authorize MX hosts"
            ));
        }
        Ok(policy.mode)
    }

    pub fn enforce_mx(&self, domain: &str) -> Result<Option<Vec<String>>, String> {
        if !self.enabled {
            return Ok(None);
        }
        let Some(policy) = self.policy(domain)? else {
            return Ok(None);
        };
        if policy.mode == MtaStsMode::Enforce {
            Ok(Some(policy.mx))
        } else {
            Ok(None)
        }
    }

    fn policy(&self, domain: &str) -> Result<Option<Policy>, String> {
        let now = now_secs();
        if let Some(policy) = self.policies.read().get(domain) {
            if policy.expires_at > now {
                return Ok(Some(policy.clone()));
            }
        }
        if let Some(policy) = self.load_disk(domain) {
            if policy.expires_at > now {
                self.policies
                    .write()
                    .insert(domain.to_string(), policy.clone());
                return Ok(Some(policy));
            }
        }
        let policy = fetch_policy(domain)?;
        if let Some(policy) = &policy {
            let mut cached = self.policies.write();
            if cached.len() >= 2048 {
                cached.retain(|_, entry| entry.expires_at > now);
                if cached.len() >= 2048 {
                    cached.clear();
                }
            }
            cached.insert(domain.to_string(), policy.clone());
            drop(cached);
            self.store_disk(domain, policy);
        }
        Ok(policy)
    }

    fn cache_path(&self, domain: &str) -> Option<PathBuf> {
        let dir = self.cache_dir.as_ref()?;
        let name = domain
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                    ch
                } else {
                    '_'
                }
            })
            .collect::<String>();
        Some(dir.join(format!("{name}.json")))
    }

    fn load_disk(&self, domain: &str) -> Option<Policy> {
        let path = self.cache_path(domain)?;
        let raw = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn store_disk(&self, domain: &str, policy: &Policy) {
        let Some(path) = self.cache_path(domain) else {
            return;
        };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let Ok(raw) = serde_json::to_vec(policy) else {
            return;
        };
        let temp = path.with_extension("tmp");
        if std::fs::write(&temp, raw).is_ok() {
            let _ = std::fs::rename(temp, path);
        }
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn matches_mx(patterns: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    patterns.iter().any(|pattern| {
        let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = pattern.strip_prefix("*.") {
            host.strip_suffix(suffix).is_some_and(|prefix| {
                prefix
                    .strip_suffix('.')
                    .is_some_and(|label| !label.is_empty() && !label.contains('.'))
            })
        } else {
            pattern == host
        }
    })
}

const MAX_STS_BODY: usize = 64 * 1024;
const MAX_STS_MAX_AGE: u64 = 24 * 3600;
const MAX_STS_MX: usize = 100;

pub(crate) fn blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => blocked_ipv4(ip),
        IpAddr::V6(ip) => blocked_ipv6(ip),
    }
}

fn blocked_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (18..20).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
}

fn blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return blocked_ipv4(mapped);
    }
    if let Some(mapped) = ip.to_ipv4() {
        return blocked_ipv4(mapped);
    }
    let segments = ip.segments();
    let first = segments[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (first & 0xffc0) == 0xfe80
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfec0
        || first == 0
        || (first == 0x2001 && segments[1] == 0x0db8)
        || (first == 0x2001 && segments[1] == 0x0000)
        || (first == 0x2001 && segments[1] == 0x0002)
        || first == 0x2002
        || first == 0x0064 && segments[1] == 0xff9b
        || first == 0x0100 && segments[1] == 0
        || first == 0x2001 && (segments[1] & 0xfff0) == 0x0010
}

fn sts_txt_id(records: &[String]) -> Result<Option<String>, String> {
    for value in records {
        let mut version = false;
        let mut id: Option<String> = None;
        for part in value.split(';') {
            let (name, raw) = part.split_once('=').unwrap_or((part, ""));
            let name = name.trim().to_ascii_lowercase();
            match name.as_str() {
                "v" => version = raw.trim().eq_ignore_ascii_case("STSv1"),
                "id" => {
                    let value = raw.trim();
                    if !value.is_empty() {
                        id = Some(value.to_string());
                    }
                }
                _ => {}
            }
        }
        if version {
            return id
                .map(Some)
                .ok_or_else(|| "MTA-STS TXT record is missing id".to_string());
        }
    }
    Ok(None)
}

fn fetch_policy(domain: &str) -> Result<Option<Policy>, String> {
    let txt = match lookup_txt(&format!("_mta-sts.{domain}")) {
        Ok(txt) => txt,
        Err(error) => return Err(format!("MTA-STS TXT lookup failed: {error}")),
    };
    let Some(_id) = sts_txt_id(&txt)? else {
        return Ok(None);
    };
    let host = format!("mta-sts.{domain}");
    let addresses = (host.as_str(), 443u16)
        .to_socket_addrs()
        .map_err(|error| format!("MTA-STS DNS lookup failed: {error}"))?
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err("MTA-STS host has no addresses".to_string());
    }
    if addresses.iter().any(|address| blocked_ip(address.ip())) {
        return Err("MTA-STS host resolves to a blocked address".to_string());
    }
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(8))
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| error.to_string())?;
    let mut response = client
        .get(format!("https://{host}/.well-known/mta-sts.txt"))
        .send()
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!("MTA-STS HTTP {}", response.status()));
    }
    let mut body = Vec::new();
    response
        .by_ref()
        .take(MAX_STS_BODY as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|error| error.to_string())?;
    if body.len() > MAX_STS_BODY {
        return Err("MTA-STS policy response is too large".to_string());
    }
    let body = String::from_utf8(body).map_err(|error| error.to_string())?;
    let mut mode = MtaStsMode::None;
    let mut mx = Vec::new();
    let mut max_age = 3600u64;
    let mut version = false;
    for line in body.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("version:") {
            version = value.trim().eq_ignore_ascii_case("STSv1");
        } else if let Some(value) = line.strip_prefix("mode:") {
            mode = match value.trim() {
                "enforce" => MtaStsMode::Enforce,
                "testing" => MtaStsMode::Testing,
                _ => MtaStsMode::None,
            };
        } else if let Some(value) = line.strip_prefix("mx:") {
            let host = value.trim().trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() || host.len() > 255 || mx.len() >= MAX_STS_MX {
                return Err("MTA-STS policy mx list is invalid".to_string());
            }
            mx.push(host);
        } else if let Some(value) = line.strip_prefix("max_age:") {
            max_age = value.trim().parse().unwrap_or(3600).max(60);
        }
    }
    if !version {
        return Err("MTA-STS policy is missing version: STSv1".to_string());
    }
    if mode == MtaStsMode::Enforce && mx.is_empty() {
        return Err("MTA-STS enforce policy has no mx hosts".to_string());
    }
    Ok(Some(Policy {
        mode,
        mx,
        expires_at: now_secs() + max_age.min(MAX_STS_MAX_AGE) as i64,
    }))
}

fn lookup_txt(name: &str) -> Result<Vec<String>, String> {
    let resolver = crate::runtime::resolver();
    let lookup = match crate::runtime::shared().block_on(resolver.txt_lookup(name)) {
        Ok(lookup) => lookup,
        Err(error) if error.is_no_records_found() => return Ok(Vec::new()),
        Err(error) => return Err(error.to_string()),
    };
    Ok(lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::TXT(txt) => Some(txt.to_string()),
            _ => None,
        })
        .collect())
}

#[derive(Debug, Clone)]
pub struct DaneRecord {
    pub usage: u8,
    pub selector: u8,
    pub matching: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum DaneLookup {
    Records(Vec<DaneRecord>),
    NoRecords,
    NxDomain,
}

pub(crate) fn dane_owner_name(host: &str) -> String {
    let host = host.trim_end_matches('.');
    format!("_25._tcp.{host}")
}

pub fn lookup_dane(host: &str) -> Result<DaneLookup, String> {
    let host = host.trim_end_matches('.');
    let owner = dane_owner_name(host);
    let resolver = crate::runtime::resolver();
    let lookup = match crate::runtime::shared().block_on(resolver.lookup(owner, RecordType::TLSA)) {
        Ok(lookup) => lookup,
        Err(error) if error.is_nx_domain() => return Ok(DaneLookup::NxDomain),
        Err(error) if error.is_no_records_found() => return Ok(DaneLookup::NoRecords),
        Err(error) => return Err(error.to_string()),
    };
    let records = lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::TLSA(record) => Some(DaneRecord {
                usage: record.cert_usage.into(),
                selector: record.selector.into(),
                matching: record.matching.into(),
                data: record.cert_data.to_vec(),
            }),
            _ => None,
        })
        .collect::<Vec<_>>();
    if records.is_empty() {
        Ok(DaneLookup::NoRecords)
    } else {
        Ok(DaneLookup::Records(records))
    }
}

#[cfg(test)]
pub fn dane_matches(records: &[DaneRecord], certificate: &[u8]) -> bool {
    dane_chain_matches(records, &[certificate])
}

#[derive(Debug, Default)]
struct DaneMatch {
    end_entity: bool,
    authorities: Vec<Vec<u8>>,
}

fn dane_match(records: &[DaneRecord], certificates: &[&[u8]]) -> Option<DaneMatch> {
    use sha2::{Digest, Sha256, Sha512};
    use x509_parser::parse_x509_certificate;
    let mut matched = DaneMatch::default();
    for record in records {
        if !matches!(record.usage, 2 | 3) {
            continue;
        }
        let candidates: &[&[u8]] = if record.usage == 3 {
            &certificates[..certificates.len().min(1)]
        } else {
            certificates
        };
        for certificate in candidates {
            let Ok((_, parsed)) = parse_x509_certificate(certificate) else {
                continue;
            };
            let material = match record.selector {
                0 => *certificate,
                1 => parsed.tbs_certificate.subject_pki.raw,
                _ => continue,
            };
            let matches = match record.matching {
                0 => material == record.data.as_slice(),
                1 => Sha256::digest(material).as_slice() == record.data.as_slice(),
                2 => Sha512::digest(material).as_slice() == record.data.as_slice(),
                _ => false,
            };
            if !matches {
                continue;
            }
            if record.usage == 3 {
                matched.end_entity = true;
            } else {
                matched.authorities.push(certificate.to_vec());
            }
        }
    }
    if matched.end_entity || !matched.authorities.is_empty() {
        Some(matched)
    } else {
        None
    }
}

#[cfg(test)]
pub fn dane_chain_matches(records: &[DaneRecord], certificates: &[&[u8]]) -> bool {
    dane_match(records, certificates).is_some()
}

#[allow(dead_code)]
pub fn tls_rpt_policy(domain: &str) -> Option<String> {
    let txt = lookup_txt(&format!("_smtp._tls.{domain}")).ok()?;
    txt.into_iter().find_map(|value| {
        if !value.contains("v=TLSRPTv1") {
            return None;
        }
        value.split(';').find_map(|part| {
            part.trim().strip_prefix("rua=").map(|value| {
                value
                    .trim()
                    .strip_prefix("mailto:")
                    .unwrap_or(value.trim())
                    .to_string()
            })
        })
    })
}

#[derive(Debug)]
struct DaneVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    records: Vec<DaneRecord>,
}

impl rustls::client::danger::ServerCertVerifier for DaneVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut chain = vec![end_entity.as_ref()];
        chain.extend(_intermediates.iter().map(|cert| cert.as_ref()));
        let Some(matched) = dane_match(&self.records, &chain) else {
            return Err(rustls::Error::General("DANE TLSA mismatch".into()));
        };
        if matched.end_entity || matched.authorities.is_empty() {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        let mut roots = rustls::RootCertStore::empty();
        for authority in matched.authorities {
            roots
                .add(rustls::pki_types::CertificateDer::from(authority))
                .map_err(|error| rustls::Error::General(error.to_string()))?;
        }
        let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        verifier.verify_server_cert(
            end_entity,
            _intermediates,
            _server_name,
            _ocsp_response,
            _now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn client_config(records: &[DaneRecord]) -> Result<rustls::ClientConfig, String> {
    static ROOTS: std::sync::OnceLock<rustls::RootCertStore> = std::sync::OnceLock::new();
    let roots = ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            roots
        })
        .clone();
    if records.is_empty() {
        return Ok(rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth());
    }
    let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|error| error.to_string())?;
    Ok(rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DaneVerifier {
            inner,
            records: records.to_vec(),
        }))
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256, Sha512};

    #[test]
    fn matches_wildcard_mx() {
        assert!(matches_mx(&["mx.example.com".into()], "MX.EXAMPLE.COM"));
        assert!(matches_mx(&["*.example.com".into()], "mx.example.com"));
        assert!(!matches_mx(&["*.example.com".into()], "evilexample.com"));
        assert!(!matches_mx(&["*.example.com".into()], "a.b.example.com"));
        assert!(!matches_mx(&["*.example.com".into()], "example.com"));
        assert!(!matches_mx(&["mx.example.com".into()], "evil.example.com"));
    }

    #[test]
    fn validates_sts_txt_version_and_id() {
        assert_eq!(
            sts_txt_id(&["v=STSv1; id=20240101".to_string()]).unwrap(),
            Some("20240101".to_string())
        );
        assert!(sts_txt_id(&["v=STSv1".to_string()]).is_err());
        assert_eq!(sts_txt_id(&["v=spf1".to_string()]).unwrap(), None);
        assert_eq!(sts_txt_id(&[]).unwrap(), None);
    }

    #[test]
    fn testing_mode_without_tls_does_not_block() {
        let cache = MtaStsCache::new(true, None);
        cache.policies.write().insert(
            "example.com".to_string(),
            Policy {
                mode: MtaStsMode::Testing,
                mx: vec!["mx.example.com".into()],
                expires_at: now_secs() + 60,
            },
        );
        assert_eq!(
            cache
                .policy_mode("example.com", &["mx.other.com".into()], false)
                .unwrap(),
            MtaStsMode::Testing
        );
    }

    #[test]
    fn enforce_mode_requires_tls() {
        let cache = MtaStsCache::new(true, None);
        cache.policies.write().insert(
            "example.com".to_string(),
            Policy {
                mode: MtaStsMode::Enforce,
                mx: vec!["mx.example.com".into()],
                expires_at: now_secs() + 60,
            },
        );
        assert!(
            cache
                .policy_mode("example.com", &["mx.example.com".into()], false)
                .is_err()
        );
        assert!(
            cache
                .policy_mode("example.com", &["mx.other.com".into()], true)
                .is_err()
        );
    }

    #[test]
    fn persists_mta_sts_policy() {
        let dir = tempfile::tempdir().unwrap();
        let cache = MtaStsCache::new(true, Some(dir.path().to_path_buf()));
        let policy = Policy {
            mode: MtaStsMode::Enforce,
            mx: vec!["mx.example.com".into()],
            expires_at: now_secs() + 60,
        };
        cache.store_disk("example.com", &policy);
        let loaded = cache.load_disk("example.com").unwrap();
        assert_eq!(loaded.mode, MtaStsMode::Enforce);
        assert_eq!(loaded.mx, vec!["mx.example.com".to_string()]);
        assert!(loaded.expires_at > now_secs());
    }

    #[test]
    fn checks_dane_sha256_certificate() {
        let cert = rcgen::generate_simple_self_signed(vec!["mail.example.com".into()]).unwrap();
        let der = cert.cert.der().to_vec();
        let digest = Sha256::digest(&der).to_vec();
        let records = vec![DaneRecord {
            usage: 3,
            selector: 0,
            matching: 1,
            data: digest,
        }];
        assert!(dane_matches(&records, &der));
        assert!(!dane_matches(
            &[DaneRecord {
                usage: 3,
                selector: 0,
                matching: 1,
                data: vec![0; 32],
            }],
            &der
        ));
    }

    #[test]
    fn checks_dane_sha512_and_ta() {
        let cert = rcgen::generate_simple_self_signed(vec!["mail.example.com".into()]).unwrap();
        let der = cert.cert.der().to_vec();
        let digest = Sha512::digest(&der).to_vec();
        let records = vec![DaneRecord {
            usage: 2,
            selector: 0,
            matching: 2,
            data: digest,
        }];
        assert!(dane_matches(&records, &der));
    }
}
