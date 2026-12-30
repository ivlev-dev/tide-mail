use std::collections::{BTreeMap, BTreeSet};
use std::fs::{OpenOptions, create_dir_all, read_to_string};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::email_auth::DmarcInfo;
use crate::outbound::OutboundQueue;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DmarcEvent {
    ts: i64,
    domain: String,
    rua: Vec<String>,
    source_ip: String,
    disposition: String,
    dkim: String,
    spf: String,
    header_from: String,
    policy: String,
    adkim: String,
    aspf: String,
    #[serde(default = "default_pct")]
    pct: u8,
    #[serde(default)]
    sampled_out: bool,
    #[serde(default)]
    envelope_from: Option<String>,
    #[serde(default)]
    dkim_domain: Option<String>,
    #[serde(default)]
    spf_domain: Option<String>,
    #[serde(default)]
    sp: Option<String>,
    #[serde(default)]
    np: Option<String>,
    #[serde(default)]
    t: Option<String>,
    #[serde(default)]
    fo: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DmarcPolicyDetails {
    pub envelope_from: Option<String>,
    pub dkim_domain: Option<String>,
    pub spf_domain: Option<String>,
    pub sp: Option<String>,
    pub np: Option<String>,
    pub t: Option<String>,
    pub fo: Option<String>,
}

fn default_pct() -> u8 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TlsEvent {
    ts: i64,
    domain: String,
    rua: Vec<String>,
    policy_type: String,
    result_type: String,
    sending_mta: String,
    receiving_mta: String,
    #[serde(default)]
    failure_reason_code: Option<String>,
    #[serde(default)]
    success: bool,
    #[serde(default)]
    policy_string: Vec<String>,
}

pub struct Reports {
    dir: PathBuf,
    hostname: String,
    dmarc_enabled: bool,
    tls_enabled: bool,
}

impl Reports {
    pub fn new(
        dir: impl Into<PathBuf>,
        hostname: impl Into<String>,
        dmarc_enabled: bool,
        tls_enabled: bool,
    ) -> Arc<Self> {
        let dir = dir.into();
        let _ = create_dir_all(&dir);
        Arc::new(Self {
            dir,
            hostname: hostname.into(),
            dmarc_enabled,
            tls_enabled,
        })
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn record_dmarc(
        &self,
        domain: &str,
        rua: &[String],
        source_ip: &str,
        disposition: &str,
        dkim: &str,
        spf: &str,
        header_from: &str,
        policy: &str,
        adkim: &str,
        aspf: &str,
        pct: u8,
        sampled_out: bool,
    ) {
        self.record_dmarc_details(
            domain,
            rua,
            source_ip,
            disposition,
            dkim,
            spf,
            header_from,
            policy,
            adkim,
            aspf,
            pct,
            sampled_out,
            &DmarcPolicyDetails::default(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_dmarc_details(
        &self,
        domain: &str,
        rua: &[String],
        source_ip: &str,
        disposition: &str,
        dkim: &str,
        spf: &str,
        header_from: &str,
        policy: &str,
        adkim: &str,
        aspf: &str,
        pct: u8,
        sampled_out: bool,
        details: &DmarcPolicyDetails,
    ) {
        if !self.dmarc_enabled || rua.is_empty() {
            return;
        }
        let event = DmarcEvent {
            ts: crate::auth::now_millis() / 1000,
            domain: domain.to_string(),
            rua: rua.to_vec(),
            source_ip: source_ip.to_string(),
            disposition: disposition.to_string(),
            dkim: dkim.to_string(),
            spf: spf.to_string(),
            header_from: header_from.to_string(),
            policy: policy.to_string(),
            adkim: adkim.to_string(),
            aspf: aspf.to_string(),
            pct,
            sampled_out,
            envelope_from: details.envelope_from.clone(),
            dkim_domain: details.dkim_domain.clone(),
            spf_domain: details.spf_domain.clone(),
            sp: details.sp.clone(),
            np: details.np.clone(),
            t: details.t.clone(),
            fo: details.fo.clone(),
        };
        self.append_event("dmarc.jsonl", &event);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_tls_failure(
        &self,
        domain: &str,
        rua: &[String],
        policy_type: &str,
        result_type: &str,
        sending_mta: &str,
        receiving_mta: &str,
        failure_reason_code: Option<&str>,
    ) {
        if !self.tls_enabled || rua.is_empty() {
            return;
        }
        let event = TlsEvent {
            ts: crate::auth::now_millis() / 1000,
            domain: domain.to_string(),
            rua: rua.to_vec(),
            policy_type: policy_type.to_string(),
            result_type: result_type.to_string(),
            sending_mta: sending_mta.to_string(),
            receiving_mta: receiving_mta.to_string(),
            failure_reason_code: failure_reason_code.map(str::to_string),
            success: false,
            policy_string: Vec::new(),
        };
        self.append_event("tlsrpt.jsonl", &event);
    }

    pub fn record_tls_success(
        &self,
        domain: &str,
        rua: &[String],
        policy_type: &str,
        sending_mta: &str,
        receiving_mta: &str,
    ) {
        if !self.tls_enabled || rua.is_empty() {
            return;
        }
        let event = TlsEvent {
            ts: crate::auth::now_millis() / 1000,
            domain: domain.to_string(),
            rua: rua.to_vec(),
            policy_type: policy_type.to_string(),
            result_type: String::new(),
            sending_mta: sending_mta.to_string(),
            receiving_mta: receiving_mta.to_string(),
            failure_reason_code: None,
            success: true,
            policy_string: Vec::new(),
        };
        self.append_event("tlsrpt.jsonl", &event);
    }

    fn append_event<T: Serialize>(&self, name: &str, event: &T) {
        if let Err(error) = append_json(&self.dir.join(name), event) {
            eprintln!("reports: failed to append {name}: {error}");
        }
    }

    pub fn dmarc_enabled(&self) -> bool {
        self.dmarc_enabled
    }

    pub fn flush(&self, outbound: &OutboundQueue) -> usize {
        let mut sent = 0;
        sent += self.flush_dmarc(outbound);
        sent += self.flush_tls(outbound);
        sent
    }

    pub fn spawn_flusher(self: &Arc<Self>, outbound: Arc<OutboundQueue>, interval: Duration) {
        let reports = Arc::clone(self);
        std::thread::Builder::new()
            .name("tide-reports".into())
            .spawn(move || {
                if crate::shutdown::interrupted_sleep(interval) {
                    return;
                }
                loop {
                    let sent = reports.flush(&outbound);
                    if sent > 0 {
                        eprintln!("reports: sent {sent}");
                    }
                    if crate::shutdown::interrupted_sleep(interval) {
                        let _ = reports.flush(&outbound);
                        return;
                    }
                }
            })
            .ok();
    }

    fn flush_dmarc(&self, outbound: &OutboundQueue) -> usize {
        self.drain_dmarc(|recipient, report_id, raw| {
            let mut job = OutboundQueue::job("", recipient, raw);
            job.message_id = report_id.to_string();
            outbound.enqueue(job)
        })
    }

    fn flush_tls(&self, outbound: &OutboundQueue) -> usize {
        self.drain_tls(|recipient, report_id, raw| {
            let mut job = OutboundQueue::job("", recipient, raw);
            job.message_id = report_id.to_string();
            outbound.enqueue(job)
        })
    }

    fn drain_dmarc(&self, mut enqueue: impl FnMut(&str, &str, Vec<u8>) -> bool) -> usize {
        let path = self.dir.join("dmarc.jsonl");
        let processing = self.dir.join("dmarc.processing");
        self.recover(&path, &processing, "dmarc");
        if processing.exists() {
            eprintln!("reports: dmarc processing file is still present, skipping flush");
            return 0;
        }
        if std::fs::rename(&path, &processing).is_err() {
            return 0;
        }
        let raw = match read_to_string(&processing) {
            Ok(raw) => raw,
            Err(error) => {
                eprintln!("reports: failed to read dmarc queue: {error}");
                return 0;
            }
        };
        let (entries, bad) = parse_events::<DmarcEvent>(&raw, "dmarc");
        self.store_bad(&path, "dmarc.bad", &bad);
        if entries.is_empty() {
            self.finish(&processing, &path, &[]);
            return 0;
        }
        let mut groups: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        let mut addressed = vec![false; entries.len()];
        for (index, (_, event)) in entries.iter().enumerate() {
            for address in &event.rua {
                if valid_report_address(address) {
                    addressed[index] = true;
                    groups
                        .entry((event.domain.clone(), address.clone()))
                        .or_default()
                        .push(index);
                }
            }
        }
        let mut delivered = vec![false; entries.len()];
        let mut sent = 0;
        for ((domain, recipient), indices) in groups {
            let records = indices
                .iter()
                .map(|index| entries[*index].1.clone())
                .collect::<Vec<_>>();
            let xml = build_dmarc_xml(&self.hostname, &domain, &records);
            let report_id = format!("{}-{}", domain, crate::auth::now_millis());
            let raw = build_report_message(
                &self.hostname,
                &recipient,
                &format!("Report domain: {domain} Submitter: {}", self.hostname),
                &report_id,
                "application/xml",
                &xml,
            );
            if enqueue(&recipient, &report_id, raw) {
                sent += 1;
                for index in &indices {
                    delivered[*index] = true;
                }
            } else {
                eprintln!("reports: failed to enqueue dmarc report for {domain} to {recipient}");
            }
        }
        let leftover = entries
            .iter()
            .enumerate()
            .filter(|(index, _)| addressed[*index] && !delivered[*index])
            .map(|(_, (line, _))| line.as_str())
            .collect::<Vec<_>>();
        self.finish(&processing, &path, &leftover);
        sent
    }

    fn drain_tls(&self, mut enqueue: impl FnMut(&str, &str, Vec<u8>) -> bool) -> usize {
        let path = self.dir.join("tlsrpt.jsonl");
        let processing = self.dir.join("tlsrpt.processing");
        self.recover(&path, &processing, "tlsrpt");
        if processing.exists() {
            eprintln!("reports: tlsrpt processing file is still present, skipping flush");
            return 0;
        }
        if std::fs::rename(&path, &processing).is_err() {
            return 0;
        }
        let raw = match read_to_string(&processing) {
            Ok(raw) => raw,
            Err(error) => {
                eprintln!("reports: failed to read tlsrpt queue: {error}");
                return 0;
            }
        };
        let (entries, bad) = parse_events::<TlsEvent>(&raw, "tlsrpt");
        self.store_bad(&path, "tlsrpt.bad", &bad);
        if entries.is_empty() {
            self.finish(&processing, &path, &[]);
            return 0;
        }
        let mut groups: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        let mut addressed = vec![false; entries.len()];
        for (index, (_, event)) in entries.iter().enumerate() {
            for address in &event.rua {
                if valid_report_address(address) {
                    addressed[index] = true;
                    groups
                        .entry((event.domain.clone(), address.clone()))
                        .or_default()
                        .push(index);
                }
            }
        }
        let mut delivered = vec![false; entries.len()];
        let mut sent = 0;
        for ((domain, recipient), indices) in groups {
            let records = indices
                .iter()
                .map(|index| entries[*index].1.clone())
                .collect::<Vec<_>>();
            let body = build_tlsrpt_json(&self.hostname, &domain, &records);
            let report_id = format!("{}-{}", domain, crate::auth::now_millis());
            let raw = build_report_message(
                &self.hostname,
                &recipient,
                &format!("Report domain: {domain} Submitter: {}", self.hostname),
                &report_id,
                "application/tlsrpt+json",
                &body,
            );
            if enqueue(&recipient, &report_id, raw) {
                sent += 1;
                for index in &indices {
                    delivered[*index] = true;
                }
            } else {
                eprintln!("reports: failed to enqueue tlsrpt report for {domain} to {recipient}");
            }
        }
        let leftover = entries
            .iter()
            .enumerate()
            .filter(|(index, _)| addressed[*index] && !delivered[*index])
            .map(|(_, (line, _))| line.as_str())
            .collect::<Vec<_>>();
        self.finish(&processing, &path, &leftover);
        sent
    }

    fn recover(&self, path: &Path, processing: &Path, label: &str) {
        if !processing.exists() {
            return;
        }
        let raw = match read_to_string(processing) {
            Ok(raw) => raw,
            Err(error) => {
                eprintln!("reports: failed to read {label} processing file: {error}");
                return;
            }
        };
        if raw.trim().is_empty() {
            if let Err(error) = std::fs::remove_file(processing) {
                eprintln!("reports: failed to remove empty {label} processing file: {error}");
            }
            return;
        }
        let mut data = raw;
        if !data.ends_with('\n') {
            data.push('\n');
        }
        match append_bytes(path, data.as_bytes()) {
            Ok(()) => {
                if let Err(error) = std::fs::remove_file(processing) {
                    eprintln!("reports: failed to remove {label} processing file: {error}");
                }
            }
            Err(error) => {
                eprintln!("reports: failed to recover {label} processing file: {error}");
            }
        }
    }

    fn store_bad(&self, queue: &Path, name: &str, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        let mut data = lines.join("\n");
        data.push('\n');
        if let Err(error) = append_bytes(&self.dir.join(name), data.as_bytes()) {
            eprintln!("reports: failed to write {name}: {error}");
            if let Err(error) = append_bytes(queue, data.as_bytes()) {
                eprintln!("reports: failed to keep malformed lines: {error}");
            }
        }
    }

    fn finish(&self, processing: &Path, path: &Path, leftover: &[&str]) {
        if !leftover.is_empty() {
            let mut data = leftover.join("\n");
            data.push('\n');
            if let Err(error) = append_bytes(path, data.as_bytes()) {
                eprintln!("reports: failed to requeue unsent reports: {error}");
                return;
            }
        }
        if let Err(error) = std::fs::remove_file(processing) {
            eprintln!("reports: failed to remove processing file: {error}");
        }
    }
}

pub fn valid_report_address(address: &str) -> bool {
    address.len() <= 254
        && address.contains('@')
        && !address
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
}

pub fn dmarc_failure_message(
    info: &DmarcInfo,
    hostname: &str,
    recipient: &str,
    source_ip: &str,
    mail_from: &str,
    raw: &[u8],
) -> Vec<u8> {
    let now = crate::auth::now_millis() / 1000;
    let date = mail_parser::DateTime::from_timestamp(now).to_rfc822();
    let boundary = format!("----tide-feedback-{now}");
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "From: Mail Reports <postmaster@{hostname}>\r\n\
             To: <{}>\r\n\
             Subject: DMARC failure report for {}\r\n\
             Date: {date}\r\n\
             Message-ID: <dmarc-failure-{now}@tide>\r\n\
             Auto-Submitted: auto-generated\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=feedback-report; boundary=\"{boundary}\"\r\n\r\n",
            sanitize_header_value(recipient),
            sanitize_header_value(&escape(&info.domain))
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
             This is a DMARC failure report for a message claiming to be from {}.\n",
            sanitize_header_value(&escape(&info.header_from))
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!("\r\n--{boundary}\r\nContent-Type: message/feedback-report\r\n\r\n").as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "Feedback-Type: auth-failure\r\n\
             User-Agent: Tide Mail\r\n\
             Version: 1\r\n\
             Original-Mail-From: {}\r\n\
             Arrival-Date: {date}\r\n\
             Source-IP: {}\r\n\
             Reported-Domain: {}\r\n\
             Authentication-Results: dkim={}; spf={}; dmarc={}\r\n",
            sanitize_header_value(mail_from),
            sanitize_header_value(source_ip),
            sanitize_header_value(&escape(&info.domain)),
            sanitize_header_value(&info.dkim),
            sanitize_header_value(&info.spf),
            sanitize_header_value(&info.disposition)
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!("\r\n--{boundary}\r\nContent-Type: text/rfc822-headers\r\n\r\n").as_bytes(),
    );
    let headers_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(raw.len().min(4096));
    out.extend_from_slice(&raw[..headers_end]);
    out.extend_from_slice(format!("\r\n\r\n--{boundary}--\r\n").as_bytes());
    out
}

fn parse_events<T: DeserializeOwned>(raw: &str, label: &str) -> (Vec<(String, T)>, Vec<String>) {
    let mut entries = Vec::new();
    let mut bad = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<T>(line) {
            Ok(value) => entries.push((line.to_string(), value)),
            Err(error) => {
                eprintln!("reports: malformed {label} event: {error}");
                bad.push(line.to_string());
            }
        }
    }
    (entries, bad)
}

fn append_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let line = serde_json::to_string(value).map_err(std::io::Error::other)?;
    let mut data = line.into_bytes();
    data.push(b'\n');
    append_bytes(path, &data)
}

fn append_bytes(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    file.flush()
}

fn sanitize_header_value(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '\r' && *ch != '\n')
        .collect()
}

fn build_report_message(
    hostname: &str,
    recipient: &str,
    subject: &str,
    report_id: &str,
    content_type: &str,
    body: &[u8],
) -> Vec<u8> {
    let date = mail_parser::DateTime::from_timestamp(crate::auth::now_millis() / 1000).to_rfc822();
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "From: Mail Reports <postmaster@{}>\r\n\
             To: <{}>\r\n\
             Subject: {}\r\n\
             Date: {date}\r\n\
             Message-ID: <{}@tide>\r\n\
             Auto-Submitted: auto-generated\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: {}\r\n\
             Content-Transfer-Encoding: 8bit\r\n\r\n",
            sanitize_header_value(hostname),
            sanitize_header_value(recipient),
            sanitize_header_value(subject),
            sanitize_header_value(report_id),
            sanitize_header_value(content_type)
        )
        .as_bytes(),
    );
    out.extend_from_slice(body);
    out
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DmarcRowKey {
    source_ip: String,
    header_from: String,
    envelope_from: Option<String>,
    disposition: String,
    dkim: String,
    spf: String,
    sampled_out: bool,
}

fn build_dmarc_xml(hostname: &str, domain: &str, records: &[DmarcEvent]) -> Vec<u8> {
    let begin = records.iter().map(|record| record.ts).min().unwrap_or(0);
    let end = records.iter().map(|record| record.ts).max().unwrap_or(0);
    let first = records.first();
    let policy = first.map(|record| record.policy.as_str()).unwrap_or("none");
    let sp = records
        .iter()
        .find_map(|record| record.sp.as_deref())
        .filter(|value| !value.is_empty())
        .unwrap_or(policy);
    let np = records
        .iter()
        .find_map(|record| record.np.as_deref())
        .filter(|value| !value.is_empty())
        .unwrap_or(policy);
    let adkim = first.map(|record| record.adkim.as_str()).unwrap_or("r");
    let aspf = first.map(|record| record.aspf.as_str()).unwrap_or("r");
    let pct = first.map(|record| record.pct).unwrap_or(100);
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<feedback>\n  <report_metadata>\n");
    xml.push_str("    <org_name>Tide Mail</org_name>\n");
    xml.push_str(&format!(
        "    <email>postmaster@{}</email>\n",
        escape(hostname)
    ));
    xml.push_str(&format!(
        "    <report_id>{}-{}</report_id>\n",
        escape(domain),
        end
    ));
    xml.push_str(&format!(
        "    <date_range><begin>{begin}</begin><end>{end}</end></date_range>\n"
    ));
    xml.push_str("  </report_metadata>\n  <policy_published>\n");
    xml.push_str(&format!("    <domain>{}</domain>\n", escape(domain)));
    xml.push_str(&format!(
        "    <adkim>{}</adkim>\n    <aspf>{}</aspf>\n",
        escape(adkim),
        escape(aspf)
    ));
    xml.push_str(&format!(
        "    <p>{}</p>\n    <sp>{}</sp>\n    <np>{}</np>\n    <pct>{pct}</pct>\n",
        escape(policy),
        escape(sp),
        escape(np)
    ));
    if let Some(fo) = records
        .iter()
        .find_map(|record| record.fo.as_deref())
        .filter(|value| !value.is_empty())
    {
        xml.push_str(&format!("    <fo>{}</fo>\n", escape(fo)));
    }
    if let Some(t) = records
        .iter()
        .find_map(|record| record.t.as_deref())
        .filter(|value| !value.is_empty())
    {
        xml.push_str(&format!("    <t>{}</t>\n", escape(t)));
    }
    xml.push_str("  </policy_published>\n");
    let mut rows: BTreeMap<DmarcRowKey, Vec<&DmarcEvent>> = BTreeMap::new();
    for record in records {
        let key = DmarcRowKey {
            source_ip: record.source_ip.clone(),
            header_from: record.header_from.clone(),
            envelope_from: record.envelope_from.clone(),
            disposition: record.disposition.clone(),
            dkim: record.dkim.clone(),
            spf: record.spf.clone(),
            sampled_out: record.sampled_out,
        };
        rows.entry(key).or_default().push(record);
    }
    for (key, events) in rows {
        xml.push_str("  <record>\n    <row>\n");
        xml.push_str(&format!(
            "      <source_ip>{}</source_ip>\n      <count>{}</count>\n",
            escape(&key.source_ip),
            events.len()
        ));
        xml.push_str("      <policy_evaluated>\n");
        xml.push_str(&format!(
            "        <disposition>{}</disposition>\n        <dkim>{}</dkim>\n        <spf>{}</spf>\n",
            escape(&key.disposition),
            escape(&key.dkim),
            escape(&key.spf)
        ));
        xml.push_str("      </policy_evaluated>\n");
        if key.sampled_out {
            xml.push_str("      <reason><type>sampled_out</type></reason>\n");
        }
        xml.push_str("    </row>\n    <identifiers>\n");
        xml.push_str(&format!(
            "      <header_from>{}</header_from>\n",
            escape(&key.header_from)
        ));
        if let Some(envelope_from) = key
            .envelope_from
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            xml.push_str(&format!(
                "      <envelope_from>{}</envelope_from>\n",
                escape(envelope_from)
            ));
        }
        xml.push_str("    </identifiers>\n");
        let mut dkim_results: BTreeMap<String, String> = BTreeMap::new();
        let mut spf_results: BTreeMap<String, String> = BTreeMap::new();
        for record in &events {
            let dkim_domain = record
                .dkim_domain
                .as_deref()
                .filter(|value| !value.is_empty())
                .unwrap_or(&record.header_from);
            let spf_domain = record
                .spf_domain
                .as_deref()
                .filter(|value| !value.is_empty())
                .unwrap_or(&record.header_from);
            merge_auth_result(&mut dkim_results, dkim_domain, &record.dkim);
            merge_auth_result(&mut spf_results, spf_domain, &record.spf);
        }
        xml.push_str("    <auth_results>\n");
        for (auth_domain, result) in &dkim_results {
            xml.push_str(&format!(
                "      <dkim><domain>{}</domain><result>{}</result></dkim>\n",
                escape(auth_domain),
                escape(result)
            ));
        }
        for (auth_domain, result) in &spf_results {
            xml.push_str(&format!(
                "      <spf><domain>{}</domain><result>{}</result></spf>\n",
                escape(auth_domain),
                escape(result)
            ));
        }
        xml.push_str("    </auth_results>\n  </record>\n");
    }
    xml.push_str("</feedback>\n");
    xml.into_bytes()
}

fn merge_auth_result(results: &mut BTreeMap<String, String>, domain: &str, result: &str) {
    let normalized = if result.is_empty() { "none" } else { result };
    match results.get(domain) {
        Some(existing) => {
            if auth_severity(normalized) > auth_severity(existing) {
                results.insert(domain.to_string(), normalized.to_string());
            }
        }
        None => {
            results.insert(domain.to_string(), normalized.to_string());
        }
    }
}

fn auth_severity(result: &str) -> u8 {
    match result {
        "pass" => 0,
        "none" | "" => 1,
        _ => 2,
    }
}

fn build_tlsrpt_json(hostname: &str, domain: &str, records: &[TlsEvent]) -> Vec<u8> {
    let begin = records.iter().map(|record| record.ts).min().unwrap_or(0);
    let end = records.iter().map(|record| record.ts).max().unwrap_or(0);
    let mut policy_types = BTreeSet::new();
    for record in records {
        if !record.policy_type.is_empty() {
            policy_types.insert(record.policy_type.as_str());
        }
    }
    let policy_type = match policy_types.len() {
        0 => "smtp-tls",
        1 => policy_types.iter().next().copied().unwrap_or("smtp-tls"),
        _ => "mixed",
    };
    let mut policy_strings: BTreeSet<Vec<&str>> = BTreeSet::new();
    for record in records {
        let lines = record
            .policy_string
            .iter()
            .map(String::as_str)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>();
        if !lines.is_empty() {
            policy_strings.insert(lines);
        }
    }
    let policy_string = if policy_strings.len() == 1 {
        policy_strings.iter().next().map(|lines| {
            lines
                .iter()
                .map(|line| (*line).to_string())
                .collect::<Vec<_>>()
        })
    } else {
        None
    };
    let successes = records.iter().filter(|record| record.success).count();
    let mut failure_counts: BTreeMap<(String, String, String, Option<String>), u32> =
        BTreeMap::new();
    let mut mx_hosts: Vec<String> = Vec::new();
    for record in records {
        if !record.success {
            let key = (
                record.result_type.clone(),
                record.sending_mta.clone(),
                record.receiving_mta.clone(),
                record.failure_reason_code.clone(),
            );
            *failure_counts.entry(key).or_default() += 1;
            continue;
        }
        let host = record.receiving_mta.trim();
        if host.is_empty()
            || host.eq_ignore_ascii_case(domain)
            || host.parse::<std::net::IpAddr>().is_ok()
        {
            continue;
        }
        if !mx_hosts
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(host))
        {
            mx_hosts.push(host.to_string());
        }
    }
    let failures = failure_counts
        .into_iter()
        .map(
            |((result_type, sending_mta, receiving_mta, reason), count)| {
                let mut detail = json!({
                    "result-type": result_type,
                    "sending-mta-ip": sending_mta,
                    "receiving-mx-hostname": receiving_mta,
                    "failed-session-count": count
                });
                if let Some(reason) = reason {
                    detail["failure-reason-code"] = json!(reason);
                }
                detail
            },
        )
        .collect::<Vec<_>>();
    let mut policy = json!({
        "policy-type": policy_type,
        "policy-domain": domain,
        "mx-host": mx_hosts
    });
    if let Some(lines) = policy_string {
        if let Some(object) = policy.as_object_mut() {
            object.insert("policy-string".to_string(), json!(lines));
        }
    }
    let report = json!({
        "organization-name": "Tide Mail",
        "date-range": {
            "start-datetime": format_ts(begin),
            "end-datetime": format_ts(end)
        },
        "contact-info": format!("postmaster@{hostname}"),
        "report-id": format!("{domain}-{end}"),
        "policies": [{
            "policy": policy,
            "summary": {
                "total-successful-session-count": successes,
                "total-failure-session-count": records.len() - successes
            },
            "failure-details": failures
        }]
    });
    serde_json::to_vec_pretty(&report).unwrap_or_default()
}

fn format_ts(seconds: i64) -> String {
    mail_parser::DateTime::from_timestamp(seconds).to_rfc3339()
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> DmarcEvent {
        DmarcEvent {
            ts: 100,
            domain: "example.com".into(),
            rua: vec!["dmarc@example.com".into()],
            source_ip: "192.0.2.1".into(),
            disposition: "none".into(),
            dkim: "pass".into(),
            spf: "fail".into(),
            header_from: "example.com".into(),
            policy: "none".into(),
            adkim: "r".into(),
            aspf: "r".into(),
            pct: 100,
            sampled_out: false,
            envelope_from: None,
            dkim_domain: None,
            spf_domain: None,
            sp: None,
            np: None,
            t: None,
            fo: None,
        }
    }

    fn tls_event(success: bool, receiving_mta: &str) -> TlsEvent {
        TlsEvent {
            ts: 100,
            domain: "example.com".into(),
            rua: vec!["tls@example.com".into()],
            policy_type: "sts".into(),
            result_type: if success {
                String::new()
            } else {
                "certificate-expired".into()
            },
            sending_mta: "192.0.2.1".into(),
            receiving_mta: receiving_mta.into(),
            failure_reason_code: (!success).then(|| "certificate-expired".into()),
            success,
            policy_string: Vec::new(),
        }
    }

    #[test]
    fn builds_aggregate_xml() {
        let xml =
            String::from_utf8(build_dmarc_xml("mail.local", "example.com", &[event()])).unwrap();
        assert!(xml.contains("<source_ip>192.0.2.1</source_ip>"));
        assert!(xml.contains("<dkim>pass</dkim>"));
        assert!(xml.contains("<policy_published>"));
    }

    #[test]
    fn aggregates_events_by_source() {
        let mut second = event();
        second.ts = 101;
        let xml = String::from_utf8(build_dmarc_xml(
            "mail.local",
            "example.com",
            &[event(), second],
        ))
        .unwrap();
        assert_eq!(xml.matches("<source_ip>").count(), 1);
        assert!(xml.contains("<count>2</count>"));
    }

    #[test]
    fn publishes_dmarc_policy_fields_and_auth_domains() {
        let mut record = event();
        record.sp = Some("quarantine".into());
        record.np = Some("reject".into());
        record.fo = Some("1".into());
        record.t = Some("y".into());
        record.dkim_domain = Some("selector.example.com".into());
        record.spf_domain = Some("bounce.example.net".into());
        record.envelope_from = Some("bounce@example.net".into());
        let xml =
            String::from_utf8(build_dmarc_xml("mail.local", "example.com", &[record])).unwrap();
        assert!(xml.contains("<sp>quarantine</sp>"));
        assert!(xml.contains("<np>reject</np>"));
        assert!(xml.contains("<fo>1</fo>"));
        assert!(xml.contains("<t>y</t>"));
        assert!(
            xml.contains("<dkim><domain>selector.example.com</domain><result>pass</result></dkim>")
        );
        assert!(
            xml.contains("<spf><domain>bounce.example.net</domain><result>fail</result></spf>")
        );
        assert!(xml.contains("<envelope_from>bounce@example.net</envelope_from>"));
    }

    #[test]
    fn builds_tls_report_json() {
        let raw = build_tlsrpt_json(
            "mail.local",
            "example.com",
            &[tls_event(false, "mx.example.net")],
        );
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(value["policies"][0]["policy"]["policy-type"], "sts");
        assert_eq!(
            value["policies"][0]["failure-details"][0]["failed-session-count"],
            1
        );
        assert!(
            value["policies"][0]["policy"]
                .get("policy-string")
                .is_none()
        );
    }

    #[test]
    fn counts_successful_tls_sessions() {
        let raw = build_tlsrpt_json(
            "mail.local",
            "example.com",
            &[
                tls_event(true, "mx.example.net"),
                tls_event(false, "mx.example.net"),
            ],
        );
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            value["policies"][0]["summary"]["total-successful-session-count"],
            1
        );
        assert_eq!(
            value["policies"][0]["summary"]["total-failure-session-count"],
            1
        );
    }

    #[test]
    fn tls_mx_hosts_exclude_failures_domains_and_ip_addresses() {
        let mut failed = tls_event(false, "mx.failed.example");
        failed.receiving_mta = "example.com".into();
        let raw = build_tlsrpt_json(
            "mail.local",
            "example.com",
            &[
                tls_event(true, "mx.example.net"),
                tls_event(true, "192.0.2.10"),
                failed,
            ],
        );
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            value["policies"][0]["policy"]["mx-host"],
            json!(["mx.example.net"])
        );
    }

    #[test]
    fn tls_policy_type_reports_mixed_policies() {
        let mut sts = tls_event(true, "mx.example.net");
        sts.policy_type = "sts".into();
        let mut dane = tls_event(true, "mx.example.net");
        dane.policy_type = "dane".into();
        let raw = build_tlsrpt_json("mail.local", "example.com", &[sts, dane]);
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(value["policies"][0]["policy"]["policy-type"], "mixed");
    }

    #[test]
    fn uses_actual_policy_string_when_available() {
        let mut record = tls_event(true, "mx.example.net");
        record.policy_string = vec!["version: STSv1".into(), "mode: enforce".into()];
        let raw = build_tlsrpt_json("mail.local", "example.com", &[record]);
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            value["policies"][0]["policy"]["policy-string"],
            json!(["version: STSv1", "mode: enforce"])
        );
    }

    #[test]
    fn formats_rfc3339_timestamps() {
        assert_eq!(format_ts(1637446921), "2021-11-20T22:22:01Z");
        assert_eq!(format_ts(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn marks_sampled_out_records() {
        let mut event = event();
        event.sampled_out = true;
        event.disposition = "quarantine".into();
        let xml =
            String::from_utf8(build_dmarc_xml("mail.local", "example.com", &[event])).unwrap();
        assert!(xml.contains("<type>sampled_out</type>"));
        assert_eq!(xml.matches("<pct>").count(), 1);
    }

    #[test]
    fn escapes_xml() {
        assert_eq!(escape("a<b&c"), "a&lt;b&amp;c");
    }

    fn reports(dir: &Path) -> Arc<Reports> {
        Reports::new(dir, "mail.local", true, true)
    }

    fn record(reports: &Reports, source_ip: &str) {
        reports.record_dmarc(
            "example.com",
            &["dmarc@example.com".to_string()],
            source_ip,
            "none",
            "pass",
            "pass",
            "example.com",
            "none",
            "r",
            "r",
            100,
            false,
        );
    }

    #[test]
    fn keeps_events_when_enqueue_fails() {
        let dir = tempfile::tempdir().unwrap();
        let reports = reports(dir.path());
        record(&reports, "192.0.2.1");
        let sent = reports.drain_dmarc(|_, _, _| false);
        assert_eq!(sent, 0);
        assert!(!dir.path().join("dmarc.processing").exists());
        let queued = read_to_string(dir.path().join("dmarc.jsonl")).unwrap();
        assert_eq!(queued.lines().count(), 1);
        assert!(queued.contains("192.0.2.1"));
        let sent = reports.drain_dmarc(|_, _, _| true);
        assert_eq!(sent, 1);
        assert!(!dir.path().join("dmarc.jsonl").exists());
    }

    #[test]
    fn keeps_tls_events_when_enqueue_fails() {
        let dir = tempfile::tempdir().unwrap();
        let reports = reports(dir.path());
        reports.record_tls_success(
            "example.com",
            &["tls@example.com".to_string()],
            "sts",
            "192.0.2.1",
            "mx.example.net",
        );
        assert_eq!(reports.drain_tls(|_, _, _| false), 0);
        assert_eq!(
            read_to_string(dir.path().join("tlsrpt.jsonl"))
                .unwrap()
                .lines()
                .count(),
            1
        );
    }

    #[test]
    fn recovers_processing_files_without_overwriting_queue() {
        let dir = tempfile::tempdir().unwrap();
        let reports = reports(dir.path());
        let mut pending = event();
        pending.domain = "pending.example".into();
        let mut active = event();
        active.domain = "active.example".into();
        std::fs::write(
            dir.path().join("dmarc.processing"),
            format!("{}\n", serde_json::to_string(&pending).unwrap()),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("dmarc.jsonl"),
            format!("{}\n", serde_json::to_string(&active).unwrap()),
        )
        .unwrap();
        let sent = reports.drain_dmarc(|_, _, _| true);
        assert_eq!(sent, 2);
        assert!(!dir.path().join("dmarc.processing").exists());
        assert!(!dir.path().join("dmarc.jsonl").exists());
    }

    #[test]
    fn moves_malformed_lines_to_bad_file() {
        let dir = tempfile::tempdir().unwrap();
        let reports = reports(dir.path());
        std::fs::write(
            dir.path().join("dmarc.jsonl"),
            format!("not-json\n{}\n", serde_json::to_string(&event()).unwrap()),
        )
        .unwrap();
        assert_eq!(reports.drain_dmarc(|_, _, _| true), 1);
        let bad = read_to_string(dir.path().join("dmarc.bad")).unwrap();
        assert_eq!(bad.trim(), "not-json");
        assert!(!dir.path().join("dmarc.jsonl").exists());
    }
}
