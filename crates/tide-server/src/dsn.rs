use std::time::{SystemTime, UNIX_EPOCH};

use crate::outbound::OutboundJob;

pub fn is_dsn(raw: &[u8]) -> bool {
    let head = &raw[..raw.len().min(8192)];
    contains_ascii_case_insensitive(head, b"multipart/report")
        && contains_ascii_case_insensitive(head, b"report-type=delivery-status")
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| {
        window
            .iter()
            .zip(needle)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
    })
}

pub fn is_auto_submitted(raw: &[u8]) -> bool {
    tide_core::auto_submitted(raw).is_some_and(|value| !value.eq_ignore_ascii_case("no"))
}

fn sanitize_field(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_control()).collect()
}

#[allow(dead_code)]
pub fn build_failure_dsn(job: &OutboundJob, hostname: &str, reason: &str) -> Vec<u8> {
    build_failure_dsn_with_status(job, hostname, reason, "5.0.0")
}

pub fn build_failure_dsn_with_status(
    job: &OutboundJob,
    hostname: &str,
    reason: &str,
    status: &str,
) -> Vec<u8> {
    build_delivery_dsn(
        job,
        hostname,
        reason,
        status,
        "Failure",
        "failed permanently",
        "failed",
    )
}

pub fn build_delayed_dsn(job: &OutboundJob, hostname: &str) -> Vec<u8> {
    build_delivery_dsn(
        job,
        hostname,
        "delivery time expired",
        "4.4.7",
        "Delay",
        "delayed",
        "delayed",
    )
}

fn build_delivery_dsn(
    job: &OutboundJob,
    hostname: &str,
    reason: &str,
    status: &str,
    subject: &str,
    explanation: &str,
    action: &str,
) -> Vec<u8> {
    let now = now_millis() / 1000;
    let arrived = if job.created_at > 0 {
        job.created_at
    } else {
        now
    };
    let date = mail_parser::DateTime::from_timestamp(now).to_rfc822();
    let boundary = format!("----tide-dsn-{}", now);
    let message_id = original_message_id(job);
    let hostname = sanitize_field(hostname);
    let from = sanitize_field(&job.from);
    let to = sanitize_field(&job.to);
    let queue_id = sanitize_field(&job.id);
    let reason = sanitize_field(reason);
    let status = sanitize_field(status);
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "From: Mail Delivery System <MAILER-DAEMON@{hostname}>\r\n\
             To: <{}>\r\n\
             Subject: Delivery Status Notification ({subject})\r\n\
             Date: {date}\r\n\
             Message-ID: <dsn-{}@tide>\r\n\
             Auto-Submitted: auto-replied\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n\r\n",
            from,
            now
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!("--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n").as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "This is the mail system at {hostname}.\n\n\
             Delivery to the following recipient {explanation}:\n\n    {to}\n\n\
             Reason: {reason}\n\n\
             The original message headers are attached.\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!("\r\n--{boundary}\r\nContent-Type: message/delivery-status\r\n\r\n").as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "Reporting-MTA: dns; {hostname}\r\n\
             X-Tide-Queue-ID: {}\r\n\
             Arrival-Date: {}\r\n{}\
             Final-Recipient: rfc822; {}\r\n\
             {}\
             {}\
             Action: {action}\r\n\
             Status: {status}\r\n\
             Diagnostic-Code: smtp; {reason}\r\n\
             Original-Message-ID: {message_id}\r\n{}\
             ",
            queue_id,
            mail_parser::DateTime::from_timestamp(arrived).to_rfc822(),
            dsn_dates(job),
            to,
            job.orcpt
                .as_ref()
                .map(|orcpt| format!("Original-Recipient: {}\r\n", sanitize_field(orcpt)))
                .unwrap_or_default(),
            dsn_attempt_fields(job),
            job.envid
                .as_ref()
                .map(|envid| format!("Original-Envelope-Id: {}\r\n", sanitize_field(envid)))
                .unwrap_or_default()
        )
        .as_bytes(),
    );
    let full = job.dsn_ret.as_deref() == Some("FULL");
    if full {
        out.extend_from_slice(
            format!("\r\n--{boundary}\r\nContent-Type: message/rfc822\r\n\r\n").as_bytes(),
        );
        out.extend_from_slice(&job.raw);
        out.extend_from_slice(format!("\r\n\r\n--{boundary}--\r\n").as_bytes());
    } else {
        out.extend_from_slice(
            format!("\r\n--{boundary}\r\nContent-Type: text/rfc822-headers\r\n\r\n").as_bytes(),
        );
        let headers_end = job
            .raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap_or(job.raw.len().min(4096));
        out.extend_from_slice(&job.raw[..headers_end]);
        out.extend_from_slice(format!("\r\n\r\n--{boundary}--\r\n").as_bytes());
    }
    out
}

fn dsn_dates(job: &OutboundJob) -> String {
    let mut fields = String::new();
    if let Some(deadline) = deliver_by_deadline(job) {
        let date = mail_parser::DateTime::from_timestamp(deadline).to_rfc822();
        fields.push_str(&format!("Deliver-By-Date: {date}\r\n"));
    }
    if let Some(release) = &job.future_release {
        let value = if let Some(seconds) = release.strip_prefix("for;") {
            format!("for;{seconds}")
        } else if let Some(epoch) = release.strip_prefix("until;") {
            let timestamp = epoch.parse::<i64>().unwrap_or(0);
            let date = chrono::DateTime::from_timestamp(timestamp, 0)
                .map(|date| date.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                .unwrap_or_else(|| epoch.to_string());
            format!("until;{date}")
        } else {
            sanitize_field(release)
        };
        fields.push_str(&format!("Future-Release-Request: {value}\r\n"));
    }
    fields
}

fn dsn_attempt_fields(job: &OutboundJob) -> String {
    let mut fields = String::new();
    if let Some(remote) = &job.remote_mta {
        fields.push_str(&format!("Remote-MTA: dns; {}\r\n", sanitize_field(remote)));
    }
    if let Some(last_attempt) = job.last_attempt_at {
        fields.push_str(&format!(
            "Last-Attempt-Date: {}\r\n",
            mail_parser::DateTime::from_timestamp(last_attempt).to_rfc822()
        ));
    }
    if let Some(log_id) = &job.final_log_id {
        fields.push_str(&format!("Final-Log-ID: {}\r\n", sanitize_field(log_id)));
    }
    if let Some(retry_until) = job.will_retry_until {
        fields.push_str(&format!(
            "Will-Retry-Until: {}\r\n",
            mail_parser::DateTime::from_timestamp(retry_until).to_rfc822()
        ));
    }
    fields
}

fn deliver_by_deadline(job: &OutboundJob) -> Option<i64> {
    let seconds = job
        .deliver_by
        .as_deref()?
        .split(';')
        .next()?
        .parse::<i64>()
        .ok()?;
    let base = if job.created_at > 0 {
        job.created_at
    } else {
        now_millis() / 1000
    };
    Some(base.saturating_add(seconds))
}

fn original_message_id(job: &OutboundJob) -> String {
    if !job.message_id.is_empty() {
        return format!("<{}@tide>", sanitize_field(&job.message_id));
    }
    if let Some(value) = header_value(&job.raw, b"message-id") {
        return normalize_message_id(&sanitize_field(&value));
    }
    if let Some(value) = header_value(&job.raw, b"x-tide-queue-id") {
        return format!("<{}@tide>", sanitize_field(&value));
    }
    "<unknown@tide>".to_string()
}

fn normalize_message_id(value: &str) -> String {
    let value = value.trim();
    if value.starts_with('<') && value.ends_with('>') {
        value.to_string()
    } else {
        format!("<{value}>")
    }
}

fn header_value(raw: &[u8], name: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((header, value)) = line.split_once(':') else {
            continue;
        };
        if header.as_bytes().eq_ignore_ascii_case(name) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub fn build_success_dsn(job: &OutboundJob, hostname: &str) -> Vec<u8> {
    let now = now_millis() / 1000;
    let date = mail_parser::DateTime::from_timestamp(now).to_rfc822();
    let arrived = if job.created_at > 0 {
        job.created_at
    } else {
        now
    };
    let boundary = format!("----tide-dsn-ok-{now}");
    let message_id = original_message_id(job);
    let hostname = sanitize_field(hostname);
    let from = sanitize_field(&job.from);
    let to = sanitize_field(&job.to);
    let queue_id = sanitize_field(&job.id);
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "From: Mail Delivery System <MAILER-DAEMON@{hostname}>\r\n\
             To: <{}>\r\n\
             Subject: Delivery Status Notification (Success)\r\n\
             Date: {date}\r\n\
             Message-ID: <dsn-ok-{now}@tide>\r\n\
             Auto-Submitted: auto-replied\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n\r\n",
            from
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
             Delivery to the following recipient succeeded:\n\n    {to}\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!("\r\n--{boundary}\r\nContent-Type: message/delivery-status\r\n\r\n").as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "Reporting-MTA: dns; {hostname}\r\n\
             X-Tide-Queue-ID: {}\r\n\
             Arrival-Date: {}\r\n\r\n\
             Final-Recipient: rfc822; {}\r\n\
             {}\
             {}\
             {}\
             Action: delivered\r\n\
             Status: 2.0.0\r\n\
             Original-Message-ID: {message_id}\r\n",
            queue_id,
            mail_parser::DateTime::from_timestamp(arrived).to_rfc822(),
            to,
            job.orcpt
                .as_ref()
                .map(|orcpt| format!("Original-Recipient: {}\r\n", sanitize_field(orcpt)))
                .unwrap_or_default(),
            dsn_attempt_fields(job),
            job.envid
                .as_ref()
                .map(|envid| format!("Original-Envelope-Id: {}\r\n", sanitize_field(envid)))
                .unwrap_or_default()
        )
        .as_bytes(),
    );
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job() -> OutboundJob {
        OutboundJob {
            id: "job-1".into(),
            from: "alice@mail.local".into(),
            to: "bob@example.com".into(),
            raw: b"From: alice@mail.local\r\nTo: bob@example.com\r\nSubject: hi\r\n\r\nbody"
                .to_vec(),
            message_id: "m1".into(),
            dsn: false,
            require_tls: false,
            dsn_ret: None,
            envid: None,
            notify: None,
            orcpt: None,
            future_release: None,
            deliver_by: None,
            created_at: 0,
            remote_mta: None,
            last_attempt_at: None,
            final_log_id: None,
            will_retry_until: None,
            last_local_ip: None,
            attempts: 0,
        }
    }

    #[test]
    fn includes_envelope_and_full_body() {
        let mut job = job();
        job.dsn_ret = Some("FULL".into());
        job.envid = Some("env-1".into());
        job.orcpt = Some("rfc822;bob@example.com".into());
        let dsn = build_failure_dsn(&job, "mail.local", "timeout");
        let text = String::from_utf8_lossy(&dsn);
        assert!(text.contains("Original-Envelope-Id: env-1"));
        assert!(text.contains("Original-Recipient: rfc822;bob@example.com"));
        assert!(text.contains("Content-Type: message/rfc822"));
        assert!(text.contains("body"));
    }

    #[test]
    fn builds_success_dsn() {
        let mut job = job();
        job.notify = Some("SUCCESS".into());
        let dsn = build_success_dsn(&job, "mail.local");
        let text = String::from_utf8_lossy(&dsn);
        assert!(text.contains("Action: delivered"));
        assert!(text.contains("Status: 2.0.0"));
    }

    #[test]
    fn detects_auto_submitted() {
        assert!(is_auto_submitted(
            b"Auto-Submitted: auto-replied\r\nSubject: x\r\n\r\nbody"
        ));
        assert!(!is_auto_submitted(
            b"Auto-Submitted: no\r\nSubject: x\r\n\r\nbody"
        ));
        assert!(!is_auto_submitted(b"Subject: x\r\n\r\nbody"));
    }

    #[test]
    fn includes_attempt_fields() {
        let mut job = job();
        job.remote_mta = Some("mx.example.com".into());
        job.last_attempt_at = Some(1000);
        job.final_log_id = Some("log-1".into());
        job.will_retry_until = Some(2000);
        let dsn = build_delayed_dsn(&job, "mail.local");
        let text = String::from_utf8_lossy(&dsn);
        assert!(text.contains("Remote-MTA: dns; mx.example.com"));
        assert!(text.contains("Last-Attempt-Date:"));
        assert!(text.contains("Final-Log-ID: log-1"));
        assert!(text.contains("Will-Retry-Until:"));
    }

    #[test]
    fn falls_back_to_raw_message_id() {
        let mut job = job();
        job.message_id.clear();
        job.raw = b"From: x@example.com\r\nMessage-ID: <raw-1@example.com>\r\n\r\nbody".to_vec();
        let dsn = build_failure_dsn(&job, "mail.local", "timeout");
        let text = String::from_utf8_lossy(&dsn);
        assert!(text.contains("Original-Message-ID: <raw-1@example.com>"));
    }

    #[test]
    fn falls_back_to_queue_id_header() {
        let mut job = job();
        job.message_id.clear();
        job.raw = b"X-Tide-Queue-ID: q-1\r\n\r\nbody".to_vec();
        let dsn = build_failure_dsn(&job, "mail.local", "timeout");
        let text = String::from_utf8_lossy(&dsn);
        assert!(text.contains("Original-Message-ID: <q-1@tide>"));
    }

    #[test]
    fn success_dsn_uses_current_time_when_created_at_is_zero() {
        let mut job = job();
        job.created_at = 0;
        let dsn = build_success_dsn(&job, "mail.local");
        let text = String::from_utf8_lossy(&dsn);
        assert!(text.contains("Arrival-Date:"));
        assert!(!text.contains("1970"));
    }

    #[test]
    fn deliver_by_deadline_uses_current_time_without_created_at() {
        let mut job = job();
        job.created_at = 0;
        job.deliver_by = Some("3600;R".into());
        let deadline = deliver_by_deadline(&job).unwrap();
        assert!(deadline >= now_millis() / 1000 - 1);
    }

    #[test]
    fn sanitizes_control_characters_in_dsn_headers() {
        let mut job = job();
        job.id = "job\r\nBcc: evil@example.com".into();
        job.from = "alice@mail.local\r\nBcc: evil2@example.com".into();
        job.to = "bob@example.com\nX-Injected: 1".into();
        job.message_id = "m1\r\nBcc: evil3@example.com".into();
        job.envid = Some("env\r\nBcc: evil4@example.com".into());
        job.orcpt = Some("rfc822;bob@example.com\nBcc: evil5".into());
        job.remote_mta = Some("mx.example.com\r\nBcc: evil6@example.com".into());
        job.final_log_id = Some("log\r\nX-Injected: 2".into());
        job.future_release = Some("until;1\r\nBcc: evil7@example.com".into());
        let dsn = build_failure_dsn_with_status(
            &job,
            "mail.local\r\nBcc: evil8@example.com",
            "reason\r\nBcc: evil9@example.com",
            "5.0.0\r\nBcc: evil10@example.com",
        );
        let text = String::from_utf8_lossy(&dsn);
        for line in text.lines() {
            assert!(!line.starts_with("Bcc:"));
            assert!(!line.starts_with("X-Injected:"));
        }
        let success = build_success_dsn(&job, "mail.local");
        let success_text = String::from_utf8_lossy(&success);
        for line in success_text.lines() {
            assert!(!line.starts_with("Bcc:"));
            assert!(!line.starts_with("X-Injected:"));
        }
    }

    #[test]
    fn builds_and_detects_dsn() {
        let raw = build_failure_dsn(&job(), "mail.local", "connection refused");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("multipart/report"));
        assert!(text.contains("Final-Recipient: rfc822; bob@example.com"));
        assert!(text.contains("Original-Message-ID: <m1@tide>"));
        assert!(is_dsn(&raw));
    }
}
