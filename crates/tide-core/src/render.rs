use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::{Address, Message};

pub fn render_raw(message: &Message) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.body_text.len() + message.raw.len() + 1024);
    let from = format_addresses(&message.from);
    let from = if from.is_empty() {
        "unknown@localhost".to_string()
    } else {
        from
    };
    header(&mut out, "From", &from);
    let to = format_addresses(&message.to);
    if !to.is_empty() {
        header(&mut out, "To", &to);
    }
    let cc = format_addresses(&message.cc);
    if !cc.is_empty() {
        header(&mut out, "Cc", &cc);
    }
    header(&mut out, "Subject", &message.subject);
    let date = mail_parser::DateTime::from_timestamp(message.date.div_euclid(1000)).to_rfc822();
    header(&mut out, "Date", &date);
    if !message.message_id.is_empty() {
        header(&mut out, "Message-ID", &message.message_id);
    }
    if let Some(in_reply_to) = &message.in_reply_to {
        header(&mut out, "In-Reply-To", in_reply_to);
    }
    if !message.references.is_empty() {
        header(&mut out, "References", &message.references.join(" "));
    }
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");

    let boundary = format!("----tide-{}", sanitize_token(&message.id));
    let alternative = message
        .body_html
        .as_ref()
        .is_some_and(|html| !html.trim().is_empty());
    if message.attachments.is_empty() {
        if alternative {
            out.extend_from_slice(
                format!("Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n")
                    .as_bytes(),
            );
            text_part(&mut out, &boundary, "text/plain", &message.body_text);
            text_part(
                &mut out,
                &boundary,
                "text/html",
                &crate::sanitize_html(message.body_html.as_deref().unwrap_or_default()),
            );
            out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        } else {
            out.extend_from_slice(
                b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
            );
            out.extend_from_slice(normalize_crlf(&message.body_text).as_bytes());
        }
        return out;
    }

    let mixed = format!("{boundary}-mixed");
    let alt = format!("{boundary}-alt");
    out.extend_from_slice(
        format!("Content-Type: multipart/mixed; boundary=\"{mixed}\"\r\n\r\n").as_bytes(),
    );
    if alternative {
        out.extend_from_slice(format!("--{mixed}\r\n").as_bytes());
        out.extend_from_slice(
            format!("Content-Type: multipart/alternative; boundary=\"{alt}\"\r\n\r\n").as_bytes(),
        );
        text_part(&mut out, &alt, "text/plain", &message.body_text);
        text_part(
            &mut out,
            &alt,
            "text/html",
            &crate::sanitize_html(message.body_html.as_deref().unwrap_or_default()),
        );
        out.extend_from_slice(format!("--{alt}--\r\n").as_bytes());
    } else {
        out.extend_from_slice(format!("--{mixed}\r\n").as_bytes());
        out.extend_from_slice(
            b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
        );
        out.extend_from_slice(normalize_crlf(&message.body_text).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    for attachment in &message.attachments {
        out.extend_from_slice(format!("--{mixed}\r\n").as_bytes());
        out.extend_from_slice(
            format!(
                "Content-Type: {}\r\nContent-Disposition: attachment; filename=\"{}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n",
                sanitize_token(&attachment.content_type),
                sanitize_filename(&attachment.filename)
            )
            .as_bytes(),
        );
        let encoded = BASE64.encode(&attachment.data);
        for line in encoded.as_bytes().chunks(76) {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(format!("--{mixed}--\r\n").as_bytes());
    out
}

fn header(out: &mut Vec<u8>, name: &str, value: &str) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(clean(value).as_bytes());
    out.extend_from_slice(b"\r\n");
}

fn text_part(out: &mut Vec<u8>, boundary: &str, content_type: &str, body: &str) {
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(
        format!(
            "Content-Type: {content_type}; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(normalize_crlf(body).as_bytes());
    out.extend_from_slice(b"\r\n");
}

fn normalize_crlf(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 16);
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push_str("\r\n");
        } else if ch == '\n' {
            out.push_str("\r\n");
        } else {
            out.push(ch);
        }
    }
    out
}

fn format_addresses(addresses: &[Address]) -> String {
    addresses
        .iter()
        .map(|address| match &address.name {
            Some(name) if !name.is_empty() => {
                format!("\"{}\" <{}>", clean(name).replace('"', "'"), address.email)
            }
            _ => address.email.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn clean(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}

fn sanitize_token(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '+' | '-' | '.'))
        .collect()
}

fn sanitize_filename(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !matches!(ch, '"' | '\\' | '\r' | '\n'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Attachment, parse_message};

    #[test]
    fn rendered_message_roundtrips() {
        let mut message = Message {
            id: "m1".into(),
            account_id: "alice".into(),
            mailbox: "INBOX".into(),
            message_id: "<m1@example.com>".into(),
            subject: "Report".into(),
            body_text: "Hello".into(),
            body_html: Some("<p>Hello</p>".into()),
            date: 1_700_000_000_000,
            size: 10,
            ..Message::default()
        };
        message.attachments.push(Attachment {
            filename: "report.txt".into(),
            content_type: "text/plain".into(),
            size: 5,
            data: b"hello".to_vec(),
        });
        let raw = render_raw(&message);
        let parsed = parse_message(&raw, "alice", "INBOX", "m1").unwrap();
        assert_eq!(parsed.subject, "Report");
        assert_eq!(parsed.body_text.trim(), "Hello");
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "report.txt");
        assert_eq!(parsed.attachments[0].data, b"hello");
    }

    #[test]
    fn normalizes_crlf_without_duplicates() {
        assert_eq!(normalize_crlf("a\nb\r\nc\rd"), "a\r\nb\r\nc\r\nd");
    }

    #[test]
    fn removes_active_html_content() {
        let raw = concat!(
            "From: ann@example.com\r\n",
            "Subject: x\r\n",
            "Content-Type: text/html\r\n\r\n",
            "<p onclick=\"evil()\">Hi</p><script>alert(1)</script>",
        );
        let message = parse_message(raw.as_bytes(), "alice", "INBOX", "m1").unwrap();
        let html = message.body_html.unwrap();
        assert!(!html.contains("script"));
        assert!(!html.contains("onclick"));
        assert!(html.contains("Hi"));
    }

    #[test]
    fn sanitizes_headers() {
        let message = Message {
            id: "m1".into(),
            account_id: "alice".into(),
            mailbox: "INBOX".into(),
            subject: "Hi\r\nBcc: evil@example.com".into(),
            body_text: "body".into(),
            date: 1_700_000_000_000,
            ..Message::default()
        };
        let raw = String::from_utf8_lossy(&render_raw(&message)).to_string();
        assert!(!raw.contains("\r\nBcc: evil@example.com"));
    }
}
