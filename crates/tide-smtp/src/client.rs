use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::reply::{Reply, SmtpError};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_LINE_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerCapabilities {
    pub size: Option<usize>,
    pub smtputf8: bool,
    pub eight_bit_mime: bool,
    pub dsn: bool,
    pub binary_mime: bool,
    pub chunking: bool,
    pub auth_mechanisms: Vec<String>,
}

impl ServerCapabilities {
    fn parse(lines: &[String]) -> Self {
        let mut capabilities = Self::default();
        for line in lines.iter().skip(1) {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (name, rest) = match line.split_once(' ') {
                Some((name, rest)) => (name, rest.trim()),
                None => (line, ""),
            };
            match name.to_ascii_uppercase().as_str() {
                "SIZE" => {
                    capabilities.size = rest
                        .split_whitespace()
                        .next()
                        .and_then(|value| value.parse::<usize>().ok());
                }
                "SMTPUTF8" => capabilities.smtputf8 = true,
                "8BITMIME" => capabilities.eight_bit_mime = true,
                "DSN" => capabilities.dsn = true,
                "BINARYMIME" => capabilities.binary_mime = true,
                "CHUNKING" => capabilities.chunking = true,
                "AUTH" => {
                    capabilities.auth_mechanisms = rest
                        .split_whitespace()
                        .map(str::to_string)
                        .collect::<Vec<_>>();
                }
                _ => {}
            }
        }
        capabilities
    }
}

pub struct SmtpClient<S> {
    stream: S,
    read_buffer: Vec<u8>,
    timeout: Duration,
    max_line_size: usize,
    capabilities: ServerCapabilities,
    ehlo_received: bool,
}

impl SmtpClient<TcpStream> {
    pub fn connect(address: impl ToSocketAddrs) -> Result<Self, SmtpError> {
        Self::connect_with_timeout(address, DEFAULT_TIMEOUT)
    }

    pub fn connect_with_timeout(
        address: impl ToSocketAddrs,
        timeout: Duration,
    ) -> Result<Self, SmtpError> {
        let mut last_error = None;
        for address in address.to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, timeout) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(timeout))?;
                    stream.set_write_timeout(Some(timeout))?;
                    let _ = stream.set_nodelay(true);
                    let mut client = Self::new(stream);
                    client.timeout = timeout;
                    return Ok(client);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "address did not resolve to any socket",
                )
            })
            .into())
    }
}

impl<S: Read + Write> SmtpClient<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read_buffer: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
            max_line_size: DEFAULT_MAX_LINE_SIZE,
            capabilities: ServerCapabilities::default(),
            ehlo_received: false,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_max_line_size(mut self, max_line_size: usize) -> Self {
        self.max_line_size = max_line_size;
        self
    }

    pub fn capabilities(&self) -> &ServerCapabilities {
        &self.capabilities
    }

    pub fn stream(&self) -> &S {
        &self.stream
    }

    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    pub fn read_reply(&mut self) -> Result<Reply, SmtpError> {
        let mut lines = Vec::new();
        let mut expected_code = None;
        loop {
            let line = self.read_line()?;
            if line.len() < 4 {
                return Err(SmtpError::Protocol(format!(
                    "short SMTP reply line: {line:?}"
                )));
            }
            let code = line[..3]
                .parse::<u16>()
                .map_err(|_| SmtpError::Protocol(format!("bad reply code: {line:?}")))?;
            if let Some(expected) = expected_code {
                if code != expected {
                    return Err(SmtpError::Protocol(format!(
                        "multiline reply code changed: {expected} != {code}"
                    )));
                }
            } else {
                expected_code = Some(code);
            }
            let separator = line.as_bytes()[3];
            let text = line[4..].to_string();
            lines.push(text);
            match separator {
                b' ' => break,
                b'-' => continue,
                _ => {
                    return Err(SmtpError::Protocol(format!(
                        "bad reply separator in {line:?}"
                    )));
                }
            }
        }
        Ok(Reply {
            code: expected_code.unwrap_or(0),
            lines,
        })
    }

    pub fn command(&mut self, command: &str) -> Result<Reply, SmtpError> {
        self.write_all(command.as_bytes())?;
        self.write_all(b"\r\n")?;
        self.stream.flush()?;
        self.read_reply()
    }

    pub fn ehlo(&mut self, name: &str) -> Result<Reply, SmtpError> {
        let name = checked_argument(name, "EHLO name")?;
        let reply = self.command(&format!("EHLO {name}"))?;
        ensure_code(&reply, 250)?;
        self.capabilities = ServerCapabilities::parse(&reply.lines);
        self.ehlo_received = true;
        Ok(reply)
    }

    pub fn helo(&mut self, name: &str) -> Result<Reply, SmtpError> {
        let name = checked_argument(name, "HELO name")?;
        let reply = self.command(&format!("HELO {name}"))?;
        ensure_code(&reply, 250)?;
        self.capabilities = ServerCapabilities::default();
        self.ehlo_received = false;
        Ok(reply)
    }

    pub fn auth_plain(&mut self, username: &str, secret: &str) -> Result<Reply, SmtpError> {
        let payload = format!("\0{username}\0{secret}");
        let encoded = BASE64.encode(payload);
        let reply = self.command(&format!("AUTH PLAIN {encoded}"))?;
        ensure_code(&reply, 235)?;
        Ok(reply)
    }

    pub fn auth_login(&mut self, username: &str, secret: &str) -> Result<Reply, SmtpError> {
        let reply = self.command("AUTH LOGIN")?;
        if !(330..=339).contains(&reply.code) {
            return Err(SmtpError::Protocol(format!(
                "expected AUTH LOGIN challenge, got {reply}"
            )));
        }
        let reply = self.command(&BASE64.encode(username))?;
        if !(330..=339).contains(&reply.code) {
            return Err(SmtpError::Protocol(format!(
                "expected AUTH LOGIN password challenge, got {reply}"
            )));
        }
        let reply = self.command(&BASE64.encode(secret))?;
        ensure_code(&reply, 235)?;
        Ok(reply)
    }

    pub fn send_message(
        &mut self,
        from: &str,
        recipients: &[String],
        data: &[u8],
    ) -> Result<Reply, SmtpError> {
        self.send_message_with_dsn(from, recipients, data, None, None, None)
    }

    pub fn send_message_with_dsn(
        &mut self,
        from: &str,
        recipients: &[String],
        data: &[u8],
        ret: Option<&str>,
        envid: Option<&str>,
        notify: Option<&str>,
    ) -> Result<Reply, SmtpError> {
        let recipients = checked_recipients(recipients)?;
        let from = checked_argument(from, "sender")?;
        let ret = ret
            .map(|value| checked_argument(value, "RET"))
            .transpose()?;
        let envid = envid
            .map(|value| checked_argument(value, "ENVID"))
            .transpose()?;
        let notify = notify
            .map(|value| checked_argument(value, "NOTIFY"))
            .transpose()?;
        let dsn_requested = ret.is_some() || envid.is_some() || notify.is_some();
        if dsn_requested && (!self.ehlo_received || !self.capabilities.dsn) {
            return Err(SmtpError::Protocol(
                "server does not advertise DSN support".into(),
            ));
        }
        let mut command = self.build_mail_from(from, &recipients, data, false)?;
        if let Some(ret) = ret {
            command.push_str(&format!(" RET={ret}"));
        }
        if let Some(envid) = envid {
            command.push_str(&format!(" ENVID={envid}"));
        }
        let reply = self.command(&command)?;
        ensure_code(&reply, 250)?;
        for recipient in &recipients {
            let mut command = format!("RCPT TO:<{recipient}>");
            if let Some(notify) = notify {
                command.push_str(&format!(" NOTIFY={notify}"));
                command.push_str(&format!(" ORCPT=rfc822;{}", xtext_encode(recipient)));
            }
            let reply = self.command(&command)?;
            if !(250..260).contains(&reply.code) {
                return Err(SmtpError::Protocol(format!(
                    "recipient {recipient} rejected: {reply}"
                )));
            }
        }
        let reply = self.command("DATA")?;
        ensure_code(&reply, 354)?;
        self.write_data(data)?;
        let reply = self.read_reply()?;
        ensure_code(&reply, 250)?;
        Ok(reply)
    }

    pub fn send_message_bdat(
        &mut self,
        from: &str,
        recipients: &[String],
        data: &[u8],
    ) -> Result<Reply, SmtpError> {
        let recipients = checked_recipients(recipients)?;
        let from = checked_argument(from, "sender")?;
        if self.ehlo_received && !self.capabilities.chunking {
            return Err(SmtpError::Protocol(
                "server does not advertise CHUNKING/BDAT support".into(),
            ));
        }
        let binary = self.ehlo_received && self.capabilities.binary_mime;
        let command = self.build_mail_from(from, &recipients, data, binary)?;
        let reply = self.command(&command)?;
        ensure_code(&reply, 250)?;
        for recipient in &recipients {
            let reply = self.command(&format!("RCPT TO:<{recipient}>"))?;
            if !(250..260).contains(&reply.code) {
                return Err(SmtpError::Protocol(format!(
                    "recipient {recipient} rejected: {reply}"
                )));
            }
        }
        self.send_bdat_chunk(data.len(), true, data)
    }

    pub fn send_bdat_chunk(
        &mut self,
        size: usize,
        last: bool,
        chunk: &[u8],
    ) -> Result<Reply, SmtpError> {
        if size != chunk.len() {
            return Err(SmtpError::Protocol(format!(
                "BDAT size {size} does not match chunk length {}",
                chunk.len()
            )));
        }
        if self.ehlo_received && !self.capabilities.chunking {
            return Err(SmtpError::Protocol(
                "server does not advertise CHUNKING/BDAT support".into(),
            ));
        }
        let command = if last {
            format!("BDAT {size} LAST")
        } else {
            format!("BDAT {size}")
        };
        self.write_all(command.as_bytes())?;
        self.write_all(b"\r\n")?;
        self.stream.write_all(chunk)?;
        self.stream.flush()?;
        self.read_reply()
    }

    pub fn write_data(&mut self, data: &[u8]) -> Result<(), SmtpError> {
        let mut start = 0usize;
        while start < data.len() {
            let end = data[start..]
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|offset| start + offset + 1)
                .unwrap_or(data.len());
            let line = &data[start..end];
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.first() == Some(&b'.') {
                self.write_all(b".")?;
            }
            self.write_all(line)?;
            self.write_all(b"\r\n")?;
            start = end;
        }
        if data.is_empty() || !data.ends_with(b"\n") {
            self.write_all(b"\r\n")?;
        }
        self.write_all(b".\r\n")?;
        self.stream.flush()?;
        Ok(())
    }

    pub fn quit(&mut self) -> Result<Reply, SmtpError> {
        self.command("QUIT")
    }

    fn build_mail_from(
        &self,
        from: &str,
        recipients: &[&str],
        data: &[u8],
        binary: bool,
    ) -> Result<String, SmtpError> {
        if let Some(size) = self.capabilities.size {
            if data.len() > size {
                return Err(SmtpError::TooLarge);
            }
        }
        let mut command = format!("MAIL FROM:<{from}>");
        if self.capabilities.size.is_some() {
            command.push_str(&format!(" SIZE={}", data.len()));
        }
        let needs_utf8 = !from.is_ascii() || recipients.iter().any(|value| !value.is_ascii());
        if needs_utf8 {
            if self.ehlo_received && !self.capabilities.smtputf8 {
                return Err(SmtpError::Protocol(
                    "server does not advertise SMTPUTF8 support".into(),
                ));
            }
            command.push_str(" SMTPUTF8");
        }
        if binary {
            command.push_str(" BODY=BINARYMIME");
        } else if self.capabilities.eight_bit_mime && data.iter().any(|byte| *byte >= 0x80) {
            command.push_str(" BODY=8BITMIME");
        }
        Ok(command)
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), SmtpError> {
        self.stream.write_all(bytes)?;
        Ok(())
    }

    fn read_line(&mut self) -> Result<String, SmtpError> {
        let mut bytes = Vec::new();
        loop {
            if let Some(position) = self.read_buffer.iter().position(|byte| *byte == b'\n') {
                if position + 1 > self.max_line_size {
                    return Err(SmtpError::Protocol("reply line too long".into()));
                }
                bytes.extend_from_slice(&self.read_buffer[..=position]);
                self.read_buffer.drain(..=position);
                break;
            }
            if self.read_buffer.len() > self.max_line_size {
                return Err(SmtpError::Protocol("reply line too long".into()));
            }
            let mut chunk = [0u8; 1024];
            let read = self.stream.read(&mut chunk)?;
            if read == 0 {
                return Err(SmtpError::Protocol("connection closed".into()));
            }
            self.read_buffer.extend_from_slice(&chunk[..read]);
        }
        while bytes
            .last()
            .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
        {
            bytes.pop();
        }
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }
}

fn checked_argument<'a>(value: &'a str, label: &str) -> Result<&'a str, SmtpError> {
    if value.contains(['\r', '\n']) {
        return Err(SmtpError::Protocol(format!(
            "{label} must not contain CR or LF"
        )));
    }
    Ok(value)
}

fn checked_recipients(recipients: &[String]) -> Result<Vec<&str>, SmtpError> {
    recipients
        .iter()
        .map(|recipient| checked_argument(recipient, "recipient"))
        .collect()
}

fn xtext_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if (0x21..=0x7e).contains(&byte) && !matches!(byte, b'=' | b'+') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("={byte:02X}"));
        }
    }
    encoded
}

fn ensure_code(reply: &Reply, expected: u16) -> Result<(), SmtpError> {
    if reply.code == expected {
        Ok(())
    } else {
        Err(SmtpError::Protocol(format!(
            "expected {expected}, got {reply}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::Cursor;

    struct MockStream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for MockStream {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn client_with_replies(replies: VecDeque<&str>) -> SmtpClient<MockStream> {
        let input = replies.into_iter().collect::<String>().into_bytes();
        SmtpClient::new(MockStream {
            input: Cursor::new(input),
            output: Vec::new(),
        })
    }

    #[test]
    fn reads_multiline_reply() {
        let mut client = client_with_replies(VecDeque::from([
            "250-localhost\r\n",
            "250-SIZE 1024\r\n",
            "250 AUTH PLAIN\r\n",
        ]));
        let reply = client.read_reply().unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines.len(), 3);
        assert_eq!(reply.lines[2], "AUTH PLAIN");
    }

    #[test]
    fn sends_bdat_chunk_without_dot_stuffing() {
        let mut client = client_with_replies(VecDeque::from(["250 ok\r\n"]));
        let reply = client.send_bdat_chunk(5, true, b".a\0bc").unwrap();
        assert_eq!(reply.code, 250);
        let output = client.into_inner().output;
        assert_eq!(output, b"BDAT 5 LAST\r\n.a\0bc".to_vec());
    }

    #[test]
    fn rejects_bdat_size_mismatch() {
        let mut client = client_with_replies(VecDeque::new());
        let error = client.send_bdat_chunk(4, true, b"abc").unwrap_err();
        assert!(error.to_string().contains("does not match"));
        assert!(client.stream().output.is_empty());
    }

    #[test]
    fn sends_dot_stuffed_message() {
        let mut client = client_with_replies(VecDeque::from([
            "220 hello\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
            "354 go\r\n",
            "250 accepted\r\n",
        ]));
        assert_eq!(client.read_reply().unwrap().code, 220);
        let reply = client
            .send_message(
                "a@example.com",
                &["b@example.com".into()],
                b".hello\r\nworld",
            )
            .unwrap();
        assert_eq!(reply.code, 250);
        let output = String::from_utf8_lossy(&client.stream().output);
        assert!(output.contains("MAIL FROM:<a@example.com>"));
        assert!(output.contains("..hello\r\n"));
        assert!(output.ends_with(".\r\n"));
    }

    #[test]
    fn parses_ehlo_capabilities() {
        let mut client = client_with_replies(VecDeque::from([
            "220 hello\r\n",
            "250-localhost\r\n",
            "250-SIZE 1024\r\n",
            "250-SMTPUTF8\r\n",
            "250-8BITMIME\r\n",
            "250-DSN\r\n",
            "250-BINARYMIME\r\n",
            "250-CHUNKING\r\n",
            "250 AUTH PLAIN LOGIN\r\n",
        ]));
        assert_eq!(client.read_reply().unwrap().code, 220);
        client.ehlo("client.example").unwrap();
        let capabilities = client.capabilities();
        assert_eq!(capabilities.size, Some(1024));
        assert!(capabilities.smtputf8);
        assert!(capabilities.eight_bit_mime);
        assert!(capabilities.dsn);
        assert!(capabilities.binary_mime);
        assert!(capabilities.chunking);
        assert_eq!(capabilities.auth_mechanisms, vec!["PLAIN", "LOGIN"]);
    }

    #[test]
    fn uses_capabilities_for_size_and_smtputf8() {
        let mut client = client_with_replies(VecDeque::from([
            "220 hello\r\n",
            "250-localhost\r\n",
            "250-SIZE 4\r\n",
            "250 SMTPUTF8\r\n",
        ]));
        client.read_reply().unwrap();
        client.ehlo("client.example").unwrap();
        let error = client
            .send_message("a@example.com", &["b@example.com".into()], b"12345")
            .unwrap_err();
        assert!(matches!(error, SmtpError::TooLarge));

        let mut client = client_with_replies(VecDeque::from([
            "220 hello\r\n",
            "250-localhost\r\n",
            "250-SIZE 100\r\n",
            "250 SMTPUTF8\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
            "354 go\r\n",
            "250 accepted\r\n",
        ]));
        client.read_reply().unwrap();
        client.ehlo("client.example").unwrap();
        client
            .send_message("юзер@example.com", &["b@example.com".into()], b"hi")
            .unwrap();
        let output = String::from_utf8_lossy(&client.stream().output);
        assert!(output.contains("MAIL FROM:<юзер@example.com> SIZE=2 SMTPUTF8"));
    }

    #[test]
    fn sends_8bitmime_body_parameter() {
        let mut client = client_with_replies(VecDeque::from([
            "220 hello\r\n",
            "250-localhost\r\n",
            "250-8BITMIME\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
            "354 go\r\n",
            "250 accepted\r\n",
        ]));
        client.read_reply().unwrap();
        client.ehlo("client.example").unwrap();
        client
            .send_message("a@example.com", &["b@example.com".into()], b"caf\xc3\xa9")
            .unwrap();
        let output = String::from_utf8_lossy(&client.stream().output);
        assert!(output.contains(" BODY=8BITMIME"));
    }

    #[test]
    fn dsn_requires_capability_and_adds_parameters() {
        let mut client = client_with_replies(VecDeque::from([
            "220 hello\r\n",
            "250-localhost\r\n",
            "250-DSN\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
            "354 go\r\n",
            "250 accepted\r\n",
        ]));
        client.read_reply().unwrap();
        client.ehlo("client.example").unwrap();
        client
            .send_message_with_dsn(
                "a@example.com",
                &["b@example.com".into()],
                b"hi",
                Some("FULL"),
                Some("abc"),
                Some("FAILURE"),
            )
            .unwrap();
        let output = String::from_utf8_lossy(&client.stream().output);
        assert!(output.contains("RET=FULL ENVID=abc"));
        assert!(output.contains("NOTIFY=FAILURE ORCPT=rfc822;b@example.com"));

        let mut client = client_with_replies(VecDeque::from([
            "220 hello\r\n",
            "250-localhost\r\n",
            "250 SIZE 10\r\n",
        ]));
        client.read_reply().unwrap();
        client.ehlo("client.example").unwrap();
        let error = client
            .send_message_with_dsn(
                "a@example.com",
                &["b@example.com".into()],
                b"hi",
                Some("FULL"),
                None,
                None,
            )
            .unwrap_err();
        assert!(error.to_string().contains("DSN"));
    }

    #[test]
    fn sends_binarymime_over_bdat() {
        let mut client = client_with_replies(VecDeque::from([
            "220 hello\r\n",
            "250-localhost\r\n",
            "250-SIZE 100\r\n",
            "250-BINARYMIME\r\n",
            "250 CHUNKING\r\n",
            "250 ok\r\n",
            "250 ok\r\n",
            "250 accepted\r\n",
        ]));
        client.read_reply().unwrap();
        client.ehlo("client.example").unwrap();
        client
            .send_message_bdat("a@example.com", &["b@example.com".into()], b"\0\x01")
            .unwrap();
        let output = client.into_inner().output;
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("BODY=BINARYMIME"));
        assert!(output.ends_with(b"BDAT 2 LAST\r\n\0\x01"));
    }

    #[test]
    fn auth_login_flow() {
        let username = BASE64.encode("alice");
        let secret = BASE64.encode("secret");
        let mut client = client_with_replies(VecDeque::from([
            "334 VXNlcm5hbWU6\r\n",
            "334 UGFzc3dvcmQ6\r\n",
            "235 ok\r\n",
        ]));
        client.auth_login("alice", "secret").unwrap();
        let output = String::from_utf8_lossy(&client.stream().output);
        assert!(output.starts_with("AUTH LOGIN\r\n"));
        assert!(output.contains(&username));
        assert!(output.contains(&secret));
    }

    #[test]
    fn rejects_crlf_in_arguments() {
        let mut client = client_with_replies(VecDeque::new());
        assert!(client.ehlo("client\r\nMAIL FROM:<x@example.com>").is_err());
        assert!(
            client
                .send_message("a@example.com\r\nRCPT TO:<x@example.com>", &[], b"")
                .is_err()
        );
        assert!(
            client
                .send_message("a@example.com", &["b@example.com\n".into()], b"")
                .is_err()
        );
        assert!(client.stream().output.is_empty());
    }

    #[test]
    fn read_line_does_not_treat_timeout_as_byte_limit() {
        let mut client = client_with_replies(VecDeque::from(["250 ok\r\n"]))
            .with_timeout(Duration::from_secs(0));
        let reply = client.read_reply().unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines[0], "ok");
    }

    #[test]
    fn enforces_max_line_size() {
        let mut client =
            client_with_replies(VecDeque::from(["250 something long\r\n"])).with_max_line_size(8);
        let error = client.read_reply().unwrap_err();
        assert!(error.to_string().contains("too long"));
    }
}
