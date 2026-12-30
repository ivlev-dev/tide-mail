use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub struct SpamContext<'a> {
    pub peer: IpAddr,
    pub helo: &'a str,
    pub mail_from: &'a str,
    pub raw: &'a [u8],
    pub subject: String,
    pub body: String,
    pub html: String,
    pub spf_fail: bool,
    pub dkim_fail: bool,
    pub dmarc_fail: bool,
}

impl<'a> SpamContext<'a> {
    pub fn new(
        peer: IpAddr,
        helo: &'a str,
        mail_from: &'a str,
        raw: &'a [u8],
        spf_fail: bool,
        dkim_fail: bool,
        dmarc_fail: bool,
    ) -> Self {
        let parsed = mail_parser::MessageParser::new().parse(raw);
        let subject = parsed
            .as_ref()
            .and_then(|message| message.subject())
            .unwrap_or_default()
            .to_string();
        let body = parsed
            .as_ref()
            .map(|message| {
                message
                    .text_bodies()
                    .map(|body| body.into_owned())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        let html = parsed
            .as_ref()
            .map(|message| {
                message
                    .html_bodies()
                    .map(|body| body.into_owned())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        Self {
            peer,
            helo,
            mail_from,
            raw,
            subject,
            body,
            html,
            spf_fail,
            dkim_fail,
            dmarc_fail,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SpamVerdict {
    pub score: f32,
    pub rules: Vec<String>,
    pub reject: bool,
}

impl SpamVerdict {
    pub fn add(&mut self, score: f32, rule: impl Into<String>) {
        self.score += score;
        self.rules.push(rule.into());
    }
}

pub trait SpamFilter: Send + Sync {
    fn name(&self) -> &'static str;
    fn check(&self, context: &SpamContext<'_>) -> SpamVerdict;
}

#[derive(Debug, Default)]
pub struct RuleFilter;

impl SpamFilter for RuleFilter {
    fn name(&self) -> &'static str {
        "rules"
    }

    fn check(&self, context: &SpamContext<'_>) -> SpamVerdict {
        let mut verdict = SpamVerdict::default();
        if context.spf_fail {
            verdict.add(2.0, "spf_fail");
        }
        if context.dkim_fail {
            verdict.add(1.5, "dkim_fail");
        }
        if context.dmarc_fail {
            verdict.add(2.0, "dmarc_fail");
        }
        let subject = context.subject.to_ascii_lowercase();
        let body = context.body.to_ascii_lowercase();
        let html_text = html_to_text(&context.html).to_ascii_lowercase();
        let combined = format!("{subject}\n{body}\n{html_text}");
        for word in [
            "viagra",
            "casino",
            "lottery",
            "crypto giveaway",
            "wire transfer",
            "click here to claim",
            "act now",
            "limited offer",
            "unsecured loan",
            "winner",
        ] {
            if combined.contains(word) {
                verdict.add(1.0, format!("keyword:{word}"));
            }
        }
        let letters = subject.chars().filter(|ch| ch.is_alphabetic()).count();
        let uppercase = subject.chars().filter(|ch| ch.is_uppercase()).count();
        if letters >= 8 && uppercase * 100 / letters >= 70 {
            verdict.add(1.0, "subject_all_caps");
        }
        let mut links = extract_links(&context.body);
        links.extend(extract_links(&context.html));
        if links.len() >= 10 {
            verdict.add(1.0, "many_links");
        }
        if context.body.trim().is_empty() && !context.html.trim().is_empty() {
            verdict.add(0.5, "html_only");
        }
        if context.mail_from.is_empty() {
            verdict.add(0.5, "null_sender");
        }
        if context.raw.len() > 10 * 1024 * 1024 {
            verdict.add(0.5, "large_message");
        }
        verdict
    }
}

fn html_to_text(html: &str) -> String {
    let lowered = html.to_ascii_lowercase();
    let bytes = lowered.as_bytes();
    let mut text = String::with_capacity(html.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'<' {
            let ch = html[index..].chars().next().unwrap_or_default();
            text.push(ch);
            index += ch.len_utf8();
            continue;
        }
        if lowered[index..].starts_with("<!--") {
            index = lowered[index + 4..]
                .find("-->")
                .map(|found| index + 4 + found + 3)
                .unwrap_or(bytes.len());
            text.push(' ');
            continue;
        }
        if is_tag_start(&lowered[index..], "script") || is_tag_start(&lowered[index..], "style") {
            let closing = if is_tag_start(&lowered[index..], "script") {
                "</script"
            } else {
                "</style"
            };
            index = lowered[index..]
                .find(closing)
                .map(|found| index + found + closing.len())
                .unwrap_or(bytes.len());
            match lowered[index..].find('>') {
                Some(end) => index += end + 1,
                None => index = bytes.len(),
            }
            text.push(' ');
            continue;
        }
        match lowered[index..].find('>') {
            Some(end) => {
                index += end + 1;
                text.push(' ');
            }
            None => break,
        }
    }
    decode_entities(&text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_tag_start(lowered: &str, tag: &str) -> bool {
    let Some(rest) = lowered.strip_prefix('<') else {
        return false;
    };
    let rest = rest.trim_start_matches('/');
    let Some(rest) = rest.strip_prefix(tag) else {
        return false;
    };
    rest.starts_with(|ch: char| ch == '>' || ch == '/' || ch.is_ascii_whitespace())
}

fn decode_entities(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(position) = rest.find('&') {
        output.push_str(&rest[..position]);
        let tail = &rest[position..];
        let Some(semicolon) = tail.find(';') else {
            output.push_str(tail);
            return output;
        };
        if semicolon > 10 {
            output.push('&');
            rest = &tail[1..];
            continue;
        }
        let entity = &tail[1..semicolon];
        let decoded = match entity {
            "nbsp" => Some(' '),
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity.strip_prefix('#').and_then(|number| {
                let parsed = match number
                    .strip_prefix('x')
                    .or_else(|| number.strip_prefix('X'))
                {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => number.parse::<u32>().ok(),
                };
                parsed.and_then(char::from_u32)
            }),
        };
        match decoded {
            Some(ch) => {
                output.push(ch);
                rest = &tail[semicolon + 1..];
            }
            None => {
                output.push('&');
                rest = &tail[1..];
            }
        }
    }
    output.push_str(rest);
    output
}

fn extract_links(text: &str) -> BTreeSet<String> {
    let mut links = BTreeSet::new();
    for token in text.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';'
            )
    }) {
        let token = token.to_ascii_lowercase();
        if !(token.starts_with("http://") || token.starts_with("https://")) {
            continue;
        }
        let trimmed = token.trim_end_matches(['.', '!', '?']);
        if trimmed.len() > "https://".len() {
            links.insert(trimmed.to_string());
        }
    }
    links
}

#[derive(Debug, Default)]
pub struct DnsblFilter {
    pub zones: Vec<String>,
}

impl DnsblFilter {
    pub fn new(zones: Vec<String>) -> Self {
        Self { zones }
    }
}

impl SpamFilter for DnsblFilter {
    fn name(&self) -> &'static str {
        "dnsbl"
    }

    fn check(&self, context: &SpamContext<'_>) -> SpamVerdict {
        let mut verdict = SpamVerdict::default();
        if self.zones.is_empty() {
            return verdict;
        }
        let Some(base) = dnsbl_base(context.peer) else {
            return verdict;
        };
        for zone in &self.zones {
            let zone = zone.trim().trim_end_matches('.');
            if zone.is_empty() {
                continue;
            }
            let query = format!("{base}.{zone}");
            let listing = cached_listing(&query).or_else(|| {
                let listing = query_listing(&query)?;
                store_listing(&query, listing.listed, listing.reason.clone());
                Some(listing)
            });
            let Some(listing) = listing else {
                return SpamVerdict::default();
            };
            if listing.listed {
                let rule = match listing.reason.as_deref() {
                    Some(reason) if !reason.is_empty() => format!("dnsbl:{zone}:{reason}"),
                    _ => format!("dnsbl:{zone}"),
                };
                verdict.add(5.0, rule);
            }
        }
        verdict
    }
}

fn dnsbl_base(ip: IpAddr) -> Option<String> {
    let IpAddr::V4(address) = ip else {
        return None;
    };
    if address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.octets()[0] == 0
    {
        return None;
    }
    let octets = address.octets();
    Some(format!(
        "{}.{}.{}.{}",
        octets[3], octets[2], octets[1], octets[0]
    ))
}

fn is_listed(addresses: &[Ipv4Addr]) -> bool {
    addresses.iter().any(|address| address.octets()[0] == 127)
}

fn first_reason(texts: &[String]) -> Option<String> {
    texts.iter().find_map(|text| {
        let cleaned = text
            .chars()
            .map(|ch| if ch.is_control() { ' ' } else { ch })
            .collect::<String>();
        let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
        if cleaned.is_empty() {
            return None;
        }
        Some(cleaned.chars().take(120).collect())
    })
}

struct CachedListing {
    listed: bool,
    reason: Option<String>,
    expires: Instant,
}

fn dnsbl_cache() -> &'static Mutex<HashMap<String, CachedListing>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedListing>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached_listing(name: &str) -> Option<CachedListing> {
    let mut cache = dnsbl_cache().lock().ok()?;
    match cache.get(name) {
        Some(entry) if entry.expires > Instant::now() => Some(CachedListing {
            listed: entry.listed,
            reason: entry.reason.clone(),
            expires: entry.expires,
        }),
        Some(_) => {
            cache.remove(name);
            None
        }
        None => None,
    }
}

fn store_listing(name: &str, listed: bool, reason: Option<String>) {
    let Ok(mut cache) = dnsbl_cache().lock() else {
        return;
    };
    if cache.len() >= 1024 {
        let now = Instant::now();
        cache.retain(|_, entry| entry.expires > now);
        if cache.len() >= 1024 {
            cache.clear();
        }
    }
    let ttl = if listed {
        Duration::from_secs(600)
    } else {
        Duration::from_secs(300)
    };
    cache.insert(
        name.to_string(),
        CachedListing {
            listed,
            reason,
            expires: Instant::now() + ttl,
        },
    );
}

fn query_listing(name: &str) -> Option<CachedListing> {
    let lookup = dns::resolve(name, dns::TYPE_A, Duration::from_millis(1500))?;
    let listed = is_listed(&lookup.addresses);
    let reason = if listed {
        dns::resolve(name, dns::TYPE_TXT, Duration::from_millis(800))
            .and_then(|lookup| first_reason(&lookup.texts))
    } else {
        None
    };
    let ttl = if listed {
        Duration::from_secs(600)
    } else {
        Duration::from_secs(300)
    };
    Some(CachedListing {
        listed,
        reason,
        expires: Instant::now() + ttl,
    })
}

mod dns {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    pub const TYPE_A: u16 = 1;
    pub const TYPE_TXT: u16 = 16;

    const DNS_PORT: u16 = 53;

    #[derive(Debug, Clone, Default)]
    pub struct Lookup {
        pub addresses: Vec<Ipv4Addr>,
        pub texts: Vec<String>,
    }

    pub fn resolve(name: &str, record_type: u16, timeout: Duration) -> Option<Lookup> {
        let server = nameserver()?;
        let id = next_id();
        let packet = build_query(id, name, record_type);
        let bind = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).ok()?;
        socket.connect(server).ok()?;
        socket.send(&packet).ok()?;
        let deadline = Instant::now() + timeout;
        let mut buffer = [0u8; 1500];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            socket.set_read_timeout(Some(remaining)).ok()?;
            let size = socket.recv(&mut buffer).ok()?;
            let data = &buffer[..size];
            if data.len() < 12 {
                continue;
            }
            if u16::from_be_bytes([data[0], data[1]]) != id {
                continue;
            }
            return parse_response(data, id, record_type);
        }
    }

    pub fn parse_response(data: &[u8], id: u16, record_type: u16) -> Option<Lookup> {
        if data.len() < 12 {
            return None;
        }
        if u16::from_be_bytes([data[0], data[1]]) != id {
            return None;
        }
        let flags = u16::from_be_bytes([data[2], data[3]]);
        if flags & 0x8000 == 0 || flags & 0x000f != 0 {
            return None;
        }
        let questions = u16::from_be_bytes([data[4], data[5]]) as usize;
        let answers = u16::from_be_bytes([data[6], data[7]]) as usize;
        let mut offset = 12;
        for _ in 0..questions {
            offset = skip_name(data, offset)?;
            offset = offset.checked_add(4)?;
            if offset > data.len() {
                return None;
            }
        }
        let mut lookup = Lookup::default();
        for _ in 0..answers {
            offset = skip_name(data, offset)?;
            if offset + 10 > data.len() {
                return None;
            }
            let kind = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let length = u16::from_be_bytes([data[offset + 8], data[offset + 9]]) as usize;
            let start = offset + 10;
            let end = start.checked_add(length)?;
            if end > data.len() {
                return None;
            }
            match kind {
                TYPE_A if record_type == TYPE_A && length == 4 => {
                    lookup.addresses.push(Ipv4Addr::new(
                        data[start],
                        data[start + 1],
                        data[start + 2],
                        data[start + 3],
                    ));
                }
                TYPE_TXT => {
                    let mut index = start;
                    let mut text = String::new();
                    while index < end {
                        let size = data[index] as usize;
                        index += 1;
                        if index + size > end {
                            break;
                        }
                        text.push_str(&String::from_utf8_lossy(&data[index..index + size]));
                        index += size;
                    }
                    if !text.is_empty() {
                        lookup.texts.push(text);
                    }
                }
                _ => {}
            }
            offset = end;
        }
        Some(lookup)
    }

    fn skip_name(data: &[u8], mut offset: usize) -> Option<usize> {
        loop {
            let length = *data.get(offset)?;
            if length & 0xc0 == 0xc0 {
                if offset + 1 >= data.len() {
                    return None;
                }
                return Some(offset + 2);
            }
            if length == 0 {
                return Some(offset + 1);
            }
            offset = offset.checked_add(1 + length as usize)?;
        }
    }

    fn build_query(id: u16, name: &str, record_type: u16) -> Vec<u8> {
        let mut packet = Vec::with_capacity(64);
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&0x0100u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() || label.len() > 63 {
                continue;
            }
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&record_type.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet
    }

    fn next_id() -> u16 {
        static COUNTER: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0x1234);
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn nameserver() -> Option<SocketAddr> {
        static SERVER: OnceLock<Option<SocketAddr>> = OnceLock::new();
        *SERVER.get_or_init(|| {
            let configured =
                std::fs::read_to_string("/etc/resolv.conf")
                    .ok()
                    .and_then(|contents| {
                        contents.lines().find_map(|line| {
                            let rest = line.trim().strip_prefix("nameserver")?.trim();
                            let address = rest.split_whitespace().next()?.parse::<IpAddr>().ok()?;
                            Some(SocketAddr::new(address, DNS_PORT))
                        })
                    });
            configured.or_else(|| Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DNS_PORT)))
        })
    }
}

#[derive(Debug, Default)]
pub struct ExternalFilter {
    pub command: String,
}

impl ExternalFilter {
    pub fn new(command: String) -> Self {
        Self { command }
    }
}

impl SpamFilter for ExternalFilter {
    fn name(&self) -> &'static str {
        "external"
    }

    fn check(&self, context: &SpamContext<'_>) -> SpamVerdict {
        let mut verdict = SpamVerdict::default();
        let arguments = match split_command_line(&self.command) {
            Ok(arguments) => arguments,
            Err(error) => {
                eprintln!("spam external command `{}`: {error}", self.command);
                return verdict;
            }
        };
        let Some(program) = arguments.first() else {
            return verdict;
        };
        let mut command = Command::new(program);
        command.args(&arguments[1..]);
        command.arg("-");
        command.stdin(Stdio::piped());
        command.stdout(Stdio::piped());
        command.stderr(Stdio::null());
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                eprintln!("spam external command `{program}`: spawn failed: {error}");
                return verdict;
            }
        };
        let input = child.stdin.take().map(|mut stdin| {
            let data = context.raw.to_vec();
            std::thread::spawn(move || stdin.write_all(&data).is_ok())
        });
        let Some(output) = wait_with_timeout(child, Duration::from_secs(60)) else {
            eprintln!("spam external command `{program}`: timed out or wait failed");
            return verdict;
        };
        let input_ok = input.and_then(|handle| handle.join().ok()).unwrap_or(true);
        if !input_ok {
            eprintln!("spam external command `{program}`: stdin write failed");
            return verdict;
        }
        if !output.status.success() {
            eprintln!(
                "spam external command `{program}`: exit status {}",
                output.status
            );
            return verdict;
        }
        let text = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
        let flagged = text.lines().any(|line| {
            line.trim()
                .strip_prefix("x-spam-flag:")
                .map(|value| value.trim() == "yes")
                .unwrap_or(false)
        });
        let score = text.lines().find_map(|line| {
            line.trim()
                .strip_prefix("x-spam-score:")
                .and_then(|value| value.trim().parse::<f32>().ok())
        });
        match score {
            Some(score) => verdict.add(score, "external:score"),
            None if flagged => verdict.add(5.0, "external:spamassassin"),
            None => {}
        }
        verdict
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum CommandLineError {
    #[error("unterminated quote")]
    UnterminatedQuote,
}

fn split_command_line(input: &str) -> Result<Vec<String>, CommandLineError> {
    let mut arguments = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote = None;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some('"') => match ch {
                '"' => quote = None,
                '\\' => match chars.peek() {
                    Some('"') => {
                        current.push('"');
                        chars.next();
                    }
                    Some('\\') => {
                        current.push('\\');
                        chars.next();
                    }
                    _ => current.push('\\'),
                },
                _ => current.push(ch),
            },
            Some(_) => match ch {
                '\'' => quote = None,
                _ => current.push(ch),
            },
            None => match ch {
                '\\' => match chars.next() {
                    Some(next) => {
                        current.push(next);
                        started = true;
                    }
                    None => current.push('\\'),
                },
                '"' | '\'' => {
                    quote = Some(ch);
                    started = true;
                }
                _ if ch.is_whitespace() => {
                    if started {
                        arguments.push(std::mem::take(&mut current));
                        started = false;
                    }
                }
                _ => {
                    current.push(ch);
                    started = true;
                }
            },
        }
    }
    if quote.is_some() {
        return Err(CommandLineError::UnterminatedQuote);
    }
    if started {
        arguments.push(current);
    }
    Ok(arguments)
}

fn wait_with_timeout(mut child: Child, timeout: Duration) -> Option<Output> {
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut data = Vec::new();
        if let Some(stream) = stdout.as_mut() {
            let _ = stream.read_to_end(&mut data);
        }
        data
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = reader.join().unwrap_or_default();
                return Some(Output {
                    status,
                    stdout,
                    stderr: Vec::new(),
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

pub struct SpamEngine {
    filters: Vec<Box<dyn SpamFilter>>,
    threshold: f32,
    reject_threshold: f32,
}

impl SpamEngine {
    pub fn new(filters: Vec<Box<dyn SpamFilter>>, threshold: f32, reject_threshold: f32) -> Self {
        Self {
            filters,
            threshold,
            reject_threshold,
        }
    }

    pub fn check(&self, context: &SpamContext<'_>) -> SpamVerdict {
        let mut result = SpamVerdict::default();
        for filter in &self.filters {
            let verdict = filter.check(context);
            if !verdict.rules.is_empty() {
                result.rules.extend(
                    verdict
                        .rules
                        .into_iter()
                        .map(|rule| format!("{}:{}", filter.name(), rule)),
                );
            }
            result.score += verdict.score;
        }
        result.score = result.score.max(0.0);
        result.reject = result.score >= self.reject_threshold;
        result
    }

    pub fn is_spam(&self, verdict: &SpamVerdict) -> bool {
        verdict.score >= self.threshold
    }

    pub fn threshold(&self) -> f32 {
        self.threshold
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn context(subject: &str, body: &str) -> SpamContext<'static> {
        let raw: &'static [u8] = Box::leak(
            format!("From: a@example.com\r\nSubject: {subject}\r\n\r\n{body}")
                .into_bytes()
                .into_boxed_slice(),
        );
        SpamContext::new(
            "203.0.113.10".parse::<IpAddr>().unwrap(),
            "client",
            "a@example.com",
            raw,
            false,
            false,
            false,
        )
    }

    fn raw_context(subject: &str, body: &str, html: &str) -> SpamContext<'static> {
        SpamContext {
            peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            helo: "client",
            mail_from: "a@example.com",
            raw: b"From: a@example.com\r\nSubject: test\r\n\r\nbody",
            subject: subject.to_string(),
            body: body.to_string(),
            html: html.to_string(),
            spf_fail: false,
            dkim_fail: false,
            dmarc_fail: false,
        }
    }

    fn dns_response(id: u16, name: &str, answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        for (kind, data) in answers {
            packet.extend_from_slice(&[0xc0, 0x0c]);
            packet.extend_from_slice(&kind.to_be_bytes());
            packet.extend_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&60u32.to_be_bytes());
            packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
            packet.extend_from_slice(data);
        }
        packet
    }

    fn txt_record(text: &str) -> Vec<u8> {
        let mut data = vec![text.len() as u8];
        data.extend_from_slice(text.as_bytes());
        data
    }

    #[test]
    fn rules_score_spam_words() {
        let filter = RuleFilter;
        let verdict = filter.check(&context("WINNER", "click here to claim your prize"));
        assert!(verdict.score >= 1.0);
        assert!(
            verdict
                .rules
                .iter()
                .any(|rule| rule.starts_with("keyword:"))
        );
    }

    #[test]
    fn rules_penalize_auth_failures() {
        let raw = b"From: a@example.com\r\nSubject: hi\r\n\r\nbody";
        let context = SpamContext::new(
            "203.0.113.10".parse().unwrap(),
            "client",
            "",
            raw,
            true,
            true,
            true,
        );
        let verdict = RuleFilter.check(&context);
        assert!(verdict.score >= 5.0);
    }

    #[test]
    fn engine_combines_filters() {
        let engine = SpamEngine::new(
            vec![Box::new(RuleFilter), Box::new(DnsblFilter::default())],
            2.0,
            5.0,
        );
        let verdict = engine.check(&context("hi", "hello"));
        assert!(!verdict.reject);
        assert_eq!(engine.threshold(), 2.0);
    }

    #[test]
    fn rules_scan_html_keywords() {
        let context = raw_context(
            "hello",
            "",
            "<html><body><p>Click here to claim the <b>winner</b> prize</p></body></html>",
        );
        let verdict = RuleFilter.check(&context);
        assert!(
            verdict
                .rules
                .iter()
                .any(|rule| rule == "keyword:click here to claim")
        );
        assert!(verdict.rules.iter().any(|rule| rule == "keyword:winner"));
        assert!(verdict.rules.iter().any(|rule| rule == "html_only"));
    }

    #[test]
    fn html_text_strips_tags_scripts_and_entities() {
        let text = html_to_text(
            "<style>body{color:red}</style><script>alert(1)</script><p>Hello&nbsp;&amp;&nbsp;welcome</p>",
        );
        assert_eq!(text, "Hello & welcome");
    }

    #[test]
    fn html_links_are_counted_once() {
        let mut html = String::new();
        let mut body = String::new();
        for index in 0..10 {
            html.push_str(&format!("<a href=\"http://example.com/{index}\">link</a>"));
            body.push_str(&format!("http://example.com/{index} "));
        }
        let context = raw_context("hi", &body, &html);
        let verdict = RuleFilter.check(&context);
        assert!(verdict.rules.iter().any(|rule| rule == "many_links"));
    }

    #[test]
    fn few_links_do_not_trigger_many_links() {
        let context = raw_context(
            "hi",
            "see http://example.com/a",
            "<a href=\"http://example.com/a\">a</a><a href=\"https://example.com/b\">b</a>",
        );
        let verdict = RuleFilter.check(&context);
        assert!(!verdict.rules.iter().any(|rule| rule == "many_links"));
    }

    #[test]
    fn dnsbl_parses_a_answer() {
        let packet = dns_response(7, "10.0.0.2.zen.test", &[(dns::TYPE_A, vec![127, 0, 0, 2])]);
        let lookup = dns::parse_response(&packet, 7, dns::TYPE_A).unwrap();
        assert_eq!(lookup.addresses, vec![Ipv4Addr::new(127, 0, 0, 2)]);
        assert!(is_listed(&lookup.addresses));
    }

    #[test]
    fn dnsbl_ignores_answers_outside_loopback_range() {
        let packet = dns_response(
            8,
            "10.0.0.2.zen.test",
            &[(dns::TYPE_A, vec![198, 51, 100, 7])],
        );
        let lookup = dns::parse_response(&packet, 8, dns::TYPE_A).unwrap();
        assert!(!is_listed(&lookup.addresses));
    }

    #[test]
    fn dnsbl_parses_txt_reason() {
        let packet = dns_response(
            9,
            "10.0.0.2.zen.test",
            &[(
                dns::TYPE_TXT,
                txt_record("https://check.spamhaus.org/query/ip/203.0.113.10"),
            )],
        );
        let lookup = dns::parse_response(&packet, 9, dns::TYPE_TXT).unwrap();
        assert_eq!(
            first_reason(&lookup.texts).as_deref(),
            Some("https://check.spamhaus.org/query/ip/203.0.113.10")
        );
    }

    #[test]
    fn dnsbl_rejects_error_responses() {
        let mut packet = dns_response(10, "10.0.0.2.zen.test", &[]);
        packet[3] = 3;
        assert!(dns::parse_response(&packet, 10, dns::TYPE_A).is_none());
        assert!(dns::parse_response(&packet, 11, dns::TYPE_A).is_none());
    }

    #[test]
    fn dnsbl_skips_non_public_addresses() {
        assert!(dnsbl_base("127.0.0.1".parse().unwrap()).is_none());
        assert!(dnsbl_base("10.1.2.3".parse().unwrap()).is_none());
        assert!(dnsbl_base("192.168.0.1".parse().unwrap()).is_none());
        assert!(dnsbl_base("172.16.0.1".parse().unwrap()).is_none());
        assert!(dnsbl_base("169.254.1.1".parse().unwrap()).is_none());
        assert!(dnsbl_base("0.0.0.0".parse().unwrap()).is_none());
        assert!(dnsbl_base("2001:db8::1".parse().unwrap()).is_none());
        assert_eq!(
            dnsbl_base("203.0.113.10".parse().unwrap()).as_deref(),
            Some("10.113.0.203")
        );
    }

    #[test]
    fn split_command_line_supports_quotes() {
        assert_eq!(
            split_command_line("spamassassin --config \"/etc/my config.cfg\" -x").unwrap(),
            vec!["spamassassin", "--config", "/etc/my config.cfg", "-x"]
        );
        assert_eq!(
            split_command_line("cmd 'a b' c").unwrap(),
            vec!["cmd", "a b", "c"]
        );
        assert_eq!(
            split_command_line("cmd \"a\\\"b\"").unwrap(),
            vec!["cmd", "a\"b"]
        );
        assert_eq!(split_command_line("cmd a\\ b").unwrap(), vec!["cmd", "a b"]);
        assert!(split_command_line("\"unterminated").is_err());
        assert!(split_command_line("   ").unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn external_filter_closes_stdin_and_reads_flag() {
        let filter = ExternalFilter::new(
            "sh -c \"cat >/dev/null; printf 'X-Spam-Flag: Yes\\n'\"".to_string(),
        );
        let started = Instant::now();
        let verdict = filter.check(&context("hi", "body"));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(verdict.rules, vec!["external:spamassassin".to_string()]);
        assert!((verdict.score - 5.0).abs() < f32::EPSILON);
    }

    #[cfg(unix)]
    #[test]
    fn external_filter_prefers_score_over_flag() {
        let filter = ExternalFilter::new(
            "sh -c \"printf 'X-Spam-Flag: Yes\\nX-Spam-Score: 4.2\\n'\"".to_string(),
        );
        let verdict = filter.check(&context("hi", "body"));
        assert_eq!(verdict.rules, vec!["external:score".to_string()]);
        assert!((verdict.score - 4.2).abs() < f32::EPSILON);
    }

    #[cfg(unix)]
    #[test]
    fn external_filter_ignores_failed_exit_status() {
        let filter = ExternalFilter::new("sh -c \"exit 3\"".to_string());
        let verdict = filter.check(&context("hi", "body"));
        assert_eq!(verdict, SpamVerdict::default());
    }

    #[test]
    fn external_filter_handles_spawn_failure() {
        let filter = ExternalFilter::new("/nonexistent/tide-spam-test-command".to_string());
        let verdict = filter.check(&context("hi", "body"));
        assert_eq!(verdict, SpamVerdict::default());
    }
}
