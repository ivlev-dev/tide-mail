use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use chrono::{DateTime, Duration, SecondsFormat, Utc};

use std::net::Ipv6Addr;

use crate::address::validate_address;
use crate::command::{Command, MailCommand, RcptCommand, parse_command};
use crate::config::{AuthMechanism, SmtpConfig};
use crate::reply::Reply;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub address: String,
    pub notify: Option<String>,
    pub orcpt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub from: String,
    pub to: Vec<String>,
    pub recipients: Vec<Recipient>,
    pub size: Option<u64>,
    pub smtputf8: bool,
    pub body_8bitmime: bool,
    pub body_binarymime: bool,
    pub dsn_ret: Option<String>,
    pub envid: Option<String>,
    pub require_tls: bool,
    pub future_release: Option<String>,
    pub deliver_by: Option<String>,
    pub burl: Option<String>,
}

impl Envelope {
    pub fn new(from: String) -> Self {
        Self {
            from,
            to: Vec::new(),
            recipients: Vec::new(),
            size: None,
            smtputf8: false,
            body_8bitmime: false,
            body_binarymime: false,
            dsn_ret: None,
            envid: None,
            require_tls: false,
            future_release: None,
            deliver_by: None,
            burl: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Reply(Reply),
    StartTls,
    AuthChallenge {
        mechanism: String,
        challenge: String,
    },
    AuthComplete {
        mechanism: String,
        username: String,
        secret: String,
    },
    ReadBdat {
        size: usize,
        last: bool,
    },
    FetchBurl {
        url: String,
        last: bool,
    },
    Deliver {
        envelope: Envelope,
        data: Vec<u8>,
    },
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Command,
    Data,
    AuthPlain,
    AuthLoginUser,
    AuthLoginPass,
}

pub struct SmtpSession {
    config: SmtpConfig,
    state: State,
    tls_active: bool,
    helo: Option<String>,
    authenticated: Option<String>,
    envelope: Option<Envelope>,
    data: Vec<u8>,
    data_too_large: bool,
    auth_username: Option<String>,
    bdat_active: bool,
}

impl SmtpSession {
    pub fn new(config: SmtpConfig) -> (Self, Reply) {
        let greeting = Reply::new(
            220,
            if config.lmtp {
                format!("{} LMTP Tide Mail", config.hostname)
            } else {
                format!("{} ESMTP Tide Mail", config.hostname)
            },
        );
        let session = Self {
            config,
            state: State::Command,
            tls_active: false,
            helo: None,
            authenticated: None,
            envelope: None,
            data: Vec::new(),
            data_too_large: false,
            auth_username: None,
            bdat_active: false,
        };
        (session, greeting)
    }

    pub fn config(&self) -> &SmtpConfig {
        &self.config
    }

    pub fn is_tls(&self) -> bool {
        self.tls_active
    }

    pub fn authenticated_user(&self) -> Option<&str> {
        self.authenticated.as_deref()
    }

    pub fn helo(&self) -> Option<&str> {
        self.helo.as_deref()
    }

    pub fn in_data(&self) -> bool {
        self.state == State::Data
    }

    pub fn feed_line(&mut self, line: &[u8]) -> Vec<Action> {
        if matches!(
            self.state,
            State::AuthPlain | State::AuthLoginUser | State::AuthLoginPass
        ) && line == b"*"
        {
            self.state = State::Command;
            self.auth_username = None;
            return vec![Action::Reply(Reply::new(
                501,
                "5.7.0 Authentication canceled",
            ))];
        }
        if line.len() > self.config.max_line_size && self.state != State::Data {
            if matches!(
                self.state,
                State::AuthPlain | State::AuthLoginUser | State::AuthLoginPass
            ) {
                self.state = State::Command;
                self.auth_username = None;
            }
            return vec![Action::Reply(Reply::new(500, "Line too long"))];
        }
        match self.state {
            State::Data => self.feed_data_line(line),
            State::AuthPlain => self.feed_auth_plain(line),
            State::AuthLoginUser => self.feed_auth_login_user(line),
            State::AuthLoginPass => self.feed_auth_login_pass(line),
            State::Command => self.feed_command(line),
        }
    }

    pub fn feed_bdat_chunk(&mut self, chunk: &[u8], last: bool) -> Vec<Action> {
        if self.data.len() + chunk.len() > self.config.max_message_size {
            self.abort_transaction();
            return vec![Action::Reply(Reply::new(
                552,
                "5.3.4 Message size exceeds fixed maximum",
            ))];
        }
        self.data.extend_from_slice(chunk);
        if last {
            self.bdat_active = false;
            self.finish_data()
        } else {
            vec![Action::Reply(Reply::new(250, "2.0.0 Chunk received"))]
        }
    }

    pub fn feed_burl_chunk(&mut self, chunk: &[u8], last: bool) -> Vec<Action> {
        if self.data.len() + chunk.len() > self.config.max_message_size {
            self.abort_transaction();
            return vec![Action::Reply(Reply::new(
                552,
                "5.3.4 Message size exceeds fixed maximum",
            ))];
        }
        self.data.extend_from_slice(chunk);
        if last {
            self.bdat_active = false;
            self.finish_data()
        } else {
            vec![Action::Reply(Reply::new(
                250,
                "2.5.0 Waiting for additional BURL or BDAT commands",
            ))]
        }
    }

    pub fn tls_established(&mut self) {
        self.tls_active = true;
        self.helo = None;
        self.authenticated = None;
        self.envelope = None;
        self.data.clear();
        self.data_too_large = false;
        self.bdat_active = false;
        self.state = State::Command;
        self.auth_username = None;
    }

    pub fn auth_success(&mut self, username: impl Into<String>) -> Reply {
        self.authenticated = Some(username.into());
        self.state = State::Command;
        self.auth_username = None;
        Reply::new(235, "2.7.0 Authentication successful")
    }

    pub fn auth_failure(&mut self) -> Reply {
        self.state = State::Command;
        self.auth_username = None;
        Reply::new(535, "5.7.8 Authentication credentials invalid")
    }

    fn abort_transaction(&mut self) {
        self.envelope = None;
        self.data.clear();
        self.data_too_large = false;
        self.bdat_active = false;
        self.state = State::Command;
    }

    pub fn message_accepted() -> Reply {
        Reply::new(250, "2.0.0 Message accepted for delivery")
    }

    fn feed_command(&mut self, line: &[u8]) -> Vec<Action> {
        let command = match parse_command(line) {
            Ok(command) => command,
            Err(error) => return vec![Action::Reply(Reply::new(501, error))],
        };
        match command {
            Command::Ehlo(name) => self.hello(name, false),
            Command::Lhlo(name) => self.hello(name, true),
            Command::Helo(name) => {
                if self.config.lmtp {
                    return vec![Action::Reply(Reply::new(500, "5.5.2 Use LHLO with LMTP"))];
                }
                self.helo = Some(name);
                self.envelope = None;
                vec![Action::Reply(Reply::new(
                    250,
                    format!("{} Hello", self.config.hostname),
                ))]
            }
            Command::Mail(mail) => {
                if let Err(reply) = validate_mail_params(&mail) {
                    return vec![Action::Reply(reply)];
                }
                if !self.require_helo() {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Send EHLO first"))];
                }
                if self.config.require_auth && self.authenticated.is_none() {
                    return vec![Action::Reply(Reply::new(
                        530,
                        "5.7.0 Authentication required",
                    ))];
                }
                if self.envelope.is_some() {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Nested MAIL command"))];
                }
                let size = match mail.param("SIZE").map(str::parse::<u64>) {
                    Some(Ok(value)) => Some(value),
                    Some(Err(_)) => {
                        return vec![Action::Reply(Reply::new(
                            501,
                            "5.5.4 Invalid SIZE parameter",
                        ))];
                    }
                    None => None,
                };
                if let Some(size) = size {
                    if size > self.config.max_message_size as u64 {
                        return vec![Action::Reply(Reply::new(
                            552,
                            "5.3.4 Message size exceeds fixed maximum",
                        ))];
                    }
                }
                let smtputf8 = mail.has_param("SMTPUTF8");
                if smtputf8 && !self.config.enable_smtputf8 {
                    return vec![Action::Reply(Reply::new(
                        504,
                        "5.5.4 SMTPUTF8 is not supported",
                    ))];
                }
                let from = match validate_address(&mail.from, smtputf8) {
                    Ok(from) => from,
                    Err(error) => {
                        return vec![Action::Reply(Reply::new(
                            553,
                            format!("5.1.7 Invalid sender address: {error}"),
                        ))];
                    }
                };
                let dsn_ret = mail.param("RET").map(str::to_ascii_uppercase);
                if let Some(ret) = &dsn_ret {
                    if !self.config.enable_dsn || !matches!(ret.as_str(), "HDRS" | "FULL") {
                        return vec![Action::Reply(Reply::new(
                            501,
                            "5.5.4 Invalid RET parameter",
                        ))];
                    }
                }
                let envid = match mail.param("ENVID") {
                    Some(value) => {
                        if !self.config.enable_dsn || !is_xtext(value) {
                            return vec![Action::Reply(Reply::new(
                                501,
                                "5.5.4 Invalid ENVID parameter",
                            ))];
                        }
                        Some(value.to_string())
                    }
                    None => None,
                };
                let require_tls = mail.has_param("REQUIRETLS");
                let now = now_secs();
                let hold_for = mail.param("HOLDFOR");
                let hold_until = mail.param("HOLDUNTIL");
                if mail.has_param("FUTURERELEASE") {
                    return vec![Action::Reply(Reply::new(
                        501,
                        "5.5.4 Use HOLDFOR or HOLDUNTIL",
                    ))];
                }
                if hold_for.is_some() && hold_until.is_some() {
                    return vec![Action::Reply(Reply::new(
                        501,
                        "5.5.4 Only one hold parameter is allowed",
                    ))];
                }
                let future_release = match (hold_for, hold_until) {
                    (Some(value), _) => match parse_hold_for(value, &self.config) {
                        Ok(value) => Some(value),
                        Err(reply) => return vec![Action::Reply(reply)],
                    },
                    (_, Some(value)) => match parse_hold_until(value, &self.config, now) {
                        Ok(value) => Some(value),
                        Err(reply) => return vec![Action::Reply(reply)],
                    },
                    _ => None,
                };
                let deliver_by = match parse_deliver_by(mail.param("BY"), &self.config) {
                    Ok(value) => value,
                    Err(reply) => return vec![Action::Reply(reply)],
                };
                if let (Some(release), Some(by)) = (
                    future_release.as_deref().and_then(release_epoch),
                    deliver_by.as_deref().and_then(deliver_by_epoch),
                ) {
                    if release > by {
                        return vec![Action::Reply(Reply::new(
                            501,
                            "5.5.4 Future release is later than delivery deadline",
                        ))];
                    }
                }
                if require_tls && !self.config.enable_require_tls {
                    return vec![Action::Reply(Reply::new(
                        504,
                        "5.5.4 REQUIRETLS is not supported",
                    ))];
                }
                let body = mail.param("BODY").map(str::to_ascii_uppercase);
                let (body_8bitmime, body_binarymime) = match body.as_deref() {
                    None | Some("7BIT") => (false, false),
                    Some("8BITMIME") => {
                        if !self.config.enable_8bitmime {
                            return vec![Action::Reply(Reply::new(
                                504,
                                "5.5.4 8BITMIME is not supported",
                            ))];
                        }
                        (true, false)
                    }
                    Some("BINARYMIME") => {
                        if !self.config.enable_binarymime || !self.config.enable_chunking {
                            return vec![Action::Reply(Reply::new(
                                504,
                                "5.5.4 BINARYMIME is not supported",
                            ))];
                        }
                        (false, true)
                    }
                    Some(_) => {
                        return vec![Action::Reply(Reply::new(
                            501,
                            "5.5.4 Invalid BODY parameter",
                        ))];
                    }
                };
                let mut envelope = Envelope::new(from);
                envelope.size = size;
                envelope.smtputf8 = smtputf8;
                envelope.body_8bitmime = body_8bitmime;
                envelope.body_binarymime = body_binarymime;
                envelope.dsn_ret = dsn_ret;
                envelope.envid = envid;
                envelope.require_tls = require_tls;
                envelope.future_release = future_release;
                envelope.deliver_by = deliver_by;
                envelope.burl = None;
                self.envelope = Some(envelope);
                self.bdat_active = false;
                self.data.clear();
                vec![Action::Reply(Reply::new(250, "2.1.0 Sender accepted"))]
            }
            Command::Rcpt(rcpt) => {
                if let Err(reply) = validate_rcpt_params(&rcpt) {
                    return vec![Action::Reply(reply)];
                }
                if self.envelope.is_none() {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Send MAIL first"))];
                }
                if rcpt.to.is_empty() {
                    return vec![Action::Reply(Reply::new(
                        501,
                        "5.1.3 Bad recipient address syntax",
                    ))];
                }
                let envelope = self.envelope.as_mut().expect("checked above");
                let recipient = match validate_address(&rcpt.to, envelope.smtputf8) {
                    Ok(recipient) if !recipient.is_empty() => recipient,
                    Ok(_) => {
                        return vec![Action::Reply(Reply::new(
                            501,
                            "5.1.3 Bad recipient address syntax",
                        ))];
                    }
                    Err(error) => {
                        return vec![Action::Reply(Reply::new(
                            553,
                            format!("5.1.3 Invalid recipient address: {error}"),
                        ))];
                    }
                };
                if envelope.to.len() >= self.config.max_recipients {
                    return vec![Action::Reply(Reply::new(452, "4.5.3 Too many recipients"))];
                }
                let notify = rcpt.param("NOTIFY").map(str::to_ascii_uppercase);
                if let Some(notify) = &notify {
                    let values = notify.split(',').collect::<Vec<_>>();
                    let invalid = !self.config.enable_dsn
                        || values.is_empty()
                        || values.iter().any(|value| {
                            !matches!(*value, "SUCCESS" | "FAILURE" | "DELAY" | "NEVER")
                        })
                        || (values.contains(&"NEVER") && values.len() > 1);
                    if invalid {
                        return vec![Action::Reply(Reply::new(
                            501,
                            "5.5.4 Invalid NOTIFY parameter",
                        ))];
                    }
                }
                let orcpt = match rcpt.param("ORCPT") {
                    Some(value) => {
                        if !self.config.enable_dsn || !is_orcpt(value) {
                            return vec![Action::Reply(Reply::new(
                                501,
                                "5.5.4 Invalid ORCPT parameter",
                            ))];
                        }
                        Some(value.to_string())
                    }
                    None => None,
                };
                envelope.to.push(recipient.clone());
                envelope.recipients.push(Recipient {
                    address: recipient,
                    notify,
                    orcpt,
                });
                vec![Action::Reply(Reply::new(250, "2.1.5 Recipient accepted"))]
            }
            Command::Burl { url, last } => {
                if !self.config.enable_burl {
                    return vec![Action::Reply(Reply::new(
                        504,
                        "5.5.4 BURL is not supported",
                    ))];
                }
                let scheme = match validate_burl_url(&url) {
                    Ok(scheme) => scheme,
                    Err(reply) => return vec![Action::Reply(reply)],
                };
                if scheme == "imap" && !self.config.enable_burl_imap {
                    return vec![Action::Reply(Reply::new(
                        504,
                        "5.5.4 BURL imap is not supported",
                    ))];
                }
                let Some(envelope) = &self.envelope else {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Send MAIL first"))];
                };
                if envelope.to.is_empty() {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Send RCPT first"))];
                }
                if !self.bdat_active {
                    self.data.clear();
                    self.bdat_active = true;
                }
                vec![Action::FetchBurl { url, last }]
            }
            Command::Bdat { size, last } => {
                if !self.config.enable_chunking {
                    return vec![Action::Reply(Reply::new(
                        502,
                        "5.5.1 CHUNKING is not supported",
                    ))];
                }
                let Some(envelope) = &self.envelope else {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Send MAIL first"))];
                };
                if envelope.to.is_empty() {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Send RCPT first"))];
                }
                if size > self.config.max_message_size as u64 {
                    self.abort_transaction();
                    return vec![Action::Reply(Reply::new(
                        552,
                        "5.3.4 Message size exceeds fixed maximum",
                    ))];
                }
                if !self.bdat_active {
                    self.data.clear();
                    self.bdat_active = true;
                }
                vec![Action::ReadBdat {
                    size: size as usize,
                    last,
                }]
            }
            Command::Data => {
                let Some(envelope) = &self.envelope else {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Send MAIL first"))];
                };
                if envelope.to.is_empty() {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Send RCPT first"))];
                }
                if envelope.body_binarymime {
                    return vec![Action::Reply(Reply::new(
                        503,
                        "5.5.1 BINARYMIME requires BDAT",
                    ))];
                }
                if self.bdat_active {
                    return vec![Action::Reply(Reply::new(
                        503,
                        "5.5.1 DATA is not allowed after BURL or BDAT",
                    ))];
                }
                self.state = State::Data;
                self.data.clear();
                self.data_too_large = false;
                self.bdat_active = false;
                vec![Action::Reply(Reply::new(
                    354,
                    "End data with <CR><LF>.<CR><LF>",
                ))]
            }
            Command::Rset => {
                self.envelope = None;
                self.state = State::Command;
                self.bdat_active = false;
                self.data.clear();
                vec![Action::Reply(Reply::new(250, "2.0.0 Reset"))]
            }
            Command::Noop => vec![Action::Reply(Reply::new(250, "2.0.0 OK"))],
            Command::Quit => vec![Action::Reply(Reply::new(221, "2.0.0 Bye")), Action::Close],
            Command::StartTls => {
                if !self.config.enable_starttls {
                    return vec![Action::Reply(Reply::new(
                        502,
                        "5.5.1 STARTTLS is not supported",
                    ))];
                }
                if self.tls_active {
                    return vec![Action::Reply(Reply::new(
                        503,
                        "5.5.1 TLS is already active",
                    ))];
                }
                if self.helo.is_none() {
                    return vec![Action::Reply(Reply::new(503, "5.5.1 Send EHLO first"))];
                }
                vec![
                    Action::Reply(Reply::new(220, "2.0.0 Ready to start TLS")),
                    Action::StartTls,
                ]
            }
            Command::Auth { mechanism, initial } => self.start_auth(&mechanism, initial),
            Command::Vrfy(_) => vec![Action::Reply(Reply::new(
                502,
                "5.5.1 VRFY is not supported",
            ))],
            Command::Expn(_) => vec![Action::Reply(Reply::new(
                502,
                "5.5.1 EXPN is not supported",
            ))],
            Command::Etrn(_) => vec![Action::Reply(Reply::new(
                502,
                "5.5.1 ETRN is not supported",
            ))],
            Command::Turn => vec![Action::Reply(Reply::new(
                502,
                "5.5.1 TURN is not supported",
            ))],
            Command::Help(_) => vec![Action::Reply(Reply::new(
                214,
                "2.0.0 EHLO HELO LHLO MAIL RCPT DATA BDAT RSET NOOP QUIT STARTTLS AUTH HELP",
            ))],
            Command::Unknown(verb) => vec![Action::Reply(Reply::new(
                500,
                format!("5.5.2 Command unrecognized: {verb}"),
            ))],
        }
    }

    fn hello(&mut self, name: String, lhlo: bool) -> Vec<Action> {
        if self.config.lmtp != lhlo {
            return vec![Action::Reply(Reply::new(
                500,
                if self.config.lmtp {
                    "5.5.2 Use LHLO with LMTP"
                } else {
                    "5.5.2 Use EHLO with SMTP"
                },
            ))];
        }
        if self.helo.is_some() {
            self.envelope = None;
        }
        self.helo = Some(name);
        vec![Action::Reply(self.ehlo_reply())]
    }

    fn require_helo(&self) -> bool {
        self.helo.is_some()
    }

    fn ehlo_reply(&self) -> Reply {
        let mut lines = vec![self.config.hostname.clone()];
        lines.push(format!("SIZE {}", self.config.max_message_size));
        if self.config.enable_8bitmime {
            lines.push("8BITMIME".into());
        }
        if self.config.enable_smtputf8 {
            lines.push("SMTPUTF8".into());
        }
        if self.config.enable_pipelining {
            lines.push("PIPELINING".into());
        }
        if self.config.enable_chunking {
            lines.push("CHUNKING".into());
        }
        if self.config.enable_binarymime && self.config.enable_chunking {
            lines.push("BINARYMIME".into());
        }
        if self.config.enable_dsn {
            lines.push("DSN".into());
        }
        if self.config.enable_require_tls {
            lines.push("REQUIRETLS".into());
        }
        if self.config.enable_future_release {
            let now = Utc::now();
            let max = self.config.max_future_release_secs as i64;
            let limit = (now + Duration::seconds(max)).to_rfc3339_opts(SecondsFormat::Secs, true);
            lines.push(format!(
                "FUTURERELEASE {} {}",
                self.config.max_future_release_secs, limit
            ));
        }
        if self.config.enable_deliver_by {
            lines.push("DELIVERBY".into());
        }
        if self.config.enable_burl {
            if self.config.enable_burl_imap {
                lines.push("BURL https imap".into());
            } else {
                lines.push("BURL https".into());
            }
        }
        if self.config.enable_starttls && !self.tls_active {
            lines.push("STARTTLS".into());
        }
        if self.config.auth_allowed(self.tls_active) && !self.config.auth_mechanisms.is_empty() {
            let mechanisms = self
                .config
                .auth_mechanisms
                .iter()
                .map(|mechanism| mechanism.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(format!("AUTH {mechanisms}"));
        }
        lines.push("ENHANCEDSTATUSCODES".into());
        lines.push("HELP".into());
        Reply::multi(250, lines)
    }

    fn start_auth(&mut self, mechanism: &str, initial: Option<String>) -> Vec<Action> {
        if self.helo.is_none() {
            return vec![Action::Reply(Reply::new(503, "5.5.1 Send EHLO first"))];
        }
        if self.envelope.is_some() {
            return vec![Action::Reply(Reply::new(
                503,
                "5.5.1 AUTH is not allowed during a mail transaction",
            ))];
        }
        if self.authenticated.is_some() {
            return vec![Action::Reply(Reply::new(
                503,
                "5.5.1 Already authenticated",
            ))];
        }
        if !self.config.auth_allowed(self.tls_active) {
            return vec![Action::Reply(Reply::new(
                538,
                "5.7.11 Encryption required for requested authentication mechanism",
            ))];
        }
        let Some(mechanism) = AuthMechanism::parse_mechanism(mechanism) else {
            return vec![Action::Reply(Reply::new(
                504,
                "5.5.4 Unrecognized authentication mechanism",
            ))];
        };
        if !self.config.supports(mechanism) {
            return vec![Action::Reply(Reply::new(
                504,
                "5.5.4 Unsupported authentication mechanism",
            ))];
        }
        match mechanism {
            AuthMechanism::Plain => {
                if let Some(initial) = initial {
                    match decode_plain(&initial) {
                        Some((username, secret)) => {
                            self.state = State::Command;
                            vec![Action::AuthComplete {
                                mechanism: "PLAIN".into(),
                                username,
                                secret,
                            }]
                        }
                        None => {
                            self.state = State::Command;
                            vec![Action::Reply(Reply::new(
                                501,
                                "5.5.2 Invalid AUTH PLAIN response",
                            ))]
                        }
                    }
                } else {
                    self.state = State::AuthPlain;
                    vec![Action::AuthChallenge {
                        mechanism: "PLAIN".into(),
                        challenge: String::new(),
                    }]
                }
            }
            AuthMechanism::Login => {
                if let Some(initial) = initial {
                    let username = match decode_login_response(&initial) {
                        Some(username) if !username.is_empty() => username,
                        _ => {
                            self.state = State::Command;
                            self.auth_username = None;
                            return vec![Action::Reply(Reply::new(
                                501,
                                "5.5.2 Invalid AUTH LOGIN response",
                            ))];
                        }
                    };
                    self.auth_username = Some(username);
                    self.state = State::AuthLoginPass;
                    return vec![Action::AuthChallenge {
                        mechanism: "LOGIN".into(),
                        challenge: BASE64.encode("Password:"),
                    }];
                }
                self.state = State::AuthLoginUser;
                self.auth_username = None;
                vec![Action::AuthChallenge {
                    mechanism: "LOGIN".into(),
                    challenge: BASE64.encode("Username:"),
                }]
            }
        }
    }

    fn feed_auth_plain(&mut self, line: &[u8]) -> Vec<Action> {
        self.state = State::Command;
        let value = String::from_utf8_lossy(trim_crlf(line));
        match decode_plain(&value) {
            Some((username, secret)) => vec![Action::AuthComplete {
                mechanism: "PLAIN".into(),
                username,
                secret,
            }],
            None => vec![Action::Reply(Reply::new(
                501,
                "5.5.2 Invalid AUTH PLAIN response",
            ))],
        }
    }

    fn feed_auth_login_user(&mut self, line: &[u8]) -> Vec<Action> {
        let value = String::from_utf8_lossy(trim_crlf(line));
        let username = match BASE64.decode(value.trim()) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            Err(_) => {
                self.state = State::Command;
                return vec![Action::Reply(Reply::new(
                    501,
                    "5.5.2 Invalid base64 in AUTH LOGIN",
                ))];
            }
        };
        self.auth_username = Some(username);
        self.state = State::AuthLoginPass;
        vec![Action::AuthChallenge {
            mechanism: "LOGIN".into(),
            challenge: BASE64.encode("Password:"),
        }]
    }

    fn feed_auth_login_pass(&mut self, line: &[u8]) -> Vec<Action> {
        self.state = State::Command;
        let value = String::from_utf8_lossy(trim_crlf(line));
        let secret = match BASE64.decode(value.trim()) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            Err(_) => {
                self.auth_username = None;
                return vec![Action::Reply(Reply::new(
                    501,
                    "5.5.2 Invalid base64 in AUTH LOGIN",
                ))];
            }
        };
        let username = self.auth_username.take().unwrap_or_default();
        vec![Action::AuthComplete {
            mechanism: "LOGIN".into(),
            username,
            secret,
        }]
    }

    fn finish_data(&mut self) -> Vec<Action> {
        let Some(envelope) = self.envelope.take() else {
            return vec![Action::Reply(Reply::new(
                503,
                "5.5.1 No active transaction",
            ))];
        };
        if self.data_too_large || self.data.len() > self.config.max_message_size {
            self.abort_transaction();
            return vec![Action::Reply(Reply::new(
                552,
                "5.3.4 Message size exceeds fixed maximum",
            ))];
        }
        let data = std::mem::take(&mut self.data);
        self.data_too_large = false;
        vec![Action::Deliver { envelope, data }]
    }

    fn feed_data_line(&mut self, line: &[u8]) -> Vec<Action> {
        if line == b"." {
            self.state = State::Command;
            return self.finish_data();
        }
        if self.data_too_large {
            return Vec::new();
        }
        if line.len() > self.config.max_line_size {
            self.data_too_large = true;
            self.data.clear();
            return Vec::new();
        }
        let unstuffed = if line.first() == Some(&b'.') {
            &line[1..]
        } else {
            line
        };
        if self.data.len() + unstuffed.len() + 2 > self.config.max_message_size {
            self.data_too_large = true;
            self.data.clear();
            return Vec::new();
        }
        self.data.extend_from_slice(unstuffed);
        self.data.extend_from_slice(b"\r\n");
        Vec::new()
    }
}

fn trim_crlf(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line)
}

fn decode_login_response(value: &str) -> Option<String> {
    let decoded = BASE64.decode(value.trim()).ok()?;
    Some(String::from_utf8_lossy(&decoded).to_string())
}

fn decode_plain(value: &str) -> Option<(String, String)> {
    let decoded = BASE64.decode(value.trim()).ok()?;
    let parts: Vec<&[u8]> = decoded.split(|byte| *byte == 0).collect();
    if parts.len() < 3 {
        return None;
    }
    let username = parts[parts.len() - 2];
    if username.is_empty() {
        return None;
    }
    let secret = parts.last()?;
    Some((
        String::from_utf8_lossy(username).to_string(),
        String::from_utf8_lossy(secret).to_string(),
    ))
}

const MAIL_PARAMS: &[&str] = &[
    "SIZE",
    "BODY",
    "SMTPUTF8",
    "RET",
    "ENVID",
    "REQUIRETLS",
    "HOLDFOR",
    "HOLDUNTIL",
    "FUTURERELEASE",
    "BY",
];

const RCPT_PARAMS: &[&str] = &["NOTIFY", "ORCPT"];

fn validate_mail_params(mail: &MailCommand) -> Result<(), Reply> {
    validate_params(
        &mail.params,
        MAIL_PARAMS,
        &["SIZE", "BODY", "RET", "ENVID", "HOLDFOR", "HOLDUNTIL", "BY"],
        &["SMTPUTF8", "REQUIRETLS", "FUTURERELEASE"],
    )
}

fn validate_rcpt_params(rcpt: &RcptCommand) -> Result<(), Reply> {
    validate_params(&rcpt.params, RCPT_PARAMS, RCPT_PARAMS, &[])
}

fn validate_params(
    params: &[(String, Option<String>)],
    allowed: &[&str],
    valued: &[&str],
    flags: &[&str],
) -> Result<(), Reply> {
    let mut seen: Vec<&str> = Vec::new();
    for (name, value) in params {
        if !allowed
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(name))
        {
            return Err(Reply::new(
                555,
                format!("5.5.4 Unsupported parameter: {name}"),
            ));
        }
        if seen.iter().any(|seen| seen.eq_ignore_ascii_case(name)) {
            return Err(Reply::new(
                501,
                format!("5.5.4 Duplicate parameter: {name}"),
            ));
        }
        seen.push(name.as_str());
        if valued.iter().any(|key| key.eq_ignore_ascii_case(name)) && value.is_none() {
            return Err(Reply::new(501, format!("5.5.4 {name} requires a value")));
        }
        if flags.iter().any(|key| key.eq_ignore_ascii_case(name)) && value.is_some() {
            return Err(Reply::new(
                501,
                format!("5.5.4 {name} does not take a value"),
            ));
        }
    }
    Ok(())
}

fn is_hex_digit(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

fn is_xtext(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'=' {
            if index + 2 >= bytes.len()
                || !is_hex_digit(bytes[index + 1])
                || !is_hex_digit(bytes[index + 2])
            {
                return false;
            }
            index += 3;
        } else if (0x21..=0x7e).contains(&byte) && byte != b'+' {
            index += 1;
        } else {
            return false;
        }
    }
    true
}

fn is_orcpt(value: &str) -> bool {
    let Some((address_type, xtext)) = value.split_once(';') else {
        return false;
    };
    if address_type.is_empty()
        || !address_type
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b';' | b'=' | b'+'))
    {
        return false;
    }
    is_xtext(xtext)
}

fn validate_burl_url(url: &str) -> Result<&'static str, Reply> {
    if url.is_empty() || url.chars().any(|character| character.is_control()) {
        return Err(Reply::new(501, "5.5.4 Invalid BURL URL"));
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(Reply::new(501, "5.5.4 Invalid BURL URL"));
    };
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "https" => "https",
        "imap" => "imap",
        _ => return Err(Reply::new(501, "5.5.4 Invalid BURL scheme")),
    };
    if rest.is_empty() || rest.chars().any(char::is_whitespace) {
        return Err(Reply::new(501, "5.5.4 Invalid BURL URL"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(Reply::new(501, "5.5.4 BURL URL requires a host"));
    }
    if let Some(literal) = authority.strip_prefix('[') {
        let Some(end) = literal.find(']') else {
            return Err(Reply::new(501, "5.5.4 Invalid BURL host"));
        };
        let address = &literal[..end];
        if address.is_empty() || address.parse::<Ipv6Addr>().is_err() {
            return Err(Reply::new(501, "5.5.4 Invalid BURL host"));
        }
        let remainder = &literal[end + 1..];
        if !remainder.is_empty() {
            let Some(port) = remainder.strip_prefix(':') else {
                return Err(Reply::new(501, "5.5.4 Invalid BURL port"));
            };
            if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(Reply::new(501, "5.5.4 Invalid BURL port"));
            }
        }
        return Ok(scheme);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(Reply::new(501, "5.5.4 Invalid BURL host"));
    }
    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Reply::new(501, "5.5.4 Invalid BURL port"));
        }
    }
    Ok(scheme)
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_hold_for(value: &str, config: &SmtpConfig) -> Result<String, Reply> {
    if !config.enable_future_release {
        return Err(Reply::new(504, "5.5.4 FUTURERELEASE is not supported"));
    }
    let seconds = value
        .parse::<u64>()
        .map_err(|_| Reply::new(501, "5.5.4 Invalid HOLDFOR value"))?;
    if seconds == 0 || seconds > config.max_future_release_secs {
        return Err(Reply::new(501, "5.5.4 HOLDFOR is out of range"));
    }
    Ok(format!("for;{seconds}"))
}

fn parse_hold_until(value: &str, config: &SmtpConfig, now: i64) -> Result<String, Reply> {
    if !config.enable_future_release {
        return Err(Reply::new(504, "5.5.4 FUTURERELEASE is not supported"));
    }
    let parsed = DateTime::parse_from_rfc3339(value)
        .map_err(|_| Reply::new(501, "5.5.4 Invalid HOLDUNTIL date-time"))?;
    let timestamp = parsed.timestamp();
    if timestamp <= now || timestamp > now + config.max_future_release_secs as i64 {
        return Err(Reply::new(501, "5.5.4 HOLDUNTIL is out of range"));
    }
    Ok(format!("until;{timestamp}"))
}

fn parse_deliver_by(value: Option<&str>, config: &SmtpConfig) -> Result<Option<String>, Reply> {
    let Some(value) = value else {
        return Ok(None);
    };
    if !config.enable_deliver_by {
        return Err(Reply::new(504, "5.5.4 DELIVERBY is not supported"));
    }
    let mut parts = value.split(';');
    let time = parts
        .next()
        .and_then(|token| token.parse::<i64>().ok())
        .ok_or_else(|| Reply::new(501, "5.5.4 Invalid BY value"))?;
    if time < 0 {
        return Err(Reply::new(501, "5.5.4 BY value must not be negative"));
    }
    let mode = parts
        .next()
        .map(str::to_ascii_uppercase)
        .ok_or_else(|| Reply::new(501, "5.5.4 BY requires a mode"))?;
    if !matches!(mode.as_str(), "R" | "N") {
        return Err(Reply::new(501, "5.5.4 Invalid BY mode"));
    }
    if mode == "R" && time == 0 {
        return Err(Reply::new(501, "5.5.4 BY mode R requires positive time"));
    }
    if let Some(trace) = parts.next() {
        if trace.eq_ignore_ascii_case("T") {
            return Err(Reply::new(501, "5.5.4 BY trace option is not supported"));
        }
        return Err(Reply::new(501, "5.5.4 Invalid BY trace option"));
    }
    Ok(Some(format!("{time};{mode}")))
}

fn release_epoch(value: &str) -> Option<i64> {
    if let Some(seconds) = value.strip_prefix("for;") {
        let seconds = seconds.parse::<i64>().ok()?;
        return Some(now_secs().saturating_add(seconds));
    }
    value
        .strip_prefix("until;")
        .and_then(|epoch| epoch.parse::<i64>().ok())
}

fn deliver_by_epoch(value: &str) -> Option<i64> {
    let time = value.split(';').next()?.parse::<i64>().ok()?;
    Some(now_secs().saturating_add(time))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submission_session() -> SmtpSession {
        SmtpSession::new(SmtpConfig {
            enable_future_release: true,
            enable_burl: true,
            require_auth: false,
            ..SmtpConfig::default()
        })
        .0
    }

    fn session() -> SmtpSession {
        SmtpSession::new(SmtpConfig {
            allow_insecure_auth: true,
            ..SmtpConfig::default()
        })
        .0
    }

    fn replies(actions: &[Action]) -> Vec<Reply> {
        actions
            .iter()
            .filter_map(|action| match action {
                Action::Reply(reply) => Some(reply.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn greets_and_ehlo() {
        let (_, greeting) = SmtpSession::new(SmtpConfig::default());
        assert_eq!(greeting.code, 220);
        let mut session = session();
        let actions = session.feed_line(b"EHLO client.example");
        let reply = &replies(&actions)[0];
        assert_eq!(reply.code, 250);
        assert!(reply.lines.iter().any(|line| line == "STARTTLS"));
        assert!(reply.lines.iter().any(|line| line.starts_with("AUTH")));
        assert_eq!(session.helo(), Some("client.example"));
    }

    #[test]
    fn rejects_legacy_relay_commands() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        assert_eq!(replies(&session.feed_line(b"EXPN staff"))[0].code, 502);
        assert_eq!(
            replies(&session.feed_line(b"ETRN example.com"))[0].code,
            502
        );
        assert_eq!(replies(&session.feed_line(b"TURN"))[0].code, 502);
    }

    #[test]
    fn accepts_mail_transaction() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        assert_eq!(
            replies(&session.feed_line(b"MAIL FROM:<a@example.com>"))[0].code,
            250
        );
        assert_eq!(
            replies(&session.feed_line(b"RCPT TO:<b@example.com>"))[0].code,
            250
        );
        assert_eq!(replies(&session.feed_line(b"DATA"))[0].code, 354);
        assert!(session.feed_line(b"Subject: test").is_empty());
        assert!(session.feed_line(b"").is_empty());
        assert!(session.feed_line(b"..dot-stuffed").is_empty());
        let actions = session.feed_line(b".");
        match &actions[0] {
            Action::Deliver { data, envelope } => {
                assert_eq!(envelope.to, vec!["b@example.com"]);
                let text = String::from_utf8_lossy(data);
                assert!(text.contains("Subject: test\r\n\r\n.dot-stuffed\r\n"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_null_recipient() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com>");
        assert_eq!(replies(&session.feed_line(b"RCPT TO:<>"))[0].code, 501);
    }

    #[test]
    fn advertises_rfc_extensions() {
        let mut session = session();
        let actions = session.feed_line(b"EHLO client");
        let reply = &replies(&actions)[0];
        for capability in [
            "CHUNKING",
            "DSN",
            "REQUIRETLS",
            "SMTPUTF8",
            "BINARYMIME",
            "DELIVERBY",
        ] {
            assert!(
                reply.lines.iter().any(|line| line == capability),
                "{capability}"
            );
        }
    }

    #[test]
    fn accepts_bdat_chunks() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        let actions = session.feed_line(b"BDAT 5 LAST");
        assert_eq!(
            actions[0],
            Action::ReadBdat {
                size: 5,
                last: true
            }
        );
        let actions = session.feed_bdat_chunk(b"hello", true);
        match &actions[0] {
            Action::Deliver { data, .. } => assert_eq!(data, b"hello"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn burl_requires_recipient_and_is_fetched() {
        let mut session = submission_session();
        session.feed_line(b"EHLO client");
        let actions = session.feed_line(b"BURL https://example.com/message LAST");
        assert_eq!(replies(&actions)[0].code, 503);
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        let actions = session.feed_line(b"BURL https://example.com/message LAST");
        assert_eq!(
            actions[0],
            Action::FetchBurl {
                url: "https://example.com/message".into(),
                last: true
            }
        );
        let actions = session.feed_burl_chunk(b"hello", true);
        assert!(matches!(actions[0], Action::Deliver { .. }));
    }

    #[test]
    fn submission_advertises_future_release() {
        let mut session = submission_session();
        let actions = session.feed_line(b"EHLO client");
        let reply = &replies(&actions)[0];
        assert!(
            reply
                .lines
                .iter()
                .any(|line| line.starts_with("FUTURERELEASE 2592000 "))
        );
    }

    #[test]
    fn parses_release_and_deadline() {
        let mut session = submission_session();
        session.feed_line(b"EHLO client");
        assert_eq!(
            replies(&session.feed_line(b"MAIL FROM:<a@example.com> HOLDFOR=3600 BY=86400;R"))[0]
                .code,
            250
        );
        let envelope = session.envelope.as_ref().unwrap();
        assert_eq!(envelope.future_release.as_deref(), Some("for;3600"));
        assert_eq!(envelope.deliver_by.as_deref(), Some("86400;R"));
    }

    #[test]
    fn rejects_invalid_release_and_deadline() {
        let mut session = submission_session();
        session.feed_line(b"EHLO client");
        assert_eq!(
            replies(&session.feed_line(b"MAIL FROM:<a@example.com> BY=0;R"))[0].code,
            501
        );
        assert_eq!(
            replies(&session.feed_line(
                b"MAIL FROM:<a@example.com> HOLDFOR=3600 HOLDUNTIL=2030-01-01T00:00:00Z"
            ))[0]
                .code,
            501
        );
        assert_eq!(
            replies(&session.feed_line(b"MAIL FROM:<a@example.com> HOLDFOR=999999999"))[0].code,
            501
        );
    }

    #[test]
    fn binarymime_requires_bdat() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com> BODY=BINARYMIME");
        session.feed_line(b"RCPT TO:<b@example.com>");
        let actions = session.feed_line(b"DATA");
        assert_eq!(replies(&actions)[0].code, 503);
        let actions = session.feed_line(b"BDAT 4 LAST");
        assert_eq!(
            actions[0],
            Action::ReadBdat {
                size: 4,
                last: true
            }
        );
        let actions = session.feed_bdat_chunk(b"\0\x01\x02\x03", true);
        assert!(matches!(actions[0], Action::Deliver { .. }));
    }

    #[test]
    fn parses_dsn_parameters() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        assert_eq!(
            replies(&session.feed_line(b"MAIL FROM:<a@example.com> RET=FULL ENVID=abc REQUIRETLS"))
                [0]
            .code,
            250
        );
        assert_eq!(
            replies(
                &session.feed_line(
                    b"RCPT TO:<b@example.com> NOTIFY=FAILURE ORCPT=rfc822;b@example.com"
                )
            )[0]
            .code,
            250
        );
        let envelope = session.envelope.as_ref().unwrap();
        assert_eq!(envelope.dsn_ret.as_deref(), Some("FULL"));
        assert_eq!(envelope.envid.as_deref(), Some("abc"));
        assert!(envelope.require_tls);
        assert_eq!(envelope.recipients[0].notify.as_deref(), Some("FAILURE"));
    }

    #[test]
    fn requires_smtputf8_for_unicode_address() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        let actions = session.feed_line("MAIL FROM:<юзер@example.com>".as_bytes());
        assert_eq!(replies(&actions)[0].code, 553);
        let actions = session.feed_line("MAIL FROM:<юзер@example.com> SMTPUTF8".as_bytes());
        assert_eq!(replies(&actions)[0].code, 250);
    }

    #[test]
    fn lmtp_uses_lhlo() {
        let (mut session, greeting) = SmtpSession::new(SmtpConfig {
            lmtp: true,
            ..SmtpConfig::default()
        });
        assert!(greeting.lines[0].contains("LMTP"));
        assert_eq!(replies(&session.feed_line(b"EHLO client"))[0].code, 500);
        assert_eq!(replies(&session.feed_line(b"LHLO client"))[0].code, 250);
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        session.feed_line(b"DATA");
        session.feed_line(b"hello");
        assert!(matches!(session.feed_line(b".")[0], Action::Deliver { .. }));
    }

    #[test]
    fn auth_can_be_canceled() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        let actions = session.feed_line(b"AUTH LOGIN");
        assert!(matches!(actions[0], Action::AuthChallenge { .. }));
        let actions = session.feed_line(b"*");
        assert_eq!(replies(&actions)[0].code, 501);
    }

    #[test]
    fn rejects_message_too_large() {
        let mut session = SmtpSession::new(SmtpConfig {
            max_message_size: 8,
            ..SmtpConfig::default()
        })
        .0;
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        session.feed_line(b"DATA");
        session.feed_line(b"0123456789");
        let actions = session.feed_line(b".");
        assert_eq!(replies(&actions)[0].code, 552);
    }

    #[test]
    fn auth_plain_uses_authcid_not_authzid() {
        let encoded = BASE64.encode("admin\0alice\0secret");
        let (username, secret) = decode_plain(&encoded).unwrap();
        assert_eq!(username, "alice");
        assert_eq!(secret, "secret");
        assert!(decode_plain(&BASE64.encode("\0\0secret")).is_none());
        assert!(decode_plain(&BASE64.encode("alice\0secret")).is_none());
    }

    #[test]
    fn auth_plain_with_initial_response() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        let encoded = BASE64.encode("\0alice\0secret");
        let actions = session.feed_line(format!("AUTH PLAIN {encoded}").as_bytes());
        assert_eq!(
            actions[0],
            Action::AuthComplete {
                mechanism: "PLAIN".into(),
                username: "alice".into(),
                secret: "secret".into()
            }
        );
        assert_eq!(session.auth_success("alice").code, 235);
        assert_eq!(session.authenticated_user(), Some("alice"));
    }

    #[test]
    fn auth_login_flow() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        let actions = session.feed_line(b"AUTH LOGIN");
        assert!(matches!(actions[0], Action::AuthChallenge { .. }));
        session.feed_line(&BASE64.encode("alice").into_bytes());
        let actions = session.feed_line(&BASE64.encode("secret").into_bytes());
        assert_eq!(
            actions[0],
            Action::AuthComplete {
                mechanism: "LOGIN".into(),
                username: "alice".into(),
                secret: "secret".into()
            }
        );
    }

    #[test]
    fn requires_auth_for_submission() {
        let mut session = SmtpSession::new(SmtpConfig::submission("mx.local")).0;
        session.feed_line(b"EHLO client");
        let actions = session.feed_line(b"MAIL FROM:<a@example.com>");
        assert_eq!(replies(&actions)[0].code, 530);
    }

    #[test]
    fn starttls_transition() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        let actions = session.feed_line(b"STARTTLS");
        assert_eq!(replies(&actions)[0].code, 220);
        assert_eq!(actions[1], Action::StartTls);
        session.tls_established();
        assert!(session.is_tls());
        assert_eq!(session.helo(), None);
    }

    #[test]
    fn enforces_command_order() {
        let mut session = session();
        assert_eq!(
            replies(&session.feed_line(b"MAIL FROM:<a@example.com>"))[0].code,
            503
        );
        session.feed_line(b"EHLO client");
        assert_eq!(
            replies(&session.feed_line(b"RCPT TO:<b@example.com>"))[0].code,
            503
        );
        session.feed_line(b"MAIL FROM:<a@example.com>");
        assert_eq!(replies(&session.feed_line(b"DATA"))[0].code, 503);
    }

    #[test]
    fn auth_login_with_initial_response() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        let encoded = BASE64.encode("alice");
        let actions = session.feed_line(format!("AUTH LOGIN {encoded}").as_bytes());
        match &actions[0] {
            Action::AuthChallenge { challenge, .. } => {
                assert_eq!(challenge, &BASE64.encode("Password:"));
            }
            other => panic!("unexpected {other:?}"),
        }
        let actions = session.feed_line(&BASE64.encode("secret").into_bytes());
        assert_eq!(
            actions[0],
            Action::AuthComplete {
                mechanism: "LOGIN".into(),
                username: "alice".into(),
                secret: "secret".into()
            }
        );
    }

    #[test]
    fn auth_login_rejects_invalid_initial_response() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        let actions = session.feed_line(b"AUTH LOGIN !!!");
        assert_eq!(replies(&actions)[0].code, 501);
        assert_eq!(session.state, State::Command);
    }

    #[test]
    fn auth_is_rejected_during_transaction() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        let encoded = BASE64.encode("\0alice\0secret");
        let actions = session.feed_line(format!("AUTH PLAIN {encoded}").as_bytes());
        assert_eq!(replies(&actions)[0].code, 503);
        assert!(session.envelope.is_some());
        assert_eq!(session.auth_success("alice").code, 235);
        assert!(session.envelope.is_some());
    }

    #[test]
    fn lmtp_rejects_helo() {
        let (mut session, _) = SmtpSession::new(SmtpConfig {
            lmtp: true,
            ..SmtpConfig::default()
        });
        assert_eq!(replies(&session.feed_line(b"HELO client"))[0].code, 500);
        assert_eq!(session.helo(), None);
        assert_eq!(replies(&session.feed_line(b"LHLO client"))[0].code, 250);
    }

    #[test]
    fn rejects_unknown_and_invalid_mail_params() {
        for (line, expected) in [
            (&b"MAIL FROM:<a@example.com> FOO=bar"[..], 555),
            (&b"MAIL FROM:<a@example.com> BODY=FOO"[..], 501),
            (&b"MAIL FROM:<a@example.com> SIZE"[..], 501),
            (&b"MAIL FROM:<a@example.com> SIZE=10 SIZE=20"[..], 501),
            (&b"MAIL FROM:<a@example.com> ENVID=bad+value"[..], 501),
            (&b"MAIL FROM:<a@example.com> SMTPUTF8=1"[..], 501),
            (&b"MAIL FROM:<a@example.com> BY=-5;R"[..], 501),
            (&b"MAIL FROM:<a@example.com> BY=10;R;T"[..], 501),
            (&b"MAIL FROM:<a@example.com> BODY=7BIT"[..], 250),
        ] {
            let mut session = session();
            session.feed_line(b"EHLO client");
            assert_eq!(
                replies(&session.feed_line(line))[0].code,
                expected,
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn rejects_unknown_and_invalid_rcpt_params() {
        for (line, expected) in [
            (&b"RCPT TO:<b@example.com> FOO=bar"[..], 555),
            (&b"RCPT TO:<b@example.com> NOTIFY=NEVER,SUCCESS"[..], 501),
            (&b"RCPT TO:<b@example.com> NOTIFY=NEVER,FAILURE"[..], 501),
            (&b"RCPT TO:<b@example.com> NOTIFY=BOGUS"[..], 501),
            (&b"RCPT TO:<b@example.com> ORCPT=rfc822"[..], 501),
            (&b"RCPT TO:<b@example.com> ORCPT=rfc822;bad+value"[..], 501),
            (
                &b"RCPT TO:<b@example.com> ORCPT=rfc822;b@example.com"[..],
                250,
            ),
            (&b"RCPT TO:<b@example.com> NOTIFY=SUCCESS"[..], 250),
        ] {
            let mut session = session();
            session.feed_line(b"EHLO client");
            session.feed_line(b"MAIL FROM:<a@example.com>");
            assert_eq!(
                replies(&session.feed_line(line))[0].code,
                expected,
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn validates_burl_syntax() {
        let mut session = submission_session();
        session.feed_line(b"EHLO client");
        for line in [
            &b"BURL ftp://example.com/message LAST"[..],
            &b"BURL https:///message LAST"[..],
            &b"BURL https://example.com:abc/message LAST"[..],
        ] {
            assert_eq!(
                replies(&session.feed_line(line))[0].code,
                501,
                "{}",
                String::from_utf8_lossy(line)
            );
        }
        assert_eq!(
            replies(&session.feed_line(b"BURL imap://imap.example.com/message LAST"))[0].code,
            504
        );

        let mut session = SmtpSession::new(SmtpConfig {
            enable_burl: true,
            enable_burl_imap: true,
            allow_insecure_auth: true,
            ..SmtpConfig::default()
        })
        .0;
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        let actions = session.feed_line(b"BURL imap://imap.example.com/mailbox/;UID=1 LAST");
        assert_eq!(
            actions[0],
            Action::FetchBurl {
                url: "imap://imap.example.com/mailbox/;UID=1".into(),
                last: true
            }
        );
    }

    #[test]
    fn bdat_overflow_resets_transaction() {
        let mut session = SmtpSession::new(SmtpConfig {
            max_message_size: 8,
            ..SmtpConfig::default()
        })
        .0;
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        assert!(matches!(
            session.feed_line(b"BDAT 8 LAST")[0],
            Action::ReadBdat { .. }
        ));
        let actions = session.feed_bdat_chunk(b"123456789", true);
        assert_eq!(replies(&actions)[0].code, 552);
        assert!(session.envelope.is_none());
        assert!(session.data.is_empty());
        assert!(!session.bdat_active);
        assert_eq!(replies(&session.feed_line(b"DATA"))[0].code, 503);
    }

    #[test]
    fn declared_bdat_overflow_resets_transaction() {
        let mut session = SmtpSession::new(SmtpConfig {
            max_message_size: 8,
            ..SmtpConfig::default()
        })
        .0;
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        let actions = session.feed_line(b"BDAT 9 LAST");
        assert_eq!(replies(&actions)[0].code, 552);
        assert!(session.envelope.is_none());
    }

    #[test]
    fn burl_overflow_resets_transaction() {
        let mut session = SmtpSession::new(SmtpConfig {
            max_message_size: 8,
            enable_burl: true,
            allow_insecure_auth: true,
            ..SmtpConfig::default()
        })
        .0;
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        assert!(matches!(
            session.feed_line(b"BURL https://example.com/message LAST")[0],
            Action::FetchBurl { .. }
        ));
        let actions = session.feed_burl_chunk(b"123456789", true);
        assert_eq!(replies(&actions)[0].code, 552);
        assert!(session.envelope.is_none());
        assert!(session.data.is_empty());
        assert!(!session.bdat_active);
    }

    #[test]
    fn tls_established_clears_bdat_state() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        session.feed_line(b"MAIL FROM:<a@example.com>");
        session.feed_line(b"RCPT TO:<b@example.com>");
        assert!(matches!(
            session.feed_line(b"BDAT 4")[0],
            Action::ReadBdat { .. }
        ));
        let actions = session.feed_bdat_chunk(b"abcd", false);
        assert_eq!(replies(&actions)[0].code, 250);
        assert!(!session.data.is_empty());
        assert!(session.bdat_active);
        session.tls_established();
        assert!(session.data.is_empty());
        assert!(!session.bdat_active);
        assert!(session.envelope.is_none());
        assert_eq!(session.state, State::Command);
    }

    #[test]
    fn oversized_auth_line_resets_auth_state() {
        let mut session = SmtpSession::new(SmtpConfig {
            max_line_size: 16,
            allow_insecure_auth: true,
            ..SmtpConfig::default()
        })
        .0;
        session.feed_line(b"EHLO c");
        assert!(matches!(
            session.feed_line(b"AUTH LOGIN")[0],
            Action::AuthChallenge { .. }
        ));
        let long = format!("AUTH PLAIN {}", "A".repeat(64));
        let actions = session.feed_line(long.as_bytes());
        assert_eq!(replies(&actions)[0].code, 500);
        assert_eq!(session.state, State::Command);
        assert!(session.auth_username.is_none());
        assert_eq!(replies(&session.feed_line(b"NOOP"))[0].code, 250);
    }

    #[test]
    fn vrfy_and_help_only_advertise_supported_commands() {
        let mut session = session();
        session.feed_line(b"EHLO client");
        assert_eq!(
            replies(&session.feed_line(b"VRFY alice@example.com"))[0].code,
            502
        );
        let reply = replies(&session.feed_line(b"HELP")).remove(0);
        let text = reply.lines.join(" ");
        for command in ["EXPN", "ETRN", "TURN", "VRFY"] {
            assert!(
                !text.split_whitespace().any(|word| word == command),
                "{command} should not be advertised: {text}"
            );
        }
    }
}
