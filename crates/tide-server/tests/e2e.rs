use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use silent_protocol::SilentProto;
use tide_proto::{
    AttachmentData, AuthRequest, AuthResponse, Cursor, FlagsRequest, FolderCreateRequest,
    FolderListRequest, GetMessageRequest, GetMessageResponse, ListRequest, ListResponse,
    MailboxListResponse, PutMessagePayload, SearchRequest, SearchResponse, SendRequest,
    SendResponse, SendWithAttachmentsRequest, SyncOperation, flags_mode, op_kind,
};
use tide_smtp::SmtpClient;
use tide_store::{Db, StoreOptions};
use tide_sync::{ClientEvent, ClientSession};

struct Server {
    child: Child,
    http: String,
    smtp: String,
    sync: String,
    _directory: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_server() -> Server {
    let directory = tempfile::tempdir().unwrap();
    let http_port = free_port();
    let smtp_port = free_port();
    let sync_port = free_port();
    let config = format!(
        r#"
[server]
hostname = "mail.local"
data_path = "{data}"
data_lanes = 2
lane_capacity_mb = 8
workers = 1
http_addr = "127.0.0.1:{http_port}"
smtp_addr = "127.0.0.1:{smtp_port}"
submission_addr = ""
sync_addr = "127.0.0.1:{sync_port}"
allow_plaintext_sync = true
token_ttl_hours = 24
outbound_enabled = false
admin_token = "test-admin-token"

[tls]
self_signed = false

[email_auth]
enabled = false

[spam]
enabled = true
threshold = 1.0
reject_threshold = 100.0

[[accounts]]
email = "alice@mail.local"
password = "secret"
name = "Alice"
"#,
        data = directory.path().join("mail.tide").display()
    );
    let config_path = directory.path().join("tide.toml");
    std::fs::write(&config_path, config).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_tide"))
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let server = Server {
        child,
        http: format!("127.0.0.1:{http_port}"),
        smtp: format!("127.0.0.1:{smtp_port}"),
        sync: format!("127.0.0.1:{sync_port}"),
        _directory: directory,
    };
    for _ in 0..100 {
        if TcpStream::connect(&server.http).is_ok() {
            return server;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server did not start");
}

fn http_request(
    address: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(address).unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    let headers = String::from_utf8_lossy(&response[..split]);
    let status = headers
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, response[split + 4..].to_vec())
}

fn admin_request(address: &str, path: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(address).unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {address}\r\nX-Admin-Token: test-admin-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    let headers = String::from_utf8_lossy(&response[..split]);
    let status = headers
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, response[split + 4..].to_vec())
}

fn login(server: &Server) -> (String, AuthResponse) {
    let request = AuthRequest {
        account_id: "alice@mail.local".into(),
        password: "secret".into(),
        device_id: "e2e".into(),
        device_name: "E2E".into(),
    };
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/auth/login",
        None,
        &request.encode().unwrap(),
    );
    assert_eq!(status, 200);
    let response = AuthResponse::decode(&body).unwrap();
    (response.token.clone(), response)
}

fn write_frame(stream: &mut TcpStream, frame: tide_proto::Frame) {
    stream.write_all(&frame.encode().unwrap()).unwrap();
}

fn read_frame(stream: &mut TcpStream) -> tide_proto::Frame {
    let mut header = [0u8; 16];
    stream.read_exact(&mut header).unwrap();
    let length = tide_proto::frame::frame_length(&header).unwrap();
    let mut bytes = header.to_vec();
    bytes.resize(length, 0);
    stream.read_exact(&mut bytes[16..]).unwrap();
    tide_proto::Frame::decode(&bytes).unwrap()
}

#[test]
fn smtp_http_and_sync_end_to_end() {
    let server = start_server();
    let (token, _) = login(&server);
    let create = FolderCreateRequest {
        account_id: "alice@mail.local".into(),
        name: "Projects".into(),
    };
    assert_eq!(
        http_request(
            &server.http,
            "POST",
            "/v1/folders/create",
            Some(&token),
            &create.encode().unwrap(),
        )
        .0,
        200
    );
    let list = FolderListRequest {
        account_id: "alice@mail.local".into(),
    };
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/folders/list",
        Some(&token),
        &list.encode().unwrap(),
    );
    assert_eq!(status, 200);
    let folders = MailboxListResponse::decode(&body).unwrap();
    assert!(
        folders
            .mailboxes
            .iter()
            .any(|folder| folder.name == "Projects")
    );
    assert!(folders.mailboxes.iter().any(|folder| folder.name == "Junk"));

    let mut smtp = SmtpClient::connect(server.smtp.as_str()).unwrap();
    assert_eq!(smtp.read_reply().unwrap().code, 220);
    smtp.ehlo("client.local").unwrap();
    let raw = b"From: bob@example.com\r\nTo: alice@mail.local\r\nSubject: E2E sync\r\nDate: Tue, 25 Nov 2025 12:00:00 +0000\r\nMessage-ID: <e2e@example.com>\r\n\r\nHello E2E body\r\n";
    smtp.send_message("bob@example.com", &["alice@mail.local".into()], raw)
        .unwrap();
    smtp.quit().unwrap();

    let search = SearchRequest {
        account_id: "alice@mail.local".into(),
        query: "e2e".into(),
        limit: 10,
        ..SearchRequest::default()
    };
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/search",
        Some(&token),
        &search.encode().unwrap(),
    );
    assert_eq!(
        status,
        200,
        "search body: {:?}",
        String::from_utf8_lossy(&body)
    );
    let results = SearchResponse::decode(&body).unwrap();
    assert_eq!(results.hits.len(), 1);
    assert_eq!(results.hits[0].message.subject, "E2E sync");
    let id = results.hits[0].message.id.clone();

    let get = GetMessageRequest { id: id.clone() };
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/messages/get",
        Some(&token),
        &get.encode().unwrap(),
    );
    assert_eq!(status, 200);
    let message = GetMessageResponse::decode(&body).unwrap();
    let raw = String::from_utf8_lossy(&message.body.raw);
    assert!(raw.contains("Hello E2E body"));
    assert!(raw.contains("Received: from"));
    assert!(raw.contains("Return-Path: <bob@example.com>"));
    assert!(raw.contains("Delivered-To: alice@mail.local"));

    let spam_raw = b"From: spam@example.com\r\nTo: alice@mail.local\r\nSubject: WINNER\r\nDate: Tue, 25 Nov 2025 12:10:00 +0000\r\nMessage-ID: <spam@example.com>\r\n\r\nclick here to claim your prize\r\n";
    smtp = SmtpClient::connect(server.smtp.as_str()).unwrap();
    assert_eq!(smtp.read_reply().unwrap().code, 220);
    smtp.ehlo("client.local").unwrap();
    smtp.send_message("spam@example.com", &["alice@mail.local".into()], spam_raw)
        .unwrap();
    smtp.quit().unwrap();
    let junk = ListRequest {
        account_id: "alice@mail.local".into(),
        mailbox: Some("Junk".into()),
        limit: 10,
        ..ListRequest::default()
    };
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/messages/list",
        Some(&token),
        &junk.encode().unwrap(),
    );
    assert_eq!(status, 200);
    let junk = ListResponse::decode(&body).unwrap();
    assert_eq!(junk.messages.len(), 1);
    assert_eq!(junk.messages[0].subject, "WINNER");

    let list = ListRequest {
        account_id: "alice@mail.local".into(),
        mailbox: Some("INBOX".into()),
        limit: 10,
        ..ListRequest::default()
    };
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/messages/list",
        Some(&token),
        &list.encode().unwrap(),
    );
    assert_eq!(status, 200);
    let list = ListResponse::decode(&body).unwrap();
    assert_eq!(list.messages.len(), 1);

    let flags = FlagsRequest {
        account_id: "alice@mail.local".into(),
        ids: vec![id.clone()],
        flags: tide_core::flags::SEEN,
        mode: flags_mode::ADD,
    };
    let (status, _) = http_request(
        &server.http,
        "POST",
        "/v1/messages/flags",
        Some(&token),
        &flags.encode().unwrap(),
    );
    assert_eq!(status, 200);

    let mut stream = TcpStream::connect(server.sync.as_str()).unwrap();
    let (mut client, hello) = ClientSession::new("e2e-device", "e2e");
    write_frame(&mut stream, hello);
    let event = client.handle(read_frame(&mut stream)).unwrap();
    assert!(matches!(event, ClientEvent::Hello(_)));
    let auth = client
        .auth_frame("alice@mail.local", token.clone(), "e2e-device")
        .unwrap();
    write_frame(&mut stream, auth);
    let event = client.handle(read_frame(&mut stream)).unwrap();
    assert!(matches!(event, ClientEvent::Auth(_)));
    let pull = client
        .pull_frame_at(
            "alice@mail.local",
            Cursor {
                lane: 1,
                seq: 0,
                epoch: 0,
            },
            100,
            None,
        )
        .unwrap();
    write_frame(&mut stream, pull);
    let event = client.handle(read_frame(&mut stream)).unwrap();
    match event {
        ClientEvent::Changes(changes) => {
            assert!(!changes.changes.is_empty());
            let change = changes
                .changes
                .iter()
                .find(|change| change.message_id == id)
                .expect("message change");
            assert_eq!(
                change.meta.as_ref().map(|meta| meta.subject.as_str()),
                Some("E2E sync")
            );
        }
        other => panic!("unexpected sync event: {other:?}"),
    }

    let push = client
        .push_frame(
            "alice@mail.local",
            "e2e-flags",
            vec![SyncOperation {
                kind: op_kind::FLAGS,
                message_id: id.clone(),
                flags: tide_core::flags::FLAGGED,
                mailbox: String::new(),
                payload: Vec::new(),
            }],
        )
        .unwrap();
    write_frame(&mut stream, push);
    match client.handle(read_frame(&mut stream)).unwrap() {
        ClientEvent::Push(result) => {
            assert_eq!(result.applied, 1);
            assert!(result.rejected.is_empty());
        }
        other => panic!("unexpected push event: {other:?}"),
    }
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/messages/get",
        Some(&token),
        &GetMessageRequest { id: id.clone() }.encode().unwrap(),
    );
    assert_eq!(status, 200);
    let message = GetMessageResponse::decode(&body).unwrap();
    assert_ne!(message.meta.flags & tide_core::flags::FLAGGED, 0);

    let raw = b"From: push@example.com\r\nTo: alice@mail.local\r\nSubject: Sync pushed\r\nDate: Tue, 25 Nov 2025 13:00:00 +0000\r\nMessage-ID: <push@example.com>\r\n\r\nPushed via sync\r\n";
    let payload = PutMessagePayload {
        account_id: "alice@mail.local".into(),
        flags: 0,
        mailbox: "INBOX".into(),
        message_id: String::new(),
        raw: raw.to_vec(),
    };
    let push = client
        .push_frame(
            "alice@mail.local",
            "e2e-put",
            vec![SyncOperation {
                kind: op_kind::PUT_MESSAGE,
                message_id: String::new(),
                flags: 0,
                mailbox: "INBOX".into(),
                payload: payload.encode().unwrap(),
            }],
        )
        .unwrap();
    write_frame(&mut stream, push);
    match client.handle(read_frame(&mut stream)).unwrap() {
        ClientEvent::Push(result) => {
            assert_eq!(result.applied, 1);
            assert!(result.rejected.is_empty());
        }
        other => panic!("unexpected put event: {other:?}"),
    }
    let search = SearchRequest {
        account_id: "alice@mail.local".into(),
        query: "pushed".into(),
        limit: 10,
        ..SearchRequest::default()
    };
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/search",
        Some(&token),
        &search.encode().unwrap(),
    );
    assert_eq!(status, 200);
    let results = SearchResponse::decode(&body).unwrap();
    assert_eq!(results.hits.len(), 1);
    assert_eq!(results.hits[0].message.subject, "Sync pushed");

    let attachment = SendWithAttachmentsRequest {
        account_id: "alice@mail.local".into(),
        attachments: vec![AttachmentData {
            filename: "report.txt".into(),
            content_type: "text/plain".into(),
            data: b"attachment-bytes".to_vec(),
        }],
        envelope_from: "alice@mail.local".into(),
        envelope_to: vec!["alice@mail.local".into()],
        html: None,
        subject: "With attachment".into(),
        text: "See attached".into(),
    };
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/send/attachments",
        Some(&token),
        &attachment.encode().unwrap(),
    );
    assert_eq!(status, 200);
    let sent = SendResponse::decode(&body).unwrap();
    let (status, body) = http_request(
        &server.http,
        "GET",
        &format!("/v1/attachments/{}/0", sent.message_id),
        Some(&token),
        b"",
    );
    assert_eq!(status, 200);
    assert_eq!(body, b"attachment-bytes");

    assert_eq!(admin_request(&server.http, "/v1/admin/snapshot").0, 200);
    assert_eq!(admin_request(&server.http, "/v1/admin/compact").0, 200);
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/search",
        Some(&token),
        &search.encode().unwrap(),
    );
    assert_eq!(status, 200);
    assert_eq!(SearchResponse::decode(&body).unwrap().hits.len(), 1);

    let (status, body) = http_request(
        &server.http,
        "GET",
        "/metrics",
        Some("test-admin-token"),
        b"",
    );
    assert_eq!(status, 200);
    let metrics = String::from_utf8_lossy(&body);
    assert!(metrics.contains("tide_http_requests_total"));
    assert!(metrics.contains("tide_process_resident_memory_bytes"));
}

#[test]
fn replication_streams_messages() {
    let primary = start_server();
    let directory = tempfile::tempdir().unwrap();
    let replica_path = directory.path().join("mail.tide");
    let replica_http = free_port();
    let config = format!(
        r#"
[server]
hostname = "replica.local"
data_path = "{data}"
data_lanes = 2
lane_capacity_mb = 8
workers = 1
http_addr = "127.0.0.1:{http}"
smtp_addr = ""
submission_addr = ""
sync_addr = ""
allow_plaintext_sync = true
token_ttl_hours = 24
outbound_enabled = false
admin_token = "test-admin-token"

[tls]
self_signed = false

[email_auth]
enabled = false

[spam]
enabled = false

[antivirus]
enabled = false

[replica]
primary_url = "http://{primary}"
admin_token = "test-admin-token"
poll_interval_ms = 50
auto_promote = false
allow_http = true
"#,
        data = replica_path.display(),
        http = replica_http,
        primary = primary.http
    );
    let config_path = directory.path().join("replica.toml");
    std::fs::write(&config_path, config).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tide"))
        .arg("--replica")
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let state_path = replica_path.with_file_name("replica.state.json");
    for _ in 0..200 {
        if state_path.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(state_path.exists(), "replica did not bootstrap");

    let mut smtp = SmtpClient::connect(primary.smtp.as_str()).unwrap();
    assert_eq!(smtp.read_reply().unwrap().code, 220);
    smtp.ehlo("client.local").unwrap();
    let raw = b"From: bob@example.com\r\nTo: alice@mail.local\r\nSubject: Replicated\r\nDate: Tue, 25 Nov 2025 12:00:00 +0000\r\nMessage-ID: <replica@example.com>\r\n\r\nReplicated body\r\n";
    smtp.send_message("bob@example.com", &["alice@mail.local".into()], raw)
        .unwrap();
    smtp.quit().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    let _ = child.kill();
    let _ = child.wait();

    let db = Db::open(
        &replica_path,
        StoreOptions::default()
            .with_data_lanes(2)
            .with_lane_capacity(8 * 1024 * 1024),
    )
    .unwrap();
    assert_eq!(db.index_size(), 1);
    let ids = db.message_ids();
    let message = db.get_message(&ids[0]).unwrap().unwrap();
    assert_eq!(message.subject, "Replicated");
}

#[test]
fn replication_promotes_after_primary_failure() {
    let mut primary = start_server();
    let directory = tempfile::tempdir().unwrap();
    let replica_path = directory.path().join("mail.tide");
    let replica_http = free_port();
    let fence = directory.path().join("fence.lock");
    let config = format!(
        r#"
[server]
hostname = "replica.local"
data_path = "{data}"
data_lanes = 2
lane_capacity_mb = 8
workers = 1
http_addr = "127.0.0.1:{http}"
smtp_addr = ""
submission_addr = ""
sync_addr = ""
allow_plaintext_sync = true
token_ttl_hours = 24
outbound_enabled = false
admin_token = "test-admin-token"

[tls]
self_signed = false

[email_auth]
enabled = false

[spam]
enabled = false

[antivirus]
enabled = false

[replica]
primary_url = "http://{primary}"
admin_token = "test-admin-token"
poll_interval_ms = 50
auto_promote = true
promote_after_secs = 1
fencing_path = "{fence}"
allow_http = true
"#,
        data = replica_path.display(),
        http = replica_http,
        primary = primary.http,
        fence = fence.display()
    );
    let config_path = directory.path().join("replica.toml");
    std::fs::write(&config_path, config).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tide"))
        .arg("--replica")
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let state_path = replica_path.with_file_name("replica.state.json");
    for _ in 0..200 {
        if state_path.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(state_path.exists(), "replica did not bootstrap");

    let mut smtp = SmtpClient::connect(primary.smtp.as_str()).unwrap();
    assert_eq!(smtp.read_reply().unwrap().code, 220);
    smtp.ehlo("client.local").unwrap();
    let raw = b"From: bob@example.com\r\nTo: alice@mail.local\r\nSubject: Promoted\r\nDate: Tue, 25 Nov 2025 12:00:00 +0000\r\nMessage-ID: <promote@example.com>\r\n\r\nPromoted body\r\n";
    smtp.send_message("bob@example.com", &["alice@mail.local".into()], raw)
        .unwrap();
    smtp.quit().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let _ = primary.child.kill();
    let _ = primary.child.wait();

    let address = format!("127.0.0.1:{replica_http}");
    let mut promoted = false;
    for _ in 0..200 {
        if TcpStream::connect(&address).is_ok() {
            let (status, body) = http_request(&address, "GET", "/health", None, b"");
            if status == 200 && String::from_utf8_lossy(&body).contains("\"messages\":1") {
                promoted = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(promoted, "replica did not promote");
}

fn raw_http_request(address: &str, request: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.write_all(request).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    let headers = String::from_utf8_lossy(&response[..split]).to_string();
    let status = headers
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, headers)
}

#[test]
fn health_ready_and_http_framing_limits() {
    let server = start_server();
    let (status, body) = http_request(&server.http, "GET", "/health", None, b"");
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"ok\""));
    let (status, body) = http_request(&server.http, "GET", "/ready", None, b"");
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"ready\""));
    let conflicting = format!(
        "POST /v1/auth/login HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}",
        server.http
    );
    let (status, _) = raw_http_request(&server.http, conflicting.as_bytes());
    assert_eq!(status, 400);
    let te_and_cl = format!(
        "POST /v1/auth/login HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        server.http
    );
    let (status, _) = raw_http_request(&server.http, te_and_cl.as_bytes());
    assert_eq!(status, 400);
    let oversized = format!(
        "POST /v1/auth/login HTTP/1.1\r\nHost: {}\r\nContent-Length: 67108865\r\n\r\n",
        server.http
    );
    let (status, _) = raw_http_request(&server.http, oversized.as_bytes());
    assert_eq!(status, 413);
    let (status, _) = http_request(&server.http, "GET", "/metrics", None, b"");
    assert_eq!(status, 403);
}

#[test]
fn inbound_smtp_does_not_advertise_auth() {
    let server = start_server();
    let mut smtp = SmtpClient::connect(server.smtp.as_str()).unwrap();
    assert_eq!(smtp.read_reply().unwrap().code, 220);
    let reply = smtp.ehlo("client.local").unwrap();
    assert!(
        !reply
            .lines
            .iter()
            .any(|line| line.trim_start().starts_with("AUTH")),
        "inbound SMTP advertised AUTH: {:?}",
        reply.lines
    );
    smtp.quit().unwrap();
}

#[test]
fn http_send_enforces_outbound_and_recipient_limits() {
    let server = start_server();
    let (token, _) = login(&server);
    let mailboxes = tide_proto::MailboxListRequest {
        account_id: "alice@mail.local".into(),
    };
    assert_eq!(
        http_request(
            &server.http,
            "POST",
            "/v1/mailboxes",
            Some(&token),
            &mailboxes.encode().unwrap(),
        )
        .0,
        200
    );
    let raw =
        b"From: alice@mail.local\r\nTo: bob@example.com\r\nSubject: External\r\n\r\nbody".to_vec();
    let external = SendRequest {
        account_id: "alice@mail.local".into(),
        envelope_from: "alice@mail.local".into(),
        envelope_to: vec!["bob@example.com".into()],
        raw: raw.clone(),
        mailbox: None,
    };
    let (status, _) = http_request(
        &server.http,
        "POST",
        "/v1/send",
        Some(&token),
        &external.encode().unwrap(),
    );
    assert_eq!(status, 400);
    let too_many = SendRequest {
        account_id: "alice@mail.local".into(),
        envelope_from: "alice@mail.local".into(),
        envelope_to: vec!["alice@mail.local".into(); 101],
        raw,
        mailbox: None,
    };
    let (status, _) = http_request(
        &server.http,
        "POST",
        "/v1/send",
        Some(&token),
        &too_many.encode().unwrap(),
    );
    assert_eq!(status, 400);
    let sent = ListRequest {
        account_id: "alice@mail.local".into(),
        mailbox: Some("Sent".into()),
        limit: 10,
        ..ListRequest::default()
    };
    let (status, body) = http_request(
        &server.http,
        "POST",
        "/v1/messages/list",
        Some(&token),
        &sent.encode().unwrap(),
    );
    assert_eq!(status, 200);
    assert!(ListResponse::decode(&body).unwrap().messages.is_empty());
}

#[test]
fn sigterm_shuts_down_within_timeout() {
    let mut server = start_server();
    let started = std::time::Instant::now();
    assert_eq!(
        unsafe { libc::kill(server.child.id() as i32, libc::SIGTERM) },
        0
    );
    let mut exited = None;
    for _ in 0..160 {
        match server.child.try_wait().unwrap() {
            Some(status) => {
                exited = Some(status);
                break;
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let status = exited.expect("server did not exit on SIGTERM");
    assert!(status.success(), "unexpected exit status: {status}");
    assert!(started.elapsed() < Duration::from_secs(8));
}
