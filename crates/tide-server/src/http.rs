use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::FutureExt;
use monoio::net::TcpListener;
use silent_protocol::SilentProto;
use tide_core::parse_message;
use tide_proto::{
    Account as ProtoAccount, AckResponse, AclEntry, AclListRequest, AclListResponse, AclRequest,
    AuthRequest, AuthResponse, DeleteRequest, ErrorResponse, FlagsRequest, FolderCreateRequest,
    FolderDeleteRequest, FolderListRequest, FolderRenameRequest, GetMessageRequest,
    GetMessageResponse, ListRequest, ListResponse, Mailbox, MailboxListRequest,
    MailboxListResponse, MoveRequest, RefreshRequest, SearchHit as ProtoSearchHit, SearchRequest,
    SearchResponse, SendRequest, SendResponse, SendWithAttachmentsRequest, SetEmbeddingRequest,
    SharedListRequest, SimilarRequest, flags_mode,
};
use tide_store::{SearchQuery, StoreError};
use uuid::Uuid;

use crate::app::App;
use crate::auth::{Account, AuthError};
use crate::convert::{doc_meta_to_proto, message_to_body, message_to_meta};
use crate::net::{BufferedConn, Conn};

const MAX_BODY: usize = 64 * 1024 * 1024;
const MAX_HEADERS: usize = 64 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(300);

pub async fn serve_http(app: Arc<App>, listener: TcpListener, use_tls: bool) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let app = Arc::clone(&app);
                monoio::spawn(async move {
                    let conn = if use_tls {
                        match app.tls.as_ref() {
                            Some(acceptor) => match acceptor.accept(stream).await {
                                Ok(stream) => Conn::Tls(Box::new(stream)),
                                Err(error) => {
                                    eprintln!("http tls {peer}: {error}");
                                    return;
                                }
                            },
                            None => return,
                        }
                    } else {
                        Conn::plain(stream)
                    };
                    let result = std::panic::AssertUnwindSafe(handle_connection(app, conn, peer))
                        .catch_unwind()
                        .await;
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => eprintln!("http {peer}: {error}"),
                        Err(_) => eprintln!("http {peer}: connection task panicked"),
                    }
                });
            }
            Err(error) => {
                eprintln!("http accept: {error}");
                monoio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    origin: Option<String>,
    admin_token: Option<String>,
    body: Vec<u8>,
}

async fn handle_connection(
    app: Arc<App>,
    conn: Conn,
    peer: std::net::SocketAddr,
) -> std::io::Result<()> {
    let mut conn = BufferedConn::new(conn);
    if app.security.enabled
        && !app.security.rate_limiter.allow(
            &format!("http:conn:{}", peer.ip()),
            app.security.http_rpm,
            std::time::Duration::from_secs(60),
        )
    {
        send_error(&mut conn, 429, 429, "too many requests").await?;
        return Ok(());
    }
    loop {
        let request = match read_request(&mut conn).await {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(error) => {
                let message = error.to_string();
                if message.contains("too large") {
                    send_error(&mut conn, 413, 413, "request body too large").await?;
                } else {
                    send_error(&mut conn, 400, 400, "invalid http request").await?;
                }
                return Ok(());
            }
        };
        conn.set_cors_origin(app.security.cors.origin_for(request.origin.as_deref()));
        if request.method == "OPTIONS" {
            send_response(&mut conn, 204, "text/plain", &[]).await?;
            if !conn.keep_alive() {
                return Ok(());
            }
            continue;
        }
        if app.security.enabled
            && !app.security.rate_limiter.allow(
                &format!("http:req:{}", peer.ip()),
                app.security.http_rpm,
                std::time::Duration::from_secs(60),
            )
        {
            send_error(&mut conn, 429, 429, "too many requests").await?;
            if !conn.keep_alive() {
                return Ok(());
            }
            continue;
        }
        let started = Instant::now();
        let result = route(&app, &mut conn, &request, peer).await;
        let status = result.as_ref().err().map_or(200, |error| error.status);
        if let Err(error) = result {
            send_error(&mut conn, error.status, error.code, &error.message).await?;
        }
        app.metrics.record_http(status, started.elapsed());
        if !conn.keep_alive() {
            return Ok(());
        }
    }
}

async fn read_request(conn: &mut BufferedConn) -> std::io::Result<Option<HttpRequest>> {
    let headers_bytes =
        match monoio::time::timeout(HEADER_READ_TIMEOUT, conn.read_headers(MAX_HEADERS)).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "header read timed out",
                ));
            }
        };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    request
        .parse(&headers_bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))?;
    let method = request.method.unwrap_or("GET").to_string();
    let path = request.path.unwrap_or("/").to_string();
    let version = request.version.unwrap_or(1);
    let mut authorization = None;
    let mut origin = None;
    let mut admin_token = None;
    let mut content_length = 0usize;
    let mut chunked = false;
    let mut connection = String::new();
    for header in request.headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            content_length = std::str::from_utf8(header.value)
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = std::str::from_utf8(header.value)
                .map(|value| {
                    value
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
                })
                .unwrap_or(false);
        } else if header.name.eq_ignore_ascii_case("connection") {
            connection = String::from_utf8_lossy(header.value).to_ascii_lowercase();
        } else if header.name.eq_ignore_ascii_case("authorization") {
            authorization = Some(String::from_utf8_lossy(header.value).to_string());
        } else if header.name.eq_ignore_ascii_case("origin") {
            origin = Some(String::from_utf8_lossy(header.value).to_string());
        } else if header.name.eq_ignore_ascii_case("x-admin-token") {
            admin_token = Some(String::from_utf8_lossy(header.value).to_string());
        }
    }
    if !chunked && content_length > MAX_BODY {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request body too large",
        ));
    }
    let keep_alive = if version >= 1 {
        connection != "close"
    } else {
        connection == "keep-alive"
    };
    conn.set_keep_alive(keep_alive);
    let body = if chunked {
        monoio::time::timeout(BODY_READ_TIMEOUT, read_chunked_body(conn, MAX_BODY))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "body read timed out")
            })??
    } else {
        monoio::time::timeout(BODY_READ_TIMEOUT, conn.read_exact(content_length, MAX_BODY))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "body read timed out")
            })??
    };
    Ok(Some(HttpRequest {
        method,
        path: path.split('?').next().unwrap_or("/").to_string(),
        authorization,
        origin,
        admin_token,
        body,
    }))
}

async fn read_chunked_body(conn: &mut BufferedConn, max: usize) -> std::io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = conn
            .read_line(128)
            .await?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "chunk size"))?;
        let text = std::str::from_utf8(&line)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "chunk size"))?;
        let size_text = text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk size")
        })?;
        if size == 0 {
            loop {
                let trailer = conn.read_line(8192).await?.ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "chunk trailer")
                })?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        if body.len().saturating_add(size) > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request body too large",
            ));
        }
        let chunk = conn.read_exact(size, max).await?;
        body.extend_from_slice(&chunk);
        let crlf = conn.read_exact(2, 2).await?;
        if crlf != b"\r\n" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid chunk terminator",
            ));
        }
    }
}

#[derive(Debug)]
struct ApiError {
    status: u16,
    code: u32,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: 400,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: 401,
            code: 401,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: 404,
            code: 404,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: 500,
            code: 500,
            message: message.into(),
        }
    }

    fn too_large(message: impl Into<String>) -> Self {
        Self {
            status: 413,
            code: 413,
            message: message.into(),
        }
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            status: 503,
            code: 503,
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: 409,
            code: 409,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: 403,
            code: 403,
            message: message.into(),
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(message) => Self::not_found(message),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<AuthError> for ApiError {
    fn from(error: AuthError) -> Self {
        Self::unauthorized(error.to_string())
    }
}

async fn route(
    app: &App,
    conn: &mut BufferedConn,
    request: &HttpRequest,
    peer: std::net::SocketAddr,
) -> Result<(), ApiError> {
    if request.method == "GET" && request.path == "/metrics" {
        if !app.config.server.metrics_enabled {
            return Err(ApiError::not_found("metrics are disabled"));
        }
        let outbound = app.outbound.as_ref().map_or(0, |queue| queue.queued());
        let scan = app.scan_queue.as_ref().map_or(0, |queue| queue.len());
        let body = app.metrics.render(
            app.db.index_size(),
            app.registry.accounts().len(),
            outbound,
            scan,
        );
        return send_response(
            conn,
            200,
            "text/plain; version=0.0.4; charset=utf-8",
            body.as_bytes(),
        )
        .await
        .map_err(|error| ApiError::internal(error.to_string()));
    }

    if request.method == "GET" && matches!(request.path.as_str(), "/health" | "/ready") {
        let body = format!(
            "{{\"status\":\"ok\",\"messages\":{},\"accounts\":{}}}",
            app.db.index_size(),
            app.registry.accounts().len()
        );
        return send_response(conn, 200, "application/json", body.as_bytes())
            .await
            .map_err(|error| ApiError::internal(error.to_string()));
    }

    if request.path == "/v1/auth/login" && request.method == "POST" {
        let auth = AuthRequest::decode(&request.body)
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
        if !app
            .security
            .auth_guard
            .is_allowed(peer.ip(), &auth.account_id)
        {
            if let Some(audit) = &app.security.audit {
                audit.record(
                    "auth.lockout",
                    &format!("ip={} account={}", peer.ip(), auth.account_id),
                );
            }
            return Err(ApiError::unauthorized(
                "too many failed authentication attempts",
            ));
        }
        let registry = app.registry.clone();
        let account_id = auth.account_id.clone();
        let password = auth.password.clone();
        let auth_result =
            monoio::spawn_blocking(move || registry.authenticate(&account_id, &password))
                .await
                .map_err(|_| ApiError::internal("auth task canceled"))?;
        match auth_result {
            Ok(account) => {
                app.security
                    .auth_guard
                    .record_success(peer.ip(), &auth.account_id);
                let token = app.registry.issue_token(&account.id);
                let refresh_token = app.registry.issue_refresh_token(&account.id);
                if let Some(audit) = &app.security.audit {
                    audit.record(
                        "auth.login",
                        &format!("ip={} account={}", peer.ip(), account.id),
                    );
                }
                let response = AuthResponse {
                    token,
                    refresh_token: Some(refresh_token),
                    expires_at: crate::auth::now_millis() + app.registry.token_ttl_seconds() * 1000,
                    account: to_proto_account(&account),
                };
                return send_proto(conn, 200, response)
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()));
            }
            Err(error) => {
                app.security
                    .auth_guard
                    .record_failure(peer.ip(), &auth.account_id);
                if let Some(audit) = &app.security.audit {
                    audit.record(
                        "auth.failure",
                        &format!("ip={} account={}", peer.ip(), auth.account_id),
                    );
                }
                return Err(ApiError::from(error));
            }
        }
    }

    if request.path == "/v1/auth/refresh" && request.method == "POST" {
        let refresh = RefreshRequest::decode(&request.body)
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
        let (token, refresh_token, account) = app.registry.refresh(&refresh.refresh_token)?;
        let response = AuthResponse {
            token,
            refresh_token: Some(refresh_token),
            expires_at: crate::auth::now_millis() + app.registry.token_ttl_seconds() * 1000,
            account: to_proto_account(&account),
        };
        return send_proto(conn, 200, response)
            .await
            .map_err(|error| ApiError::internal(error.to_string()));
    }

    if request.path.starts_with("/v1/admin/") {
        let Some(expected) = app.config.server.admin_token.as_deref() else {
            return Err(ApiError::forbidden("admin API is disabled"));
        };
        let provided = request.admin_token.as_deref().unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            if let Some(audit) = &app.security.audit {
                audit.record(
                    "admin.auth_failure",
                    &format!("ip={} path={}", peer.ip(), request.path),
                );
            }
            return Err(ApiError::forbidden("invalid admin token"));
        }
        if let Some(audit) = &app.security.audit {
            audit.record(
                "admin.request",
                &format!("ip={} path={}", peer.ip(), request.path),
            );
        }
        return match request.path.as_str() {
            "/v1/admin/snapshot" => {
                app.db
                    .snapshot()
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))?;
                send_proto(conn, 200, AckResponse { affected: 1 })
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))
            }
            "/v1/admin/rescan" => {
                let Some(queue) = app.scan_queue.as_ref() else {
                    return Err(ApiError::unavailable("async antivirus is not enabled"));
                };
                let queued = queue.rescan_all(&app.db);
                send_proto(
                    conn,
                    200,
                    AckResponse {
                        affected: queued as u64,
                    },
                )
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
            }
            "/v1/admin/gc-blobs" => {
                let removed = app
                    .db
                    .gc_blobs(std::time::Duration::from_secs(
                        app.config.server.blob_gc_grace_secs,
                    ))
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))?;
                send_proto(
                    conn,
                    200,
                    AckResponse {
                        affected: removed as u64,
                    },
                )
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
            }
            "/v1/admin/backup" => {
                let Some(root) = app.config.server.backup_dir.as_ref() else {
                    return Err(ApiError::unavailable("backup_dir is not configured"));
                };
                let target = root.join(crate::auth::now_millis().to_string());
                let stats = app
                    .db
                    .backup_to(&target)
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))?;
                send_proto(
                    conn,
                    200,
                    AckResponse {
                        affected: stats.messages as u64,
                    },
                )
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
            }
            "/v1/admin/compact" => {
                let stats = app
                    .db
                    .compact()
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))?;
                send_proto(
                    conn,
                    200,
                    AckResponse {
                        affected: stats.messages as u64,
                    },
                )
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
            }
            "/v1/admin/replica/status" => {
                let status = app
                    .db
                    .replication_status()
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))?;
                send_json(conn, 200, &status)
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))
            }
            "/v1/admin/replica/read" => {
                let request: crate::replication::ReadRequest =
                    serde_json::from_slice(&request.body)
                        .map_err(|error| ApiError::bad_request(error.to_string()))?;
                let data = app
                    .db
                    .read_lane_range_checked(
                        Some(&request.uuid),
                        request.lane,
                        request.offset,
                        request.length,
                    )
                    .map_err(|error| {
                        if error.to_string().contains("uuid changed") {
                            ApiError::conflict("replication uuid changed")
                        } else {
                            ApiError::bad_request(error.to_string())
                        }
                    })?;
                send_bytes(conn, 200, "application/octet-stream", data)
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))
            }
            "/v1/admin/replica/blobs" => {
                let ids = app
                    .db
                    .blob_ids()
                    .map_err(|error| ApiError::internal(error.to_string()))?;
                send_json(conn, 200, &crate::replication::BlobList { ids })
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))
            }
            "/v1/admin/replica/blob" => {
                let request: crate::replication::BlobRequest =
                    serde_json::from_slice(&request.body)
                        .map_err(|error| ApiError::bad_request(error.to_string()))?;
                let data = app
                    .db
                    .blob_data(&request.id)
                    .map_err(|error| ApiError::not_found(error.to_string()))?;
                send_bytes(conn, 200, "application/octet-stream", data)
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))
            }
            "/v1/admin/replica/snapshot" => {
                let dir = app
                    .config
                    .server
                    .data_path
                    .with_file_name(format!("replica-snapshot-{}", Uuid::new_v4()));
                let _ = std::fs::remove_dir_all(&dir);
                let status = match app.db.replica_snapshot_to(&dir).await {
                    Ok(status) => status,
                    Err(error) => {
                        let _ = std::fs::remove_dir_all(&dir);
                        return Err(ApiError::internal(error.to_string()));
                    }
                };
                let result = send_file(
                    conn,
                    &dir.join("mail.tide"),
                    &serde_json::to_string(&status)
                        .map_err(|error| ApiError::internal(error.to_string()))?,
                )
                .await
                .map_err(|error| ApiError::internal(error.to_string()));
                let _ = std::fs::remove_dir_all(&dir);
                result
            }
            _ => Err(ApiError::not_found("unknown admin endpoint")),
        };
    }

    let token = bearer_token(request).ok_or_else(|| ApiError::unauthorized("missing token"))?;
    let account = app.registry.validate_token(&token)?;

    if request.method == "GET" && request.path.starts_with("/v1/attachments/") {
        let mut parts = request
            .path
            .trim_start_matches("/v1/attachments/")
            .splitn(2, '/');
        let message_id = parts.next().unwrap_or_default().to_string();
        let attachment_id = parts.next().unwrap_or_default().to_string();
        let index = attachment_id
            .parse::<usize>()
            .map_err(|_| ApiError::bad_request("invalid attachment id"))?;
        let db = app.db.clone();
        let account_id = account.id.clone();
        let fetched = monoio::spawn_blocking(
            move || -> Result<Option<(tide_core::Attachment, Vec<u8>)>, tide_store::StoreError> {
                let Some(message) = db.get_message(&message_id)? else {
                    return Ok(None);
                };
                if message.account_id != account_id
                    && !db.can_read(&account_id, &message.account_id, &message.mailbox)
                {
                    return Ok(None);
                }
                let Some(attachment) = message.attachments.get(index).cloned() else {
                    return Ok(None);
                };
                let Some(data) =
                    futures::executor::block_on(db.get_attachment(&message_id, index))?
                else {
                    return Ok(None);
                };
                Ok(Some((attachment, data)))
            },
        )
        .await;
        let (attachment, data) = match fetched {
            Ok(Ok(Some(value))) => value,
            Ok(Ok(None)) => return Err(ApiError::not_found("message or attachment not found")),
            Ok(Err(error)) => return Err(ApiError::internal(error.to_string())),
            Err(_) => return Err(ApiError::internal("attachment task canceled")),
        };
        return send_attachment(conn, &attachment, data)
            .await
            .map_err(|error| ApiError::internal(error.to_string()));
    }

    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/v1/auth/logout") => {
            app.registry.revoke_token(&token);
            app.registry.revoke_account(&account.id);
            send_proto(conn, 200, AckResponse { affected: 1 })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/mailboxes") => {
            let request = MailboxListRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            app.db
                .ensure_default_folders(&account.id)
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            app.db
                .wait_applied()
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            let stats = app.db.account_stats(&account.id);
            let mut mailboxes = app
                .db
                .list_folders(&account.id)
                .into_iter()
                .map(|folder| {
                    let mailbox = stats
                        .mailboxes
                        .get(&folder.name)
                        .cloned()
                        .unwrap_or_default();
                    Mailbox {
                        id: folder.name.to_ascii_lowercase(),
                        account_id: account.id.clone(),
                        name: folder.name,
                        role: folder.role,
                        total: mailbox.total,
                        unread: mailbox.unread,
                    }
                })
                .collect::<Vec<_>>();
            for (owner, folder) in app.db.shared_folders(&account.id) {
                let stats = app.db.account_stats(&owner);
                let mailbox = stats
                    .mailboxes
                    .get(&folder.name)
                    .cloned()
                    .unwrap_or_default();
                mailboxes.push(Mailbox {
                    id: format!("{}:{}", owner, folder.name.to_ascii_lowercase()),
                    account_id: owner,
                    name: folder.name,
                    role: folder.role,
                    total: mailbox.total,
                    unread: mailbox.unread,
                });
            }
            send_proto(conn, 200, MailboxListResponse { mailboxes })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/folders/list") => {
            let request = FolderListRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            app.db
                .ensure_default_folders(&account.id)
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            app.db
                .wait_applied()
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            let stats = app.db.account_stats(&account.id);
            let mailboxes = app
                .db
                .list_folders(&account.id)
                .into_iter()
                .map(|folder| {
                    let mailbox = stats
                        .mailboxes
                        .get(&folder.name)
                        .cloned()
                        .unwrap_or_default();
                    Mailbox {
                        id: folder.name.to_ascii_lowercase(),
                        account_id: account.id.clone(),
                        name: folder.name,
                        role: folder.role,
                        total: mailbox.total,
                        unread: mailbox.unread,
                    }
                })
                .collect();
            send_proto(conn, 200, MailboxListResponse { mailboxes })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/folders/create") => {
            let request = FolderCreateRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            app.db
                .create_folder(&account.id, &request.name)
                .await
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            send_proto(conn, 200, AckResponse { affected: 1 })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/folders/rename") => {
            let request = FolderRenameRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            let affected = app
                .db
                .rename_folder(&account.id, &request.old_name, &request.new_name)
                .await
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            send_proto(
                conn,
                200,
                AckResponse {
                    affected: affected as u64,
                },
            )
            .await
            .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/folders/delete") => {
            let request = FolderDeleteRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            let affected = app
                .db
                .delete_folder(&account.id, &request.name)
                .await
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            send_proto(
                conn,
                200,
                AckResponse {
                    affected: affected as u64,
                },
            )
            .await
            .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/folders/acl/set") => {
            let request = AclRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            if !app
                .db
                .can_manage(&account.id, &request.owner_account_id, &request.folder)
            {
                return Err(ApiError::forbidden("folder management is not allowed"));
            }
            if request.permissions & !7 != 0 {
                return Err(ApiError::bad_request("invalid acl permissions"));
            }
            app.db
                .set_acl(
                    &request.owner_account_id,
                    &request.folder,
                    &request.grantee,
                    request.permissions,
                )
                .await?;
            send_proto(conn, 200, AckResponse { affected: 1 })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/folders/acl/list") => {
            let request = AclListRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            if !app
                .db
                .can_manage(&account.id, &request.owner_account_id, &request.folder)
            {
                return Err(ApiError::forbidden("folder management is not allowed"));
            }
            let entries = app
                .db
                .list_acls(&request.owner_account_id, &request.folder)
                .into_iter()
                .map(|(grantee, permissions)| AclEntry {
                    owner_account_id: request.owner_account_id.clone(),
                    folder: request.folder.clone(),
                    grantee,
                    permissions,
                })
                .collect();
            send_proto(conn, 200, AclListResponse { entries })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/folders/acl/delete") => {
            let request = AclRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            if !app
                .db
                .can_manage(&account.id, &request.owner_account_id, &request.folder)
            {
                return Err(ApiError::forbidden("folder management is not allowed"));
            }
            app.db
                .remove_acl(&request.owner_account_id, &request.folder, &request.grantee)
                .await?;
            send_proto(conn, 200, AckResponse { affected: 1 })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/shared/messages/list") => {
            let request = SharedListRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            if !app
                .db
                .can_read(&account.id, &request.owner_account_id, &request.mailbox)
            {
                return Err(ApiError::forbidden("folder read access is not allowed"));
            }
            app.db
                .wait_applied()
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            let mut query = SearchQuery::new()
                .account(request.owner_account_id.clone())
                .mailbox(request.mailbox.clone())
                .limit(request.limit.clamp(1, 500) as usize)
                .offset(request.offset as usize)
                .include_deleted(request.include_deleted);
            if request.unread_only {
                query = query.flags_excluded(tide_core::flags::SEEN);
            }
            let (hits, total) = app.db.search_page(&query);
            let messages = hits
                .iter()
                .filter_map(|hit| app.db.get_message_meta(&hit.id))
                .map(|meta| doc_meta_to_proto(&meta))
                .collect::<Vec<_>>();
            send_proto(
                conn,
                200,
                ListResponse {
                    messages,
                    total: total as u64,
                },
            )
            .await
            .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/messages/list") => {
            let request = ListRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            app.db
                .wait_applied()
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            let mut query = SearchQuery::new()
                .account(account.id.clone())
                .limit(request.limit.clamp(1, 500) as usize)
                .offset(request.offset as usize)
                .include_deleted(request.include_deleted);
            if request.unread_only {
                query = query.flags_excluded(tide_core::flags::SEEN);
            }
            if let Some(ref mailbox) = request.mailbox {
                query = query.mailbox(mailbox.clone());
            }
            let (hits, total) = app.db.search_page(&query);
            let messages = hits
                .iter()
                .filter_map(|hit| app.db.get_message_meta(&hit.id))
                .map(|meta| doc_meta_to_proto(&meta))
                .collect::<Vec<_>>();
            send_proto(
                conn,
                200,
                ListResponse {
                    messages,
                    total: total as u64,
                },
            )
            .await
            .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/messages/get") => {
            let request = GetMessageRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            let db = app.db.clone();
            let id = request.id.clone();
            let account_id = account.id.clone();
            let fetched = monoio::spawn_blocking(move || {
                let message = db.render_message(&id)?;
                Ok::<_, tide_store::StoreError>(message.filter(|message| {
                    message.account_id == account_id
                        || db.can_read(&account_id, &message.account_id, &message.mailbox)
                }))
            })
            .await;
            let message = match fetched {
                Ok(Ok(Some(message))) => message,
                Ok(Ok(None)) => return Err(ApiError::not_found("message not found")),
                Ok(Err(error)) => return Err(ApiError::from(error)),
                Err(_) => return Err(ApiError::internal("message task canceled")),
            };
            send_proto(
                conn,
                200,
                GetMessageResponse {
                    meta: message_to_meta(&message),
                    body: message_to_body(&message),
                },
            )
            .await
            .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/search") => {
            let started = Instant::now();
            let request = SearchRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            app.db
                .wait_applied()
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            let mut query = SearchQuery::new()
                .account(account.id.clone())
                .limit(request.limit.clamp(1, 500) as usize)
                .offset(request.offset as usize)
                .include_deleted(request.include_deleted);
            if !request.query.is_empty() {
                query = query.text(request.query);
            }
            if let Some(subject) = request.subject {
                query = query.subject(subject);
            }
            if let Some(body) = request.body {
                query = query.body(body);
            }
            if let Some(from) = request.from {
                query = query.from(from);
            }
            if let Some(mailbox) = request.mailbox {
                query = query.mailbox(mailbox);
            }
            let (hits, total) = app.db.search_page(&query);
            let mut proto_hits = Vec::new();
            for hit in &hits {
                if let Some(meta) = app.db.get_message_meta(&hit.id) {
                    proto_hits.push(ProtoSearchHit {
                        message: doc_meta_to_proto(&meta),
                        score: hit.score,
                        snippet: hit.snippet.clone(),
                    });
                }
            }
            send_proto(
                conn,
                200,
                SearchResponse {
                    total: total as u64,
                    took_micros: started.elapsed().as_micros() as u64,
                    hits: proto_hits,
                },
            )
            .await
            .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/search/similar") => {
            let started = Instant::now();
            let request = SimilarRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            app.db
                .wait_applied()
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            let mut query = SearchQuery::new()
                .account(account.id.clone())
                .similarity(&request.embedding)
                .limit(request.limit.clamp(1, 500) as usize)
                .offset(request.offset as usize)
                .include_deleted(request.include_deleted);
            if let Some(mailbox) = request.mailbox {
                query = query.mailbox(mailbox);
            }
            let (hits, total) = app.db.search_page(&query);
            let mut proto_hits = Vec::new();
            for hit in &hits {
                if let Some(meta) = app.db.get_message_meta(&hit.id) {
                    proto_hits.push(ProtoSearchHit {
                        message: doc_meta_to_proto(&meta),
                        score: hit.score,
                        snippet: hit.snippet.clone(),
                    });
                }
            }
            send_proto(
                conn,
                200,
                SearchResponse {
                    total: total as u64,
                    took_micros: started.elapsed().as_micros() as u64,
                    hits: proto_hits,
                },
            )
            .await
            .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/messages/embedding") => {
            let request = SetEmbeddingRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            let Some(meta) = app.db.get_message_meta(&request.message_id) else {
                return Err(ApiError::not_found("message not found"));
            };
            if meta.account_id != account.id {
                return Err(ApiError::forbidden("message belongs to another account"));
            }
            if request.embedding.is_empty() || request.embedding.len() > 8192 {
                return Err(ApiError::bad_request("invalid embedding size"));
            }
            app.db
                .set_embedding(&request.message_id, request.embedding)
                .await?;
            send_proto(conn, 200, AckResponse { affected: 1 })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/messages/flags") => {
            let request = FlagsRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            let mut affected = 0u64;
            for id in request.ids {
                let Some(meta) = app.db.get_message_meta(&id) else {
                    continue;
                };
                if meta.account_id != account.id
                    && !app
                        .db
                        .can_write(&account.id, &meta.account_id, &meta.mailbox)
                {
                    continue;
                }
                let flags = match request.mode {
                    flags_mode::SET => request.flags,
                    flags_mode::ADD => meta.flags | request.flags,
                    flags_mode::REMOVE => meta.flags & !request.flags,
                    _ => {
                        return Err(ApiError::bad_request("unknown flags mode"));
                    }
                };
                app.db.update_flags(&id, flags).await?;
                affected += 1;
            }
            send_proto(conn, 200, AckResponse { affected })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/messages/delete") => {
            let request = DeleteRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            let mut affected = 0u64;
            for id in request.ids {
                if let Some(meta) = app.db.get_message_meta(&id) {
                    if meta.account_id == account.id
                        || app
                            .db
                            .can_write(&account.id, &meta.account_id, &meta.mailbox)
                    {
                        app.db.delete_message(&id).await?;
                        affected += 1;
                    }
                }
            }
            send_proto(conn, 200, AckResponse { affected })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/messages/move") => {
            let request = MoveRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            let mut affected = 0u64;
            for id in request.ids {
                if let Some(meta) = app.db.get_message_meta(&id) {
                    if meta.account_id == account.id
                        || app
                            .db
                            .can_write(&account.id, &meta.account_id, &meta.mailbox)
                    {
                        app.db
                            .move_message(&id, &meta.account_id, &request.mailbox)
                            .await?;
                        affected += 1;
                    }
                }
            }
            send_proto(conn, 200, AckResponse { affected })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/send") => {
            let request = SendRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            if request.raw.is_empty() {
                return Err(ApiError::bad_request("empty message"));
            }
            if request.raw.len() > 64 * 1024 * 1024 {
                return Err(ApiError::too_large("message is too large"));
            }
            validate_envelope(&request.envelope_from, &request.envelope_to)?;
            ensure_sender(&account, &request.envelope_from)?;
            let (message_id, queued) = send_raw(
                app,
                &account,
                &request.envelope_from,
                &request.envelope_to,
                request.mailbox.as_deref().unwrap_or("Sent"),
                request.raw,
            )
            .await?;
            send_proto(conn, 200, SendResponse { message_id, queued })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/send/attachments") => {
            let request = SendWithAttachmentsRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            let attachment_bytes = request
                .attachments
                .iter()
                .map(|attachment| attachment.data.len() as u64)
                .sum::<u64>();
            if attachment_bytes > 64 * 1024 * 1024 {
                return Err(ApiError::too_large("attachments are too large"));
            }
            validate_envelope(&request.envelope_from, &request.envelope_to)?;
            ensure_sender(&account, &request.envelope_from)?;
            let raw = crate::mime_build::build_message(
                &account.email,
                &request.envelope_to,
                &request.subject,
                &request.text,
                request.html.as_deref(),
                &request.attachments,
            )
            .map_err(ApiError::bad_request)?;
            if raw.len() > 64 * 1024 * 1024 {
                return Err(ApiError::too_large("message is too large"));
            }
            let (message_id, queued) = send_raw(
                app,
                &account,
                &request.envelope_from,
                &request.envelope_to,
                "Sent",
                raw,
            )
            .await?;
            send_proto(conn, 200, SendResponse { message_id, queued })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        _ => Err(ApiError::not_found("unknown endpoint")),
    }
}

async fn parse_message_blocking(
    raw: Vec<u8>,
    account_id: String,
    mailbox: String,
    id: String,
) -> Result<tide_core::Message, ApiError> {
    let parsed = monoio::spawn_blocking(move || parse_message(&raw, account_id, mailbox, id)).await;
    match parsed {
        Ok(Ok(message)) => Ok(message),
        Ok(Err(error)) => Err(ApiError::bad_request(error.to_string())),
        Err(_) => Err(ApiError::internal("parse task canceled")),
    }
}

async fn send_raw(
    app: &App,
    account: &Account,
    envelope_from: &str,
    envelope_to: &[String],
    mailbox: &str,
    raw: Vec<u8>,
) -> Result<(String, bool), ApiError> {
    if let Some(scanner) = app.antivirus.clone() {
        let bytes = raw.clone();
        let handle = monoio::spawn_blocking(move || scanner.scan_checked(&bytes));
        match handle.await {
            Ok(crate::virus_scan::ScanOutcome::Clean) => {}
            Ok(crate::virus_scan::ScanOutcome::Infected(error)) => {
                return Err(ApiError::bad_request(format!(
                    "antivirus rejected message: {error}"
                )));
            }
            Ok(crate::virus_scan::ScanOutcome::Unavailable(error)) => {
                return Err(ApiError::unavailable(format!(
                    "antivirus is unavailable: {error}"
                )));
            }
            Err(_) => return Err(ApiError::internal("antivirus task cancelled")),
        }
    }
    let id = Uuid::new_v4().to_string();
    let message = parse_message_blocking(
        raw.clone(),
        account.id.clone(),
        mailbox.to_string(),
        id.clone(),
    )
    .await?;
    app.db.append_message_with_blobs_fast(message).await?;
    let mut queued = false;
    let external = envelope_to
        .iter()
        .filter(|recipient| app.registry.account(recipient).is_none())
        .cloned()
        .collect::<Vec<_>>();
    if !external.is_empty() {
        let Some(outbound) = app.outbound.as_ref() else {
            return Err(ApiError::bad_request("outbound delivery is disabled"));
        };
        for recipient in external {
            let mut job = crate::outbound::OutboundQueue::job(
                envelope_from.to_string(),
                recipient,
                raw.clone(),
            );
            job.message_id = id.clone();
            if !outbound.enqueue(job) {
                return Err(ApiError::unavailable("outbound queue is full"));
            }
            queued = true;
        }
    }
    for recipient in envelope_to {
        if let Some(target) = app.registry.account(recipient) {
            let copy = parse_message_blocking(
                raw.clone(),
                target.id.clone(),
                "INBOX".to_string(),
                Uuid::new_v4().to_string(),
            )
            .await?;
            app.db.append_message_with_blobs_fast(copy).await?;
        }
    }
    Ok((id, queued))
}

async fn send_attachment(
    conn: &mut BufferedConn,
    attachment: &tide_core::Attachment,
    data: Vec<u8>,
) -> std::io::Result<()> {
    let filename = attachment
        .filename
        .chars()
        .filter(|ch| !matches!(ch, '"' | '\\' | '\r' | '\n'))
        .collect::<String>();
    let content_type = if attachment.content_type.is_empty() {
        "application/octet-stream"
    } else {
        &attachment.content_type
    };
    let content_type = content_type
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '+' | '-' | '.'))
        .collect::<String>();
    let content_type = if content_type.is_empty() {
        "application/octet-stream"
    } else {
        &content_type
    };
    let connection = if conn.keep_alive() {
        "keep-alive"
    } else {
        "close"
    };
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nConnection: {connection}\r\nAccess-Control-Allow-Origin: {}\r\n\r\n",
        data.len(),
        conn.cors_origin()
    );
    conn.write_owned(headers.into_bytes()).await?;
    conn.write_owned(data).await
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

fn ensure_account(account: &Account, requested: &str) -> Result<(), ApiError> {
    if account.id.eq_ignore_ascii_case(requested) {
        Ok(())
    } else {
        Err(ApiError::unauthorized("account mismatch"))
    }
}

fn validate_envelope(from: &str, to: &[String]) -> Result<(), ApiError> {
    if !from.is_empty() {
        tide_smtp::address::validate_address(from, true)
            .map_err(|error| ApiError::bad_request(format!("invalid sender address: {error}")))?;
    }
    if to.is_empty() {
        return Err(ApiError::bad_request("no recipients"));
    }
    for recipient in to {
        tide_smtp::address::validate_address(recipient, true).map_err(|error| {
            ApiError::bad_request(format!("invalid recipient address: {error}"))
        })?;
    }
    Ok(())
}

fn ensure_sender(account: &Account, from: &str) -> Result<(), ApiError> {
    if from.is_empty() {
        return Err(ApiError::bad_request("empty envelope sender"));
    }
    if account.email.eq_ignore_ascii_case(from) {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "envelope sender does not match the authenticated account",
        ))
    }
}

fn bearer_token(request: &HttpRequest) -> Option<String> {
    request
        .authorization
        .as_deref()
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_string)
}

fn to_proto_account(account: &Account) -> ProtoAccount {
    ProtoAccount {
        id: account.id.clone(),
        email: account.email.clone(),
        display_name: account.display_name.clone(),
        created_at: 0,
        quota_bytes: 0,
    }
}

async fn send_proto<T: SilentProto>(
    conn: &mut BufferedConn,
    status: u16,
    value: T,
) -> std::io::Result<()> {
    let body = value
        .encode()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))?;
    send_response_owned(conn, status, "application/silent", body).await
}

async fn send_error(
    conn: &mut BufferedConn,
    status: u16,
    code: u32,
    message: &str,
) -> std::io::Result<()> {
    let error = ErrorResponse {
        code,
        message: message.to_string(),
        retryable: status >= 500,
    };
    let body = error
        .encode()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))?;
    send_response_owned(conn, status, "application/silent", body).await
}

async fn send_response(
    conn: &mut BufferedConn,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    send_response_owned(conn, status, content_type, body.to_vec()).await
}

async fn send_json<T: serde::Serialize>(
    conn: &mut BufferedConn,
    status: u16,
    value: &T,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))?;
    send_response_owned(conn, status, "application/json", body).await
}

async fn send_bytes(
    conn: &mut BufferedConn,
    status: u16,
    content_type: &str,
    body: Vec<u8>,
) -> std::io::Result<()> {
    send_response_owned(conn, status, content_type, body).await
}

async fn send_file(
    conn: &mut BufferedConn,
    path: &std::path::Path,
    replica_status: &str,
) -> std::io::Result<()> {
    use std::io::Read;
    let length = std::fs::metadata(path)?.len();
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\nX-Tide-Replica: {replica_status}\r\nConnection: close\r\nAccess-Control-Allow-Origin: {}\r\n\r\n",
        conn.cors_origin()
    );
    conn.write_owned(headers.into_bytes()).await?;
    let mut file = std::fs::File::open(path)?;
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        conn.write_owned(buffer[..read].to_vec()).await?;
    }
    Ok(())
}

async fn send_response_owned(
    conn: &mut BufferedConn,
    status: u16,
    content_type: &str,
    body: Vec<u8>,
) -> std::io::Result<()> {
    let reason = status_text(status);
    let connection = if conn.keep_alive() {
        "keep-alive"
    } else {
        "close"
    };
    let headers = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {connection}\r\nAccess-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, X-Admin-Token\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n\r\n",
        body.len(),
        conn.cors_origin()
    );
    conn.write_owned(headers.into_bytes()).await?;
    if !body.is_empty() {
        conn.write_owned(body).await?;
    }
    Ok(())
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        204 => "No Content",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}
