use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::FutureExt;
use monoio::net::TcpListener;
use sha2::{Digest, Sha256};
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
use tide_store::{SearchQuery, StoreError, validate_folder_name};
use uuid::Uuid;

use crate::app::App;
use crate::auth::{
    Account, AuthError, MAX_ACCOUNT_ID_LEN, MAX_DEVICE_ID_LEN, MAX_DEVICE_NAME_LEN,
    MAX_PASSWORD_LEN, MAX_REFRESH_TOKEN_LEN,
};
use crate::convert::{doc_meta_to_proto, message_to_body, message_to_meta};
use crate::net::{BufferedConn, Conn, accept_tls};
use crate::replication::ReadRequest;
use crate::shutdown;

const MAX_BODY: usize = 64 * 1024 * 1024;
const MAX_HEADERS: usize = 64 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_CHUNK_LINE: usize = 128;
const MAX_TRAILER_LINE: usize = 8192;
const MAX_TRAILER_COUNT: usize = 64;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const MAX_CHUNKS: usize = 65_536;
const MAX_IDS: usize = 10_000;
const MAX_ID_LEN: usize = 256;
const MAX_MAILBOX_LEN: usize = 255;
const MAX_REPLICA_READ: u64 = 16 * 1024 * 1024;
const MAX_REPLICA_UUID_LEN: usize = 128;
const MAX_RECIPIENTS: usize = 100;
const MAX_SEARCH_QUERY: usize = 1024;
const MAX_SEARCH_FIELD: usize = 4096;
const MAX_EMBEDDING: usize = 8192;
const READY_TIMEOUT: Duration = Duration::from_secs(2);

pub async fn serve_http(app: Arc<App>, listener: TcpListener, use_tls: bool) {
    loop {
        if shutdown::is_shutdown_requested() {
            return;
        }
        let accepted =
            match monoio::time::timeout(Duration::from_millis(250), listener.accept()).await {
                Ok(result) => result,
                Err(_) => continue,
            };
        match accepted {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let app = Arc::clone(&app);
                monoio::spawn(async move {
                    let conn = if use_tls {
                        match app.tls.as_ref() {
                            Some(acceptor) => {
                                let timeout = crate::tls::handshake_timeout(
                                    app.config.server.tls_handshake_timeout_secs,
                                );
                                match accept_tls(acceptor, stream, timeout).await {
                                    Ok(stream) => Conn::Tls(Box::new(stream)),
                                    Err(error) => {
                                        eprintln!("http tls {peer}: {error}");
                                        return;
                                    }
                                }
                            }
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
                conn.set_keep_alive(false);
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

struct RequestHead {
    method: String,
    path: String,
    authorization: Option<String>,
    origin: Option<String>,
    admin_token: Option<String>,
    keep_alive: bool,
    content_length: usize,
    chunked: bool,
}

fn invalid_data(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn parse_request_head(headers_bytes: &[u8]) -> std::io::Result<RequestHead> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    let status = request
        .parse(headers_bytes)
        .map_err(|error| invalid_data(&error.to_string()))?;
    if status.is_partial() {
        return Err(invalid_data("incomplete http headers"));
    }
    let method = request
        .method
        .ok_or_else(|| invalid_data("missing method"))?
        .to_string();
    let path = request
        .path
        .ok_or_else(|| invalid_data("missing path"))?
        .to_string();
    let version = request
        .version
        .ok_or_else(|| invalid_data("missing version"))?;
    let mut authorization = None;
    let mut origin = None;
    let mut admin_token = None;
    let mut content_length: Option<usize> = None;
    let mut transfer_seen = false;
    let mut chunked = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(invalid_data("duplicate content-length"));
            }
            let value = std::str::from_utf8(header.value)
                .map_err(|_| invalid_data("invalid content-length"))?
                .trim();
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid_data("invalid content-length"));
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_| invalid_data("invalid content-length"))?;
            content_length = Some(parsed);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_seen {
                return Err(invalid_data("duplicate transfer-encoding"));
            }
            transfer_seen = true;
            let value = std::str::from_utf8(header.value)
                .map_err(|_| invalid_data("invalid transfer-encoding"))?;
            let parts = value.split(',').map(str::trim).collect::<Vec<_>>();
            if parts.len() != 1 || !parts[0].eq_ignore_ascii_case("chunked") {
                return Err(invalid_data("unsupported transfer-encoding"));
            }
            chunked = true;
        } else if header.name.eq_ignore_ascii_case("connection") {
            let value = std::str::from_utf8(header.value)
                .map_err(|_| invalid_data("invalid connection header"))?;
            for token in value.split(',').map(str::trim) {
                if token.eq_ignore_ascii_case("close") {
                    connection_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    connection_keep_alive = true;
                }
            }
        } else if header.name.eq_ignore_ascii_case("authorization") {
            authorization = Some(String::from_utf8_lossy(header.value).to_string());
        } else if header.name.eq_ignore_ascii_case("origin") {
            origin = Some(String::from_utf8_lossy(header.value).to_string());
        } else if header.name.eq_ignore_ascii_case("x-admin-token") {
            admin_token = Some(String::from_utf8_lossy(header.value).to_string());
        }
    }
    if chunked && content_length.is_some() {
        return Err(invalid_data(
            "content-length and transfer-encoding are mutually exclusive",
        ));
    }
    let content_length = content_length.unwrap_or(0);
    if !chunked && content_length > MAX_BODY {
        return Err(invalid_data("request body too large"));
    }
    let keep_alive = if version >= 1 {
        !connection_close
    } else {
        connection_keep_alive && !connection_close
    };
    Ok(RequestHead {
        method,
        path,
        authorization,
        origin,
        admin_token,
        keep_alive,
        content_length,
        chunked,
    })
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
    let head = parse_request_head(&headers_bytes)?;
    conn.set_keep_alive(head.keep_alive);
    let body = if head.chunked {
        monoio::time::timeout(BODY_READ_TIMEOUT, read_chunked_body(conn, MAX_BODY))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "body read timed out")
            })??
    } else {
        monoio::time::timeout(
            BODY_READ_TIMEOUT,
            conn.read_exact(head.content_length, MAX_BODY),
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "body read timed out"))??
    };
    Ok(Some(HttpRequest {
        method: head.method,
        path: head.path.split('?').next().unwrap_or("/").to_string(),
        authorization: head.authorization,
        origin: head.origin,
        admin_token: head.admin_token,
        body,
    }))
}

async fn read_chunked_body(conn: &mut BufferedConn, max: usize) -> std::io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut chunks = 0usize;
    loop {
        let line = conn
            .read_line(MAX_CHUNK_LINE)
            .await?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "chunk size"))?;
        let text = std::str::from_utf8(&line).map_err(|_| invalid_data("chunk size"))?;
        let size_text = text.split(';').next().unwrap_or("").trim();
        if size_text.is_empty() {
            return Err(invalid_data("invalid chunk size"));
        }
        let size =
            usize::from_str_radix(size_text, 16).map_err(|_| invalid_data("invalid chunk size"))?;
        if size == 0 {
            let mut trailers = 0usize;
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = conn.read_line(MAX_TRAILER_LINE).await?.ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "chunk trailer")
                })?;
                if trailer.is_empty() {
                    break;
                }
                trailers += 1;
                trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                if trailers > MAX_TRAILER_COUNT || trailer_bytes > MAX_TRAILER_BYTES {
                    return Err(invalid_data("too many chunk trailers"));
                }
            }
            return Ok(body);
        }
        chunks += 1;
        if chunks > MAX_CHUNKS {
            return Err(invalid_data("too many chunks"));
        }
        if body.len().saturating_add(size) > max {
            return Err(invalid_data("request body too large"));
        }
        let chunk = conn.read_exact(size, max).await?;
        body.extend_from_slice(&chunk);
        let crlf = conn.read_exact(2, 2).await?;
        if crlf != b"\r\n" {
            return Err(invalid_data("invalid chunk terminator"));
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

    fn method_not_allowed(message: impl Into<String>) -> Self {
        Self {
            status: 405,
            code: 405,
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
        if app.config.server.metrics_require_auth {
            let Some(expected) = app.config.server.admin_token.as_deref() else {
                return Err(ApiError::forbidden(
                    "metrics authentication is not configured",
                ));
            };
            let provided = metrics_token(request).unwrap_or("");
            if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
                if let Some(audit) = &app.security.audit {
                    audit.record(
                        "metrics.auth_failure",
                        &format!("ip={} path=/metrics", peer.ip()),
                    );
                }
                return Err(ApiError::forbidden("invalid metrics token"));
            }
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

    if request.method == "GET" && request.path == "/health" {
        let body = format!(
            "{{\"status\":\"ok\",\"messages\":{},\"accounts\":{}}}",
            app.db.index_size(),
            app.registry.accounts().len()
        );
        return send_response(conn, 200, "application/json", body.as_bytes())
            .await
            .map_err(|error| ApiError::internal(error.to_string()));
    }

    if request.method == "GET" && request.path == "/ready" {
        let result = ready_check(app).await;
        let (status, body) = readiness_response(result, app);
        return send_response(conn, status, "application/json", body.as_bytes())
            .await
            .map_err(|error| ApiError::internal(error.to_string()));
    }

    if request.path == "/v1/auth/login" && request.method == "POST" {
        let auth = AuthRequest::decode(&request.body)
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
        validate_login_request(&auth)?;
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
        validate_refresh_request(&refresh)?;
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
        if !admin_method_allowed(&request.path, &request.method) {
            return Err(ApiError::method_not_allowed("method is not allowed"));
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
                let read_request: ReadRequest = serde_json::from_slice(&request.body)
                    .map_err(|error| ApiError::bad_request(error.to_string()))?;
                validate_replica_read(&read_request)?;
                let status = app
                    .db
                    .replication_status()
                    .await
                    .map_err(|error| ApiError::internal(error.to_string()))?;
                if read_request.uuid != status.uuid || read_request.generation != status.generation
                {
                    return Err(ApiError::conflict("replication state changed"));
                }
                let data = app
                    .db
                    .read_lane_range_checked(
                        Some(&read_request.uuid),
                        read_request.lane,
                        read_request.offset,
                        read_request.length,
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
            validate_folder(&request.name)?;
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
            validate_folder(&request.old_name)?;
            validate_folder(&request.new_name)?;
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
            validate_folder(&request.name)?;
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
            validate_account_ref(&request.owner_account_id)?;
            validate_folder(&request.folder)?;
            validate_grantee(&request.grantee)?;
            if !app
                .db
                .can_manage(&account.id, &request.owner_account_id, &request.folder)
            {
                return Err(ApiError::forbidden("folder management is not allowed"));
            }
            if request.permissions & !7 != 0 {
                return Err(ApiError::bad_request("invalid acl permissions"));
            }
            let is_owner = account.id.eq_ignore_ascii_case(&request.owner_account_id);
            let normalized_grantee = crate::auth::normalize_email(&request.grantee);
            if !is_owner {
                if normalized_grantee == account.id {
                    return Err(ApiError::forbidden("self-grant is not allowed"));
                }
                let caller_permissions =
                    app.db
                        .acl_permissions(&request.owner_account_id, &request.folder, &account.id);
                if request.permissions & !caller_permissions != 0 {
                    return Err(ApiError::forbidden(
                        "requested permissions exceed caller permissions",
                    ));
                }
            }
            app.db
                .set_acl(
                    &request.owner_account_id,
                    &request.folder,
                    &normalized_grantee,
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
            validate_account_ref(&request.owner_account_id)?;
            validate_folder(&request.folder)?;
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
            validate_account_ref(&request.owner_account_id)?;
            validate_folder(&request.folder)?;
            validate_grantee(&request.grantee)?;
            if !app
                .db
                .can_manage(&account.id, &request.owner_account_id, &request.folder)
            {
                return Err(ApiError::forbidden("folder management is not allowed"));
            }
            app.db
                .remove_acl(
                    &request.owner_account_id,
                    &request.folder,
                    &crate::auth::normalize_email(&request.grantee),
                )
                .await?;
            send_proto(conn, 200, AckResponse { affected: 1 })
                .await
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v1/shared/messages/list") => {
            let request = SharedListRequest::decode(&request.body)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            ensure_account(&account, &request.account_id)?;
            validate_account_ref(&request.owner_account_id)?;
            validate_folder(&request.mailbox)?;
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
            let db = app.db.clone();
            let (messages, total) = monoio::spawn_blocking(move || {
                let (hits, total) = db.search_page(&query);
                let messages = hits
                    .iter()
                    .filter_map(|hit| db.get_message_meta(&hit.id))
                    .map(|meta| doc_meta_to_proto(&meta))
                    .collect::<Vec<_>>();
                (messages, total)
            })
            .await
            .map_err(|_| ApiError::internal("search task canceled"))?;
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
                validate_folder(mailbox)?;
                query = query.mailbox(mailbox.clone());
            }
            let db = app.db.clone();
            let (messages, total) = monoio::spawn_blocking(move || {
                let (hits, total) = db.search_page(&query);
                let messages = hits
                    .iter()
                    .filter_map(|hit| db.get_message_meta(&hit.id))
                    .map(|meta| doc_meta_to_proto(&meta))
                    .collect::<Vec<_>>();
                (messages, total)
            })
            .await
            .map_err(|_| ApiError::internal("search task canceled"))?;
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
            validate_search_request(&request)?;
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
                validate_folder(&mailbox)?;
                query = query.mailbox(mailbox);
            }
            let db = app.db.clone();
            let (proto_hits, total) = monoio::spawn_blocking(move || {
                let (hits, total) = db.search_page(&query);
                let mut proto_hits = Vec::new();
                for hit in &hits {
                    if let Some(meta) = db.get_message_meta(&hit.id) {
                        proto_hits.push(ProtoSearchHit {
                            message: doc_meta_to_proto(&meta),
                            score: hit.score,
                            snippet: hit.snippet.clone(),
                        });
                    }
                }
                (proto_hits, total)
            })
            .await
            .map_err(|_| ApiError::internal("search task canceled"))?;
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
            validate_embedding(&request.embedding)?;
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
                validate_folder(&mailbox)?;
                query = query.mailbox(mailbox);
            }
            let db = app.db.clone();
            let (proto_hits, total) = monoio::spawn_blocking(move || {
                let (hits, total) = db.search_page(&query);
                let mut proto_hits = Vec::new();
                for hit in &hits {
                    if let Some(meta) = db.get_message_meta(&hit.id) {
                        proto_hits.push(ProtoSearchHit {
                            message: doc_meta_to_proto(&meta),
                            score: hit.score,
                            snippet: hit.snippet.clone(),
                        });
                    }
                }
                (proto_hits, total)
            })
            .await
            .map_err(|_| ApiError::internal("search task canceled"))?;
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
            validate_embedding(&request.embedding)?;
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
            validate_flags_mode(request.mode)?;
            validate_message_ids(&request.ids)?;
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
            validate_message_ids(&request.ids)?;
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
            validate_folder(&request.mailbox)?;
            validate_message_ids(&request.ids)?;
            let mut affected = 0u64;
            for id in request.ids {
                let Some(meta) = app.db.get_message_meta(&id) else {
                    continue;
                };
                let source_allowed = meta.account_id == account.id
                    || app
                        .db
                        .can_write(&account.id, &meta.account_id, &meta.mailbox);
                if !source_allowed {
                    continue;
                }
                if meta.account_id != account.id
                    && !app
                        .db
                        .can_write(&account.id, &meta.account_id, &request.mailbox)
                {
                    continue;
                }
                if !folder_exists(app, &meta.account_id, &request.mailbox) {
                    return Err(ApiError::not_found(format!(
                        "folder {} not found",
                        request.mailbox
                    )));
                }
                app.db
                    .move_message(&id, &meta.account_id, &request.mailbox)
                    .await?;
                affected += 1;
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
            let mailbox = request.mailbox.as_deref().unwrap_or("Sent");
            validate_folder(mailbox)?;
            let (message_id, queued) = send_raw(
                app,
                &account,
                &request.envelope_from,
                &request.envelope_to,
                mailbox,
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
            Ok(crate::virus_scan::ScanOutcome::Clean) => {
                app.metrics.record_av("clean");
            }
            Ok(crate::virus_scan::ScanOutcome::Infected(error)) => {
                app.metrics.record_av("infected");
                return Err(ApiError::bad_request(format!(
                    "antivirus rejected message: {error}"
                )));
            }
            Ok(crate::virus_scan::ScanOutcome::Unavailable(error)) => {
                app.metrics.record_av("unavailable");
                return Err(ApiError::unavailable(format!(
                    "antivirus is unavailable: {error}"
                )));
            }
            Err(_) => return Err(ApiError::internal("antivirus task cancelled")),
        }
    }
    let external = envelope_to
        .iter()
        .filter(|recipient| app.registry.account(recipient).is_none())
        .cloned()
        .collect::<Vec<_>>();
    if !external.is_empty() {
        let Some(outbound) = app.outbound.as_ref() else {
            return Err(ApiError::bad_request("outbound delivery is disabled"));
        };
        if !outbound.has_capacity(external.len()) {
            return Err(ApiError::unavailable("outbound queue is full"));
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
                let _ = app.db.delete_message(&id).await;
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
    let mut headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nConnection: {connection}\r\n",
        data.len(),
    );
    push_cors_headers(&mut headers, conn.cors_origin());
    headers.push_str("\r\n");
    conn.write_owned(headers.into_bytes()).await?;
    conn.write_owned(data).await
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let left_hash = Sha256::digest(left);
    let right_hash = Sha256::digest(right);
    let mut difference = 0u8;
    for index in 0..left_hash.len() {
        difference |= left_hash[index] ^ right_hash[index];
    }
    difference == 0
}

fn validate_login_request(request: &AuthRequest) -> Result<(), ApiError> {
    if request.account_id.is_empty()
        || request.account_id.len() > MAX_ACCOUNT_ID_LEN
        || request.account_id.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request("invalid account_id"));
    }
    if request.password.is_empty()
        || request.password.len() > MAX_PASSWORD_LEN
        || request.password.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request("invalid password"));
    }
    if request.device_id.len() > MAX_DEVICE_ID_LEN
        || request.device_id.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request("invalid device_id"));
    }
    if request.device_name.len() > MAX_DEVICE_NAME_LEN
        || request.device_name.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request("invalid device_name"));
    }
    Ok(())
}

fn validate_refresh_request(request: &RefreshRequest) -> Result<(), ApiError> {
    if request.refresh_token.is_empty()
        || request.refresh_token.len() > MAX_REFRESH_TOKEN_LEN
        || request.refresh_token.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request("invalid refresh_token"));
    }
    Ok(())
}

fn validate_search_request(request: &SearchRequest) -> Result<(), ApiError> {
    if request.query.len() > MAX_SEARCH_QUERY {
        return Err(ApiError::bad_request("search query is too long"));
    }
    for (name, value) in [
        ("subject", request.subject.as_deref()),
        ("body", request.body.as_deref()),
        ("from", request.from.as_deref()),
    ] {
        if value.is_some_and(|value| value.len() > MAX_SEARCH_FIELD) {
            return Err(ApiError::bad_request(format!("search {name} is too long")));
        }
    }
    Ok(())
}

fn validate_embedding(values: &[f32]) -> Result<(), ApiError> {
    if values.is_empty() || values.len() > MAX_EMBEDDING {
        return Err(ApiError::bad_request("invalid embedding size"));
    }
    if values.iter().any(|value| !value.is_finite()) {
        return Err(ApiError::bad_request("invalid embedding value"));
    }
    Ok(())
}

async fn ready_check(app: &App) -> Result<(), String> {
    let stats = app.db.stats();
    if stats.data_lanes == 0 {
        return Err("storage has no data lanes".into());
    }
    match monoio::time::timeout(READY_TIMEOUT, app.db.wait_applied()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("storage apply barrier timed out".into()),
    }
}

fn readiness_response(result: Result<(), String>, app: &App) -> (u16, String) {
    readiness_json(result, app.db.index_size(), app.registry.accounts().len())
}

fn readiness_json(result: Result<(), String>, messages: usize, accounts: usize) -> (u16, String) {
    match result {
        Ok(()) => (
            200,
            format!("{{\"status\":\"ready\",\"messages\":{messages},\"accounts\":{accounts}}}"),
        ),
        Err(error) => (
            503,
            format!(
                "{{\"status\":\"unavailable\",\"error\":{}}}",
                serde_json::to_string(&error).unwrap_or_else(|_| "\"unavailable\"".into())
            ),
        ),
    }
}

fn validate_folder(name: &str) -> Result<(), ApiError> {
    if name.len() > MAX_MAILBOX_LEN {
        return Err(ApiError::bad_request("invalid folder name"));
    }
    validate_folder_name(name).map_err(ApiError::bad_request)
}

fn validate_account_ref(account_id: &str) -> Result<(), ApiError> {
    if account_id.is_empty()
        || account_id.len() > MAX_ACCOUNT_ID_LEN
        || account_id.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request("invalid account_id"));
    }
    Ok(())
}

fn validate_grantee(grantee: &str) -> Result<(), ApiError> {
    if grantee.is_empty()
        || grantee.len() > MAX_ACCOUNT_ID_LEN
        || grantee.chars().any(char::is_control)
        || grantee.chars().any(char::is_whitespace)
        || !grantee.contains('@')
    {
        return Err(ApiError::bad_request("invalid grantee"));
    }
    Ok(())
}

fn validate_message_ids(ids: &[String]) -> Result<(), ApiError> {
    if ids.is_empty() || ids.len() > MAX_IDS {
        return Err(ApiError::bad_request("invalid message ids"));
    }
    for id in ids {
        if id.is_empty() || id.len() > MAX_ID_LEN || id.chars().any(char::is_control) {
            return Err(ApiError::bad_request("invalid message id"));
        }
    }
    Ok(())
}

fn validate_flags_mode(mode: u32) -> Result<(), ApiError> {
    match mode {
        flags_mode::SET | flags_mode::ADD | flags_mode::REMOVE => Ok(()),
        _ => Err(ApiError::bad_request("unknown flags mode")),
    }
}

fn admin_method_allowed(path: &str, method: &str) -> bool {
    match path {
        "/v1/admin/replica/status"
        | "/v1/admin/replica/blobs"
        | "/v1/admin/replica/read"
        | "/v1/admin/replica/blob" => method == "GET" || method == "POST",
        "/v1/admin/snapshot"
        | "/v1/admin/compact"
        | "/v1/admin/backup"
        | "/v1/admin/gc-blobs"
        | "/v1/admin/rescan"
        | "/v1/admin/replica/snapshot" => method == "POST",
        _ => true,
    }
}

fn validate_replica_read(request: &ReadRequest) -> Result<(), ApiError> {
    if request.uuid.is_empty() || request.uuid.len() > MAX_REPLICA_UUID_LEN {
        return Err(ApiError::bad_request("invalid replica uuid"));
    }
    if request.length > MAX_REPLICA_READ {
        return Err(ApiError::too_large("replica read length is too large"));
    }
    Ok(())
}

fn folder_exists(app: &App, account_id: &str, name: &str) -> bool {
    app.db
        .list_folders(account_id)
        .iter()
        .any(|folder| folder.name == name)
}

fn push_cors_headers(headers: &mut String, origin: Option<&str>) {
    let Some(origin) = origin else {
        return;
    };
    headers.push_str(&format!(
        "Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, X-Admin-Token\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
    ));
}

fn metrics_token(request: &HttpRequest) -> Option<&str> {
    request.admin_token.as_deref().or_else(|| {
        request
            .authorization
            .as_deref()
            .and_then(|value| value.strip_prefix("Bearer "))
    })
}

fn ensure_account(account: &Account, requested: &str) -> Result<(), ApiError> {
    validate_account_ref(requested)?;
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
    if to.len() > MAX_RECIPIENTS {
        return Err(ApiError::bad_request("too many recipients"));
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
    let mut headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\nX-Tide-Replica: {replica_status}\r\nConnection: close\r\n"
    );
    push_cors_headers(&mut headers, conn.cors_origin());
    headers.push_str("\r\n");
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
    let mut headers = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {connection}\r\n",
        body.len(),
    );
    push_cors_headers(&mut headers, conn.cors_origin());
    headers.push_str("\r\n");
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
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_bytes(headers: &[&str]) -> Vec<u8> {
        format!(
            "POST /v1/test HTTP/1.1\r\nHost: mail.local\r\n{}\r\n\r\n",
            headers.join("\r\n")
        )
        .into_bytes()
    }

    #[test]
    fn parser_rejects_conflicting_or_invalid_framing() {
        assert!(
            parse_request_head(&request_bytes(&["Content-Length: 5", "Content-Length: 5"]))
                .is_err()
        );
        assert!(parse_request_head(&request_bytes(&["Content-Length: abc"])).is_err());
        assert!(parse_request_head(&request_bytes(&["Content-Length: "])).is_err());
        assert!(parse_request_head(&request_bytes(&["Content-Length: +5"])).is_err());
        assert!(parse_request_head(&request_bytes(&["Content-Length: -1"])).is_err());
        assert!(
            parse_request_head(&request_bytes(&[
                "Content-Length: 5",
                "Transfer-Encoding: chunked"
            ]))
            .is_err()
        );
        assert!(parse_request_head(&request_bytes(&["Transfer-Encoding: gzip"])).is_err());
        assert!(parse_request_head(&request_bytes(&["Transfer-Encoding: chunked, gzip"])).is_err());
        assert!(parse_request_head(&request_bytes(&["Transfer-Encoding: gzip, chunked"])).is_err());
        assert!(
            parse_request_head(&request_bytes(&[
                "Transfer-Encoding: chunked",
                "Transfer-Encoding: chunked"
            ]))
            .is_err()
        );
        assert!(
            parse_request_head(&request_bytes(&[&format!(
                "Content-Length: {}",
                MAX_BODY + 1
            )]))
            .is_err()
        );
        let parsed = parse_request_head(&request_bytes(&["Transfer-Encoding: CHUNKED"])).unwrap();
        assert!(parsed.chunked);
        assert_eq!(parsed.content_length, 0);
    }

    #[test]
    fn parser_handles_connection_tokens() {
        let parsed = parse_request_head(&request_bytes(&[
            "Content-Length: 0",
            "Connection: keep-alive, close",
        ]))
        .unwrap();
        assert!(!parsed.keep_alive);
        let parsed = parse_request_head(&request_bytes(&["Content-Length: 4"])).unwrap();
        assert!(parsed.keep_alive);
        assert_eq!(parsed.content_length, 4);
        let http10 = b"GET / HTTP/1.0\r\nHost: mail.local\r\nConnection: keep-alive\r\n\r\n";
        let parsed = parse_request_head(http10).unwrap();
        assert!(parsed.keep_alive);
        let http10 = b"GET / HTTP/1.0\r\nHost: mail.local\r\n\r\n";
        let parsed = parse_request_head(http10).unwrap();
        assert!(!parsed.keep_alive);
    }

    #[test]
    fn reads_chunked_body_and_rejects_bad_input() {
        let mut conn = BufferedConn::from_bytes(b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n");
        let body = futures::executor::block_on(read_chunked_body(&mut conn, 1024)).unwrap();
        assert_eq!(body, b"Wikipedia");

        let mut conn = BufferedConn::from_bytes(b"zz\r\ndata\r\n0\r\n\r\n");
        assert!(futures::executor::block_on(read_chunked_body(&mut conn, 1024)).is_err());

        let mut conn = BufferedConn::from_bytes(b"5\r\ndata\r\n0\r\n\r\n");
        assert!(futures::executor::block_on(read_chunked_body(&mut conn, 1024)).is_err());

        let mut conn = BufferedConn::from_bytes(b"5\r\nabcdefgh\r\n0\r\n\r\n");
        assert!(futures::executor::block_on(read_chunked_body(&mut conn, 4)).is_err());
    }

    #[test]
    fn bounds_chunk_count_and_trailers() {
        let mut many_trailers = b"0\r\n".to_vec();
        for _ in 0..=MAX_TRAILER_COUNT {
            many_trailers.extend_from_slice(b"X: y\r\n");
        }
        many_trailers.extend_from_slice(b"\r\n");
        let mut conn = BufferedConn::from_bytes(&many_trailers);
        assert!(futures::executor::block_on(read_chunked_body(&mut conn, 1024)).is_err());

        let mut large_trailer = b"0\r\n".to_vec();
        for _ in 0..MAX_TRAILER_COUNT {
            large_trailer.extend_from_slice(format!("X: {}\r\n", "a".repeat(300)).as_bytes());
        }
        large_trailer.extend_from_slice(b"\r\n");
        let mut conn = BufferedConn::from_bytes(&large_trailer);
        assert!(futures::executor::block_on(read_chunked_body(&mut conn, 1024)).is_err());

        let mut many_chunks = Vec::new();
        for _ in 0..=MAX_CHUNKS {
            many_chunks.extend_from_slice(b"1\r\na\r\n");
        }
        many_chunks.extend_from_slice(b"0\r\n\r\n");
        let mut conn = BufferedConn::from_bytes(&many_chunks);
        assert!(futures::executor::block_on(read_chunked_body(&mut conn, 1024 * 1024)).is_err());
    }

    #[test]
    fn validates_login_and_refresh_lengths() {
        let valid = AuthRequest {
            account_id: "alice@example.com".into(),
            password: "secret".into(),
            device_id: "device".into(),
            device_name: "Laptop".into(),
        };
        assert!(validate_login_request(&valid).is_ok());
        let mut oversized_account = valid.clone();
        oversized_account.account_id = "a".repeat(1024 * 1024);
        assert_eq!(
            validate_login_request(&oversized_account)
                .unwrap_err()
                .status,
            400
        );
        let mut oversized_password = valid.clone();
        oversized_password.password = "p".repeat(MAX_PASSWORD_LEN + 1);
        assert_eq!(
            validate_login_request(&oversized_password)
                .unwrap_err()
                .status,
            400
        );
        let mut oversized_device = valid.clone();
        oversized_device.device_id = "d".repeat(MAX_DEVICE_ID_LEN + 1);
        assert!(validate_login_request(&oversized_device).is_err());
        let mut oversized_name = valid;
        oversized_name.device_name = "n".repeat(MAX_DEVICE_NAME_LEN + 1);
        assert!(validate_login_request(&oversized_name).is_err());

        let refresh = RefreshRequest {
            refresh_token: "r".repeat(MAX_REFRESH_TOKEN_LEN + 1),
        };
        assert_eq!(validate_refresh_request(&refresh).unwrap_err().status, 400);
        let valid_refresh = RefreshRequest {
            refresh_token: "r".repeat(MAX_REFRESH_TOKEN_LEN),
        };
        assert!(validate_refresh_request(&valid_refresh).is_ok());
    }

    #[test]
    fn validates_message_operations_and_folders() {
        assert!(validate_flags_mode(flags_mode::SET).is_ok());
        assert!(validate_flags_mode(flags_mode::ADD).is_ok());
        assert!(validate_flags_mode(flags_mode::REMOVE).is_ok());
        assert!(validate_flags_mode(99).is_err());
        assert!(validate_message_ids(&[]).is_err());
        assert!(validate_message_ids(&["id".into()]).is_ok());
        assert!(validate_message_ids(&["".into()]).is_err());
        assert!(validate_message_ids(&["x".repeat(MAX_ID_LEN + 1)]).is_err());
        let too_many = vec!["id".to_string(); MAX_IDS + 1];
        assert!(validate_message_ids(&too_many).is_err());
        assert!(validate_folder("INBOX").is_ok());
        assert!(validate_folder("").is_err());
        assert!(validate_folder("bad/name").is_err());
        assert!(validate_folder(&"x".repeat(200)).is_err());
        assert!(validate_folder("bad\u{0000}").is_err());
    }

    #[test]
    fn validates_acl_grantee() {
        assert!(validate_grantee("bob@example.com").is_ok());
        assert!(validate_grantee("").is_err());
        assert!(validate_grantee("no-at-sign").is_err());
        assert!(validate_grantee("bob@example.com\u{0000}").is_err());
        assert!(validate_grantee("bob @example.com").is_err());
        assert!(validate_grantee(&format!("{}@x", "a".repeat(MAX_ACCOUNT_ID_LEN))).is_err());
    }

    #[test]
    fn admin_methods_and_replica_read_limits() {
        for path in [
            "/v1/admin/snapshot",
            "/v1/admin/compact",
            "/v1/admin/backup",
            "/v1/admin/gc-blobs",
            "/v1/admin/rescan",
            "/v1/admin/replica/snapshot",
        ] {
            assert!(admin_method_allowed(path, "POST"));
            assert!(!admin_method_allowed(path, "GET"));
        }
        for path in [
            "/v1/admin/replica/status",
            "/v1/admin/replica/blobs",
            "/v1/admin/replica/read",
            "/v1/admin/replica/blob",
        ] {
            assert!(admin_method_allowed(path, "GET"));
            assert!(admin_method_allowed(path, "POST"));
            assert!(!admin_method_allowed(path, "DELETE"));
        }
        let read = ReadRequest {
            uuid: "abc".into(),
            generation: 1,
            lane: 0,
            offset: 0,
            length: MAX_REPLICA_READ,
        };
        assert!(validate_replica_read(&read).is_ok());
        let too_large = ReadRequest {
            uuid: "abc".into(),
            generation: 1,
            lane: 0,
            offset: 0,
            length: MAX_REPLICA_READ + 1,
        };
        assert_eq!(validate_replica_read(&too_large).unwrap_err().status, 413);
        let bad_uuid = ReadRequest {
            uuid: String::new(),
            generation: 1,
            lane: 0,
            offset: 0,
            length: 1,
        };
        assert_eq!(validate_replica_read(&bad_uuid).unwrap_err().status, 400);
    }

    #[test]
    fn validates_search_and_embedding_limits() {
        let valid = SearchRequest {
            query: "hello".into(),
            ..SearchRequest::default()
        };
        assert!(validate_search_request(&valid).is_ok());
        let long_query = SearchRequest {
            query: "q".repeat(MAX_SEARCH_QUERY + 1),
            ..SearchRequest::default()
        };
        assert_eq!(
            validate_search_request(&long_query).unwrap_err().status,
            400
        );
        let long_subject = SearchRequest {
            subject: Some("s".repeat(MAX_SEARCH_FIELD + 1)),
            ..SearchRequest::default()
        };
        assert_eq!(
            validate_search_request(&long_subject).unwrap_err().status,
            400
        );
        let long_from = SearchRequest {
            from: Some("f".repeat(MAX_SEARCH_FIELD + 1)),
            ..SearchRequest::default()
        };
        assert_eq!(validate_search_request(&long_from).unwrap_err().status, 400);
        assert!(validate_embedding(&[0.1, 0.2]).is_ok());
        assert!(validate_embedding(&[]).is_err());
        assert!(validate_embedding(&vec![0.0; MAX_EMBEDDING + 1]).is_err());
        assert!(validate_embedding(&[f32::NAN]).is_err());
        assert!(validate_embedding(&[f32::INFINITY]).is_err());
    }

    #[test]
    fn validates_recipient_limit() {
        let recipients = vec!["a@example.com".to_string(); MAX_RECIPIENTS];
        assert!(validate_envelope("sender@example.com", &recipients).is_ok());
        let mut too_many = recipients;
        too_many.push("b@example.com".to_string());
        assert_eq!(
            validate_envelope("sender@example.com", &too_many)
                .unwrap_err()
                .status,
            400
        );
    }

    #[test]
    fn readiness_response_maps_errors_to_503() {
        let (status, body) = readiness_json(Ok(()), 2, 1);
        assert_eq!(status, 200);
        assert!(body.contains("\"ready\""));
        let (status, body) = readiness_json(Err("db down".into()), 2, 1);
        assert_eq!(status, 503);
        assert!(body.contains("unavailable"));
    }

    #[test]
    fn constant_time_helper_handles_lengths_and_cors_headers() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"short", b"longer-token"));
        let mut headers = String::new();
        push_cors_headers(&mut headers, None);
        assert!(headers.is_empty());
        let mut headers = String::new();
        push_cors_headers(&mut headers, Some("https://mail.example"));
        assert!(headers.contains("Access-Control-Allow-Origin: https://mail.example"));
        assert!(headers.contains("Vary: Origin"));
    }
}
