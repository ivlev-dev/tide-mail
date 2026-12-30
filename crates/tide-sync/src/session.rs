use std::sync::Arc;
use std::time::{Duration, Instant};

use silent_protocol::SilentProto;
use tide_proto::{
    BlobRequest, Cursor, ErrorResponse, Frame, SyncAck, SyncAuth, SyncAuthOk, SyncChanges,
    SyncEvent, SyncHello, SyncHelloOk, SyncPing, SyncPong, SyncPull, SyncPush, SyncWatch,
    capability, error_code, frame::kind, sync::SyncError as SyncErrorPayload,
};

use crate::SyncError;
use crate::backend::{SyncAuth as AuthProvider, SyncBackend};

pub const PROTOCOL_VERSION: u32 = 2;

pub const REQUIRED_CAPABILITIES: u64 = capability::PUSH | capability::WATCH | capability::BLOBS;

const MAX_WATCH_TIMEOUT_MS: u32 = 30_000;
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerState {
    AwaitHello,
    AwaitAuth,
    Ready,
}

pub struct ServerSession {
    backend: Arc<dyn SyncBackend>,
    auth: Arc<dyn AuthProvider>,
    server_id: String,
    state: ServerState,
    account_id: Option<String>,
    auth_token: String,
    device_id: String,
    cursor: Cursor,
    acked_cursor: Cursor,
}

impl ServerSession {
    pub fn new(
        backend: Arc<dyn SyncBackend>,
        auth: Arc<dyn AuthProvider>,
        server_id: impl Into<String>,
    ) -> Self {
        Self {
            backend,
            auth,
            server_id: server_id.into(),
            state: ServerState::AwaitHello,
            account_id: None,
            auth_token: String::new(),
            device_id: String::new(),
            cursor: Cursor::default(),
            acked_cursor: Cursor::default(),
        }
    }

    pub fn state(&self) -> &'static str {
        match self.state {
            ServerState::AwaitHello => "await_hello",
            ServerState::AwaitAuth => "await_auth",
            ServerState::Ready => "ready",
        }
    }

    pub fn account_id(&self) -> Option<&str> {
        self.account_id.as_deref()
    }

    pub fn acked_cursor(&self) -> Cursor {
        self.acked_cursor
    }

    pub fn handle(&mut self, frame: Frame) -> Vec<Frame> {
        match self.handle_inner(frame) {
            Ok(frames) => frames,
            Err(error) => {
                let (code, retryable) = match &error {
                    SyncError::Unauthorized(_) => (error_code::UNAUTHORIZED, false),
                    SyncError::InvalidState(_) => (error_code::CONFLICT, false),
                    SyncError::Backend(_) => (error_code::UNAVAILABLE, is_retryable(&error)),
                    _ => (error_code::BAD_REQUEST, false),
                };
                vec![error_frame_retryable(code, error.to_string(), retryable)]
            }
        }
    }

    fn handle_inner(&mut self, frame: Frame) -> Result<Vec<Frame>, SyncError> {
        if frame.kind == kind::PING {
            let ping = SyncPing::decode(&frame.payload)?;
            let pong = SyncPong { nonce: ping.nonce };
            return Ok(vec![Frame::new(kind::PONG, pong.encode()?)]);
        }
        match self.state {
            ServerState::AwaitHello => {
                if frame.kind != kind::HELLO {
                    return Err(SyncError::InvalidState("expected HELLO".into()));
                }
                let hello = SyncHello::decode(&frame.payload)?;
                if hello.protocol_version != PROTOCOL_VERSION {
                    return Err(SyncError::InvalidState(format!(
                        "unsupported protocol version {}",
                        hello.protocol_version
                    )));
                }
                if hello.capabilities & REQUIRED_CAPABILITIES != REQUIRED_CAPABILITIES {
                    return Err(SyncError::InvalidState(
                        "missing required capabilities".into(),
                    ));
                }
                self.state = ServerState::AwaitAuth;
                let reply = SyncHelloOk {
                    protocol_version: PROTOCOL_VERSION,
                    server_id: self.server_id.clone(),
                    capabilities: capability::PUSH
                        | capability::WATCH
                        | capability::BLOBS
                        | capability::THREADS,
                    server_time: now_millis(),
                };
                Ok(vec![Frame::new(kind::HELLO_OK, reply.encode()?)])
            }
            ServerState::AwaitAuth => {
                if frame.kind != kind::AUTH {
                    return Err(SyncError::InvalidState("expected AUTH".into()));
                }
                let auth = SyncAuth::decode(&frame.payload)?;
                self.auth
                    .authenticate(&auth.account_id, &auth.token, &auth.device_id)
                    .map_err(SyncError::Unauthorized)?;
                self.account_id = Some(auth.account_id.clone());
                self.auth_token = auth.token.clone();
                self.device_id = auth.device_id.clone();
                self.cursor = self.backend.cursor(&auth.account_id)?;
                self.acked_cursor = self.cursor;
                self.state = ServerState::Ready;
                let reply = SyncAuthOk {
                    account_id: auth.account_id,
                    cursor: self.cursor,
                };
                Ok(vec![Frame::new(kind::AUTH_OK, reply.encode()?)])
            }
            ServerState::Ready => self.handle_ready(frame),
        }
    }

    fn handle_ready(&mut self, frame: Frame) -> Result<Vec<Frame>, SyncError> {
        let account_id = self
            .account_id
            .clone()
            .ok_or_else(|| SyncError::InvalidState("not authenticated".into()))?;
        self.auth
            .authenticate(&account_id, &self.auth_token, &self.device_id)
            .map_err(SyncError::Unauthorized)?;
        match frame.kind {
            kind::PULL => {
                let request = SyncPull::decode(&frame.payload)?;
                if request.account_id != account_id {
                    return Err(SyncError::Unauthorized("account mismatch".into()));
                }
                let changes = self.backend.pull(
                    &account_id,
                    self.resolve_cursor(request.cursor),
                    request.limit.clamp(1, 500),
                    request.mailbox.as_deref(),
                    request.include_deleted,
                    request.include_bodies,
                )?;
                self.cursor = changes.next_cursor;
                Ok(vec![Frame::new(kind::CHANGES, changes.encode()?)])
            }
            kind::PUSH => {
                let request = SyncPush::decode(&frame.payload)?;
                if request.account_id != account_id {
                    return Err(SyncError::Unauthorized("account mismatch".into()));
                }
                let result = self
                    .backend
                    .push(&account_id, &request.txn_id, request.operations)?;
                self.cursor = result.cursor;
                Ok(vec![Frame::new(kind::PUSH_OK, result.encode()?)])
            }
            kind::ACK => {
                let ack = SyncAck::decode(&frame.payload)?;
                if ack.account_id != account_id {
                    return Err(SyncError::Unauthorized("account mismatch".into()));
                }
                if ack.cursor.seq > self.cursor.seq {
                    return Err(SyncError::InvalidState(
                        "ACK cursor is ahead of delivered cursor".into(),
                    ));
                }
                if ack.cursor.lane != 0
                    && self.cursor.lane != 0
                    && ack.cursor.lane != self.cursor.lane
                {
                    return Err(SyncError::InvalidState("ACK lane mismatch".into()));
                }
                if ack.cursor.seq > self.acked_cursor.seq {
                    self.acked_cursor = ack.cursor;
                }
                let confirmation = SyncChanges {
                    next_cursor: self.cursor,
                    changes: Vec::new(),
                    has_more: false,
                };
                Ok(vec![Frame::new(kind::CHANGES, confirmation.encode()?)])
            }
            kind::WATCH => {
                let request = SyncWatch::decode(&frame.payload)?;
                if request.account_id != account_id {
                    return Err(SyncError::Unauthorized("account mismatch".into()));
                }
                self.watch(&account_id, request)
            }
            kind::BLOB_REQUEST => {
                let request = BlobRequest::decode(&frame.payload)?;
                if request.account_id != account_id {
                    return Err(SyncError::Unauthorized("account mismatch".into()));
                }
                let chunk = self.backend.fetch_blob(
                    &account_id,
                    &request.message_id,
                    &request.attachment_id,
                    request.offset,
                    request.length,
                )?;
                Ok(vec![Frame::new(kind::BLOB_CHUNK, chunk.encode()?)])
            }
            kind::PING => {
                let ping = SyncPing::decode(&frame.payload)?;
                let pong = SyncPong { nonce: ping.nonce };
                Ok(vec![Frame::new(kind::PONG, pong.encode()?)])
            }
            _ => Err(SyncError::UnknownFrame(frame.kind)),
        }
    }

    fn watch(&mut self, account_id: &str, request: SyncWatch) -> Result<Vec<Frame>, SyncError> {
        let timeout_ms = request.timeout_ms.min(MAX_WATCH_TIMEOUT_MS);
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        let mut cursor = if request.cursor == Cursor::default() {
            self.acked_cursor
        } else {
            self.resolve_cursor(request.cursor)
        };
        loop {
            let changes = self
                .backend
                .pull(account_id, cursor, 1, None, true, false)?;
            self.cursor = changes.next_cursor;
            if let Some(change) = changes.changes.first() {
                let event = SyncEvent {
                    cursor: changes.next_cursor,
                    change: change.clone(),
                };
                return Ok(vec![Frame::new(kind::EVENT, event.encode()?)]);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(vec![Frame::new(kind::CHANGES, changes.encode()?)]);
            }
            cursor = changes.next_cursor;
            std::thread::sleep((deadline - now).min(WATCH_POLL_INTERVAL));
        }
    }

    fn resolve_cursor(&self, requested: Cursor) -> Cursor {
        if requested.lane == 0 && self.acked_cursor.lane != 0 {
            Cursor {
                lane: self.acked_cursor.lane,
                seq: requested.seq,
                epoch: requested.epoch,
            }
        } else {
            requested
        }
    }
}

pub fn is_retryable(error: &SyncError) -> bool {
    match error {
        SyncError::Backend(message) => is_retryable_backend(message),
        _ => false,
    }
}

fn is_retryable_backend(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    [
        "unavailable",
        "temporar",
        "timeout",
        "timed out",
        "try again",
        "retry",
        "busy",
        "would block",
        "input/output",
        "io error",
        "connection",
        "eof",
        "resource",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub fn error_frame(code: u32, message: impl Into<String>) -> Frame {
    error_frame_retryable(code, message, false)
}

pub fn error_frame_retryable(code: u32, message: impl Into<String>, retryable: bool) -> Frame {
    let payload = SyncErrorPayload {
        error: ErrorResponse {
            code,
            message: message.into(),
            retryable,
        },
    };
    match payload.encode() {
        Ok(bytes) => Frame::new(kind::ERROR, bytes),
        Err(_) => Frame::new(kind::ERROR, Vec::new()),
    }
}

fn now_millis() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}
