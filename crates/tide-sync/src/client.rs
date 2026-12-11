use parking_lot::Mutex;
use silent_protocol::SilentProto;
use tide_proto::{
    BlobChunk, BlobRequest, Cursor, ErrorResponse, Frame, SyncAck, SyncAuth, SyncAuthOk,
    SyncChanges, SyncEvent, SyncHello, SyncHelloOk, SyncPing, SyncPong, SyncPull, SyncPush,
    SyncPushResult, SyncWatch, capability, frame::kind, sync::SyncError as SyncErrorPayload,
};

use crate::SyncError;

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    Hello(SyncHelloOk),
    Auth(SyncAuthOk),
    Changes(SyncChanges),
    Push(SyncPushResult),
    Event(SyncEvent),
    Blob(BlobChunk),
    Pong(SyncPong),
    Ping(SyncPing),
    Error(ErrorResponse),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientState {
    AwaitHello,
    AwaitAuth,
    Ready,
}

pub struct ClientSession {
    client_id: String,
    client_name: String,
    state: ClientState,
    cursor: Cursor,
    server_id: Option<String>,
    account_id: Option<String>,
    token: Option<String>,
    device_id: Option<String>,
    pending_txn: Mutex<Option<String>>,
}

impl ClientSession {
    pub fn new(client_id: impl Into<String>, client_name: impl Into<String>) -> (Self, Frame) {
        let client_id = client_id.into();
        let client_name = client_name.into();
        let frame = hello_frame_for(&client_id, &client_name);
        (
            Self {
                client_id,
                client_name,
                state: ClientState::AwaitHello,
                cursor: Cursor::default(),
                server_id: None,
                account_id: None,
                token: None,
                device_id: None,
                pending_txn: Mutex::new(None),
            },
            frame,
        )
    }

    pub fn cursor(&self) -> Cursor {
        self.cursor
    }

    pub fn set_cursor(&mut self, cursor: Cursor) {
        self.cursor = cursor;
    }

    pub fn server_id(&self) -> Option<&str> {
        self.server_id.as_deref()
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn is_ready(&self) -> bool {
        self.state == ClientState::Ready
    }

    pub fn hello_frame(&mut self) -> Frame {
        self.state = ClientState::AwaitHello;
        self.server_id = None;
        hello_frame_for(&self.client_id, &self.client_name)
    }

    pub fn resume_frame(&mut self) -> Result<Frame, SyncError> {
        if self.state != ClientState::AwaitAuth {
            return Err(SyncError::InvalidState("expected HELLO_OK first".into()));
        }
        let account_id = self
            .account_id
            .clone()
            .ok_or_else(|| SyncError::InvalidState("no account for resume".into()))?;
        let token = self
            .token
            .clone()
            .ok_or_else(|| SyncError::InvalidState("no token for resume".into()))?;
        let device_id = self.device_id.clone().unwrap_or_default();
        let auth = SyncAuth {
            account_id,
            token,
            device_id,
        };
        Ok(Frame::new(kind::AUTH, auth.encode()?))
    }

    pub fn auth_frame(
        &mut self,
        account_id: impl Into<String>,
        token: impl Into<String>,
        device_id: impl Into<String>,
    ) -> Result<Frame, SyncError> {
        if self.state != ClientState::AwaitAuth {
            return Err(SyncError::InvalidState("expected HELLO_OK first".into()));
        }
        let account_id = account_id.into();
        let token = token.into();
        let device_id = device_id.into();
        self.account_id = Some(account_id.clone());
        self.token = Some(token.clone());
        self.device_id = Some(device_id.clone());
        let auth = SyncAuth {
            account_id,
            token,
            device_id,
        };
        Ok(Frame::new(kind::AUTH, auth.encode()?))
    }

    pub fn pull_frame(&self, limit: u32) -> Result<Frame, SyncError> {
        self.pull_frame_with(limit, None, false, false)
    }

    pub fn pull_frame_with(
        &self,
        limit: u32,
        mailbox: Option<String>,
        include_deleted: bool,
        include_bodies: bool,
    ) -> Result<Frame, SyncError> {
        self.require_ready()?;
        let request = SyncPull {
            account_id: self.account_id.clone().unwrap_or_default(),
            cursor: self.cursor,
            limit,
            mailbox,
            include_deleted,
            include_bodies,
        };
        Ok(Frame::new(kind::PULL, request.encode()?))
    }

    pub fn pull_frame_for(
        &self,
        account_id: impl Into<String>,
        limit: u32,
        mailbox: Option<String>,
    ) -> Result<Frame, SyncError> {
        self.pull_frame_at(account_id, self.cursor, limit, mailbox)
    }

    pub fn pull_frame_at(
        &self,
        account_id: impl Into<String>,
        cursor: Cursor,
        limit: u32,
        mailbox: Option<String>,
    ) -> Result<Frame, SyncError> {
        self.pull_frame_at_with(account_id, cursor, limit, mailbox, false, false)
    }

    pub fn pull_frame_at_with(
        &self,
        account_id: impl Into<String>,
        cursor: Cursor,
        limit: u32,
        mailbox: Option<String>,
        include_deleted: bool,
        include_bodies: bool,
    ) -> Result<Frame, SyncError> {
        self.require_ready()?;
        let request = SyncPull {
            account_id: account_id.into(),
            cursor,
            limit,
            mailbox,
            include_deleted,
            include_bodies,
        };
        Ok(Frame::new(kind::PULL, request.encode()?))
    }

    pub fn push_frame(
        &self,
        account_id: impl Into<String>,
        txn_id: impl Into<String>,
        operations: Vec<tide_proto::SyncOperation>,
    ) -> Result<Frame, SyncError> {
        self.require_ready()?;
        let txn_id = txn_id.into();
        *self.pending_txn.lock() = Some(txn_id.clone());
        let request = SyncPush {
            account_id: account_id.into(),
            txn_id,
            operations,
        };
        Ok(Frame::new(kind::PUSH, request.encode()?))
    }

    pub fn ack_frame(&self, account_id: impl Into<String>) -> Result<Frame, SyncError> {
        self.require_ready()?;
        let request = SyncAck {
            account_id: account_id.into(),
            cursor: self.cursor,
        };
        Ok(Frame::new(kind::ACK, request.encode()?))
    }

    pub fn watch_frame(
        &self,
        account_id: impl Into<String>,
        timeout_ms: u32,
    ) -> Result<Frame, SyncError> {
        self.require_ready()?;
        let request = SyncWatch {
            account_id: account_id.into(),
            cursor: self.cursor,
            timeout_ms,
        };
        Ok(Frame::new(kind::WATCH, request.encode()?))
    }

    pub fn blob_frame(
        &self,
        account_id: impl Into<String>,
        message_id: impl Into<String>,
        attachment_id: impl Into<String>,
        offset: u64,
        length: u32,
    ) -> Result<Frame, SyncError> {
        self.require_ready()?;
        let request = BlobRequest {
            account_id: account_id.into(),
            message_id: message_id.into(),
            attachment_id: attachment_id.into(),
            offset,
            length,
        };
        Ok(Frame::new(kind::BLOB_REQUEST, request.encode()?))
    }

    pub fn ping_frame(&self, nonce: u64) -> Result<Frame, SyncError> {
        self.require_ready()?;
        Ok(Frame::new(kind::PING, SyncPing { nonce }.encode()?))
    }

    pub fn keepalive_frame(&self, nonce: u64) -> Result<Frame, SyncError> {
        Ok(Frame::new(kind::PING, SyncPing { nonce }.encode()?))
    }

    pub fn handle(&mut self, frame: Frame) -> Result<ClientEvent, SyncError> {
        if frame.kind == kind::ERROR {
            let payload = SyncErrorPayload::decode(&frame.payload)?;
            return Ok(ClientEvent::Error(payload.error));
        }
        if frame.kind == kind::PING {
            let ping = SyncPing::decode(&frame.payload)?;
            return Ok(ClientEvent::Ping(ping));
        }
        match self.state {
            ClientState::AwaitHello => {
                if frame.kind != kind::HELLO_OK {
                    return Err(SyncError::InvalidState("expected HELLO_OK".into()));
                }
                let hello = SyncHelloOk::decode(&frame.payload)?;
                if hello.protocol_version != super::session::PROTOCOL_VERSION {
                    return Err(SyncError::InvalidState(format!(
                        "unsupported protocol version {}",
                        hello.protocol_version
                    )));
                }
                self.server_id = Some(hello.server_id.clone());
                self.state = ClientState::AwaitAuth;
                Ok(ClientEvent::Hello(hello))
            }
            ClientState::AwaitAuth => {
                if frame.kind != kind::AUTH_OK {
                    return Err(SyncError::InvalidState("expected AUTH_OK".into()));
                }
                let auth = SyncAuthOk::decode(&frame.payload)?;
                match self.account_id.as_deref() {
                    Some(expected) if expected == auth.account_id => {}
                    _ => return Err(SyncError::Unauthorized("account mismatch".into())),
                }
                self.cursor = auth.cursor;
                self.state = ClientState::Ready;
                Ok(ClientEvent::Auth(auth))
            }
            ClientState::Ready => match frame.kind {
                kind::CHANGES => {
                    let changes = SyncChanges::decode(&frame.payload)?;
                    self.cursor = changes.next_cursor;
                    Ok(ClientEvent::Changes(changes))
                }
                kind::PUSH_OK => {
                    let result = SyncPushResult::decode(&frame.payload)?;
                    let expected = self.pending_txn.lock().clone();
                    if let Some(expected) = expected {
                        if !expected.is_empty() && expected != result.txn_id {
                            return Err(SyncError::InvalidState(format!(
                                "transaction mismatch: expected {expected}, got {}",
                                result.txn_id
                            )));
                        }
                    }
                    self.cursor = result.cursor;
                    Ok(ClientEvent::Push(result))
                }
                kind::EVENT => {
                    let event = SyncEvent::decode(&frame.payload)?;
                    self.cursor = event.cursor;
                    Ok(ClientEvent::Event(event))
                }
                kind::BLOB_CHUNK => {
                    let chunk = BlobChunk::decode(&frame.payload)?;
                    Ok(ClientEvent::Blob(chunk))
                }
                kind::PONG => {
                    let pong = SyncPong::decode(&frame.payload)?;
                    Ok(ClientEvent::Pong(pong))
                }
                _ => Err(SyncError::UnknownFrame(frame.kind)),
            },
        }
    }

    pub fn handle_with_reply(
        &mut self,
        frame: Frame,
    ) -> Result<(ClientEvent, Option<Frame>), SyncError> {
        if frame.kind == kind::PING {
            let ping = SyncPing::decode(&frame.payload)?;
            let reply = Frame::new(kind::PONG, SyncPong { nonce: ping.nonce }.encode()?);
            return Ok((ClientEvent::Ping(ping), Some(reply)));
        }
        let event = self.handle(frame)?;
        Ok((event, None))
    }

    fn require_ready(&self) -> Result<(), SyncError> {
        if self.state == ClientState::Ready {
            Ok(())
        } else {
            Err(SyncError::InvalidState("not authenticated".into()))
        }
    }
}

fn hello_frame_for(client_id: &str, client_name: &str) -> Frame {
    let hello = SyncHello {
        protocol_version: super::session::PROTOCOL_VERSION,
        client_id: client_id.to_string(),
        client_name: client_name.to_string(),
        capabilities: capability::PUSH | capability::WATCH | capability::BLOBS,
    };
    match hello.encode() {
        Ok(payload) => Frame::new(kind::HELLO, payload),
        Err(_) => Frame::new(kind::HELLO, Vec::new()),
    }
}
