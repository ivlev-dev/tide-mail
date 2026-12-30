pub mod backend;
pub mod client;
pub mod error;
pub mod session;

pub use backend::{AllowAllAuth, InMemoryBackend, SyncAuth, SyncBackend};
pub use client::{ClientEvent, ClientSession};
pub use error::SyncError;
pub use session::{
    PROTOCOL_VERSION, REQUIRED_CAPABILITIES, ServerSession, error_frame, error_frame_retryable,
    is_retryable,
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use silent_protocol::SilentProto;
    use tide_proto::{
        Cursor, Frame, MessageMeta, PutMessagePayload, SyncAuth as AuthPayload, SyncAuthOk,
        SyncHello, SyncOperation, SyncPing, SyncPushResult, capability, change_kind, frame::kind,
        op_kind, sync::SyncError as SyncErrorPayload,
    };

    use super::*;

    fn setup() -> (ServerSession, ClientSession, Arc<InMemoryBackend>, String) {
        let backend = Arc::new(InMemoryBackend::new());
        let server = ServerSession::new(backend.clone(), Arc::new(AllowAllAuth), "tide-server");
        let (client, hello) = ClientSession::new("device-1", "test");
        let mut server = server;
        let mut client = client;
        let frames = server.handle(hello);
        assert_eq!(
            client.handle(frames[0].clone()).unwrap().class_name(),
            "hello"
        );
        let auth = client.auth_frame("alice", "token", "device-1").unwrap();
        let frames = server.handle(auth);
        assert_eq!(
            client.handle(frames[0].clone()).unwrap().class_name(),
            "auth"
        );
        backend
            .seed_message(
                "alice",
                MessageMeta {
                    id: "m1".into(),
                    account_id: "alice".into(),
                    mailbox: "INBOX".into(),
                    subject: "Hello".into(),
                    date: 1_700_000_000_000,
                    ..MessageMeta::default()
                },
            )
            .unwrap();
        (server, client, backend, "alice".into())
    }

    fn hello_frame(version: u32, capabilities: u64) -> Frame {
        let hello = SyncHello {
            protocol_version: version,
            client_id: "device-1".into(),
            client_name: "test".into(),
            capabilities,
        };
        Frame::new(kind::HELLO, hello.encode().unwrap())
    }

    fn ping_frame(nonce: u64) -> Frame {
        Frame::new(kind::PING, SyncPing { nonce }.encode().unwrap())
    }

    fn error_payload(frame: &Frame) -> tide_proto::ErrorResponse {
        SyncErrorPayload::decode(&frame.payload).unwrap().error
    }

    trait EventClass {
        fn class_name(&self) -> &'static str;
    }

    impl EventClass for ClientEvent {
        fn class_name(&self) -> &'static str {
            match self {
                ClientEvent::Hello(_) => "hello",
                ClientEvent::Auth(_) => "auth",
                ClientEvent::Changes(_) => "changes",
                ClientEvent::Push(_) => "push",
                ClientEvent::Event(_) => "event",
                ClientEvent::Blob(_) => "blob",
                ClientEvent::Pong(_) => "pong",
                ClientEvent::Ping(_) => "ping",
                ClientEvent::Error(_) => "error",
            }
        }
    }

    trait ChangeClass {
        fn change_kind_name(&self) -> u32;
    }

    impl ChangeClass for tide_proto::SyncChange {
        fn change_kind_name(&self) -> u32 {
            self.kind
        }
    }

    #[test]
    fn pull_changes() {
        let (mut server, mut client, _, _) = setup();
        let request = client.pull_frame_for("alice", 10, None).unwrap();
        let frames = server.handle(request);
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => {
                assert_eq!(changes.changes.len(), 1);
                assert_eq!(changes.changes[0].change_kind_name(), change_kind::UPSERT);
                assert_eq!(
                    changes.next_cursor,
                    Cursor {
                        lane: 1,
                        seq: 1,
                        epoch: 0
                    }
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn push_is_idempotent_and_pull_sees_it() {
        let (mut server, mut client, _, _) = setup();
        let meta = MessageMeta {
            id: "m2".into(),
            account_id: "alice".into(),
            mailbox: "INBOX".into(),
            subject: "Second".into(),
            ..MessageMeta::default()
        };
        let operation = SyncOperation {
            kind: op_kind::PUT_MESSAGE,
            message_id: "m2".into(),
            flags: 0,
            mailbox: String::new(),
            payload: meta.encode().unwrap(),
        };
        let request = client
            .push_frame("alice", "txn-1", vec![operation.clone()])
            .unwrap();
        let frames = server.handle(request);
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Push(result) => {
                assert_eq!(result.applied, 1);
                assert_eq!(result.cursor.seq, 2);
            }
            other => panic!("unexpected {other:?}"),
        }
        let request = client
            .push_frame("alice", "txn-1", vec![operation])
            .unwrap();
        let frames = server.handle(request);
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Push(result) => assert_eq!(result.applied, 1),
            other => panic!("unexpected {other:?}"),
        }
        let request = client
            .pull_frame_at(
                "alice",
                Cursor {
                    lane: 1,
                    seq: 0,
                    epoch: 0,
                },
                10,
                None,
            )
            .unwrap();
        let frames = server.handle(request);
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => assert_eq!(changes.changes.len(), 2),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn flags_and_delete() {
        let (mut server, mut client, _, _) = setup();
        let flags = SyncOperation {
            kind: op_kind::FLAGS,
            message_id: "m1".into(),
            flags: 1,
            mailbox: String::new(),
            payload: Vec::new(),
        };
        let request = client
            .push_frame("alice", "txn-flags", vec![flags])
            .unwrap();
        let frames = server.handle(request);
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Push(_)
        ));
        let delete = SyncOperation {
            kind: op_kind::DELETE,
            message_id: "m1".into(),
            flags: 0,
            mailbox: String::new(),
            payload: Vec::new(),
        };
        let request = client
            .push_frame("alice", "txn-delete", vec![delete])
            .unwrap();
        let frames = server.handle(request);
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Push(_)
        ));
        let request = client
            .pull_frame_at(
                "alice",
                Cursor {
                    lane: 1,
                    seq: 0,
                    epoch: 0,
                },
                10,
                None,
            )
            .unwrap();
        let frames = server.handle(request);
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => {
                assert_eq!(changes.changes.len(), 2);
                assert_eq!(changes.changes[1].flags, Some(1));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_pull_for_other_account() {
        let (mut server, mut client, _, _) = setup();
        let request = client.pull_frame_for("bob", 10, None).unwrap();
        let frames = server.handle(request);
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Error(error) => assert_eq!(error.code, 401),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn watch_returns_event_or_empty_changes() {
        let (mut server, mut client, backend, _) = setup();
        let request = client.watch_frame("alice", 100).unwrap();
        let frames = server.handle(request);
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Event(_)
        ));
        let request = client.watch_frame("alice", 100).unwrap();
        let frames = server.handle(request);
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Changes(_)
        ));
        backend
            .seed_message(
                "alice",
                MessageMeta {
                    id: "m3".into(),
                    account_id: "alice".into(),
                    ..MessageMeta::default()
                },
            )
            .unwrap();
        let request = client.watch_frame("alice", 100).unwrap();
        let frames = server.handle(request);
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Event(_)
        ));
    }

    #[test]
    fn watch_waits_for_timeout_and_returns_empty_changes() {
        let (mut server, mut client, _, _) = setup();
        let frames = server.handle(client.pull_frame(10).unwrap());
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Changes(_)
        ));
        let started = Instant::now();
        let frames = server.handle(client.watch_frame("alice", 60).unwrap());
        let elapsed = started.elapsed();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, kind::CHANGES);
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => assert!(changes.changes.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
        assert!(elapsed >= Duration::from_millis(50), "elapsed {elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "elapsed {elapsed:?}");
    }

    #[test]
    fn watch_delivers_deleted_changes() {
        let (mut server, mut client, _, _) = setup();
        let frames = server.handle(client.pull_frame(10).unwrap());
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Changes(_)
        ));
        let delete = SyncOperation {
            kind: op_kind::DELETE,
            message_id: "m1".into(),
            ..SyncOperation::default()
        };
        let frames = server.handle(client.push_frame("alice", "txn-del", vec![delete]).unwrap());
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Push(_)
        ));
        client.set_cursor(Cursor {
            lane: 1,
            seq: 1,
            epoch: 0,
        });
        let frames = server.handle(client.watch_frame("alice", 80).unwrap());
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Event(event) => {
                assert!(event.change.deleted);
                assert_eq!(event.change.kind, change_kind::DELETE);
                assert_eq!(event.cursor.seq, 2);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn ack_persists_cursor_and_is_confirmed() {
        let (mut server, mut client, backend, _) = setup();
        let frames = server.handle(
            client
                .pull_frame_at(
                    "alice",
                    Cursor {
                        lane: 1,
                        seq: 0,
                        epoch: 0,
                    },
                    10,
                    None,
                )
                .unwrap(),
        );
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Changes(_)
        ));
        let frames = server.handle(client.ack_frame("alice").unwrap());
        assert_eq!(frames.len(), 1);
        assert_eq!(
            server.acked_cursor(),
            Cursor {
                lane: 1,
                seq: 1,
                epoch: 0
            }
        );
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => {
                assert!(changes.changes.is_empty());
                assert_eq!(
                    changes.next_cursor,
                    Cursor {
                        lane: 1,
                        seq: 1,
                        epoch: 0
                    }
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        backend
            .seed_message(
                "alice",
                MessageMeta {
                    id: "m2".into(),
                    account_id: "alice".into(),
                    ..MessageMeta::default()
                },
            )
            .unwrap();
        let frames = server.handle(
            client
                .pull_frame_at("alice", Cursor::default(), 10, None)
                .unwrap(),
        );
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => {
                assert_eq!(changes.changes.len(), 2);
                assert!(
                    changes
                        .changes
                        .iter()
                        .any(|change| change.message_id == "m2")
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn pull_include_bodies_returns_raw_payload() {
        let (mut server, mut client, backend, _) = setup();
        backend
            .seed_message_with_raw(
                "alice",
                MessageMeta {
                    id: "m9".into(),
                    account_id: "alice".into(),
                    mailbox: "INBOX".into(),
                    ..MessageMeta::default()
                },
                b"raw-m9".to_vec(),
            )
            .unwrap();
        let frames = server.handle(
            client
                .pull_frame_at_with("alice", Cursor::default(), 10, None, false, true)
                .unwrap(),
        );
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => {
                let m9 = changes
                    .changes
                    .iter()
                    .find(|change| change.message_id == "m9")
                    .expect("m9 change");
                assert_eq!(m9.payload, b"raw-m9");
                let m1 = changes
                    .changes
                    .iter()
                    .find(|change| change.message_id == "m1")
                    .expect("m1 change");
                assert!(m1.payload.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
        let frames = server.handle(
            client
                .pull_frame_at("alice", Cursor::default(), 10, None)
                .unwrap(),
        );
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => {
                let m9 = changes
                    .changes
                    .iter()
                    .find(|change| change.message_id == "m9")
                    .expect("m9 change");
                assert!(m9.payload.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn push_stores_raw_for_include_bodies() {
        let (mut server, mut client, _, _) = setup();
        let raw = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Body\r\n\r\nbody";
        let payload = PutMessagePayload {
            account_id: "alice".into(),
            flags: 0,
            mailbox: "INBOX".into(),
            message_id: "m7".into(),
            raw: raw.to_vec(),
        };
        let operation = SyncOperation {
            kind: op_kind::PUT_MESSAGE,
            message_id: "m7".into(),
            mailbox: "INBOX".into(),
            payload: payload.encode().unwrap(),
            ..SyncOperation::default()
        };
        let frames = server.handle(
            client
                .push_frame("alice", "txn-raw", vec![operation])
                .unwrap(),
        );
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Push(result) => assert_eq!(result.applied, 1),
            other => panic!("unexpected {other:?}"),
        }
        let frames = server.handle(
            client
                .pull_frame_at_with(
                    "alice",
                    Cursor {
                        lane: 1,
                        seq: 0,
                        epoch: 0,
                    },
                    10,
                    None,
                    false,
                    true,
                )
                .unwrap(),
        );
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => {
                let m7 = changes
                    .changes
                    .iter()
                    .find(|change| change.message_id == "m7")
                    .expect("m7 change");
                assert_eq!(m7.payload, raw);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn pull_include_deleted_controls_delete_visibility() {
        let (mut server, mut client, _, _) = setup();
        let delete = SyncOperation {
            kind: op_kind::DELETE,
            message_id: "m1".into(),
            ..SyncOperation::default()
        };
        let frames = server.handle(client.push_frame("alice", "txn-del", vec![delete]).unwrap());
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Push(_)
        ));
        let frames = server.handle(
            client
                .pull_frame_at_with("alice", Cursor::default(), 10, None, true, false)
                .unwrap(),
        );
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => {
                assert_eq!(changes.changes.len(), 2);
                assert!(changes.changes[1].deleted);
            }
            other => panic!("unexpected {other:?}"),
        }
        let frames = server.handle(
            client
                .pull_frame_at_with("alice", Cursor::default(), 10, None, false, false)
                .unwrap(),
        );
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Changes(changes) => assert_eq!(changes.changes.len(), 1),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn in_memory_push_checks_account_and_existence() {
        let backend = InMemoryBackend::new();
        backend
            .seed_message(
                "alice",
                MessageMeta {
                    id: "m1".into(),
                    account_id: "alice".into(),
                    ..MessageMeta::default()
                },
            )
            .unwrap();
        let foreign = SyncOperation {
            kind: op_kind::PUT_MESSAGE,
            message_id: "m2".into(),
            payload: MessageMeta {
                id: "m2".into(),
                account_id: "bob".into(),
                ..MessageMeta::default()
            }
            .encode()
            .unwrap(),
            ..SyncOperation::default()
        };
        let result = backend.push("alice", "t-foreign", vec![foreign]).unwrap();
        assert_eq!(result.applied, 0);
        assert_eq!(result.rejected[0].code, 403);
        for operation in [
            SyncOperation {
                kind: op_kind::FLAGS,
                message_id: "missing".into(),
                flags: 1,
                ..SyncOperation::default()
            },
            SyncOperation {
                kind: op_kind::DELETE,
                message_id: "missing".into(),
                ..SyncOperation::default()
            },
            SyncOperation {
                kind: op_kind::MOVE,
                message_id: "missing".into(),
                mailbox: "Archive".into(),
                ..SyncOperation::default()
            },
        ] {
            let result = backend
                .push("alice", &format!("t-{}", operation.kind), vec![operation])
                .unwrap();
            assert_eq!(result.applied, 0);
            assert_eq!(result.rejected[0].code, 404);
        }
        let move_known = SyncOperation {
            kind: op_kind::MOVE,
            message_id: "m1".into(),
            mailbox: "Archive".into(),
            ..SyncOperation::default()
        };
        let result = backend.push("alice", "t-move", vec![move_known]).unwrap();
        assert_eq!(result.applied, 1);
        assert!(result.rejected.is_empty());
    }

    #[test]
    fn txn_cache_respects_ttl() {
        let backend = InMemoryBackend::new().with_txn_policy(0, 16);
        backend
            .seed_message(
                "alice",
                MessageMeta {
                    id: "m1".into(),
                    account_id: "alice".into(),
                    ..MessageMeta::default()
                },
            )
            .unwrap();
        let flags = SyncOperation {
            kind: op_kind::FLAGS,
            message_id: "m1".into(),
            flags: 1,
            ..SyncOperation::default()
        };
        let first = backend.push("alice", "txn", vec![flags]).unwrap();
        assert_eq!(first.applied, 1);
        let unknown = SyncOperation {
            kind: 99,
            message_id: "m1".into(),
            ..SyncOperation::default()
        };
        let second = backend.push("alice", "txn", vec![unknown.clone()]).unwrap();
        assert_eq!(second.applied, 0);
        assert_eq!(second.rejected.len(), 1);

        let cached = InMemoryBackend::new();
        cached
            .seed_message(
                "alice",
                MessageMeta {
                    id: "m1".into(),
                    account_id: "alice".into(),
                    ..MessageMeta::default()
                },
            )
            .unwrap();
        let first = cached
            .push(
                "alice",
                "txn",
                vec![SyncOperation {
                    kind: op_kind::FLAGS,
                    message_id: "m1".into(),
                    flags: 1,
                    ..SyncOperation::default()
                }],
            )
            .unwrap();
        assert_eq!(first.applied, 1);
        let second = cached.push("alice", "txn", vec![unknown]).unwrap();
        assert_eq!(second.applied, 1);
        assert!(second.rejected.is_empty());
    }

    #[test]
    fn txn_cache_respects_limit() {
        let backend = InMemoryBackend::new().with_txn_policy(3600, 2);
        for txn in ["t1", "t2", "t3"] {
            backend.push("alice", txn, Vec::new()).unwrap();
        }
        assert_eq!(backend.txn_cache_len(), 2);
    }

    #[test]
    fn blob_edge_cases() {
        let backend = InMemoryBackend::new();
        backend.store_blob("alice", "m1", "a1", b"hello".to_vec());
        let at_end = backend.fetch_blob("alice", "m1", "a1", 5, 10).unwrap();
        assert!(at_end.data.is_empty());
        assert!(at_end.eof);
        let empty = backend.fetch_blob("alice", "m1", "a1", 0, 0).unwrap();
        assert!(empty.data.is_empty());
        assert!(!empty.eof);
        let empty_mid = backend.fetch_blob("alice", "m1", "a1", 2, 0).unwrap();
        assert!(empty_mid.data.is_empty());
        assert!(!empty_mid.eof);
        assert!(backend.fetch_blob("alice", "m1", "a1", 6, 1).is_err());
        let full = backend
            .fetch_blob("alice", "m1", "a1", 0, u32::MAX)
            .unwrap();
        assert_eq!(full.data, b"hello");
        assert!(full.eof);
    }

    #[test]
    fn hello_requires_capabilities_and_supported_version() {
        let backend: Arc<dyn SyncBackend> = Arc::new(InMemoryBackend::new());
        let mut server = ServerSession::new(backend, Arc::new(AllowAllAuth), "tide-server");
        let frames = server.handle(hello_frame(1, capability::PUSH | capability::WATCH));
        let error = error_payload(&frames[0]);
        assert_eq!(error.code, 409);
        assert_eq!(server.state(), "await_hello");
        let frames = server.handle(hello_frame(3, REQUIRED_CAPABILITIES));
        let error = error_payload(&frames[0]);
        assert_eq!(error.code, 409);
        let frames = server.handle(hello_frame(2, REQUIRED_CAPABILITIES));
        assert_eq!(frames[0].kind, kind::HELLO_OK);
        assert_eq!(server.state(), "await_auth");
    }

    struct FailingBackend;

    impl SyncBackend for FailingBackend {
        fn cursor(&self, _account_id: &str) -> Result<Cursor, SyncError> {
            Ok(Cursor::default())
        }

        fn pull(
            &self,
            _account_id: &str,
            _cursor: Cursor,
            _limit: u32,
            _mailbox: Option<&str>,
            _include_deleted: bool,
            _include_bodies: bool,
        ) -> Result<tide_proto::SyncChanges, SyncError> {
            Err(SyncError::Backend("storage unavailable".into()))
        }

        fn push(
            &self,
            _account_id: &str,
            _txn_id: &str,
            _operations: Vec<SyncOperation>,
        ) -> Result<SyncPushResult, SyncError> {
            Err(SyncError::Backend("storage unavailable".into()))
        }

        fn fetch_blob(
            &self,
            _account_id: &str,
            _message_id: &str,
            _attachment_id: &str,
            _offset: u64,
            _length: u32,
        ) -> Result<tide_proto::BlobChunk, SyncError> {
            Err(SyncError::Backend("storage unavailable".into()))
        }
    }

    #[test]
    fn transient_backend_errors_are_retryable() {
        assert!(is_retryable(&SyncError::Backend(
            "storage unavailable".into()
        )));
        assert!(is_retryable(&SyncError::Backend(
            "io error: connection reset".into()
        )));
        assert!(!is_retryable(&SyncError::Backend("blob not found".into())));
        assert!(!is_retryable(&SyncError::Unauthorized("no".into())));

        let backend: Arc<dyn SyncBackend> = Arc::new(FailingBackend);
        let mut server = ServerSession::new(backend, Arc::new(AllowAllAuth), "tide-server");
        server.handle(hello_frame(2, REQUIRED_CAPABILITIES));
        let auth = AuthPayload {
            account_id: "alice".into(),
            token: "token".into(),
            device_id: "device".into(),
        };
        let frames = server.handle(Frame::new(kind::AUTH, auth.encode().unwrap()));
        assert_eq!(frames[0].kind, kind::AUTH_OK);
        let pull = tide_proto::SyncPull {
            account_id: "alice".into(),
            limit: 10,
            ..tide_proto::SyncPull::default()
        };
        let frames = server.handle(Frame::new(kind::PULL, pull.encode().unwrap()));
        let error = error_payload(&frames[0]);
        assert_eq!(error.code, 503);
        assert!(error.retryable);
    }

    #[test]
    fn client_handles_ping_in_any_state() {
        let (mut client, _hello) = ClientSession::new("device-1", "test");
        match client.handle(ping_frame(7)).unwrap() {
            ClientEvent::Ping(ping) => assert_eq!(ping.nonce, 7),
            other => panic!("unexpected {other:?}"),
        }
        let (event, reply) = client.handle_with_reply(ping_frame(9)).unwrap();
        assert!(matches!(event, ClientEvent::Ping(ping) if ping.nonce == 9));
        let reply = reply.expect("pong reply");
        assert_eq!(reply.kind, kind::PONG);
        assert_eq!(
            SyncPing::decode(&reply.payload).unwrap(),
            SyncPing { nonce: 9 }
        );
        assert_eq!(client.keepalive_frame(11).unwrap().kind, kind::PING);
        assert!(!client.is_ready());

        let mut server = ServerSession::new(
            Arc::new(InMemoryBackend::new()),
            Arc::new(AllowAllAuth),
            "tide-server",
        );
        let frames = server.handle(ping_frame(3));
        assert_eq!(frames[0].kind, kind::PONG);
        assert_eq!(server.state(), "await_hello");
    }

    #[test]
    fn client_rejects_account_and_txn_mismatch() {
        let (_, mut client, backend, _) = setup();
        let mut fresh = ServerSession::new(backend, Arc::new(AllowAllAuth), "tide-server-2");
        let (mut other, hello) = ClientSession::new("device-2", "test");
        let frames = fresh.handle(hello);
        other.handle(frames[0].clone()).unwrap();
        other.auth_frame("alice", "token", "device-2").unwrap();
        let auth_ok = SyncAuthOk {
            account_id: "bob".into(),
            cursor: Cursor::default(),
        };
        let result = other.handle(Frame::new(kind::AUTH_OK, auth_ok.encode().unwrap()));
        assert!(matches!(result, Err(SyncError::Unauthorized(_))));

        client
            .push_frame("alice", "txn-expected", Vec::new())
            .unwrap();
        let push_ok = SyncPushResult {
            txn_id: "txn-other".into(),
            applied: 0,
            rejected: Vec::new(),
            cursor: Cursor {
                lane: 1,
                seq: 1,
                epoch: 0,
            },
        };
        let result = client.handle(Frame::new(kind::PUSH_OK, push_ok.encode().unwrap()));
        assert!(matches!(result, Err(SyncError::InvalidState(_))));
    }

    #[test]
    fn client_reconnects_and_resumes() {
        let (mut server, mut client, backend, _) = setup();
        let frames = server.handle(client.pull_frame(10).unwrap());
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Changes(_)
        ));
        assert_eq!(
            client.cursor(),
            Cursor {
                lane: 1,
                seq: 1,
                epoch: 0
            }
        );
        let hello = client.hello_frame();
        assert_eq!(hello.kind, kind::HELLO);
        let mut server = ServerSession::new(backend, Arc::new(AllowAllAuth), "tide-server-2");
        let frames = server.handle(hello);
        assert!(matches!(
            client.handle(frames[0].clone()).unwrap(),
            ClientEvent::Hello(_)
        ));
        let auth = client.resume_frame().unwrap();
        let frames = server.handle(auth);
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Auth(auth) => assert_eq!(
                auth.cursor,
                Cursor {
                    lane: 1,
                    seq: 1,
                    epoch: 0
                }
            ),
            other => panic!("unexpected {other:?}"),
        }
        assert!(client.is_ready());
    }

    #[test]
    fn blob_range() {
        let (mut server, mut client, backend, _) = setup();
        backend.store_blob("alice", "m1", "a1", b"hello world".to_vec());
        let request = client.blob_frame("alice", "m1", "a1", 6, 5).unwrap();
        let frames = server.handle(request);
        match client.handle(frames[0].clone()).unwrap() {
            ClientEvent::Blob(chunk) => {
                assert_eq!(chunk.data, b"world");
                assert!(chunk.eof);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
