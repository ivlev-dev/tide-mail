use silent_protocol::SilentProto;
use std::sync::Arc;

use futures::FutureExt;
use monoio::net::{TcpListener, TcpStream};
use parking_lot::RwLock;
use tide_proto::{
    BlobChunk, Cursor, Frame, PutMessagePayload, SyncChanges, SyncOperation, SyncPushResult,
    SyncReject,
    frame::{frame_length, kind},
    op_kind,
};
use tide_store::{Db, validate_folder_name};
use tide_sync::{ServerSession, SyncBackend, SyncError, backend::SyncAuth as AuthProvider};

use crate::app::App;
use crate::convert::change_to_sync;
use crate::net::{BufferedConn, Conn, accept_tls};
use crate::shutdown;
use crate::virus_scan::VirusScanner;

const TRANSACTION_TTL_SECS: i64 = 3600;
const TRANSACTION_LIMIT: usize = 4096;
const MAX_SYNC_ID_LEN: usize = 256;
const MAX_SYNC_FOLDER_LEN: usize = 255;
const MAX_TXN_ID_LEN: usize = 128;
const MAX_INCLUDE_BODIES: usize = 128;
const MAX_INCLUDE_BODIES_BYTES: usize = 8 * 1024 * 1024;

fn epoch_hash(epoch: [u8; 16]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&epoch[..8]);
    u64::from_le_bytes(bytes)
        ^ u64::from_be_bytes([
            epoch[8], epoch[9], epoch[10], epoch[11], epoch[12], epoch[13], epoch[14], epoch[15],
        ])
}

fn validate_sync_id(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_SYNC_ID_LEN || value.chars().any(char::is_control) {
        return Err("invalid message id".into());
    }
    Ok(())
}

fn validate_sync_folder(value: &str) -> Result<(), String> {
    if value.len() > MAX_SYNC_FOLDER_LEN {
        return Err("invalid folder name".into());
    }
    validate_folder_name(value)
}

fn validate_txn_id(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_TXN_ID_LEN || value.chars().any(char::is_control) {
        return Err("invalid transaction id".into());
    }
    Ok(())
}

fn include_bodies_within_limits(count: usize, total: usize, raw_len: usize) -> bool {
    count < MAX_INCLUDE_BODIES && total.saturating_add(raw_len) <= MAX_INCLUDE_BODIES_BYTES
}

fn store_transaction(
    transactions: &mut std::collections::HashMap<String, (i64, SyncPushResult)>,
    key: String,
    created_at: i64,
    result: SyncPushResult,
    now: i64,
    limit: usize,
) {
    let limit = limit.max(1);
    transactions.retain(|_, (created, _)| now - *created <= TRANSACTION_TTL_SECS);
    while transactions.len() >= limit {
        let Some(oldest) = transactions
            .iter()
            .min_by_key(|(_, (created, _))| *created)
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        transactions.remove(&oldest);
    }
    transactions.insert(key, (created_at, result));
}

pub struct StoreSyncBackend {
    db: Db,
    antivirus: Option<Arc<VirusScanner>>,
    transactions: RwLock<std::collections::HashMap<String, (i64, SyncPushResult)>>,
}

impl StoreSyncBackend {
    pub fn new(db: Db, antivirus: Option<Arc<VirusScanner>>) -> Arc<Self> {
        Arc::new(Self {
            db,
            antivirus,
            transactions: RwLock::new(std::collections::HashMap::new()),
        })
    }
}

impl SyncBackend for StoreSyncBackend {
    fn cursor(&self, account_id: &str) -> Result<Cursor, SyncError> {
        let cursor = self.db.sync_cursor(account_id);
        Ok(Cursor {
            lane: u32::from(cursor.lane),
            seq: cursor.seq,
            epoch: epoch_hash(cursor.epoch),
        })
    }

    fn pull(
        &self,
        account_id: &str,
        cursor: Cursor,
        limit: u32,
        mailbox: Option<&str>,
        include_deleted: bool,
        include_bodies: bool,
    ) -> Result<SyncChanges, SyncError> {
        futures::executor::block_on(self.db.wait_applied())
            .map_err(|error| SyncError::Backend(error.to_string()))?;
        let current = self.db.sync_cursor(account_id);
        let current_epoch = epoch_hash(current.epoch);
        if cursor.epoch != 0 && cursor.epoch != current_epoch {
            return Err(SyncError::InvalidState(
                "change history epoch changed; resync from cursor 0".into(),
            ));
        }
        let page = self.db.sync_changes(account_id, cursor.seq, limit);
        if page.history_lost {
            return Err(SyncError::InvalidState(
                "change history was truncated; resync from cursor 0".into(),
            ));
        }
        let mut changes = Vec::new();
        let mut bodies_count = 0usize;
        let mut bodies_bytes = 0usize;
        for entry in &page.entries {
            if !include_deleted && entry.deleted {
                continue;
            }
            if let Some(mailbox) = mailbox {
                if entry.mailbox != mailbox {
                    continue;
                }
            }
            let mut change = change_to_sync(entry);
            if include_bodies && !entry.deleted {
                if let Ok(Some(message)) = self.db.render_message(&entry.message_id) {
                    if !include_bodies_within_limits(bodies_count, bodies_bytes, message.raw.len())
                    {
                        return Err(SyncError::Backend("include_bodies limit exceeded".into()));
                    }
                    bodies_count += 1;
                    bodies_bytes = bodies_bytes.saturating_add(message.raw.len());
                    change.payload = message.raw;
                }
            }
            changes.push(change);
        }
        Ok(SyncChanges {
            next_cursor: Cursor {
                lane: cursor.lane,
                seq: page.next_seq,
                epoch: current_epoch,
            },
            changes,
            has_more: page.has_more,
        })
    }

    fn push(
        &self,
        account_id: &str,
        txn_id: &str,
        operations: Vec<SyncOperation>,
    ) -> Result<SyncPushResult, SyncError> {
        validate_txn_id(txn_id).map_err(SyncError::Backend)?;
        let key = format!("{account_id}/{txn_id}");
        let now = crate::auth::now_millis() / 1000;
        {
            let mut transactions = self.transactions.write();
            if let Some((created_at, result)) = transactions.get(&key) {
                if now - *created_at <= TRANSACTION_TTL_SECS {
                    return Ok(result.clone());
                }
                transactions.remove(&key);
            }
        }
        let mut applied = 0u32;
        let mut rejected = Vec::new();
        for operation in operations {
            if operation.kind == op_kind::PUT_MESSAGE {
                let result = PutMessagePayload::decode(&operation.payload)
                    .map_err(|error| SyncError::Backend(error.to_string()))
                    .and_then(|payload| {
                        if payload.account_id != account_id {
                            return Err(SyncError::Unauthorized("account mismatch".into()));
                        }
                        validate_sync_folder(&payload.mailbox)
                            .map_err(|message| SyncError::Backend(message.to_string()))?;
                        let message_id = if payload.message_id.is_empty() {
                            uuid::Uuid::new_v4().to_string()
                        } else {
                            validate_sync_id(&payload.message_id)
                                .map_err(|message| SyncError::Backend(message.to_string()))?;
                            payload.message_id
                        };
                        if let Some(owner) = self.db.message_account(&message_id) {
                            return if owner == account_id {
                                Ok(())
                            } else {
                                Err(SyncError::Unauthorized(
                                    "message belongs to another account".into(),
                                ))
                            };
                        }
                        if let Some(scanner) = &self.antivirus {
                            match scanner.scan_checked(&payload.raw) {
                                crate::virus_scan::ScanOutcome::Clean => {}
                                crate::virus_scan::ScanOutcome::Infected(reason) => {
                                    return Err(SyncError::Backend(format!("infected: {reason}")));
                                }
                                crate::virus_scan::ScanOutcome::Unavailable(reason) => {
                                    return Err(SyncError::Backend(format!(
                                        "unavailable: {reason}"
                                    )));
                                }
                            }
                        }
                        let mut message = tide_core::parse_message(
                            &payload.raw,
                            account_id,
                            &payload.mailbox,
                            message_id,
                        )
                        .map_err(|error| SyncError::Backend(error.to_string()))?;
                        message.flags = payload.flags;
                        futures::executor::block_on(self.db.append_message_with_blobs(message))
                            .map(|_| ())
                            .map_err(|error| SyncError::Backend(error.to_string()))
                    });
                match result {
                    Ok(()) => applied += 1,
                    Err(error) => {
                        if matches!(&error, SyncError::Backend(message) if message.starts_with("unavailable:"))
                        {
                            return Err(error);
                        }
                        rejected.push(SyncReject {
                            message_id: operation.message_id,
                            code: if matches!(error, SyncError::Unauthorized(_)) {
                                403
                            } else {
                                400
                            },
                            message: error.to_string(),
                        });
                    }
                }
                continue;
            }
            if operation.kind != op_kind::PUT_MESSAGE {
                if let Err(message) = validate_sync_id(&operation.message_id) {
                    rejected.push(SyncReject {
                        message_id: operation.message_id,
                        code: 400,
                        message,
                    });
                    continue;
                }
                match self.db.message_account(&operation.message_id) {
                    Some(owner) if owner == account_id => {}
                    Some(_) => {
                        rejected.push(SyncReject {
                            message_id: operation.message_id,
                            code: 403,
                            message: "message belongs to another account".into(),
                        });
                        continue;
                    }
                    None => {
                        if operation.kind == op_kind::DELETE {
                            applied += 1;
                            continue;
                        }
                        rejected.push(SyncReject {
                            message_id: operation.message_id,
                            code: 404,
                            message: "message not found".into(),
                        });
                        continue;
                    }
                }
            }
            let result = match operation.kind {
                op_kind::FLAGS => futures::executor::block_on(
                    self.db.update_flags(&operation.message_id, operation.flags),
                )
                .map(|_| ()),
                op_kind::DELETE => {
                    futures::executor::block_on(self.db.delete_message(&operation.message_id))
                        .map(|_| ())
                }
                op_kind::MOVE => {
                    if let Err(message) = validate_sync_folder(&operation.mailbox) {
                        rejected.push(SyncReject {
                            message_id: operation.message_id,
                            code: 400,
                            message,
                        });
                        continue;
                    }
                    if !self
                        .db
                        .list_folders(account_id)
                        .iter()
                        .any(|folder| folder.name == operation.mailbox)
                    {
                        rejected.push(SyncReject {
                            message_id: operation.message_id,
                            code: 404,
                            message: "folder not found".into(),
                        });
                        continue;
                    }
                    futures::executor::block_on(self.db.move_message(
                        &operation.message_id,
                        account_id,
                        &operation.mailbox,
                    ))
                    .map(|_| ())
                }
                _ => {
                    rejected.push(SyncReject {
                        message_id: operation.message_id,
                        code: 501,
                        message: "operation is not supported by this backend".into(),
                    });
                    continue;
                }
            };
            match result {
                Ok(()) => applied += 1,
                Err(error) => rejected.push(SyncReject {
                    message_id: operation.message_id,
                    code: 400,
                    message: error.to_string(),
                }),
            }
        }
        let cursor = self.cursor(account_id)?;
        let result = SyncPushResult {
            txn_id: txn_id.to_string(),
            applied,
            rejected,
            cursor,
        };
        let mut transactions = self.transactions.write();
        store_transaction(
            &mut transactions,
            key,
            now,
            result.clone(),
            now,
            TRANSACTION_LIMIT,
        );
        Ok(result)
    }

    fn fetch_blob(
        &self,
        account_id: &str,
        message_id: &str,
        attachment_id: &str,
        offset: u64,
        length: u32,
    ) -> Result<BlobChunk, SyncError> {
        let owner = self
            .db
            .message_account(message_id)
            .ok_or_else(|| SyncError::Backend("message not found".into()))?;
        if owner != account_id {
            return Err(SyncError::Unauthorized("account mismatch".into()));
        }
        let index = attachment_id
            .parse::<usize>()
            .map_err(|_| SyncError::Backend("invalid attachment id".into()))?;
        let size = self
            .db
            .get_attachment_size(message_id, index)
            .map_err(|error| SyncError::Backend(error.to_string()))?
            .ok_or_else(|| SyncError::Backend("attachment not found".into()))?;
        if offset > size {
            return Err(SyncError::Backend("offset out of range".into()));
        }
        let length = length.min(8 * 1024 * 1024);
        let end = offset.saturating_add(u64::from(length)).min(size);
        let data = self
            .db
            .get_attachment_range(message_id, index, offset, end - offset)
            .map_err(|error| SyncError::Backend(error.to_string()))?
            .ok_or_else(|| SyncError::Backend("attachment not found".into()))?;
        Ok(BlobChunk {
            message_id: message_id.to_string(),
            attachment_id: attachment_id.to_string(),
            offset,
            data,
            eof: end == size,
        })
    }
}

impl AuthProvider for crate::auth::Registry {
    fn authenticate(&self, account_id: &str, token: &str, _device_id: &str) -> Result<(), String> {
        let account = self
            .validate_token(token)
            .map_err(|error| error.to_string())?;
        if account.id == account_id {
            Ok(())
        } else {
            Err("account mismatch".into())
        }
    }
}

pub async fn serve_sync(app: Arc<App>, listener: TcpListener, use_tls: bool) {
    let backend = StoreSyncBackend::new(app.db.clone(), app.antivirus.clone());
    loop {
        if shutdown::is_shutdown_requested() {
            return;
        }
        let accepted =
            match monoio::time::timeout(std::time::Duration::from_millis(250), listener.accept())
                .await
            {
                Ok(result) => result,
                Err(_) => continue,
            };
        match accepted {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let app = Arc::clone(&app);
                let backend = Arc::clone(&backend);
                monoio::spawn(async move {
                    let result = std::panic::AssertUnwindSafe(handle_connection(
                        app,
                        backend,
                        stream,
                        use_tls,
                        peer.ip(),
                    ))
                    .catch_unwind()
                    .await;
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => eprintln!("sync {peer}: {error}"),
                        Err(_) => eprintln!("sync {peer}: connection task panicked"),
                    }
                });
            }
            Err(error) => {
                eprintln!("sync accept: {error}");
                monoio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle_connection(
    app: Arc<App>,
    backend: Arc<StoreSyncBackend>,
    stream: TcpStream,
    use_tls: bool,
    peer: std::net::IpAddr,
) -> std::io::Result<()> {
    if app.security.enabled
        && !app.security.rate_limiter.allow(
            &format!("sync:conn:{peer}"),
            app.security.sync_fpm,
            std::time::Duration::from_secs(60),
        )
    {
        return Ok(());
    }
    if !use_tls && !app.config.server.allow_plaintext_sync {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "sync requires TLS",
        ));
    }
    let conn = if use_tls {
        let Some(acceptor) = app.tls.as_ref() else {
            return Err(std::io::Error::other("TLS is not configured"));
        };
        let timeout = crate::tls::handshake_timeout(app.config.server.tls_handshake_timeout_secs);
        Conn::Tls(Box::new(accept_tls(acceptor, stream, timeout).await?))
    } else {
        Conn::Plain(stream)
    };
    let mut conn = BufferedConn::new(conn);
    let auth: Arc<dyn AuthProvider> = app.registry.clone();
    let mut session = ServerSession::new(backend, auth, app.config.server.hostname.clone());
    let mut session_token: Option<String> = None;
    loop {
        if app.security.enabled
            && !app.security.rate_limiter.allow(
                &format!("sync:frame:{peer}"),
                app.security.sync_fpm,
                std::time::Duration::from_secs(60),
            )
        {
            return Ok(());
        }
        let mut frame =
            match monoio::time::timeout(std::time::Duration::from_secs(300), read_frame(&mut conn))
                .await
            {
                Ok(Ok(Some(frame))) => frame,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(error)) => return Err(error),
                Err(_) => return Ok(()),
            };
        if let Some(token) = session_token.as_deref() {
            if app.registry.validate_token(token).is_err() {
                let error = tide_sync::error_frame(
                    tide_proto::error_code::UNAUTHORIZED,
                    "token expired or revoked",
                );
                let encoded = error
                    .encode()
                    .map_err(|_| std::io::Error::other("frame encode failed"))?;
                conn.write_all(&encoded).await?;
                return Ok(());
            }
        }
        let mut pending_token = None;
        if frame.kind == kind::AUTH {
            if let Ok(auth) = tide_proto::SyncAuth::decode(&frame.payload) {
                if let Ok(account) = app.registry.validate_token(&auth.token) {
                    if account.id.eq_ignore_ascii_case(&auth.account_id) {
                        let canonical = tide_proto::SyncAuth {
                            account_id: account.id,
                            token: auth.token.clone(),
                            device_id: auth.device_id,
                        };
                        if let Ok(payload) = canonical.encode() {
                            frame = Frame::new(frame.kind, payload);
                        }
                        pending_token = Some(auth.token);
                    }
                }
            }
        }
        app.metrics.record_sync_frame();
        let handle = monoio::spawn_blocking(move || {
            let frames = session.handle(frame);
            (session, frames)
        });
        let (returned, frames) = handle
            .await
            .map_err(|_| std::io::Error::other("blocking task canceled"))?;
        session = returned;
        if frames.iter().any(|frame| frame.kind == kind::AUTH_OK) {
            session_token = pending_token;
        }
        for frame in frames {
            let encoded = frame
                .encode()
                .map_err(|_| std::io::Error::other("blocking task canceled"))?;
            conn.write_all(&encoded).await?;
        }
    }
}

async fn read_frame(conn: &mut BufferedConn) -> std::io::Result<Option<Frame>> {
    let header = match conn.read_exact(16, 16).await {
        Ok(header) => header,
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    };
    let length = frame_length(&header)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))?;
    let mut bytes = header;
    if length > 16 {
        bytes.extend_from_slice(&conn.read_exact(length - 16, 16 * 1024 * 1024).await?);
    }
    let frame = Frame::decode(&bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))?;
    Ok(Some(frame))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tide_store::StoreOptions;

    fn backend(path: &std::path::Path) -> Arc<StoreSyncBackend> {
        let db = Db::open(
            path,
            StoreOptions::default()
                .with_data_lanes(2)
                .with_lane_capacity(4 * 1024 * 1024),
        )
        .unwrap();
        StoreSyncBackend::new(db, None)
    }

    fn put(message_id: &str) -> SyncOperation {
        SyncOperation {
            kind: op_kind::PUT_MESSAGE,
            message_id: message_id.into(),
            flags: 0,
            mailbox: "INBOX".into(),
            payload: PutMessagePayload {
                account_id: "alice".into(),
                flags: 0,
                mailbox: "INBOX".into(),
                message_id: message_id.into(),
                raw: b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Test\r\n\r\nbody"
                    .to_vec(),
            }
            .encode()
            .unwrap(),
        }
    }

    #[test]
    fn auth_requires_canonical_account_and_checks_revocation() {
        use crate::auth::Registry;
        use crate::config::AccountConfig;
        let registry = Registry::new(
            &[AccountConfig {
                email: "Alice@Example.com".into(),
                password: "secret".into(),
                name: "Alice".into(),
            }],
            1,
        )
        .unwrap();
        let token = registry.issue_token("alice@example.com");
        assert!(AuthProvider::authenticate(&*registry, "alice@example.com", &token, "dev").is_ok());
        assert!(
            AuthProvider::authenticate(&*registry, "ALICE@example.com", &token, "dev").is_err()
        );
        registry.revoke_token(&token);
        assert!(
            AuthProvider::authenticate(&*registry, "alice@example.com", &token, "dev").is_err()
        );
    }

    #[test]
    fn repeated_put_is_idempotent_across_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let first_backend = backend(&path);
        let first = first_backend
            .push("alice", "txn1", vec![put("m1")])
            .unwrap();
        assert_eq!(first.applied, 1);
        drop(first_backend);
        let second_backend = backend(&path);
        let second = second_backend
            .push("alice", "txn1", vec![put("m1")])
            .unwrap();
        assert_eq!(second.applied, 1);
        assert!(second.rejected.is_empty());
        drop(second_backend);
    }

    #[test]
    fn rejects_invalid_transaction_id_and_evicts_old_transactions() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let backend = backend(&path);
        assert!(
            backend
                .push("alice", &"t".repeat(MAX_TXN_ID_LEN + 1), Vec::new())
                .is_err()
        );
        assert!(backend.push("alice", "", Vec::new()).is_err());
        assert!(validate_txn_id("txn-1").is_ok());
        let mut map = std::collections::HashMap::new();
        for index in 0..3 {
            store_transaction(
                &mut map,
                format!("k{index}"),
                index,
                SyncPushResult::default(),
                10,
                2,
            );
        }
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key("k0"));
        assert!(map.contains_key("k1"));
        assert!(map.contains_key("k2"));
    }

    #[test]
    fn bounds_include_bodies_limits() {
        assert!(include_bodies_within_limits(0, 0, MAX_INCLUDE_BODIES_BYTES));
        assert!(!include_bodies_within_limits(
            0,
            0,
            MAX_INCLUDE_BODIES_BYTES + 1
        ));
        assert!(!include_bodies_within_limits(MAX_INCLUDE_BODIES, 0, 1));
        assert!(!include_bodies_within_limits(
            0,
            MAX_INCLUDE_BODIES_BYTES,
            1
        ));
    }

    #[test]
    fn scanner_unavailable_is_retryable_and_infected_is_rejected() {
        use crate::config::AntivirusSettings;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(
            &path,
            StoreOptions::default()
                .with_data_lanes(2)
                .with_lane_capacity(4 * 1024 * 1024),
        )
        .unwrap();
        let unavailable = Arc::new(VirusScanner::new(AntivirusSettings {
            enabled: true,
            async_scan: false,
            clamav_addr: Some("127.0.0.1:1".into()),
            command: None,
            quarantine_folder: "Quarantine".into(),
            infected_folder: "Virus".into(),
        }));
        let backend = StoreSyncBackend::new(db.clone(), Some(unavailable));
        let error = backend
            .push("alice", "txn-unavailable", vec![put("m1")])
            .unwrap_err();
        assert!(error.to_string().contains("unavailable"));
        assert!(tide_sync::is_retryable(&error));

        let script = directory.path().join("scan.sh");
        std::fs::write(&script, "#!/bin/sh\necho FOUND\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let infected = Arc::new(VirusScanner::new(AntivirusSettings {
            enabled: true,
            async_scan: false,
            clamav_addr: None,
            command: Some(script.display().to_string()),
            quarantine_folder: "Quarantine".into(),
            infected_folder: "Virus".into(),
        }));
        let backend = StoreSyncBackend::new(db, Some(infected));
        let result = backend
            .push("alice", "txn-infected", vec![put("m2")])
            .unwrap();
        assert_eq!(result.applied, 0);
        assert_eq!(result.rejected.len(), 1);
        assert_eq!(result.rejected[0].code, 400);
        assert!(result.rejected[0].message.contains("infected"));
    }

    #[test]
    fn repeated_delete_is_idempotent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let backend = backend(&path);
        backend.push("alice", "txn1", vec![put("m1")]).unwrap();
        let delete = SyncOperation {
            kind: op_kind::DELETE,
            message_id: "m1".into(),
            ..SyncOperation::default()
        };
        let first = backend.push("alice", "txn2", vec![delete.clone()]).unwrap();
        assert_eq!(first.applied, 1);
        let second = backend.push("alice", "txn2", vec![delete]).unwrap();
        assert_eq!(second.applied, 1);
        assert!(second.rejected.is_empty());
    }
}
