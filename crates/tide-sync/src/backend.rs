use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use silent_protocol::SilentProto;
use tide_proto::{
    Address, BlobChunk, Cursor, MessageMeta, PutMessagePayload, SyncChange, SyncChanges,
    SyncOperation, SyncPushResult, SyncReject, change_kind, op_kind,
};

use crate::SyncError;

const DEFAULT_TXN_TTL_SECS: i64 = 3600;
const DEFAULT_TXN_LIMIT: usize = 4096;

pub trait SyncBackend: Send + Sync {
    fn cursor(&self, account_id: &str) -> Result<Cursor, SyncError>;

    fn pull(
        &self,
        account_id: &str,
        cursor: Cursor,
        limit: u32,
        mailbox: Option<&str>,
        include_deleted: bool,
        include_bodies: bool,
    ) -> Result<SyncChanges, SyncError>;

    fn push(
        &self,
        account_id: &str,
        txn_id: &str,
        operations: Vec<SyncOperation>,
    ) -> Result<SyncPushResult, SyncError>;

    fn fetch_blob(
        &self,
        account_id: &str,
        message_id: &str,
        attachment_id: &str,
        offset: u64,
        length: u32,
    ) -> Result<BlobChunk, SyncError>;
}

pub trait SyncAuth: Send + Sync {
    fn authenticate(&self, account_id: &str, token: &str, device_id: &str) -> Result<(), String>;
}

#[derive(Default)]
pub struct AllowAllAuth;

impl SyncAuth for AllowAllAuth {
    fn authenticate(
        &self,
        _account_id: &str,
        _token: &str,
        _device_id: &str,
    ) -> Result<(), String> {
        Ok(())
    }
}

struct CachedTxn {
    created_at: i64,
    result: SyncPushResult,
}

#[derive(Default)]
struct Inner {
    changes: HashMap<String, Vec<SyncChange>>,
    txns: HashMap<String, CachedTxn>,
    blobs: HashMap<String, Vec<u8>>,
    raws: HashMap<String, Vec<u8>>,
}

#[derive(Clone)]
pub struct InMemoryBackend {
    inner: Arc<RwLock<Inner>>,
    txn_ttl_secs: i64,
    txn_limit: usize,
}

impl Default for InMemoryBackend {
    fn default() -> Self {
        Self {
            inner: Arc::new(RwLock::new(Inner::default())),
            txn_ttl_secs: DEFAULT_TXN_TTL_SECS,
            txn_limit: DEFAULT_TXN_LIMIT,
        }
    }
}

impl InMemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_txn_policy(mut self, ttl_secs: i64, limit: usize) -> Self {
        self.txn_ttl_secs = ttl_secs;
        self.txn_limit = limit.max(1);
        self
    }

    pub fn seed_message(&self, account_id: &str, meta: MessageMeta) -> Result<Cursor, SyncError> {
        self.seed_message_with_raw(account_id, meta, Vec::new())
    }

    pub fn seed_message_with_raw(
        &self,
        account_id: &str,
        mut meta: MessageMeta,
        raw: Vec<u8>,
    ) -> Result<Cursor, SyncError> {
        if meta.account_id.is_empty() {
            meta.account_id = account_id.to_string();
        }
        if meta.account_id != account_id {
            return Err(SyncError::Unauthorized("account mismatch".into()));
        }
        let mut inner = self.inner.write();
        let message_id = meta.id.clone();
        let seq = {
            let changes = inner.changes.entry(account_id.to_string()).or_default();
            let seq = changes.last().map_or(1, |change| change.seq + 1);
            changes.push(SyncChange {
                kind: change_kind::UPSERT,
                message_id: message_id.clone(),
                seq,
                meta: Some(meta),
                flags: None,
                mailbox: None,
                deleted: false,
                payload: Vec::new(),
            });
            seq
        };
        if !raw.is_empty() {
            inner.raws.insert(raw_key(account_id, &message_id), raw);
        }
        Ok(Cursor {
            lane: 1,
            seq,
            epoch: 0,
        })
    }

    pub fn store_raw(&self, account_id: &str, message_id: &str, raw: Vec<u8>) {
        self.inner
            .write()
            .raws
            .insert(raw_key(account_id, message_id), raw);
    }

    pub fn store_blob(
        &self,
        account_id: &str,
        message_id: &str,
        attachment_id: &str,
        data: Vec<u8>,
    ) {
        let key = format!("{account_id}/{message_id}/{attachment_id}");
        self.inner.write().blobs.insert(key, data);
    }

    pub fn cursor_value(&self, account_id: &str) -> Cursor {
        let inner = self.inner.read();
        let seq = inner
            .changes
            .get(account_id)
            .and_then(|changes| changes.last())
            .map_or(0, |change| change.seq);
        Cursor {
            lane: 1,
            seq,
            epoch: 0,
        }
    }

    pub fn txn_cache_len(&self) -> usize {
        self.inner.read().txns.len()
    }
}

impl SyncBackend for InMemoryBackend {
    fn cursor(&self, account_id: &str) -> Result<Cursor, SyncError> {
        Ok(self.cursor_value(account_id))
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
        let inner = self.inner.read();
        let changes = inner.changes.get(account_id);
        let mut selected = Vec::new();
        let mut next_cursor = cursor;
        let mut has_more = false;
        if let Some(changes) = changes {
            for change in changes.iter().filter(|change| change.seq > cursor.seq) {
                if selected.len() >= limit.max(1) as usize {
                    has_more = true;
                    break;
                }
                next_cursor = Cursor {
                    lane: cursor.lane,
                    seq: change.seq,
                    epoch: cursor.epoch,
                };
                if !include_deleted && change.deleted {
                    continue;
                }
                if let Some(mailbox) = mailbox {
                    let change_mailbox = change
                        .mailbox
                        .as_deref()
                        .or_else(|| change.meta.as_ref().map(|meta| meta.mailbox.as_str()));
                    if change_mailbox != Some(mailbox) {
                        continue;
                    }
                }
                let mut change = change.clone();
                if include_bodies
                    && change.kind == change_kind::UPSERT
                    && !change.deleted
                    && change.payload.is_empty()
                {
                    if let Some(raw) = inner.raws.get(&raw_key(account_id, &change.message_id)) {
                        change.payload = raw.clone();
                    }
                }
                selected.push(change);
            }
        }
        Ok(SyncChanges {
            next_cursor,
            changes: selected,
            has_more,
        })
    }

    fn push(
        &self,
        account_id: &str,
        txn_id: &str,
        operations: Vec<SyncOperation>,
    ) -> Result<SyncPushResult, SyncError> {
        let key = format!("{account_id}/{txn_id}");
        let now = now_secs();
        let mut inner = self.inner.write();
        if let Some(cached) = inner.txns.get(&key) {
            if now.saturating_sub(cached.created_at) < self.txn_ttl_secs {
                return Ok(cached.result.clone());
            }
            inner.txns.remove(&key);
        }
        let mut changes = inner.changes.remove(account_id).unwrap_or_default();
        let mut rejected = Vec::new();
        let mut applied = 0u32;
        for operation in operations {
            let seq = changes.last().map_or(1, |change| change.seq + 1);
            let mut raw: Option<Vec<u8>> = None;
            let mut change = match operation.kind {
                op_kind::PUT_MESSAGE => {
                    let meta = match PutMessagePayload::decode(&operation.payload) {
                        Ok(payload) if payload.account_id == account_id => {
                            let message_id = if payload.message_id.is_empty() {
                                format!("sync-{}", seq)
                            } else {
                                payload.message_id
                            };
                            match tide_core::parse_message(
                                &payload.raw,
                                account_id,
                                &payload.mailbox,
                                message_id,
                            ) {
                                Ok(mut message) => {
                                    message.flags = payload.flags;
                                    raw = Some(payload.raw);
                                    Some(meta_from_message(&message))
                                }
                                Err(error) => {
                                    rejected.push(SyncReject {
                                        message_id: operation.message_id,
                                        code: 400,
                                        message: error.to_string(),
                                    });
                                    continue;
                                }
                            }
                        }
                        Ok(_) => {
                            rejected.push(SyncReject {
                                message_id: operation.message_id,
                                code: 403,
                                message: "account mismatch".into(),
                            });
                            continue;
                        }
                        Err(_) => match MessageMeta::decode(&operation.payload) {
                            Ok(meta) if meta.account_id == account_id => Some(meta),
                            Ok(_) => {
                                rejected.push(SyncReject {
                                    message_id: operation.message_id,
                                    code: 403,
                                    message: "account mismatch".into(),
                                });
                                continue;
                            }
                            Err(error) => {
                                rejected.push(SyncReject {
                                    message_id: operation.message_id,
                                    code: 400,
                                    message: format!("invalid message payload: {error}"),
                                });
                                continue;
                            }
                        },
                    };
                    SyncChange {
                        kind: change_kind::UPSERT,
                        message_id: meta
                            .as_ref()
                            .map(|meta| meta.id.clone())
                            .unwrap_or_else(|| operation.message_id.clone()),
                        seq,
                        meta,
                        flags: None,
                        mailbox: None,
                        deleted: false,
                        payload: Vec::new(),
                    }
                }
                op_kind::FLAGS => {
                    let Some(existing) = find_live_meta(&changes, &operation.message_id) else {
                        rejected.push(SyncReject {
                            message_id: operation.message_id,
                            code: 404,
                            message: "message not found".into(),
                        });
                        continue;
                    };
                    let mut meta = existing.clone();
                    meta.flags = operation.flags;
                    SyncChange {
                        kind: change_kind::FLAGS,
                        message_id: operation.message_id,
                        seq,
                        meta: Some(meta),
                        flags: Some(operation.flags),
                        mailbox: None,
                        deleted: false,
                        payload: Vec::new(),
                    }
                }
                op_kind::DELETE => {
                    if find_live_meta(&changes, &operation.message_id).is_none() {
                        rejected.push(SyncReject {
                            message_id: operation.message_id,
                            code: 404,
                            message: "message not found".into(),
                        });
                        continue;
                    }
                    SyncChange {
                        kind: change_kind::DELETE,
                        message_id: operation.message_id,
                        seq,
                        meta: None,
                        flags: None,
                        mailbox: None,
                        deleted: true,
                        payload: Vec::new(),
                    }
                }
                op_kind::MOVE => {
                    let Some(existing) = find_live_meta(&changes, &operation.message_id) else {
                        rejected.push(SyncReject {
                            message_id: operation.message_id,
                            code: 404,
                            message: "message not found".into(),
                        });
                        continue;
                    };
                    let mut meta = existing.clone();
                    meta.mailbox = operation.mailbox.clone();
                    SyncChange {
                        kind: change_kind::MOVE,
                        message_id: operation.message_id,
                        seq,
                        meta: Some(meta),
                        flags: None,
                        mailbox: Some(operation.mailbox),
                        deleted: false,
                        payload: Vec::new(),
                    }
                }
                _ => {
                    rejected.push(SyncReject {
                        message_id: operation.message_id,
                        code: 400,
                        message: "unknown operation kind".into(),
                    });
                    continue;
                }
            };
            if change.kind == change_kind::UPSERT {
                if let Some(meta) = change.meta.as_mut() {
                    if meta.id.is_empty() {
                        meta.id = change.message_id.clone();
                    }
                }
            }
            if let Some(raw) = raw.filter(|raw| !raw.is_empty()) {
                inner
                    .raws
                    .insert(raw_key(account_id, &change.message_id), raw);
            }
            if change.kind == change_kind::DELETE {
                inner.raws.remove(&raw_key(account_id, &change.message_id));
            }
            changes.push(change);
            applied += 1;
        }
        let cursor = Cursor {
            lane: 1,
            seq: changes.last().map_or(0, |change| change.seq),
            epoch: 0,
        };
        inner.changes.insert(account_id.to_string(), changes);
        let result = SyncPushResult {
            txn_id: txn_id.to_string(),
            applied,
            rejected,
            cursor,
        };
        prune_txns(&mut inner, now, self.txn_ttl_secs, self.txn_limit);
        inner.txns.insert(
            key,
            CachedTxn {
                created_at: now,
                result: result.clone(),
            },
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
        let key = format!("{account_id}/{message_id}/{attachment_id}");
        let inner = self.inner.read();
        let data = inner
            .blobs
            .get(&key)
            .ok_or_else(|| SyncError::Backend("blob not found".into()))?;
        let start =
            usize::try_from(offset).map_err(|_| SyncError::Backend("offset overflow".into()))?;
        if start > data.len() {
            return Err(SyncError::Backend("offset out of range".into()));
        }
        let requested =
            usize::try_from(length).map_err(|_| SyncError::Backend("length overflow".into()))?;
        let end = start.saturating_add(requested).min(data.len());
        Ok(BlobChunk {
            message_id: message_id.to_string(),
            attachment_id: attachment_id.to_string(),
            offset,
            data: data[start..end].to_vec(),
            eof: end == data.len(),
        })
    }
}

fn raw_key(account_id: &str, message_id: &str) -> String {
    format!("{account_id}/{message_id}")
}

fn prune_txns(inner: &mut Inner, now: i64, ttl_secs: i64, limit: usize) {
    inner
        .txns
        .retain(|_, cached| now.saturating_sub(cached.created_at) < ttl_secs);
    while inner.txns.len() >= limit {
        let oldest = inner
            .txns
            .iter()
            .min_by_key(|(_, cached)| cached.created_at)
            .map(|(key, _)| key.clone());
        match oldest {
            Some(key) => {
                inner.txns.remove(&key);
            }
            None => break,
        }
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn meta_from_message(message: &tide_core::Message) -> MessageMeta {
    MessageMeta {
        id: message.id.clone(),
        account_id: message.account_id.clone(),
        mailbox: message.mailbox.clone(),
        thread_id: message.thread_id.clone(),
        message_id: message.message_id.clone(),
        subject: message.subject.clone(),
        from: message
            .from
            .iter()
            .map(|address| Address {
                email: address.email.clone(),
                name: address.name.clone(),
            })
            .collect(),
        to: message
            .to
            .iter()
            .map(|address| Address {
                email: address.email.clone(),
                name: address.name.clone(),
            })
            .collect(),
        cc: message
            .cc
            .iter()
            .map(|address| Address {
                email: address.email.clone(),
                name: address.name.clone(),
            })
            .collect(),
        date: message.date,
        flags: message.flags,
        size: message.size,
        snippet: message.body_text.chars().take(160).collect(),
    }
}

fn find_live_meta<'a>(changes: &'a [SyncChange], message_id: &str) -> Option<&'a MessageMeta> {
    for change in changes.iter().rev() {
        if change.message_id != message_id {
            continue;
        }
        if change.deleted || change.kind == change_kind::DELETE {
            return None;
        }
        if let Some(meta) = change.meta.as_ref() {
            return Some(meta);
        }
    }
    None
}
