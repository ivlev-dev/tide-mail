use crossbeam_channel::{Receiver, Sender, unbounded};
use dashmap::DashMap;
use std::collections::{BTreeMap, HashMap};
use std::fs::{DirBuilder, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use memmap2::{Mmap, MmapOptions};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use silent_protocol::SilentProto;
use tide_core::Message;
use uuid::Uuid;

use crate::batch::{
    DecodedBatch, KIND_DELETE, KIND_FLAGS, KIND_MESSAGE, KIND_META, KIND_MOVE, KIND_NOTE, NewBatch,
    Record, decode_batch, decode_record_at, peek_batch_len,
};
use crate::blob::{BlobStore, S3Config};
use crate::change::{ChangeEntry, ChangesPage, SyncCursor, kind as change_kind};
use crate::error::StoreError;
use crate::folder::{DEFAULT_FOLDERS, Folder, FolderRecord, validate_folder_name};
use crate::format::{
    BATCH_HEADER_SIZE, DEFAULT_DATA_LANES, DEFAULT_LANE_CAPACITY, FIRST_DATA_LANE, FORMAT_VERSION,
    INDEX_LANE, LANE_HEADER_SIZE, LaneHeader, MAX_LANE_CAPACITY, MAX_RECORDS_PER_BATCH,
    MIN_LANE_CAPACITY, SUPERBLOCK_A_OFFSET, SUPERBLOCK_B_OFFSET, SUPERBLOCK_SIZE, Superblock,
    file_size, lane_base, lane_data_start,
};
use crate::index::{DocMeta, SearchHit, SearchQuery, ShardedIndex, ShardedIndexSnapshot};
use crate::lane::{
    Durability, LaneWriter, Receipt, replay_lane_tolerant_with, replay_lane_with, spawn_lane,
    write_all_at,
};

const MAX_DATA_LANES: u16 = 128;

#[derive(Debug, Clone)]
pub struct StoreOptions {
    pub data_lanes: u16,
    pub lane_capacity: u64,
    pub durability: Durability,
    pub blob_dir: Option<PathBuf>,
    pub blob_s3: Option<S3Config>,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            data_lanes: DEFAULT_DATA_LANES,
            lane_capacity: DEFAULT_LANE_CAPACITY,
            durability: Durability::DataSync,
            blob_dir: None,
            blob_s3: None,
        }
    }
}

impl StoreOptions {
    pub fn with_data_lanes(mut self, lanes: u16) -> Self {
        self.data_lanes = lanes;
        self
    }

    pub fn with_lane_capacity(mut self, capacity: u64) -> Self {
        self.lane_capacity = capacity;
        self
    }

    pub fn with_durability(mut self, durability: Durability) -> Self {
        self.durability = durability;
        self
    }

    pub fn with_blob_dir(mut self, blob_dir: impl Into<PathBuf>) -> Self {
        self.blob_dir = Some(blob_dir.into());
        self
    }

    pub fn with_s3(mut self, config: S3Config) -> Self {
        self.blob_s3 = Some(config);
        self
    }

    fn validate(&self) -> Result<(), StoreError> {
        if self.data_lanes == 0 || self.data_lanes > MAX_DATA_LANES {
            return Err(StoreError::Config(format!(
                "data_lanes must be in 1..={MAX_DATA_LANES}"
            )));
        }
        if !(MIN_LANE_CAPACITY..=MAX_LANE_CAPACITY).contains(&self.lane_capacity) {
            return Err(StoreError::Config(format!(
                "lane_capacity must be in {MIN_LANE_CAPACITY}..={MAX_LANE_CAPACITY}"
            )));
        }
        if self.lane_capacity % 64 != 0 {
            return Err(StoreError::Config(
                "lane_capacity must be aligned to 64 bytes".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Location {
    lane_id: u16,
    batch_offset: u64,
    batch_len: u64,
    record_index: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailboxStats {
    pub total: u64,
    pub unread: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountStats {
    pub total: u64,
    pub unread: u64,
    pub mailboxes: HashMap<String, MailboxStats>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreStats {
    pub path: PathBuf,
    pub generation: u64,
    pub data_lanes: u16,
    pub lane_capacity: u64,
    pub messages: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaLane {
    pub lane: u16,
    pub head: u64,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationStatus {
    pub uuid: String,
    pub generation: u64,
    pub file_size: u64,
    pub lanes: Vec<ReplicaLane>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct LanePosition {
    lane: u16,
    head: u64,
    seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    index: ShardedIndexSnapshot,
    catalog: HashMap<String, Location>,
    changes: HashMap<String, Vec<ChangeEntry>>,
    folders: HashMap<String, BTreeMap<String, Folder>>,
    blob_refs: HashMap<String, String>,
    #[serde(default)]
    acls: HashMap<String, u64>,
    lanes: Vec<LanePosition>,
}

const SNAPSHOT_VERSION: u32 = 11;
const SNAPSHOT_CHUNK_SIZE: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, SilentProto)]
struct LanePositionWire {
    head: u64,
    lane: u32,
    seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, SilentProto)]
struct SnapshotManifest {
    chunks: u32,
    #[proto(date)]
    created_at: i64,
    id: u64,
    lanes: Vec<LanePositionWire>,
}

impl Snapshot {
    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let bytes = bincode::serialize(self)
            .map_err(|error| StoreError::Internal(format!("snapshot encode: {error}")))?;
        zstd::bulk::compress(&bytes, 3)
            .map_err(|error| StoreError::Internal(format!("snapshot compress: {error}")))
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let decompressed = zstd::bulk::decompress(bytes, 1024 * 1024 * 1024)
            .map_err(|error| StoreError::Internal(format!("snapshot decompress: {error}")))?;
        let snapshot: Self = bincode::deserialize(&decompressed)
            .map_err(|error| StoreError::Internal(format!("snapshot decode: {error}")))?;
        if snapshot.version != SNAPSHOT_VERSION {
            return Err(StoreError::corrupt(format!(
                "unsupported snapshot version {}",
                snapshot.version
            )));
        }
        Ok(snapshot)
    }
}

#[derive(Clone)]
struct ApplyContext {
    index: Arc<ShardedIndex>,
    catalog: Arc<DashMap<String, Location>>,
    changes: Arc<DashMap<String, Vec<ChangeEntry>>>,
    folders: Arc<RwLock<HashMap<String, BTreeMap<String, Folder>>>>,
    blob_refs: Arc<RwLock<HashMap<String, String>>>,
    acls: Arc<RwLock<HashMap<String, u64>>>,
    body_cache: Arc<DashMap<String, Arc<str>>>,
    file: Arc<File>,
    superblock: Superblock,
}

#[derive(Debug, Clone, Copy)]
struct ApplyCursor {
    seq: u64,
    offset: u64,
}

struct ApplyJob {
    lane_id: u16,
    seq: u64,
    batch_offset: u64,
    batch_len: u64,
    batch: Arc<NewBatch>,
    decoded_messages: Vec<Option<Message>>,
    reply: futures_channel::oneshot::Sender<Result<(), StoreError>>,
}

enum ApplyCommand {
    Job(ApplyJob),
    Barrier(futures_channel::oneshot::Sender<Result<(), StoreError>>),
    Shutdown,
}

struct ApplyHandle {
    txs: Vec<Sender<ApplyCommand>>,
    joins: parking_lot::Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl ApplyHandle {
    fn sender(&self, lane_id: u16) -> &Sender<ApplyCommand> {
        &self.txs[lane_id as usize % self.txs.len()]
    }
}

impl ApplyHandle {
    async fn barrier(&self) -> Result<(), StoreError> {
        let mut receivers = Vec::with_capacity(self.txs.len());
        for tx in &self.txs {
            let (reply, receiver) = futures_channel::oneshot::channel();
            tx.send(ApplyCommand::Barrier(reply))
                .map_err(|_| StoreError::Internal("apply worker stopped".into()))?;
            receivers.push(receiver);
        }
        for receiver in receivers {
            let result = receiver
                .await
                .map_err(|_| StoreError::Internal("apply worker stopped".into()))?;
            result?;
        }
        Ok(())
    }
}

impl Drop for ApplyHandle {
    fn drop(&mut self) {
        for tx in &self.txs {
            let _ = tx.send(ApplyCommand::Shutdown);
        }
        for join in self.joins.lock().drain(..) {
            let _ = join.join();
        }
    }
}

struct DbInner {
    path: PathBuf,
    mmap: Mmap,
    file: Arc<File>,
    superblock: Superblock,
    generation: AtomicU64,
    lanes: Vec<LaneWriter>,
    index: Arc<ShardedIndex>,
    catalog: Arc<DashMap<String, Location>>,
    changes: Arc<DashMap<String, Vec<ChangeEntry>>>,
    folders: Arc<RwLock<HashMap<String, BTreeMap<String, Folder>>>>,
    blob_refs: Arc<RwLock<HashMap<String, String>>>,
    acls: Arc<RwLock<HashMap<String, u64>>>,
    body_cache: Arc<DashMap<String, Arc<str>>>,
    blobs: Arc<BlobStore>,
    apply: ApplyHandle,
    options: StoreOptions,
}

#[derive(Clone)]
pub struct Db {
    inner: Arc<arc_swap::ArcSwap<DbInner>>,
    gate: Arc<async_lock::RwLock<()>>,
    compacting: Arc<AtomicBool>,
    last_snapshot: Arc<parking_lot::Mutex<Option<SnapshotMarker>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotMarker {
    version: u64,
    lanes: Vec<(u16, u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, SilentProto)]
struct MovePayload {
    account_id: String,
    mailbox: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct EmbeddingRecord {
    values: Vec<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct AclRecord {
    permissions: u64,
}

pub mod acl {
    pub const READ: u64 = 1;
    pub const WRITE: u64 = 2;
    pub const MANAGE: u64 = 4;
}

fn acl_key(owner: &str, folder: &str, grantee: &str) -> String {
    format!("{owner}\u{0}{folder}\u{0}{grantee}")
}

#[derive(Debug, Clone, PartialEq, Eq, SilentProto)]
struct BlobRefRecord {
    attachment_id: u32,
    blob_id: String,
    message_id: String,
}

const RAW_ATTACHMENT_ID: u32 = u32::MAX;

impl Db {
    pub fn open(path: impl AsRef<Path>, options: StoreOptions) -> Result<Self, StoreError> {
        options.validate()?;
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
        }
        let blob_root = options
            .blob_dir
            .clone()
            .unwrap_or_else(|| path.with_file_name("blobs"));
        let blobs = Arc::new(if let Some(config) = options.blob_s3.clone() {
            BlobStore::s3(config)?
        } else {
            BlobStore::new(blob_root)?
        });
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)?;
        lock_file(&file)?;

        let length = file.metadata()?.len();
        if length == 0 {
            initialize_file(&file, &options)?;
            sync_parent_dir(&path)?;
        } else if length < crate::format::LANES_OFFSET {
            return Err(StoreError::corrupt(format!(
                "file is too short: {length} bytes"
            )));
        }

        let file = Arc::new(file);
        let file_length = file.metadata()?.len();
        let superblock = read_superblock(&file)?;
        let required = file_size(&superblock)?;
        if file_length < required {
            return Err(StoreError::corrupt(format!(
                "file is truncated: {file_length} < {required}"
            )));
        }

        let mmap = unsafe {
            MmapOptions::new()
                .len(usize::try_from(required).map_err(|_| {
                    StoreError::Config("file is too large for this platform".into())
                })?)
                .map(&file)?
        };

        let mut headers = Vec::with_capacity(superblock.lane_count as usize);
        for lane_id in 0..superblock.lane_count {
            let base = lane_base(&superblock, lane_id)?;
            let data_start = lane_data_start(&superblock, lane_id)?;
            headers.push(read_lane_header(
                &file,
                &superblock,
                lane_id,
                base,
                data_start,
            )?);
        }

        let index_base = lane_base(&superblock, INDEX_LANE)?;
        let index_start = lane_data_start(&superblock, INDEX_LANE)?;
        let index_start_seq = headers[INDEX_LANE as usize].seq.max(1);
        let mut snapshot_collector = SnapshotCollector::new();
        let (index_head, index_seq) = replay_lane_tolerant_with(
            &mmap,
            index_base,
            superblock.lane_capacity,
            index_start,
            index_start_seq,
            |batch, _| snapshot_collector.observe(&batch),
        );
        let snapshot = snapshot_collector.finish()?;
        let snapshot_positions: HashMap<u16, LanePosition> = snapshot
            .as_ref()
            .map(|snapshot| {
                snapshot
                    .lanes
                    .iter()
                    .map(|position| (position.lane, *position))
                    .collect()
            })
            .unwrap_or_default();

        let (index, mut catalog, mut changes, mut folders, mut blob_refs, mut acls) = match snapshot
        {
            Some(snapshot) => (
                ShardedIndex::from_snapshot(snapshot.index),
                snapshot.catalog,
                snapshot.changes,
                snapshot.folders,
                snapshot.blob_refs,
                snapshot.acls,
            ),
            None => (
                ShardedIndex::new(16),
                HashMap::new(),
                HashMap::new(),
                HashMap::new(),
                HashMap::new(),
                HashMap::new(),
            ),
        };
        let mut lanes = Vec::with_capacity(superblock.lane_count as usize);
        let mut cursors = HashMap::new();

        for lane_id in 0..superblock.lane_count {
            let base = lane_base(&superblock, lane_id)?;
            let data_start = lane_data_start(&superblock, lane_id)?;
            let header = &headers[lane_id as usize];
            let position = snapshot_positions.get(&lane_id).copied();
            let start = if lane_id == INDEX_LANE {
                data_start
            } else if lane_id >= FIRST_DATA_LANE {
                match position {
                    Some(position) => {
                        if header.checkpoint_head >= data_start {
                            header.checkpoint_head.min(position.head).max(data_start)
                        } else {
                            position.head.max(data_start)
                        }
                    }
                    None => data_start,
                }
            } else {
                data_start
            };
            let start_seq = header
                .seq
                .max(
                    position
                        .map(|position| position.seq.saturating_add(1))
                        .unwrap_or(1),
                )
                .max(1);
            let (head, seq) = if lane_id == INDEX_LANE {
                (index_head, index_seq)
            } else {
                replay_lane_with(
                    &mmap,
                    base,
                    superblock.lane_capacity,
                    start,
                    start_seq,
                    |batch, offset| {
                        if lane_id >= FIRST_DATA_LANE {
                            let already_present = position
                                .map(|position| batch.seq <= position.seq)
                                .unwrap_or(false);
                            if !already_present {
                                apply_batch_to_maps(
                                    lane_id,
                                    &batch,
                                    offset,
                                    &mmap,
                                    &index,
                                    &mut catalog,
                                    &mut changes,
                                    &mut folders,
                                    &mut blob_refs,
                                    &mut acls,
                                )?;
                            }
                        }
                        Ok(())
                    },
                )?
            };
            let (checkpoint_head, checkpoint_seq) = position
                .filter(|_| lane_id >= FIRST_DATA_LANE)
                .map(|position| (position.head, position.seq))
                .unwrap_or((header.checkpoint_head, header.checkpoint_seq));
            let recovered = LaneHeader {
                lane_id,
                capacity: superblock.lane_capacity,
                head,
                seq,
                checkpoint_seq,
                checkpoint_head,
                generation: header.generation.saturating_add(1),
            };
            write_all_at(file.as_raw_fd(), &recovered.encode(), base, true)?;
            if lane_id >= FIRST_DATA_LANE {
                cursors.insert(lane_id, ApplyCursor { seq, offset: head });
            }
            let writer = spawn_lane(
                lane_id,
                Arc::clone(&file),
                base,
                superblock.lane_capacity,
                head,
                seq,
                checkpoint_head,
                checkpoint_seq,
                recovered.generation,
                options.durability,
            )?;
            lanes.push(writer);
        }

        let generation = superblock.generation;
        let index = Arc::new(index);
        let catalog = Arc::new(DashMap::from_iter(catalog));
        let changes = Arc::new(DashMap::from_iter(changes));
        let folders = Arc::new(RwLock::new(folders));
        let blob_refs = Arc::new(RwLock::new(blob_refs));
        let acls = Arc::new(RwLock::new(acls));
        let body_cache = Arc::new(DashMap::new());
        let apply = spawn_apply_worker(
            ApplyContext {
                index: Arc::clone(&index),
                catalog: Arc::clone(&catalog),
                changes: Arc::clone(&changes),
                folders: Arc::clone(&folders),
                blob_refs: Arc::clone(&blob_refs),
                acls: Arc::clone(&acls),
                body_cache: Arc::clone(&body_cache),
                file: Arc::clone(&file),
                superblock: superblock.clone(),
            },
            cursors,
        );
        let inner = DbInner {
            path,
            mmap,
            file,
            superblock,
            generation: AtomicU64::new(generation),
            lanes,
            index,
            catalog,
            changes,
            folders,
            blob_refs,
            acls,
            body_cache,
            blobs,
            apply,
            options,
        };
        Ok(Self {
            inner: Arc::new(arc_swap::ArcSwap::from_pointee(inner)),
            gate: Arc::new(async_lock::RwLock::new(())),
            compacting: Arc::new(AtomicBool::new(false)),
            last_snapshot: Arc::new(parking_lot::Mutex::new(None)),
        })
    }

    fn state(&self) -> Arc<DbInner> {
        self.inner.load_full()
    }

    pub fn path(&self) -> PathBuf {
        self.state().path.clone()
    }

    pub fn stats(&self) -> StoreStats {
        let inner = self.state();
        StoreStats {
            path: inner.path.clone(),
            generation: inner.generation.load(Ordering::Relaxed),
            data_lanes: inner.superblock.data_lanes,
            lane_capacity: inner.superblock.lane_capacity,
            messages: inner.index.len(),
        }
    }

    fn lane_for_account(&self, account_id: &str) -> LaneWriter {
        let inner = self.state();
        let data_lanes = inner.superblock.data_lanes;
        let slot = (fnv1a(account_id.as_bytes()) % u64::from(data_lanes)) as u16;
        let lane_id = FIRST_DATA_LANE + slot;
        inner.lanes[lane_id as usize].clone()
    }

    pub async fn replication_status(&self) -> Result<ReplicationStatus, StoreError> {
        let inner = self.state();
        let mut lanes = Vec::with_capacity(inner.lanes.len());
        for (lane_id, lane) in inner.lanes.iter().enumerate() {
            let info = lane.info().await?;
            lanes.push(ReplicaLane {
                lane: lane_id as u16,
                head: info.head,
                seq: info.seq,
            });
        }
        Ok(ReplicationStatus {
            uuid: hex(&inner.superblock.uuid),
            generation: inner.generation.load(Ordering::Relaxed),
            file_size: inner.mmap.len() as u64,
            lanes,
        })
    }

    pub fn read_lane_range(
        &self,
        lane_id: u16,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_lane_range_checked(None, lane_id, offset, length)
    }

    pub fn read_lane_range_checked(
        &self,
        expected_uuid: Option<&str>,
        lane_id: u16,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, StoreError> {
        let inner = self.state();
        if let Some(uuid) = expected_uuid {
            if uuid != hex(&inner.superblock.uuid) {
                return Err(StoreError::Config("replication uuid changed".into()));
            }
        }
        let superblock = &inner.superblock;
        if lane_id >= superblock.lane_count {
            return Err(StoreError::Config("lane out of range".into()));
        }
        let base = lane_base(superblock, lane_id)?;
        let end = base
            .checked_add(superblock.lane_capacity)
            .ok_or_else(|| StoreError::Config("lane end overflow".into()))?;
        if offset < base || offset.saturating_add(length) > end {
            return Err(StoreError::Config("range outside lane".into()));
        }
        let start =
            usize::try_from(offset).map_err(|_| StoreError::Config("offset overflow".into()))?;
        let length =
            usize::try_from(length).map_err(|_| StoreError::Config("length overflow".into()))?;
        let end = start
            .checked_add(length)
            .ok_or_else(|| StoreError::Config("range overflow".into()))?;
        if end > inner.mmap.len() {
            return Err(StoreError::Config("range outside file".into()));
        }
        Ok(inner.mmap[start..end].to_vec())
    }

    pub fn blob_ids(&self) -> Result<Vec<String>, StoreError> {
        self.state().blobs.list_ids()
    }

    pub fn blob_data(&self, id: &str) -> Result<Vec<u8>, StoreError> {
        self.state().blobs.get(id)
    }

    pub async fn append_message(&self, message: Message) -> Result<Receipt, StoreError> {
        message.validate()?;
        let account_id = message.account_id.clone();
        let payload = encode_message(&message)?;
        let batch = NewBatch::single(Record::message(message.id.clone(), payload));
        self.append_prepared(&account_id, batch, vec![Some(message)])
            .await
    }

    pub async fn append_message_fast(&self, message: Message) -> Result<Receipt, StoreError> {
        message.validate()?;
        let account_id = message.account_id.clone();
        let payload = encode_message(&message)?;
        let batch = NewBatch::single(Record::message(message.id.clone(), payload));
        self.append_prepared_inner(&account_id, batch, vec![Some(message)], false)
            .await
    }

    pub async fn append_message_with_blobs_fast(
        &self,
        message: Message,
    ) -> Result<Receipt, StoreError> {
        let _gate = self.gate.read().await;
        let (batch, decoded, account_id) = self.prepare_blobbed(message)?;
        self.append_prepared_locked(&account_id, batch, decoded, false)
            .await
    }

    pub fn append_message_blocking(&self, message: Message) -> Result<Receipt, StoreError> {
        futures::executor::block_on(self.append_message(message))
    }

    pub async fn append_message_with_blobs(&self, message: Message) -> Result<Receipt, StoreError> {
        let _gate = self.gate.read().await;
        let (batch, decoded, account_id) = self.prepare_blobbed(message)?;
        self.append_prepared_locked(&account_id, batch, decoded, true)
            .await
    }

    fn prepare_blobbed(
        &self,
        mut message: Message,
    ) -> Result<(NewBatch, Vec<Option<Message>>, String), StoreError> {
        message.validate()?;
        let account_id = message.account_id.clone();
        let message_id = message.id.clone();
        let mut records = Vec::new();
        let mut decoded = Vec::new();
        let mut references: Vec<(u32, String)> = Vec::new();
        for (index, attachment) in message.attachments.iter_mut().enumerate() {
            if !attachment.data.is_empty() {
                let blob_id = self.state().blobs.put(&attachment.data)?;
                attachment.data.clear();
                let attachment_id = u32::try_from(index)
                    .map_err(|_| StoreError::Config("too many attachments".into()))?;
                references.push((attachment_id, blob_id));
            }
        }
        if !references.is_empty() {
            if !message.raw.is_empty() {
                let raw_id = self.state().blobs.put(&message.raw)?;
                references.push((RAW_ATTACHMENT_ID, raw_id));
            }
            message.raw.clear();
        }
        records.push(Record::message(
            message_id.clone(),
            encode_message(&message)?,
        ));
        decoded.push(Some(message));
        for (attachment_id, blob_id) in references {
            records.push(Record::new(
                KIND_META,
                format!("blobref:{message_id}:{attachment_id}"),
                BlobRefRecord {
                    attachment_id,
                    blob_id,
                    message_id: message_id.clone(),
                }
                .encode()?,
            ));
            decoded.push(None);
        }
        Ok((NewBatch::new(records), decoded, account_id))
    }

    pub async fn get_attachment(
        &self,
        message_id: &str,
        attachment_id: usize,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let inner = self.state();
        let Some(message) = Self::get_message_inner(&inner, message_id)? else {
            return Ok(None);
        };
        let Some(attachment) = message.attachments.get(attachment_id) else {
            return Ok(None);
        };
        if !attachment.data.is_empty() {
            return Ok(Some(attachment.data.clone()));
        }
        let key = format!("{message_id}:{attachment_id}");
        let blob_id = inner.blob_refs.read().get(&key).cloned();
        let Some(blob_id) = blob_id else {
            return Ok(None);
        };
        Ok(Some(inner.blobs.get(&blob_id)?))
    }

    pub fn get_attachment_size(
        &self,
        message_id: &str,
        attachment_id: usize,
    ) -> Result<Option<u64>, StoreError> {
        let inner = self.state();
        let key = format!("{message_id}:{attachment_id}");
        if let Some(blob_id) = inner.blob_refs.read().get(&key).cloned() {
            return Ok(Some(inner.blobs.size(&blob_id)?));
        }
        Ok(
            Self::get_message_inner(&inner, message_id)?.and_then(|message| {
                message
                    .attachments
                    .get(attachment_id)
                    .map(|attachment| attachment.data.len() as u64)
            }),
        )
    }

    pub fn get_attachment_range(
        &self,
        message_id: &str,
        attachment_id: usize,
        offset: u64,
        length: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let inner = self.state();
        let key = format!("{message_id}:{attachment_id}");
        if let Some(blob_id) = inner.blob_refs.read().get(&key).cloned() {
            return Ok(Some(inner.blobs.get_range(&blob_id, offset, length)?));
        }
        let Some(message) = Self::get_message_inner(&inner, message_id)? else {
            return Ok(None);
        };
        let Some(attachment) = message.attachments.get(attachment_id) else {
            return Ok(None);
        };
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(attachment.data.len());
        let end = start
            .saturating_add(usize::try_from(length).unwrap_or(usize::MAX))
            .min(attachment.data.len());
        Ok(Some(attachment.data[start..end].to_vec()))
    }

    pub async fn append_messages(
        &self,
        messages: Vec<Message>,
    ) -> Result<Vec<Receipt>, StoreError> {
        let mut groups: HashMap<String, Vec<Message>> = HashMap::new();
        for message in messages {
            message.validate()?;
            groups
                .entry(message.account_id.clone())
                .or_default()
                .push(message);
        }
        let mut receipts = Vec::new();
        for (account_id, mut messages) in groups {
            while !messages.is_empty() {
                let rest = messages.split_off(messages.len().min(1000));
                let chunk = std::mem::replace(&mut messages, rest);
                let mut records = Vec::with_capacity(chunk.len());
                let mut decoded = Vec::with_capacity(chunk.len());
                for message in chunk {
                    let payload = encode_message(&message)?;
                    records.push(Record::message(message.id.clone(), payload));
                    decoded.push(Some(message));
                }
                let batch = NewBatch::new(records);
                receipts.push(self.append_prepared(&account_id, batch, decoded).await?);
            }
        }
        Ok(receipts)
    }

    pub fn append_messages_blocking(
        &self,
        messages: Vec<Message>,
    ) -> Result<Vec<Receipt>, StoreError> {
        futures::executor::block_on(self.append_messages(messages))
    }

    pub async fn append_messages_with_blobs(
        &self,
        messages: Vec<Message>,
    ) -> Result<Vec<Receipt>, StoreError> {
        let _gate = self.gate.read().await;
        let mut groups: HashMap<String, Vec<Message>> = HashMap::new();
        for message in messages {
            message.validate()?;
            groups
                .entry(message.account_id.clone())
                .or_default()
                .push(message);
        }
        let mut receipts = Vec::new();
        for (account_id, messages) in groups {
            let mut records = Vec::new();
            let mut decoded = Vec::new();
            for message in messages {
                let (batch, mut batch_decoded, _) = self.prepare_blobbed(message)?;
                if batch.records.len() > MAX_RECORDS_PER_BATCH as usize {
                    return Err(StoreError::invalid_batch(format!(
                        "too many records: {}",
                        batch.records.len()
                    )));
                }
                if !records.is_empty()
                    && records.len() + batch.records.len() > MAX_RECORDS_PER_BATCH as usize
                {
                    let flush_records = std::mem::take(&mut records);
                    let flush_decoded = std::mem::take(&mut decoded);
                    receipts.push(
                        self.append_prepared_locked(
                            &account_id,
                            NewBatch::new(flush_records),
                            flush_decoded,
                            true,
                        )
                        .await?,
                    );
                }
                records.extend(batch.records);
                decoded.append(&mut batch_decoded);
            }
            if !records.is_empty() {
                receipts.push(
                    self.append_prepared_locked(&account_id, NewBatch::new(records), decoded, true)
                        .await?,
                );
            }
        }
        Ok(receipts)
    }

    pub async fn append_messages_fast(
        &self,
        messages: Vec<Message>,
    ) -> Result<Vec<Receipt>, StoreError> {
        let mut groups: HashMap<String, Vec<Message>> = HashMap::new();
        for message in messages {
            message.validate()?;
            groups
                .entry(message.account_id.clone())
                .or_default()
                .push(message);
        }
        let mut receipts = Vec::new();
        for (account_id, mut messages) in groups {
            while !messages.is_empty() {
                let rest = messages.split_off(messages.len().min(1000));
                let chunk = std::mem::replace(&mut messages, rest);
                let mut records = Vec::with_capacity(chunk.len());
                let mut decoded = Vec::with_capacity(chunk.len());
                for message in chunk {
                    let payload = encode_message(&message)?;
                    records.push(Record::message(message.id.clone(), payload));
                    decoded.push(Some(message));
                }
                receipts.push(
                    self.append_prepared_inner(&account_id, NewBatch::new(records), decoded, false)
                        .await?,
                );
            }
        }
        Ok(receipts)
    }

    pub async fn append_batch(
        &self,
        account_id: &str,
        batch: NewBatch,
    ) -> Result<Receipt, StoreError> {
        if account_id.is_empty() {
            return Err(StoreError::Config("empty account id".into()));
        }
        let inner = self.state();
        let decoded_messages = validate_batch(account_id, &batch, &inner.index)?;
        self.append_prepared(account_id, batch, decoded_messages)
            .await
    }

    async fn append_batch_locked(
        &self,
        account_id: &str,
        batch: NewBatch,
    ) -> Result<Receipt, StoreError> {
        if account_id.is_empty() {
            return Err(StoreError::Config("empty account id".into()));
        }
        let inner = self.state();
        let decoded_messages = validate_batch(account_id, &batch, &inner.index)?;
        let lane = self.lane_for_account(account_id);
        self.commit_lane_locked(lane, batch, decoded_messages, true)
            .await
    }

    async fn append_prepared(
        &self,
        account_id: &str,
        batch: NewBatch,
        decoded_messages: Vec<Option<Message>>,
    ) -> Result<Receipt, StoreError> {
        self.append_prepared_inner(account_id, batch, decoded_messages, true)
            .await
    }

    async fn append_prepared_inner(
        &self,
        account_id: &str,
        batch: NewBatch,
        decoded_messages: Vec<Option<Message>>,
        wait_apply: bool,
    ) -> Result<Receipt, StoreError> {
        let _gate = self.gate.read().await;
        self.append_prepared_locked(account_id, batch, decoded_messages, wait_apply)
            .await
    }

    async fn append_prepared_locked(
        &self,
        account_id: &str,
        batch: NewBatch,
        decoded_messages: Vec<Option<Message>>,
        wait_apply: bool,
    ) -> Result<Receipt, StoreError> {
        let lane = self.lane_for_account(account_id);
        let result = self
            .commit_lane_locked(lane, batch, decoded_messages, wait_apply)
            .await;
        if let Err(error) = &result {
            self.maybe_autocompact(error);
        }
        result
    }

    fn maybe_autocompact(&self, error: &StoreError) {
        if !matches!(error, StoreError::LaneFull { .. }) {
            return;
        }
        if self.compacting.swap(true, Ordering::SeqCst) {
            return;
        }
        let db = self.clone();
        let spawned = std::thread::Builder::new()
            .name("tide-auto-compact".into())
            .spawn(move || {
                eprintln!("store: lane is full, starting automatic compaction");
                if let Err(error) = futures::executor::block_on(db.compact()) {
                    eprintln!("store: automatic compaction failed: {error}");
                }
                db.compacting.store(false, Ordering::SeqCst);
            });
        if spawned.is_err() {
            self.compacting.store(false, Ordering::SeqCst);
        }
    }

    async fn commit_lane_locked(
        &self,
        lane: LaneWriter,
        batch: NewBatch,
        decoded_messages: Vec<Option<Message>>,
        wait_apply: bool,
    ) -> Result<Receipt, StoreError> {
        let batch = Arc::new(batch);
        let inner = self.state();
        let apply_sender = inner.apply.sender(lane.lane_id()).clone();
        let hook_lane = lane.lane_id();
        let hook_batch = Arc::clone(&batch);
        let (apply_reply, apply_receiver) = futures_channel::oneshot::channel();
        let hook = Box::new(move |receipt: Receipt| {
            apply_sender
                .send(ApplyCommand::Job(ApplyJob {
                    lane_id: hook_lane,
                    seq: receipt.seq,
                    batch_offset: receipt.offset,
                    batch_len: receipt.total_len,
                    batch: hook_batch,
                    decoded_messages,
                    reply: apply_reply,
                }))
                .map_err(|_| StoreError::Internal("apply worker stopped".into()))
        });
        let receipt = lane.append_with_hook(Arc::clone(&batch), hook).await?;
        if !wait_apply {
            for (record_index, record) in batch.records.iter().enumerate() {
                if record.kind == KIND_MESSAGE {
                    inner
                        .blob_refs
                        .write()
                        .retain(|key, _| !key.starts_with(&format!("{}:", record.key)));
                    inner.catalog.insert(
                        record.key.clone(),
                        Location {
                            lane_id: receipt.lane_id,
                            batch_offset: receipt.offset,
                            batch_len: receipt.total_len,
                            record_index,
                        },
                    );
                } else if record.kind == KIND_META && record.key.starts_with("blobref:") {
                    if let Ok(reference) = BlobRefRecord::decode(&record.payload) {
                        inner.blob_refs.write().insert(
                            format!("{}:{}", reference.message_id, reference.attachment_id),
                            reference.blob_id,
                        );
                    }
                }
            }
        }
        if wait_apply {
            apply_receiver
                .await
                .map_err(|_| StoreError::Internal("apply worker stopped".into()))??;
        } else {
            drop(apply_receiver);
        }
        Ok(receipt)
    }

    pub fn append_batch_blocking(
        &self,
        account_id: &str,
        batch: NewBatch,
    ) -> Result<Receipt, StoreError> {
        futures::executor::block_on(self.append_batch(account_id, batch))
    }

    pub fn get_message(&self, id: &str) -> Result<Option<Message>, StoreError> {
        Self::get_message_inner(&self.state(), id)
    }

    pub fn render_message(&self, id: &str) -> Result<Option<Message>, StoreError> {
        let inner = self.state();
        let Some(mut message) = Self::get_message_inner(&inner, id)? else {
            return Ok(None);
        };
        for index in 0..message.attachments.len() {
            if message.attachments[index].data.is_empty() {
                let key = format!("{id}:{index}");
                let blob_id = inner.blob_refs.read().get(&key).cloned();
                if let Some(blob_id) = blob_id {
                    message.attachments[index].data = inner.blobs.get(&blob_id)?;
                }
            }
        }
        if message.raw.is_empty() {
            let raw_key = format!("{id}:{RAW_ATTACHMENT_ID}");
            let raw_blob = inner.blob_refs.read().get(&raw_key).cloned();
            if let Some(blob_id) = raw_blob {
                message.raw = inner.blobs.get(&blob_id)?;
            } else {
                message.raw = tide_core::render_raw(&message);
            }
        }
        Ok(Some(message))
    }

    fn get_message_inner(inner: &DbInner, id: &str) -> Result<Option<Message>, StoreError> {
        let location = match inner.catalog.get(id).map(|entry| *entry) {
            Some(location) => location,
            None => return Ok(None),
        };
        let start = usize::try_from(location.batch_offset)
            .map_err(|_| StoreError::corrupt("batch offset overflow"))?;
        let length = usize::try_from(location.batch_len)
            .map_err(|_| StoreError::corrupt("batch length overflow"))?;
        let end = start
            .checked_add(length)
            .ok_or_else(|| StoreError::corrupt("batch end overflow"))?;
        if end > inner.mmap.len() {
            return Err(StoreError::corrupt("batch outside mmap"));
        }
        let record = decode_record_at(&inner.mmap[start..end], location.record_index)?;
        let mut message = Message::decode(&record.payload)?;
        if let Some(meta) = inner.index.get_meta(id) {
            message.flags = meta.flags;
            message.account_id = meta.account_id;
            message.mailbox = meta.mailbox;
        }
        Ok(Some(message))
    }

    pub fn get_message_meta(&self, id: &str) -> Option<DocMeta> {
        let inner = self.state();
        if let Some(meta) = inner.index.get_meta(id) {
            return Some(meta);
        }
        let message = Self::get_message_inner(&inner, id).ok().flatten()?;
        Some(crate::index::Doc::from(&message).meta())
    }

    pub fn message_account(&self, id: &str) -> Option<String> {
        self.state().index.get_meta(id).map(|meta| meta.account_id)
    }

    pub fn search(&self, query: &SearchQuery) -> Vec<SearchHit> {
        self.search_page(query).0
    }

    pub fn search_page(&self, query: &SearchQuery) -> (Vec<SearchHit>, usize) {
        let inner = self.state();
        let (mut hits, total) = inner.index.search_page(query);
        if query.wants_snippet() {
            let terms = crate::index::snippet_terms(query);
            for hit in &mut hits {
                let body = if let Some(body) = inner.body_cache.get(&hit.id) {
                    Arc::clone(body.value())
                } else if let Ok(Some(message)) = Self::get_message_inner(&inner, &hit.id) {
                    let body: Arc<str> = Arc::from(message.body_text.as_str());
                    if inner.body_cache.len() >= 65_536 {
                        if let Some(key) = inner
                            .body_cache
                            .iter()
                            .next()
                            .map(|entry| entry.key().clone())
                        {
                            inner.body_cache.remove(&key);
                        }
                    }
                    inner.body_cache.insert(hit.id.clone(), Arc::clone(&body));
                    body
                } else {
                    continue;
                };
                hit.snippet = crate::index::snippet_for_body(&body, &terms);
            }
        }
        (hits, total)
    }

    pub fn message_ids(&self) -> Vec<String> {
        self.state().index.ids()
    }

    pub fn index_size(&self) -> usize {
        self.state().index.len()
    }

    pub fn list_folders(&self, account_id: &str) -> Vec<Folder> {
        self.state()
            .folders
            .read()
            .get(account_id)
            .map(|folders| folders.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn shared_folders(&self, account_id: &str) -> Vec<(String, Folder)> {
        let inner = self.state();
        let grants = {
            let acls = inner.acls.read();
            acls.iter()
                .filter_map(|(key, permissions)| {
                    if permissions & acl::READ == 0 {
                        return None;
                    }
                    let mut parts = key.split('\u{0}');
                    let owner = parts.next()?;
                    let folder = parts.next()?;
                    let grantee = parts.next()?;
                    if grantee != account_id {
                        return None;
                    }
                    Some((owner.to_string(), folder.to_string()))
                })
                .collect::<Vec<_>>()
        };
        let folders = inner.folders.read();
        grants
            .into_iter()
            .filter_map(|(owner, folder)| {
                let found = folders.get(&owner).and_then(|map| map.get(&folder))?;
                Some((owner, found.clone()))
            })
            .collect()
    }

    pub fn acl_permissions(&self, owner: &str, folder: &str, grantee: &str) -> u64 {
        self.state()
            .acls
            .read()
            .get(&acl_key(owner, folder, grantee))
            .copied()
            .unwrap_or(0)
    }

    pub fn can_read(&self, account_id: &str, owner: &str, folder: &str) -> bool {
        account_id == owner || self.acl_permissions(owner, folder, account_id) & acl::READ != 0
    }

    pub fn can_write(&self, account_id: &str, owner: &str, folder: &str) -> bool {
        account_id == owner || self.acl_permissions(owner, folder, account_id) & acl::WRITE != 0
    }

    pub fn can_manage(&self, account_id: &str, owner: &str, folder: &str) -> bool {
        account_id == owner || self.acl_permissions(owner, folder, account_id) & acl::MANAGE != 0
    }

    pub async fn set_acl(
        &self,
        owner: &str,
        folder: &str,
        grantee: &str,
        permissions: u64,
    ) -> Result<Receipt, StoreError> {
        let _gate = self.gate.read().await;
        if !self
            .state()
            .folders
            .read()
            .get(owner)
            .is_some_and(|folders| folders.contains_key(folder))
        {
            return Err(StoreError::NotFound(format!("folder {folder}")));
        }
        let lane = self.lane_for_account(owner);
        let payload = bincode::serialize(&AclRecord { permissions })
            .map_err(|error| StoreError::Internal(format!("acl encode: {error}")))?;
        self.commit_lane_locked(
            lane,
            NewBatch::single(Record::new(
                KIND_META,
                format!("acl:{}", acl_key(owner, folder, grantee)),
                payload,
            )),
            vec![None],
            true,
        )
        .await
    }

    pub async fn remove_acl(
        &self,
        owner: &str,
        folder: &str,
        grantee: &str,
    ) -> Result<Receipt, StoreError> {
        self.set_acl(owner, folder, grantee, 0).await
    }

    pub fn list_acls(&self, owner: &str, folder: &str) -> Vec<(String, u64)> {
        let prefix = format!("{owner}\u{0}{folder}\u{0}");
        self.state()
            .acls
            .read()
            .iter()
            .filter_map(|(key, permissions)| {
                key.strip_prefix(&prefix)
                    .map(|grantee| (grantee.to_string(), *permissions))
            })
            .collect()
    }

    async fn ensure_default_folders_locked(&self, account_id: &str) -> Result<(), StoreError> {
        let missing = {
            let state = self.state();
            let folders = state.folders.read();
            match folders.get(account_id) {
                Some(existing) => DEFAULT_FOLDERS
                    .iter()
                    .filter(|(name, _)| !existing.contains_key(*name))
                    .copied()
                    .collect::<Vec<_>>(),
                None => DEFAULT_FOLDERS.to_vec(),
            }
        };
        if missing.is_empty() {
            return Ok(());
        }
        let records = missing
            .iter()
            .map(|(name, role)| {
                Ok(Record::new(
                    KIND_META,
                    format!("folder:{name}"),
                    FolderRecord::create(account_id, name, role).encode()?,
                ))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        self.append_batch_locked(account_id, NewBatch::new(records))
            .await?;
        Ok(())
    }

    pub async fn ensure_default_folders(&self, account_id: &str) -> Result<(), StoreError> {
        let complete = {
            let state = self.state();
            let folders = state.folders.read();
            folders.get(account_id).is_some_and(|existing| {
                DEFAULT_FOLDERS
                    .iter()
                    .all(|(name, _)| existing.contains_key(*name))
            })
        };
        if complete {
            return Ok(());
        }
        let _gate = self.gate.write().await;
        self.state().apply.barrier().await?;
        self.ensure_default_folders_locked(account_id).await
    }

    pub async fn create_folder(&self, account_id: &str, name: &str) -> Result<Receipt, StoreError> {
        validate_folder_name(name).map_err(StoreError::Config)?;
        let _gate = self.gate.write().await;
        self.state().apply.barrier().await?;
        if self
            .state()
            .folders
            .read()
            .get(account_id)
            .is_some_and(|folders| folders.contains_key(name))
        {
            return Err(StoreError::Config("folder already exists".into()));
        }
        let record = FolderRecord::create(account_id, name, "custom");
        self.append_batch_locked(
            account_id,
            NewBatch::single(Record::new(
                KIND_META,
                format!("folder:{name}"),
                record.encode()?,
            )),
        )
        .await
    }

    pub async fn delete_folder(&self, account_id: &str, name: &str) -> Result<usize, StoreError> {
        if DEFAULT_FOLDERS.iter().any(|(default, _)| *default == name) {
            return Err(StoreError::Config("cannot delete a default folder".into()));
        }
        let _gate = self.gate.write().await;
        self.state().apply.barrier().await?;
        self.ensure_default_folders_locked(account_id).await?;
        let ids = self.state().index.ids_in_folder(account_id, name);
        self.move_many_locked(account_id, &ids, "Trash").await?;
        let record = FolderRecord::delete(account_id, name, "custom");
        self.append_batch_locked(
            account_id,
            NewBatch::single(Record::new(
                KIND_META,
                format!("folder:{name}"),
                record.encode()?,
            )),
        )
        .await?;
        Ok(ids.len())
    }

    pub async fn rename_folder(
        &self,
        account_id: &str,
        old_name: &str,
        new_name: &str,
    ) -> Result<usize, StoreError> {
        validate_folder_name(new_name).map_err(StoreError::Config)?;
        if DEFAULT_FOLDERS
            .iter()
            .any(|(default, _)| *default == old_name)
        {
            return Err(StoreError::Config("cannot rename a default folder".into()));
        }
        let _gate = self.gate.write().await;
        self.state().apply.barrier().await?;
        let (exists, conflict, role) = {
            let state = self.state();
            let folders = state.folders.read();
            match folders.get(account_id) {
                Some(folders) => (
                    folders.contains_key(old_name),
                    folders.contains_key(new_name),
                    folders.get(old_name).map(|folder| folder.role.clone()),
                ),
                None => (false, false, None),
            }
        };
        if !exists {
            return Err(StoreError::NotFound(old_name.into()));
        }
        if conflict {
            return Err(StoreError::Config("folder already exists".into()));
        }
        let role = role.unwrap_or_else(|| "custom".into());
        self.append_batch_locked(
            account_id,
            NewBatch::single(Record::new(
                KIND_META,
                format!("folder:{new_name}"),
                FolderRecord::create(account_id, new_name, &role).encode()?,
            )),
        )
        .await?;
        let ids = self.state().index.ids_in_folder(account_id, old_name);
        self.move_many_locked(account_id, &ids, new_name).await?;
        self.append_batch_locked(
            account_id,
            NewBatch::single(Record::new(
                KIND_META,
                format!("folder:{old_name}"),
                FolderRecord::delete(account_id, old_name, &role).encode()?,
            )),
        )
        .await?;
        Ok(ids.len())
    }

    async fn move_many_locked(
        &self,
        account_id: &str,
        ids: &[String],
        mailbox: &str,
    ) -> Result<(), StoreError> {
        for chunk in ids.chunks(500) {
            let records = chunk
                .iter()
                .map(|id| {
                    let payload = MovePayload {
                        account_id: account_id.to_string(),
                        mailbox: mailbox.to_string(),
                    }
                    .encode()?;
                    Ok(Record::new(KIND_MOVE, id.clone(), payload))
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            if !records.is_empty() {
                self.append_batch_locked(account_id, NewBatch::new(records))
                    .await?;
            }
        }
        Ok(())
    }

    pub fn account_stats(&self, account_id: &str) -> AccountStats {
        let Some(counters) = self.state().index.account_counters(account_id) else {
            return AccountStats::default();
        };
        let mailboxes = counters
            .mailboxes
            .iter()
            .map(|(name, (total, unread))| {
                (
                    name.clone(),
                    MailboxStats {
                        total: *total,
                        unread: *unread,
                    },
                )
            })
            .collect();
        AccountStats {
            total: counters.total,
            unread: counters.unread,
            mailboxes,
        }
    }

    pub fn sync_cursor(&self, account_id: &str) -> SyncCursor {
        let lane = self.lane_for_account(account_id).lane_id();
        let inner = self.state();
        let seq = inner
            .changes
            .get(account_id)
            .and_then(|entries| entries.last().map(|entry| entry.seq))
            .unwrap_or(0);
        SyncCursor {
            lane,
            seq,
            epoch: inner.superblock.uuid,
        }
    }

    pub fn sync_changes_from_cursor(
        &self,
        account_id: &str,
        cursor: &SyncCursor,
        limit: u32,
    ) -> ChangesPage {
        let inner = self.state();
        if cursor.epoch != inner.superblock.uuid {
            return ChangesPage {
                entries: Vec::new(),
                next_seq: cursor.seq,
                has_more: false,
                history_lost: true,
                epoch: inner.superblock.uuid,
            };
        }
        Self::sync_changes_inner(&inner, account_id, cursor.seq, limit)
    }

    pub fn sync_changes(&self, account_id: &str, since_seq: u64, limit: u32) -> ChangesPage {
        let inner = self.state();
        Self::sync_changes_inner(&inner, account_id, since_seq, limit)
    }

    fn sync_changes_inner(
        inner: &DbInner,
        account_id: &str,
        since_seq: u64,
        limit: u32,
    ) -> ChangesPage {
        let epoch = inner.superblock.uuid;
        let entries = match inner.changes.get(account_id) {
            Some(entries) => entries,
            None => {
                return ChangesPage {
                    entries: Vec::new(),
                    next_seq: since_seq,
                    has_more: false,
                    history_lost: since_seq > 0,
                    epoch,
                };
            }
        };
        let first_seq = entries.first().map_or(0, |entry| entry.seq);
        let last_seq = entries.last().map_or(0, |entry| entry.seq);
        let history_lost =
            (since_seq > 0 && first_seq > since_seq.saturating_add(1)) || since_seq > last_seq;
        let limit = limit.max(1) as usize;
        let start = entries.partition_point(|entry| entry.seq <= since_seq);
        let mut end = (start + limit).min(entries.len());
        if end > start && end < entries.len() {
            let selected_last_seq = entries[end - 1].seq;
            while end < entries.len() && entries[end].seq == selected_last_seq {
                end += 1;
            }
        }
        let mut selected = entries[start..end].to_vec();
        for entry in &mut selected {
            if !entry.deleted && entry.subject.is_empty() {
                if let Some(meta) = inner.index.get_meta(&entry.message_id) {
                    entry.hydrate(&meta);
                }
            }
        }
        let next_seq = selected.last().map_or(since_seq, |entry| entry.seq);
        let has_more = end < entries.len();
        ChangesPage {
            entries: selected,
            next_seq,
            has_more,
            history_lost,
            epoch,
        }
    }

    pub fn all_changes(&self, account_id: &str) -> Vec<ChangeEntry> {
        let inner = self.state();
        let mut entries = inner
            .changes
            .get(account_id)
            .map(|entries| entries.clone())
            .unwrap_or_default();
        for entry in &mut entries {
            if !entry.deleted && entry.subject.is_empty() {
                if let Some(meta) = inner.index.get_meta(&entry.message_id) {
                    entry.hydrate(&meta);
                }
            }
        }
        entries
    }

    pub async fn delete_message(&self, id: &str) -> Result<Receipt, StoreError> {
        let _gate = self.gate.read().await;
        let location = self.location(id)?;
        let lane = self
            .state()
            .lanes
            .get(location.lane_id as usize)
            .ok_or_else(|| StoreError::corrupt("lane out of bounds"))?
            .clone();
        self.commit_lane_locked(lane, NewBatch::single(Record::delete(id)), vec![None], true)
            .await
    }

    pub async fn update_flags(&self, id: &str, flags: u64) -> Result<Receipt, StoreError> {
        let _gate = self.gate.read().await;
        let location = self.location(id)?;
        let lane = self
            .state()
            .lanes
            .get(location.lane_id as usize)
            .ok_or_else(|| StoreError::corrupt("lane out of bounds"))?
            .clone();
        self.commit_lane_locked(
            lane,
            NewBatch::single(Record::flags(id, flags)),
            vec![None],
            true,
        )
        .await
    }

    pub async fn move_message(
        &self,
        id: &str,
        account_id: &str,
        mailbox: &str,
    ) -> Result<Receipt, StoreError> {
        let _gate = self.gate.read().await;
        let meta = self
            .state()
            .index
            .get_meta(id)
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        if meta.account_id != account_id {
            return Err(StoreError::Config(
                "cross-account move is not supported".into(),
            ));
        }
        let location = self.location(id)?;
        let lane = self
            .state()
            .lanes
            .get(location.lane_id as usize)
            .ok_or_else(|| StoreError::corrupt("lane out of bounds"))?
            .clone();
        let payload = MovePayload {
            account_id: account_id.to_string(),
            mailbox: mailbox.to_string(),
        }
        .encode()?;
        self.commit_lane_locked(
            lane,
            NewBatch::single(Record::new(KIND_MOVE, id, payload)),
            vec![None],
            true,
        )
        .await
    }

    pub async fn set_embedding(&self, id: &str, values: Vec<f32>) -> Result<Receipt, StoreError> {
        let _gate = self.gate.read().await;
        let location = self.location(id)?;
        let lane = self
            .state()
            .lanes
            .get(location.lane_id as usize)
            .ok_or_else(|| StoreError::corrupt("lane out of bounds"))?
            .clone();
        let payload = bincode::serialize(&EmbeddingRecord { values })
            .map_err(|error| StoreError::Internal(format!("embedding encode: {error}")))?;
        self.commit_lane_locked(
            lane,
            NewBatch::single(Record::new(KIND_META, format!("embedding:{id}"), payload)),
            vec![None],
            true,
        )
        .await
    }

    pub async fn flush(&self) -> Result<(), StoreError> {
        self.snapshot().await
    }

    pub async fn wait_applied(&self) -> Result<(), StoreError> {
        self.state().apply.barrier().await
    }

    pub async fn snapshot(&self) -> Result<(), StoreError> {
        let _guard = self.gate.write().await;
        let result = self.snapshot_locked().await;
        if let Err(error) = &result {
            self.maybe_autocompact(error);
        }
        result
    }

    async fn snapshot_locked(&self) -> Result<(), StoreError> {
        self.state().apply.barrier().await?;
        let mut positions = Vec::new();
        for lane_id in FIRST_DATA_LANE..self.state().superblock.lane_count {
            let lane = &self.state().lanes[lane_id as usize];
            let info = lane.info().await?;
            positions.push(LanePosition {
                lane: lane_id,
                head: info.head,
                seq: info.seq.saturating_sub(1),
            });
        }
        let marker = SnapshotMarker {
            version: self.state().index.version(),
            lanes: positions
                .iter()
                .map(|position| (position.lane, position.head, position.seq))
                .collect(),
        };
        if self.last_snapshot.lock().as_ref() == Some(&marker) {
            return Ok(());
        }
        let snapshot = Snapshot {
            version: SNAPSHOT_VERSION,
            index: self.state().index.snapshot(),
            catalog: self
                .state()
                .catalog
                .iter()
                .map(|entry| (entry.key().clone(), *entry.value()))
                .collect(),
            changes: self
                .state()
                .changes
                .iter()
                .map(|entry| (entry.key().clone(), entry.value().clone()))
                .collect(),
            folders: self.state().folders.read().clone(),
            blob_refs: self.state().blob_refs.read().clone(),
            acls: self.state().acls.read().clone(),
            lanes: positions.clone(),
        };
        let bytes = encode_snapshot(snapshot).await?;
        let id = next_snapshot_id();
        let index_lane = self.state().lanes[INDEX_LANE as usize].clone();
        let chunk_count = bytes.len().div_ceil(SNAPSHOT_CHUNK_SIZE).max(1) as u32;
        for (index, chunk) in bytes.chunks(SNAPSHOT_CHUNK_SIZE).enumerate() {
            index_lane
                .append(Arc::new(NewBatch::single(Record::meta_uncompressed(
                    format!("snap:{id}:{index}"),
                    chunk.to_vec(),
                ))))
                .await?;
        }
        let manifest = SnapshotManifest {
            chunks: chunk_count,
            created_at: crate::batch::now_millis(),
            id,
            lanes: positions
                .iter()
                .map(|position| LanePositionWire {
                    head: position.head,
                    lane: u32::from(position.lane),
                    seq: position.seq,
                })
                .collect(),
        };
        index_lane
            .append(Arc::new(NewBatch::single(Record::meta_uncompressed(
                format!("snap:{id}"),
                manifest.encode()?,
            ))))
            .await?;
        for position in &positions {
            self.state().lanes[position.lane as usize]
                .set_checkpoint(position.head, position.seq)
                .await?;
        }
        self.persist_superblock()?;
        *self.last_snapshot.lock() = Some(marker);
        Ok(())
    }

    pub async fn gc_blobs(&self, grace: std::time::Duration) -> Result<usize, StoreError> {
        let _guard = self.gate.write().await;
        let referenced = self
            .state()
            .blob_refs
            .read()
            .values()
            .cloned()
            .collect::<std::collections::HashSet<_>>();
        let mut removed = 0;
        let now = std::time::SystemTime::now();
        for id in self.state().blobs.list_ids()? {
            if referenced.contains(&id) {
                continue;
            }
            let modified = self.state().blobs.modified(&id)?;
            if now.duration_since(modified).unwrap_or_default() >= grace {
                self.state().blobs.remove(&id)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub async fn replica_snapshot_to(
        &self,
        target: impl AsRef<Path>,
    ) -> Result<ReplicationStatus, StoreError> {
        let _guard = self.gate.write().await;
        self.snapshot_locked().await?;
        let target = target.as_ref();
        std::fs::create_dir_all(target)?;
        let source = self.state();
        std::fs::copy(source.path.as_path(), target.join("mail.tide"))?;
        let mut lanes = Vec::with_capacity(source.lanes.len());
        for (lane_id, lane) in source.lanes.iter().enumerate() {
            let info = lane.info().await?;
            lanes.push(ReplicaLane {
                lane: lane_id as u16,
                head: info.head,
                seq: info.seq,
            });
        }
        Ok(ReplicationStatus {
            uuid: hex(&source.superblock.uuid),
            generation: source.generation.load(Ordering::Relaxed),
            file_size: source.mmap.len() as u64,
            lanes,
        })
    }

    pub async fn backup_to(&self, target: impl AsRef<Path>) -> Result<StoreStats, StoreError> {
        let _guard = self.gate.write().await;
        self.snapshot_locked().await?;
        let target = target.as_ref();
        std::fs::create_dir_all(target)?;
        let source = self.state();
        std::fs::copy(source.path.as_path(), target.join("mail.tide"))?;
        source.blobs.copy_to(&target.join("blobs"))?;
        let mut lanes = Vec::with_capacity(source.lanes.len());
        for (lane_id, lane) in source.lanes.iter().enumerate() {
            let info = lane.info().await?;
            lanes.push(ReplicaLane {
                lane: lane_id as u16,
                head: info.head,
                seq: info.seq,
            });
        }
        let lanes_json = lanes
            .iter()
            .map(|lane| {
                format!(
                    "{{\"lane\":{},\"head\":{},\"seq\":{}}}",
                    lane.lane, lane.head, lane.seq
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let manifest = format!(
            "{{\"format\":\"tide-backup\",\"uuid\":\"{}\",\"generation\":{},\"messages\":{},\"file_size\":{},\"lanes\":[{}],\"created_at\":{}}}\n",
            hex(&source.superblock.uuid),
            source.generation.load(Ordering::Relaxed),
            source.index.len(),
            source.mmap.len(),
            lanes_json,
            crate::batch::now_millis()
        );
        std::fs::write(target.join("manifest.json"), manifest)?;
        Ok(StoreStats {
            path: target.to_path_buf(),
            generation: source.generation.load(Ordering::Relaxed),
            data_lanes: source.superblock.data_lanes,
            lane_capacity: source.superblock.lane_capacity,
            messages: source.index.len(),
        })
    }

    pub async fn compact(&self) -> Result<StoreStats, StoreError> {
        let _gate = self.gate.write().await;
        self.state().apply.barrier().await?;
        let old = self.state();
        let path = old.path.clone();
        let file_name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| StoreError::Config("invalid database path".into()))?;
        let temp = path.with_file_name(format!("{file_name}.compact"));
        if temp.exists() {
            std::fs::remove_file(&temp)?;
        }
        const COMPACT_BATCH_BYTES: usize = 8 * 1024 * 1024;
        const COMPACT_BATCH_MESSAGES: usize = 100;
        let new_db = Db::open(&temp, old.options.clone())?;
        let ids = old.index.ids();
        let mut pending = Vec::new();
        let mut pending_bytes = 0usize;
        for id in ids {
            if let Some(mut message) = Self::get_message_inner(&old, &id)? {
                for index in 0..message.attachments.len() {
                    if message.attachments[index].data.is_empty() {
                        let key = format!("{id}:{index}");
                        let has_ref = old.blob_refs.read().contains_key(&key);
                        match self.get_attachment(&id, index).await {
                            Ok(Some(data)) => message.attachments[index].data = data,
                            Ok(None) if !has_ref => {}
                            Ok(None) => {
                                return Err(StoreError::Internal(format!(
                                    "missing blob {key} during compaction"
                                )));
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
                if message.raw.is_empty() {
                    let raw_key = format!("{id}:{RAW_ATTACHMENT_ID}");
                    let raw_blob = old.blob_refs.read().get(&raw_key).cloned();
                    if let Some(blob_id) = raw_blob {
                        message.raw = old.blobs.get(&blob_id)?;
                    }
                }
                let message_bytes = message.raw.len()
                    + message.body_text.len()
                    + message.subject.len()
                    + message
                        .attachments
                        .iter()
                        .map(|attachment| attachment.data.len() + attachment.filename.len())
                        .sum::<usize>()
                    + 256;
                if !pending.is_empty()
                    && (pending.len() >= COMPACT_BATCH_MESSAGES
                        || pending_bytes.saturating_add(message_bytes) > COMPACT_BATCH_BYTES)
                {
                    new_db
                        .append_messages_with_blobs(std::mem::take(&mut pending))
                        .await?;
                    pending_bytes = 0;
                }
                pending.push(message);
                pending_bytes = pending_bytes.saturating_add(message_bytes);
                if pending.len() >= COMPACT_BATCH_MESSAGES || pending_bytes >= COMPACT_BATCH_BYTES {
                    new_db
                        .append_messages_with_blobs(std::mem::take(&mut pending))
                        .await?;
                    pending_bytes = 0;
                }
            }
        }
        if !pending.is_empty() {
            new_db.append_messages_with_blobs(pending).await?;
        }
        let folders = old.folders.read().clone();
        for (account_id, account_folders) in folders {
            for folder in account_folders.values() {
                let record = FolderRecord::create(&account_id, &folder.name, &folder.role);
                new_db
                    .append_batch(
                        &account_id,
                        NewBatch::single(Record::new(
                            KIND_META,
                            format!("folder:{}", folder.name),
                            record.encode()?,
                        )),
                    )
                    .await?;
            }
        }
        let acls = old.acls.read().clone();
        for (key, permissions) in acls {
            let mut parts = key.split('\u{0}');
            let (Some(owner), Some(folder), Some(grantee)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            new_db.set_acl(owner, folder, grantee, permissions).await?;
        }
        for id in old.index.ids() {
            if let Some(embedding) = old.index.embedding(&id) {
                new_db.set_embedding(&id, embedding).await?;
            }
        }
        new_db.flush().await?;
        drop(new_db);
        let rollback = path.with_file_name(format!("{file_name}.rollback"));
        let _ = std::fs::remove_file(&rollback);
        std::fs::hard_link(&path, &rollback)?;
        std::fs::rename(&temp, &path)?;
        sync_parent_dir(&path)?;
        match Db::open(&path, old.options.clone()) {
            Ok(reopened) => {
                let new_inner = reopened.state();
                self.inner.store(new_inner);
                let _ = std::fs::remove_file(&rollback);
            }
            Err(error) => {
                std::fs::rename(&rollback, &path)?;
                sync_parent_dir(&path)?;
                return Err(error);
            }
        }
        drop(old);
        Ok(self.stats())
    }

    fn location(&self, id: &str) -> Result<Location, StoreError> {
        let inner = self.state();
        inner
            .catalog
            .get(id)
            .map(|entry| *entry)
            .ok_or_else(|| StoreError::NotFound(id.to_string()))
    }

    fn persist_superblock(&self) -> Result<(), StoreError> {
        let inner = self.state();
        let generation = inner
            .generation
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let mut superblock = inner.superblock.clone();
        superblock.generation = generation;
        let bytes = superblock.encode();
        write_all_at(inner.file.as_raw_fd(), &bytes, SUPERBLOCK_A_OFFSET, true)?;
        write_all_at(inner.file.as_raw_fd(), &bytes, SUPERBLOCK_B_OFFSET, true)?;
        Ok(())
    }
}

async fn encode_snapshot(snapshot: Snapshot) -> Result<Vec<u8>, StoreError> {
    let (tx, rx) = futures_channel::oneshot::channel();
    std::thread::Builder::new()
        .name("tide-snapshot-encode".into())
        .spawn(move || {
            let _ = tx.send(snapshot.encode());
        })
        .map_err(StoreError::Io)?;
    rx.await
        .map_err(|_| StoreError::Internal("snapshot encode worker stopped".into()))?
}

fn spawn_apply_worker(context: ApplyContext, cursors: HashMap<u16, ApplyCursor>) -> ApplyHandle {
    let workers = std::thread::available_parallelism()
        .map(|value| value.get().clamp(1, 8))
        .unwrap_or(1);
    let mut txs = Vec::with_capacity(workers);
    let mut joins = Vec::with_capacity(workers);
    for index in 0..workers {
        let (tx, rx) = unbounded();
        let context = context.clone();
        let cursors = cursors.clone();
        let join = std::thread::Builder::new()
            .name(format!("tide-index-apply-{index}"))
            .spawn(move || run_apply_worker(context, cursors, rx))
            .expect("apply worker");
        txs.push(tx);
        joins.push(join);
    }
    ApplyHandle {
        txs,
        joins: parking_lot::Mutex::new(joins),
    }
}

fn run_apply_worker(
    context: ApplyContext,
    mut cursors: HashMap<u16, ApplyCursor>,
    rx: Receiver<ApplyCommand>,
) {
    let mut pending: HashMap<u16, BTreeMap<u64, ApplyJob>> = HashMap::new();
    while let Ok(command) = rx.recv() {
        match command {
            ApplyCommand::Job(job) => {
                pending.entry(job.lane_id).or_default().insert(job.seq, job);
                if let Err(error) = recover_lane_gaps(&context, &mut cursors, &mut pending) {
                    fail_pending(&mut pending, &error);
                }
                process_apply_ready(&context, &mut cursors, &mut pending);
            }
            ApplyCommand::Barrier(reply) => {
                let result = recover_lane_gaps(&context, &mut cursors, &mut pending);
                if let Err(error) = &result {
                    fail_pending(&mut pending, error);
                }
                process_apply_ready(&context, &mut cursors, &mut pending);
                let _ = reply.send(result);
            }
            ApplyCommand::Shutdown => break,
        }
    }
}

fn recover_lane_gaps(
    context: &ApplyContext,
    cursors: &mut HashMap<u16, ApplyCursor>,
    pending: &mut HashMap<u16, BTreeMap<u64, ApplyJob>>,
) -> Result<(), StoreError> {
    let lanes = pending.keys().copied().collect::<Vec<_>>();
    for lane in lanes {
        while let Some(first_seq) = pending
            .get(&lane)
            .and_then(|jobs| jobs.keys().next().copied())
        {
            let Some(cursor) = cursors.get(&lane).copied() else {
                return Err(StoreError::Internal(format!(
                    "apply cursor missing for lane {lane}"
                )));
            };
            if first_seq <= cursor.seq {
                break;
            }
            let Some(decoded) = read_lane_batch_at(context, lane, cursor.offset, cursor.seq)?
            else {
                return Err(StoreError::corrupt(format!(
                    "missing apply job for lane {lane} seq {}",
                    cursor.seq
                )));
            };
            let total_len = decoded.total_len;
            let mut decoded_messages = Vec::with_capacity(decoded.records.len());
            for record in &decoded.records {
                if record.kind == KIND_MESSAGE {
                    decoded_messages.push(Some(Message::decode(&record.payload)?));
                } else {
                    decoded_messages.push(None);
                }
            }
            let batch = Arc::new(NewBatch {
                txn_id: decoded.txn_id,
                records: decoded.records,
            });
            let (reply, receiver) = futures_channel::oneshot::channel();
            drop(receiver);
            let job = ApplyJob {
                lane_id: lane,
                seq: cursor.seq,
                batch_offset: cursor.offset,
                batch_len: total_len,
                batch,
                decoded_messages,
                reply,
            };
            apply_job(context, &job)?;
            let next = cursor.seq.saturating_add(1);
            let offset = cursor.offset.saturating_add(total_len);
            if let Some(cursor) = cursors.get_mut(&lane) {
                cursor.seq = next;
                cursor.offset = offset;
            }
        }
    }
    Ok(())
}

fn read_lane_batch_at(
    context: &ApplyContext,
    lane: u16,
    offset: u64,
    expected_seq: u64,
) -> Result<Option<DecodedBatch>, StoreError> {
    let base = lane_base(&context.superblock, lane)?;
    let data_start = base + LANE_HEADER_SIZE;
    let data_end = base + context.superblock.lane_capacity;
    if offset < data_start || offset.saturating_add(BATCH_HEADER_SIZE as u64) > data_end {
        return Err(StoreError::corrupt(format!(
            "lane {lane} offset {offset} outside data"
        )));
    }
    let mut header = [0u8; BATCH_HEADER_SIZE];
    context.file.read_exact_at(&mut header, offset)?;
    if header.iter().all(|byte| *byte == 0) {
        return Ok(None);
    }
    let total_len = peek_batch_len(&header)
        .map_err(|error| StoreError::corrupt(format!("lane {lane} at {offset}: {error}")))?;
    if offset.saturating_add(total_len) > data_end {
        return Err(StoreError::corrupt(format!(
            "lane {lane} batch at {offset} exceeds capacity"
        )));
    }
    let total_len =
        usize::try_from(total_len).map_err(|_| StoreError::corrupt("batch length overflow"))?;
    let mut bytes = vec![0u8; total_len];
    context.file.read_exact_at(&mut bytes, offset)?;
    let batch = decode_batch(&bytes)
        .map_err(|error| StoreError::corrupt(format!("lane {lane} at {offset}: {error}")))?;
    if batch.seq != expected_seq {
        return Err(StoreError::corrupt(format!(
            "lane {lane} seq mismatch at {offset}: expected {expected_seq}, got {}",
            batch.seq
        )));
    }
    Ok(Some(batch))
}

fn fail_pending(pending: &mut HashMap<u16, BTreeMap<u64, ApplyJob>>, error: &StoreError) {
    let message = error.to_string();
    for (_, jobs) in pending.drain() {
        for (_, job) in jobs {
            let _ = job.reply.send(Err(StoreError::Internal(message.clone())));
        }
    }
}

fn process_apply_ready(
    context: &ApplyContext,
    cursors: &mut HashMap<u16, ApplyCursor>,
    pending: &mut HashMap<u16, BTreeMap<u64, ApplyJob>>,
) {
    loop {
        let mut progressed = false;
        let lanes = cursors.keys().copied().collect::<Vec<_>>();
        for lane in lanes {
            let Some(cursor) = cursors.get(&lane).copied() else {
                continue;
            };
            let next = cursor.seq;
            let Some(jobs) = pending.get_mut(&lane) else {
                continue;
            };
            let Some(job) = jobs.remove(&next) else {
                continue;
            };
            let result = apply_job(context, &job);
            let _ = job.reply.send(result);
            let next_seq = next.saturating_add(1);
            let next_offset = job.batch_offset.saturating_add(job.batch_len);
            if let Some(cursor) = cursors.get_mut(&lane) {
                cursor.seq = next_seq;
                cursor.offset = next_offset;
            }
            progressed = true;
            if jobs.is_empty() {
                pending.remove(&lane);
            }
            break;
        }
        if !progressed {
            break;
        }
    }
}

fn apply_job(context: &ApplyContext, job: &ApplyJob) -> Result<(), StoreError> {
    let index = &*context.index;
    if job
        .batch
        .records
        .iter()
        .all(|record| record.kind == KIND_MESSAGE)
    {
        let mut messages = Vec::with_capacity(job.batch.records.len());
        for record_index in 0..job.batch.records.len() {
            let message = job
                .decoded_messages
                .get(record_index)
                .and_then(Option::as_ref)
                .ok_or_else(|| StoreError::corrupt("message was not decoded"))?;
            messages.push(message);
        }
        index.insert_many(&messages);
        {
            let mut blob_refs = context.blob_refs.write();
            for message in &messages {
                let prefix = format!("{}:", message.id);
                blob_refs.retain(|key, _| !key.starts_with(&prefix));
            }
        }
        for message in &messages {
            context
                .body_cache
                .insert(message.id.clone(), Arc::from(message.body_text.as_str()));
        }
        for (record_index, record) in job.batch.records.iter().enumerate() {
            let message = messages[record_index];
            push_change(
                &context.changes,
                ChangeEntry::from_message(job.seq, message),
            );
            context.catalog.insert(
                record.key.clone(),
                Location {
                    lane_id: job.lane_id,
                    batch_offset: job.batch_offset,
                    batch_len: job.batch_len,
                    record_index,
                },
            );
        }
        return Ok(());
    }
    for (record_index, record) in job.batch.records.iter().enumerate() {
        match record.kind {
            KIND_MESSAGE => {
                let message = job
                    .decoded_messages
                    .get(record_index)
                    .and_then(Option::as_ref)
                    .ok_or_else(|| StoreError::corrupt("message was not decoded"))?;
                push_change(
                    &context.changes,
                    ChangeEntry::from_message(job.seq, message),
                );
                index.insert(message);
                let prefix = format!("{}:", message.id);
                context
                    .blob_refs
                    .write()
                    .retain(|key, _| !key.starts_with(&prefix));
                context
                    .body_cache
                    .insert(message.id.clone(), Arc::from(message.body_text.as_str()));
                context.catalog.insert(
                    record.key.clone(),
                    Location {
                        lane_id: job.lane_id,
                        batch_offset: job.batch_offset,
                        batch_len: job.batch_len,
                        record_index,
                    },
                );
            }
            KIND_DELETE => {
                if let Some(meta) = index.get_meta(&record.key) {
                    push_change(
                        &context.changes,
                        ChangeEntry::from_meta(job.seq, change_kind::DELETE, &meta),
                    );
                }
                index.delete(&record.key);
                context.catalog.remove(&record.key);
                context.body_cache.remove(&record.key);
                context
                    .blob_refs
                    .write()
                    .retain(|key, _| !key.starts_with(&format!("{}:", record.key)));
            }
            KIND_FLAGS => {
                if let Some(flags) = decode_flags(&record.payload) {
                    index.update_flags(&record.key, flags);
                    if let Some(meta) = index.get_meta(&record.key) {
                        let mut entry = ChangeEntry::from_meta(job.seq, change_kind::FLAGS, &meta);
                        entry.flags = flags;
                        push_change(&context.changes, entry);
                    }
                }
            }
            KIND_MOVE => {
                let payload = MovePayload::decode(&record.payload)?;
                let body = message_body_from_file(context, &record.key);
                index.move_message_with_body(
                    &record.key,
                    &payload.account_id,
                    &payload.mailbox,
                    body.as_deref(),
                );
                if let Some(meta) = index.get_meta(&record.key) {
                    let mut entry = ChangeEntry::from_meta(job.seq, change_kind::MOVE, &meta);
                    entry.mailbox = payload.mailbox.clone();
                    push_change(&context.changes, entry);
                }
            }
            KIND_META if record.key.starts_with("acl:") => {
                apply_acl(&mut context.acls.write(), &record.key, &record.payload);
            }
            KIND_META if record.key.starts_with("embedding:") => {
                if let Some(id) = record.key.strip_prefix("embedding:") {
                    if let Ok(record) = bincode::deserialize::<EmbeddingRecord>(&record.payload) {
                        index.set_embedding(id, record.values);
                    }
                }
            }
            KIND_META if record.key.starts_with("folder:") => {
                if let Ok(folder) = FolderRecord::decode(&record.payload) {
                    apply_folder(&mut context.folders.write(), folder);
                }
            }
            KIND_META if record.key.starts_with("blobref:") => {
                if let Ok(reference) = BlobRefRecord::decode(&record.payload) {
                    context.blob_refs.write().insert(
                        format!("{}:{}", reference.message_id, reference.attachment_id),
                        reference.blob_id,
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn message_body_from_file(context: &ApplyContext, id: &str) -> Option<String> {
    let location = context.catalog.get(id).map(|entry| *entry)?;
    let offset = usize::try_from(location.batch_offset).ok()?;
    let length = usize::try_from(location.batch_len).ok()?;
    let mut bytes = vec![0u8; length];
    context.file.read_exact_at(&mut bytes, offset as u64).ok()?;
    let record = decode_record_at(&bytes, location.record_index).ok()?;
    let message = Message::decode(&record.payload).ok()?;
    Some(message.body_text)
}

fn message_body_from_mmap(
    mmap: &[u8],
    catalog: &HashMap<String, Location>,
    id: &str,
) -> Option<String> {
    let location = catalog.get(id)?;
    let start = usize::try_from(location.batch_offset).ok()?;
    let length = usize::try_from(location.batch_len).ok()?;
    let end = start.checked_add(length)?;
    if end > mmap.len() {
        return None;
    }
    let record = decode_record_at(&mmap[start..end], location.record_index).ok()?;
    let message = Message::decode(&record.payload).ok()?;
    Some(message.body_text)
}

struct SnapshotCollector {
    chunks: BTreeMap<u64, BTreeMap<u32, Vec<u8>>>,
    latest: Option<(u64, Vec<u8>)>,
}

impl SnapshotCollector {
    fn new() -> Self {
        Self {
            chunks: BTreeMap::new(),
            latest: None,
        }
    }

    fn observe(&mut self, batch: &DecodedBatch) {
        for record in &batch.records {
            if record.kind != KIND_META {
                continue;
            }
            let Some(rest) = record.key.strip_prefix("snap:") else {
                continue;
            };
            let mut parts = rest.split(':');
            let Some(id) = parts.next().and_then(|value| value.parse::<u64>().ok()) else {
                continue;
            };
            match parts.next() {
                None => {
                    let Ok(manifest) = SnapshotManifest::decode(&record.payload) else {
                        continue;
                    };
                    self.chunks.retain(|chunk_id, _| *chunk_id >= id);
                    let Some(chunk_map) = self.chunks.remove(&id) else {
                        continue;
                    };
                    if chunk_map.len() != manifest.chunks as usize {
                        continue;
                    }
                    let mut payload = Vec::new();
                    let mut complete = true;
                    for index in 0..manifest.chunks {
                        if let Some(chunk) = chunk_map.get(&index) {
                            payload.extend_from_slice(chunk);
                        } else {
                            complete = false;
                            break;
                        }
                    }
                    if complete && !payload.is_empty() {
                        match &self.latest {
                            Some((latest_id, _)) if *latest_id > id => {}
                            _ => self.latest = Some((id, payload)),
                        }
                    }
                }
                Some(index) => {
                    let Ok(index) = index.parse::<u32>() else {
                        continue;
                    };
                    self.chunks.retain(|chunk_id, _| *chunk_id >= id);
                    self.chunks
                        .entry(id)
                        .or_default()
                        .insert(index, record.payload.clone());
                }
            }
        }
    }

    fn finish(self) -> Result<Option<Snapshot>, StoreError> {
        let Some((id, payload)) = self.latest else {
            return Ok(None);
        };
        match Snapshot::decode(&payload) {
            Ok(snapshot) => Ok(Some(snapshot)),
            Err(error) => {
                eprintln!("snapshot {id} is invalid: {error}");
                Ok(None)
            }
        }
    }
}

fn sync_parent_dir(path: &Path) -> Result<(), StoreError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn initialize_file(file: &File, options: &StoreOptions) -> Result<(), StoreError> {
    let data_lanes = options.data_lanes;
    let lane_count = data_lanes
        .checked_add(FIRST_DATA_LANE)
        .ok_or_else(|| StoreError::Config("lane count overflow".into()))?;
    let superblock = Superblock {
        version: FORMAT_VERSION,
        page_size: SUPERBLOCK_SIZE as u32,
        uuid: *Uuid::new_v4().as_bytes(),
        generation: 1,
        lane_capacity: options.lane_capacity,
        lane_count,
        data_lanes,
        created_at: crate::batch::now_millis(),
        checkpoint_seq: 0,
    };
    superblock.validate()?;
    file.set_len(file_size(&superblock)?)?;
    for lane_id in 0..lane_count {
        let base = lane_base(&superblock, lane_id)?;
        let header = LaneHeader {
            lane_id,
            capacity: superblock.lane_capacity,
            head: base + LANE_HEADER_SIZE,
            seq: 1,
            checkpoint_seq: 0,
            checkpoint_head: base + LANE_HEADER_SIZE,
            generation: 1,
        };
        write_all_at(file.as_raw_fd(), &header.encode(), base, true)?;
    }
    let bytes = superblock.encode();
    write_all_at(file.as_raw_fd(), &bytes, SUPERBLOCK_A_OFFSET, true)?;
    write_all_at(file.as_raw_fd(), &bytes, SUPERBLOCK_B_OFFSET, true)?;
    Ok(())
}

fn read_superblock(file: &File) -> Result<Superblock, StoreError> {
    let mut a = [0u8; SUPERBLOCK_SIZE];
    let mut b = [0u8; SUPERBLOCK_SIZE];
    file.read_exact_at(&mut a, SUPERBLOCK_A_OFFSET)?;
    file.read_exact_at(&mut b, SUPERBLOCK_B_OFFSET)?;
    let decoded_a = Superblock::decode(&a);
    let decoded_b = Superblock::decode(&b);
    match (decoded_a, decoded_b) {
        (Ok(a), Ok(b)) => Ok(if a.generation >= b.generation { a } else { b }),
        (Ok(a), Err(_)) => Ok(a),
        (Err(_), Ok(b)) => Ok(b),
        (Err(a), Err(b)) => Err(StoreError::corrupt(format!(
            "both superblocks are invalid: {a}; {b}"
        ))),
    }
}

fn read_lane_header(
    file: &File,
    superblock: &Superblock,
    lane_id: u16,
    base: u64,
    data_start: u64,
) -> Result<LaneHeader, StoreError> {
    let mut bytes = [0u8; LANE_HEADER_SIZE as usize];
    file.read_exact_at(&mut bytes, base)?;
    let header = match LaneHeader::decode(&bytes) {
        Ok(header) => header,
        Err(error) => {
            if !bytes.iter().all(|byte| *byte == 0) {
                eprintln!(
                    "lane {lane_id}: header is invalid ({error}), recovering by scanning lane"
                );
            }
            LaneHeader {
                lane_id,
                capacity: superblock.lane_capacity,
                head: data_start,
                seq: 1,
                checkpoint_seq: 0,
                checkpoint_head: data_start,
                generation: 0,
            }
        }
    };
    if header.lane_id != lane_id {
        return Err(StoreError::corrupt(format!(
            "lane header id mismatch: {} != {lane_id}",
            header.lane_id
        )));
    }
    if header.capacity != superblock.lane_capacity {
        return Err(StoreError::corrupt("lane capacity mismatch"));
    }
    Ok(header)
}

#[allow(clippy::too_many_arguments)]
fn apply_batch_to_maps(
    lane_id: u16,
    batch: &DecodedBatch,
    offset: u64,
    mmap: &[u8],
    index: &ShardedIndex,
    catalog: &mut HashMap<String, Location>,
    changes: &mut HashMap<String, Vec<ChangeEntry>>,
    folders: &mut HashMap<String, BTreeMap<String, Folder>>,
    blob_refs: &mut HashMap<String, String>,
    acls: &mut HashMap<String, u64>,
) -> Result<(), StoreError> {
    let seq = batch.seq;
    for (record_index, record) in batch.records.iter().enumerate() {
        match record.kind {
            KIND_MESSAGE => {
                let message = Message::decode(&record.payload)?;
                push_change_map(changes, ChangeEntry::from_message(seq, &message));
                index.insert(&message);
                let prefix = format!("{}:", message.id);
                blob_refs.retain(|key, _| !key.starts_with(&prefix));
                catalog.insert(
                    record.key.clone(),
                    Location {
                        lane_id,
                        batch_offset: offset,
                        batch_len: batch.total_len,
                        record_index,
                    },
                );
            }
            KIND_DELETE => {
                if let Some(meta) = index.get_meta(&record.key) {
                    push_change_map(
                        changes,
                        ChangeEntry::from_meta(seq, change_kind::DELETE, &meta),
                    );
                }
                index.delete(&record.key);
                catalog.remove(&record.key);
                blob_refs.retain(|key, _| !key.starts_with(&format!("{}:", record.key)));
            }
            KIND_FLAGS => {
                if let Some(flags) = decode_flags(&record.payload) {
                    index.update_flags(&record.key, flags);
                    if let Some(meta) = index.get_meta(&record.key) {
                        let mut entry = ChangeEntry::from_meta(seq, change_kind::FLAGS, &meta);
                        entry.flags = flags;
                        push_change_map(changes, entry);
                    }
                }
            }
            KIND_MOVE => {
                let payload = MovePayload::decode(&record.payload)?;
                let body = message_body_from_mmap(mmap, catalog, &record.key);
                index.move_message_with_body(
                    &record.key,
                    &payload.account_id,
                    &payload.mailbox,
                    body.as_deref(),
                );
                if let Some(meta) = index.get_meta(&record.key) {
                    let mut entry = ChangeEntry::from_meta(seq, change_kind::MOVE, &meta);
                    entry.mailbox = payload.mailbox.clone();
                    push_change_map(changes, entry);
                }
            }
            KIND_META if record.key.starts_with("acl:") => {
                apply_acl(&mut *acls, &record.key, &record.payload);
            }
            KIND_META if record.key.starts_with("embedding:") => {
                if let Some(id) = record.key.strip_prefix("embedding:") {
                    if let Ok(record) = bincode::deserialize::<EmbeddingRecord>(&record.payload) {
                        index.set_embedding(id, record.values);
                    }
                }
            }
            KIND_META if record.key.starts_with("folder:") => {
                if let Ok(folder) = FolderRecord::decode(&record.payload) {
                    apply_folder(folders, folder);
                }
            }
            KIND_META if record.key.starts_with("blobref:") => {
                if let Ok(reference) = BlobRefRecord::decode(&record.payload) {
                    blob_refs.insert(
                        format!("{}:{}", reference.message_id, reference.attachment_id),
                        reference.blob_id,
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn apply_folder(folders: &mut HashMap<String, BTreeMap<String, Folder>>, folder: FolderRecord) {
    let entry = folders.entry(folder.account_id.clone()).or_default();
    if folder.deleted {
        entry.remove(&folder.name);
    } else {
        entry.insert(folder.name.clone(), folder.to_folder());
    }
}

fn apply_acl(acls: &mut HashMap<String, u64>, key: &str, payload: &[u8]) {
    let Some(key) = key.strip_prefix("acl:") else {
        return;
    };
    let Ok(record) = bincode::deserialize::<AclRecord>(payload) else {
        return;
    };
    if record.permissions == 0 {
        acls.remove(key);
    } else {
        acls.insert(key.to_string(), record.permissions);
    }
}

const MAX_CHANGES_PER_ACCOUNT: usize = 20_000;

fn push_change(changes: &DashMap<String, Vec<ChangeEntry>>, entry: ChangeEntry) {
    let mut entries = changes.entry(entry.account_id.clone()).or_default();
    entries.push(entry);
    trim_changes(&mut entries);
}

fn push_change_map(changes: &mut HashMap<String, Vec<ChangeEntry>>, entry: ChangeEntry) {
    let entries = changes.entry(entry.account_id.clone()).or_default();
    entries.push(entry);
    trim_changes(entries);
}

fn trim_changes(entries: &mut Vec<ChangeEntry>) {
    if entries.len() > MAX_CHANGES_PER_ACCOUNT {
        let keep = MAX_CHANGES_PER_ACCOUNT / 2;
        let target = entries.len() - keep;
        let mut cut = target;
        while cut < entries.len() && entries[cut].seq == entries[cut - 1].seq {
            cut += 1;
        }
        if cut < entries.len() {
            entries.drain(..cut);
        }
    }
}

fn encode_message(message: &Message) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::with_capacity(message.raw.len() + message.body_text.len() + 1024);
    message.encode_to(&mut out)?;
    Ok(out)
}

fn validate_batch(
    account_id: &str,
    batch: &NewBatch,
    index: &ShardedIndex,
) -> Result<Vec<Option<Message>>, StoreError> {
    if batch.records.is_empty() {
        return Err(StoreError::invalid_batch("empty batch"));
    }
    let mut messages = Vec::with_capacity(batch.records.len());
    for record in &batch.records {
        match record.kind {
            KIND_MESSAGE => {
                let message = Message::decode(&record.payload)?;
                if message.account_id != account_id {
                    return Err(StoreError::Config(
                        "message account does not match batch account".into(),
                    ));
                }
                if message.id != record.key {
                    return Err(StoreError::Config(
                        "message id does not match record key".into(),
                    ));
                }
                messages.push(Some(message));
            }
            KIND_DELETE => {
                messages.push(None);
            }
            KIND_FLAGS => {
                if decode_flags(&record.payload).is_none() {
                    return Err(StoreError::invalid_batch("invalid flags payload"));
                }
                messages.push(None);
            }
            KIND_MOVE => {
                let payload = MovePayload::decode(&record.payload)?;
                if payload.account_id != account_id {
                    return Err(StoreError::Config(
                        "move account does not match batch account".into(),
                    ));
                }
                if index
                    .get_meta(&record.key)
                    .is_some_and(|meta| meta.account_id != account_id)
                {
                    return Err(StoreError::Config(
                        "cross-account move is not supported".into(),
                    ));
                }
                messages.push(None);
            }
            KIND_META => {
                validate_meta_record(account_id, record)?;
                messages.push(None);
            }
            KIND_NOTE => {
                messages.push(None);
            }
            kind => {
                return Err(StoreError::invalid_batch(format!(
                    "unknown record kind {kind}"
                )));
            }
        }
    }
    Ok(messages)
}

fn validate_meta_record(account_id: &str, record: &Record) -> Result<(), StoreError> {
    let key = record.key.as_str();
    if let Some(rest) = key.strip_prefix("acl:") {
        let mut parts = rest.split('\0');
        let (Some(owner), Some(folder), Some(grantee)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(StoreError::invalid_batch("invalid acl key"));
        };
        if parts.next().is_some() || owner.is_empty() || folder.is_empty() || grantee.is_empty() {
            return Err(StoreError::invalid_batch("invalid acl key"));
        }
        if owner != account_id {
            return Err(StoreError::Config(
                "acl owner does not match batch account".into(),
            ));
        }
        validate_folder_name(folder).map_err(StoreError::invalid_batch)?;
        let _: AclRecord = bincode::deserialize(&record.payload)
            .map_err(|error| StoreError::invalid_batch(format!("acl decode: {error}")))?;
        return Ok(());
    }
    if let Some(name) = key.strip_prefix("folder:") {
        validate_folder_name(name).map_err(StoreError::invalid_batch)?;
        let folder = FolderRecord::decode(&record.payload)?;
        if folder.account_id != account_id {
            return Err(StoreError::Config(
                "folder account does not match batch account".into(),
            ));
        }
        if folder.name != name {
            return Err(StoreError::invalid_batch("folder name does not match key"));
        }
        return Ok(());
    }
    if let Some(id) = key.strip_prefix("embedding:") {
        if id.is_empty() {
            return Err(StoreError::invalid_batch("invalid embedding key"));
        }
        let _: EmbeddingRecord = bincode::deserialize(&record.payload)
            .map_err(|error| StoreError::invalid_batch(format!("embedding decode: {error}")))?;
        return Ok(());
    }
    if key.starts_with("blobref:") {
        let reference = BlobRefRecord::decode(&record.payload)?;
        if reference.message_id.is_empty() || reference.blob_id.is_empty() {
            return Err(StoreError::invalid_batch("invalid blobref record"));
        }
        let expected = format!(
            "blobref:{}:{}",
            reference.message_id, reference.attachment_id
        );
        if key != expected {
            return Err(StoreError::invalid_batch("blobref key mismatch"));
        }
        return Ok(());
    }
    Err(StoreError::invalid_batch(format!(
        "unknown meta record key {key}"
    )))
}

fn decode_flags(payload: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = payload.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn lock_file(file: &File) -> Result<(), StoreError> {
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(StoreError::Locked);
        }
        return Err(StoreError::Io(error));
    }
    Ok(())
}

fn next_snapshot_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let millis = crate::batch::now_millis().max(0) as u64;
    (millis << 16) | (COUNTER.fetch_add(1, Ordering::Relaxed) & 0xFFFF)
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tide_core::{Address, Message, flags};

    fn options() -> StoreOptions {
        StoreOptions::default()
            .with_data_lanes(4)
            .with_lane_capacity(4 * 1024 * 1024)
            .with_durability(Durability::DataSync)
    }

    fn message(id: &str, account: &str, subject: &str, body: &str) -> Message {
        Message {
            id: id.into(),
            account_id: account.into(),
            mailbox: "INBOX".into(),
            message_id: format!("<{id}@example.com>"),
            subject: subject.into(),
            body_text: body.into(),
            from: vec![Address {
                email: "sender@example.com".into(),
                name: Some("Sender".into()),
            }],
            to: vec![Address {
                email: "user@example.com".into(),
                name: None,
            }],
            date: 1_700_000_000_000,
            size: body.len() as u64,
            ..Message::default()
        }
    }

    #[test]
    fn stores_and_reopens() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Hello", "world"))
            .unwrap();
        db.append_message_blocking(message("2", "alice", "Second", "body"))
            .unwrap();
        futures::executor::block_on(db.flush()).unwrap();
        drop(db);

        let db = Db::open(&path, options()).unwrap();
        let first = db.get_message("1").unwrap().unwrap();
        assert_eq!(first.subject, "Hello");
        assert_eq!(db.index_size(), 2);
        assert_eq!(
            db.search(&SearchQuery::new().account("alice").text("hello"))
                .len(),
            1
        );
    }

    #[test]
    fn persists_embeddings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Hello", "world"))
            .unwrap();
        futures::executor::block_on(db.set_embedding("1", vec![1.0, 0.0])).unwrap();
        drop(db);

        let db = Db::open(&path, options()).unwrap();
        let hits = db.search(&SearchQuery::new().account("alice").similarity(&[1.0, 0.0]));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "1");
    }

    #[test]
    fn folder_acl_survives_reopen_and_compaction() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        futures::executor::block_on(db.create_folder("alice", "Shared")).unwrap();
        futures::executor::block_on(db.set_acl("alice", "Shared", "bob", acl::READ | acl::WRITE))
            .unwrap();
        assert!(db.can_read("bob", "alice", "Shared"));
        assert!(db.can_write("bob", "alice", "Shared"));
        assert!(!db.can_manage("bob", "alice", "Shared"));
        assert_eq!(db.shared_folders("bob").len(), 1);
        futures::executor::block_on(db.compact()).unwrap();
        assert!(db.can_read("bob", "alice", "Shared"));
        drop(db);

        let db = Db::open(&path, options()).unwrap();
        assert!(db.can_read("bob", "alice", "Shared"));
        futures::executor::block_on(db.remove_acl("alice", "Shared", "bob")).unwrap();
        assert!(!db.can_read("bob", "alice", "Shared"));
    }

    #[test]
    fn compaction_preserves_embeddings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Hello", "world"))
            .unwrap();
        futures::executor::block_on(db.set_embedding("1", vec![1.0, 0.0])).unwrap();
        futures::executor::block_on(db.compact()).unwrap();
        let hits = db.search(&SearchQuery::new().account("alice").similarity(&[1.0, 0.0]));
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn account_stats_update_incrementally() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "One", "body"))
            .unwrap();
        db.append_message_blocking(message("2", "alice", "Two", "body"))
            .unwrap();
        let stats = db.account_stats("alice");
        assert_eq!(stats.total, 2);
        assert_eq!(stats.unread, 2);
        assert_eq!(stats.mailboxes["INBOX"].total, 2);
        futures::executor::block_on(db.update_flags("1", flags::SEEN)).unwrap();
        let stats = db.account_stats("alice");
        assert_eq!(stats.unread, 1);
        futures::executor::block_on(db.create_folder("alice", "Projects")).unwrap();
        futures::executor::block_on(db.move_message("1", "alice", "Projects")).unwrap();
        let stats = db.account_stats("alice");
        assert_eq!(stats.mailboxes["Projects"].total, 1);
        assert_eq!(stats.mailboxes["INBOX"].total, 1);
        futures::executor::block_on(db.delete_message("2")).unwrap();
        let stats = db.account_stats("alice");
        assert_eq!(stats.total, 1);
        assert_eq!(stats.unread, 0);
    }

    #[test]
    fn search_hydrates_snippet_from_message_body() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message(
            "1",
            "alice",
            "Invoice",
            "payment terms and invoice body",
        ))
        .unwrap();
        let hits = db.search(&SearchQuery::new().account("alice").text("invoice"));
        assert_eq!(hits.len(), 1);
        assert!(hits[0].snippet.contains("invoice"));
        let hits = db.search(&SearchQuery::new().account("alice").text("INVOICE"));
        assert!(hits[0].snippet.contains("invoice"));
        let meta = db.get_message_meta("1").unwrap();
        assert!(meta.snippet.contains("payment"));
    }

    #[test]
    fn replication_status_and_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Replica", "body"))
            .unwrap();
        let status = futures::executor::block_on(db.replication_status()).unwrap();
        assert_eq!(status.lanes.len(), 2 + options().data_lanes as usize);
        let data_lane = status
            .lanes
            .iter()
            .find(|lane| lane.lane >= FIRST_DATA_LANE)
            .unwrap();
        assert!(data_lane.head > 0);
        let bytes = db.read_lane_range(data_lane.lane, data_lane.head - 64, 64);
        assert_eq!(bytes.unwrap().len(), 64);
        let snapshot = directory.path().join("snapshot");
        futures::executor::block_on(db.replica_snapshot_to(&snapshot)).unwrap();
        drop(db);
        let replica = Db::open(snapshot.join("mail.tide"), options()).unwrap();
        assert_eq!(replica.index_size(), 1);
    }

    #[test]
    fn concurrent_writers_to_different_accounts() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options().with_lane_capacity(16 * 1024 * 1024)).unwrap();
        let mut handles = Vec::new();
        for thread in 0..8u64 {
            let db = db.clone();
            handles.push(std::thread::spawn(move || {
                for index in 0..50u64 {
                    let id = format!("{thread}-{index}");
                    let account = format!("account-{thread}");
                    db.append_message_blocking(message(
                        &id,
                        &account,
                        &format!("subject {index}"),
                        &format!("body {thread} {index}"),
                    ))
                    .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(db.index_size(), 400);
        assert_eq!(
            db.search(&SearchQuery::new().account("account-3").text("body"))
                .len(),
            50
        );
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.index_size(), 400);
    }

    #[test]
    fn externalizes_attachments_to_blob_store() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let mut message = message("blob1", "alice", "Attachment", "body");
        message.attachments.push(tide_core::Attachment {
            filename: "file.bin".into(),
            content_type: "application/octet-stream".into(),
            size: 5,
            data: b"hello".to_vec(),
        });
        futures::executor::block_on(db.append_message_with_blobs(message)).unwrap();
        assert_eq!(
            futures::executor::block_on(db.get_attachment("blob1", 0)).unwrap(),
            Some(b"hello".to_vec())
        );
        assert!(
            db.get_message("blob1").unwrap().unwrap().attachments[0]
                .data
                .is_empty()
        );
        assert!(db.get_message("blob1").unwrap().unwrap().raw.is_empty());
        let rendered = db.render_message("blob1").unwrap().unwrap();
        assert_eq!(rendered.attachments[0].data, b"hello");
        assert!(String::from_utf8_lossy(&rendered.raw).contains("aGVsbG8="));
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(
            futures::executor::block_on(db.get_attachment("blob1", 0)).unwrap(),
            Some(b"hello".to_vec())
        );
        futures::executor::block_on(db.compact()).unwrap();
        assert_eq!(
            futures::executor::block_on(db.get_attachment("blob1", 0)).unwrap(),
            Some(b"hello".to_vec())
        );
    }

    #[test]
    fn compaction_aborts_when_blob_is_missing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let mut message = message("blob1", "alice", "Attachment", "body");
        message.attachments.push(tide_core::Attachment {
            filename: "file.bin".into(),
            content_type: "application/octet-stream".into(),
            size: 5,
            data: b"hello".to_vec(),
        });
        futures::executor::block_on(db.append_message_with_blobs(message)).unwrap();
        let blob_id = db.state().blob_refs.read().get("blob1:0").cloned().unwrap();
        db.state().blobs.remove(&blob_id).unwrap();
        assert!(futures::executor::block_on(db.compact()).is_err());
        assert!(db.get_message("blob1").unwrap().is_some());
    }

    #[test]
    fn garbage_collects_unreferenced_blobs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let referenced = db.state().blobs.put(b"keep").unwrap();
        let orphan = db.state().blobs.put(b"orphan").unwrap();
        let mut message = message("gc1", "alice", "GC", "body");
        message.attachments.push(tide_core::Attachment {
            filename: "file".into(),
            content_type: "text/plain".into(),
            size: 4,
            data: b"keep".to_vec(),
        });
        futures::executor::block_on(db.append_message_with_blobs(message)).unwrap();
        assert_eq!(
            futures::executor::block_on(db.gc_blobs(std::time::Duration::ZERO)).unwrap(),
            1
        );
        assert_eq!(
            futures::executor::block_on(db.get_attachment("gc1", 0)).unwrap(),
            Some(b"keep".to_vec())
        );
        assert!(db.state().blobs.get(&orphan).is_err());
        assert_eq!(db.state().blobs.get(&referenced).unwrap(), b"keep");
    }

    #[test]
    fn backup_copies_database_and_blobs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let mut message = message("backup1", "alice", "Backup", "body");
        message.attachments.push(tide_core::Attachment {
            filename: "file.bin".into(),
            content_type: "application/octet-stream".into(),
            size: 5,
            data: b"hello".to_vec(),
        });
        futures::executor::block_on(db.append_message_with_blobs(message)).unwrap();
        let target = directory.path().join("backup");
        futures::executor::block_on(db.backup_to(&target)).unwrap();
        drop(db);
        let restored = Db::open(target.join("mail.tide"), options()).unwrap();
        assert_eq!(restored.index_size(), 1);
        assert_eq!(
            futures::executor::block_on(restored.get_attachment("backup1", 0)).unwrap(),
            Some(b"hello".to_vec())
        );
    }

    #[test]
    fn bulk_append_uses_large_batches() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options().with_lane_capacity(32 * 1024 * 1024)).unwrap();
        let messages = (0..2000)
            .map(|index| message(&format!("b{index}"), "bulk", "Bulk", "bulk body"))
            .collect::<Vec<_>>();
        let receipts = futures::executor::block_on(db.append_messages(messages)).unwrap();
        assert!(!receipts.is_empty());
        assert_eq!(db.index_size(), 2000);
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.index_size(), 2000);
    }

    #[test]
    fn concurrent_writers_same_account_keep_order() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options().with_lane_capacity(32 * 1024 * 1024)).unwrap();
        let mut handles = Vec::new();
        for thread in 0..8u64 {
            let db = db.clone();
            handles.push(std::thread::spawn(move || {
                for index in 0..50u64 {
                    db.append_message_blocking(message(
                        &format!("s{thread}-{index}"),
                        "same",
                        "Same account",
                        "body",
                    ))
                    .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(db.index_size(), 400);
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.index_size(), 400);
    }

    #[test]
    fn fast_append_is_visible_immediately() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        futures::executor::block_on(db.append_message_fast(message("1", "alice", "Fast", "body")))
            .unwrap();
        let message = db.get_message("1").unwrap().unwrap();
        assert_eq!(message.subject, "Fast");
        assert_eq!(message.account_id, "alice");
        assert!(db.get_message_meta("1").is_some());
    }

    #[test]
    fn fast_blob_append_exposes_attachment_and_meta() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let mut message = message("1", "alice", "Fast blob", "invoice body");
        message.attachments.push(tide_core::Attachment {
            filename: "file.bin".into(),
            content_type: "application/octet-stream".into(),
            size: 5,
            data: b"hello".to_vec(),
        });
        futures::executor::block_on(db.append_message_with_blobs_fast(message)).unwrap();
        assert!(db.get_message_meta("1").is_some());
        assert_eq!(
            futures::executor::block_on(db.get_attachment("1", 0)).unwrap(),
            Some(b"hello".to_vec())
        );
        futures::executor::block_on(db.wait_applied()).unwrap();
        let hits = db.search(&SearchQuery::new().account("alice").text("invoice"));
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn delete_and_flags_roundtrip() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Hello", "world"))
            .unwrap();
        futures::executor::block_on(db.update_flags("1", flags::SEEN)).unwrap();
        assert!(db.get_message("1").unwrap().unwrap().is_read());
        futures::executor::block_on(db.delete_message("1")).unwrap();
        assert!(db.get_message("1").unwrap().is_none());
        drop(db);

        let db = Db::open(&path, options()).unwrap();
        assert!(db.get_message("1").unwrap().is_none());
        assert_eq!(db.index_size(), 0);
    }

    #[test]
    fn sync_changes_are_incremental() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Hello", "world"))
            .unwrap();
        let cursor = db.sync_cursor("alice");
        assert_eq!(cursor.seq, 1);
        let page = db.sync_changes("alice", 0, 10);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].subject, "Hello");
        assert_eq!(page.next_seq, 1);
        db.append_message_blocking(message("2", "alice", "Second", "body"))
            .unwrap();
        let page = db.sync_changes("alice", page.next_seq, 10);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].message_id, "2");
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        let page = db.sync_changes("alice", 0, 10);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(db.sync_cursor("alice").seq, 2);
    }

    #[test]
    fn sync_changes_keep_batch_entries_together() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let messages = vec![
            message("1", "alice", "First", "body"),
            message("2", "alice", "Second", "body"),
            message("3", "alice", "Third", "body"),
        ];
        db.append_messages_blocking(messages).unwrap();
        let page = db.sync_changes("alice", 0, 1);
        assert_eq!(page.entries.len(), 3);
        assert_eq!(page.next_seq, 1);
        assert!(!page.has_more);
        let next = db.sync_changes("alice", page.next_seq, 1);
        assert!(next.entries.is_empty());
        assert_eq!(next.next_seq, page.next_seq);
    }

    #[test]
    fn trim_changes_keeps_batch_boundaries() {
        let mut entries = (0..=MAX_CHANGES_PER_ACCOUNT)
            .map(|index| {
                ChangeEntry::from_message(
                    (index / 2) as u64,
                    &message(&index.to_string(), "alice", "Subject", "body"),
                )
            })
            .collect::<Vec<_>>();
        trim_changes(&mut entries);
        assert!(entries.len() <= MAX_CHANGES_PER_ACCOUNT);
        assert_eq!(entries[0].seq, entries[1].seq);
        assert_ne!(entries[1].seq, entries[2].seq);
    }

    #[test]
    fn rejects_cross_account_move() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Hello", "world"))
            .unwrap();
        let error =
            futures::executor::block_on(db.move_message("1", "bob", "Archive")).unwrap_err();
        assert!(error.to_string().contains("cross-account"));
        assert_eq!(db.get_message("1").unwrap().unwrap().account_id, "alice");
        assert_eq!(db.get_message("1").unwrap().unwrap().mailbox, "INBOX");
    }

    #[test]
    fn snapshot_replays_only_new_batches() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Snapshot", "old body"))
            .unwrap();
        futures::executor::block_on(db.flush()).unwrap();
        db.append_message_blocking(message("2", "alice", "After snapshot", "new body"))
            .unwrap();
        drop(db);

        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.index_size(), 2);
        assert_eq!(db.get_message("1").unwrap().unwrap().subject, "Snapshot");
        assert_eq!(
            db.get_message("2").unwrap().unwrap().subject,
            "After snapshot"
        );
        assert_eq!(
            db.search(&SearchQuery::new().account("alice").text("snapshot"))
                .len(),
            2
        );
    }

    #[test]
    fn compaction_preserves_messages_and_allows_new_writes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        for index in 0..20 {
            db.append_message_blocking(message(
                &format!("m{index}"),
                "alice",
                &format!("Subject {index}"),
                "body for compaction",
            ))
            .unwrap();
        }
        futures::executor::block_on(db.delete_message("m0")).unwrap();
        futures::executor::block_on(db.update_flags("m1", tide_core::flags::SEEN)).unwrap();
        futures::executor::block_on(db.create_folder("alice", "Work")).unwrap();
        futures::executor::block_on(db.flush()).unwrap();
        let stats = futures::executor::block_on(db.compact()).unwrap();
        assert_eq!(stats.messages, 19);
        assert!(db.get_message("m0").unwrap().is_none());
        assert!(db.get_message("m1").unwrap().unwrap().is_read());
        assert!(
            db.list_folders("alice")
                .iter()
                .any(|folder| folder.name == "Work")
        );
        db.append_message_blocking(message("m-new", "alice", "After compact", "body"))
            .unwrap();
        assert_eq!(db.index_size(), 20);
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.index_size(), 20);
        assert!(db.get_message("m-new").unwrap().is_some());
    }

    #[test]
    fn compaction_waits_for_concurrent_writes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let writer = db.clone();
        let handle = std::thread::spawn(move || {
            for index in 0..100 {
                writer
                    .append_message_blocking(message(
                        &format!("c{index}"),
                        "alice",
                        &format!("Concurrent {index}"),
                        "body",
                    ))
                    .unwrap();
            }
        });
        futures::executor::block_on(db.compact()).unwrap();
        handle.join().unwrap();
        assert_eq!(db.index_size(), 100);
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.index_size(), 100);
    }

    #[test]
    fn folder_crud_moves_messages() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        futures::executor::block_on(db.ensure_default_folders("alice")).unwrap();
        assert!(
            db.list_folders("alice")
                .iter()
                .any(|folder| folder.name == "INBOX")
        );
        assert!(
            db.list_folders("alice")
                .iter()
                .any(|folder| folder.name == "Junk")
        );
        futures::executor::block_on(db.create_folder("alice", "Projects")).unwrap();
        db.append_message_blocking(message("1", "alice", "Project", "body"))
            .unwrap();
        futures::executor::block_on(db.move_message("1", "alice", "Projects")).unwrap();
        assert_eq!(
            futures::executor::block_on(db.rename_folder("alice", "Projects", "Work")).unwrap(),
            1
        );
        assert_eq!(db.get_message("1").unwrap().unwrap().mailbox, "Work");
        assert_eq!(
            futures::executor::block_on(db.delete_folder("alice", "Work")).unwrap(),
            1
        );
        assert_eq!(db.get_message("1").unwrap().unwrap().mailbox, "Trash");
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert!(
            db.list_folders("alice")
                .iter()
                .any(|folder| folder.name == "INBOX")
        );
        assert!(
            !db.list_folders("alice")
                .iter()
                .any(|folder| folder.name == "Work")
        );
        assert_eq!(db.get_message("1").unwrap().unwrap().mailbox, "Trash");
    }

    #[test]
    fn only_one_process_can_open() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let first = Db::open(&path, options()).unwrap();
        let second = Db::open(&path, options());
        assert!(matches!(second, Err(StoreError::Locked)));
        drop(first);
        let third = Db::open(&path, options());
        assert!(third.is_ok());
    }

    #[test]
    fn survives_torn_tail() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Hello", "world"))
            .unwrap();
        let second = db
            .append_message_blocking(message("2", "alice", "Second", "body"))
            .unwrap();
        drop(db);

        let bytes = std::fs::read(&path).unwrap();
        let mut corrupt = bytes;
        let start = second.offset as usize;
        let end = (second.offset + second.total_len) as usize;
        assert!(end <= corrupt.len());
        corrupt[start + 80..end].fill(0);
        std::fs::write(&path, &corrupt).unwrap();

        let db = Db::open(&path, options()).unwrap();
        assert!(db.get_message("1").unwrap().is_some());
        assert!(db.get_message("2").unwrap().is_none());
    }

    #[test]
    fn rejects_mid_lane_corruption() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let first = db
            .append_message_blocking(message("1", "alice", "Hello", "world"))
            .unwrap();
        db.append_message_blocking(message("2", "alice", "Second", "body"))
            .unwrap();
        db.append_message_blocking(message("3", "alice", "Third", "body"))
            .unwrap();
        drop(db);

        let bytes = std::fs::read(&path).unwrap();
        let mut corrupt = bytes;
        let start = first.offset as usize;
        corrupt[start + 80..start + 120].fill(0);
        std::fs::write(&path, &corrupt).unwrap();

        assert!(Db::open(&path, options()).is_err());
    }

    fn bulky_body(len: usize) -> String {
        let mut state = 0x12345678u64;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (b'a' + ((state >> 33) % 26) as u8) as char
            })
            .collect()
    }

    #[test]
    fn lane_full_triggers_autocompaction() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(
            &path,
            options()
                .with_data_lanes(1)
                .with_lane_capacity(4 * 1024 * 1024),
        )
        .unwrap();
        let body = bulky_body(600 * 1024);
        let mut ids = Vec::new();
        let mut full = false;
        for index in 0..12 {
            let id = format!("m{index}");
            match db.append_message_blocking(message(&id, "alice", "Fill", &body)) {
                Ok(_) => ids.push(id),
                Err(StoreError::LaneFull { .. }) => {
                    full = true;
                    break;
                }
                Err(error) => panic!("unexpected {error}"),
            }
        }
        assert!(full, "lane should fill up");
        for id in &ids[2..] {
            futures::executor::block_on(db.delete_message(id)).unwrap();
        }
        let _ = db.append_message_blocking(message("trigger", "alice", "Fill", &body));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            match db.append_message_blocking(message("after", "alice", "Fill", "small")) {
                Ok(_) => break,
                Err(StoreError::LaneFull { .. }) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "auto-compaction did not finish in time"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(error) => panic!("unexpected {error}"),
            }
        }
        assert!(db.get_message("m0").unwrap().is_some());
        assert!(db.get_message("m1").unwrap().is_some());
        assert!(db.get_message("m5").unwrap().is_none());
        assert!(db.get_message("after").unwrap().is_some());
    }

    #[test]
    fn change_log_is_bounded() {
        let mut changes: HashMap<String, Vec<ChangeEntry>> = HashMap::new();
        for seq in 0..(MAX_CHANGES_PER_ACCOUNT as u64 + 10) {
            push_change_map(
                &mut changes,
                ChangeEntry {
                    account_id: "alice".into(),
                    kind: change_kind::UPSERT,
                    message_id: format!("m{seq}"),
                    seq,
                    message_id_header: String::new(),
                    thread_id: String::new(),
                    mailbox: "INBOX".into(),
                    subject: String::new(),
                    from: Vec::new(),
                    to: Vec::new(),
                    cc: Vec::new(),
                    date: 0,
                    flags: 0,
                    size: 0,
                    snippet: String::new(),
                    deleted: false,
                },
            );
        }
        let entries = &changes["alice"];
        assert!(entries.len() <= MAX_CHANGES_PER_ACCOUNT);
        assert_eq!(
            entries.last().unwrap().seq,
            MAX_CHANGES_PER_ACCOUNT as u64 + 9
        );
    }

    #[test]
    fn snapshot_skips_unchanged_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Hello", "world"))
            .unwrap();
        futures::executor::block_on(db.snapshot()).unwrap();
        let marker = db.last_snapshot.lock().clone();
        assert!(marker.is_some());
        futures::executor::block_on(db.snapshot()).unwrap();
        assert_eq!(db.last_snapshot.lock().clone(), marker);
        db.append_message_blocking(message("2", "alice", "Second", "body"))
            .unwrap();
        futures::executor::block_on(db.snapshot()).unwrap();
        assert_ne!(db.last_snapshot.lock().clone(), marker);
    }

    #[test]
    fn compact_waits_for_detached_apply() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        futures::executor::block_on(db.append_message_fast(message(
            "fast",
            "alice",
            "Fast before compact",
            "body",
        )))
        .unwrap();
        futures::executor::block_on(db.compact()).unwrap();
        assert!(db.get_message("fast").unwrap().is_some());
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        let stored = db.get_message("fast").unwrap().unwrap();
        assert_eq!(stored.subject, "Fast before compact");
        assert_eq!(db.index_size(), 1);
    }

    #[test]
    fn snapshot_after_fast_append_waits_apply_barrier() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        futures::executor::block_on(db.append_message_fast(message(
            "fast",
            "alice",
            "Fast snapshot",
            "body",
        )))
        .unwrap();
        futures::executor::block_on(db.snapshot()).unwrap();
        assert!(db.get_message("fast").unwrap().is_some());
        assert_eq!(db.index_size(), 1);
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(
            db.get_message("fast").unwrap().unwrap().subject,
            "Fast snapshot"
        );
        assert_eq!(db.index_size(), 1);
    }

    #[test]
    fn shared_folders_does_not_deadlock_with_apply() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        futures::executor::block_on(db.create_folder("alice", "Shared")).unwrap();
        futures::executor::block_on(db.set_acl("alice", "Shared", "bob", acl::READ)).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let db = db.clone();
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let folders = db.shared_folders("bob");
                    assert!(!folders.is_empty());
                }
            })
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let writer = {
            let db = db.clone();
            std::thread::spawn(move || {
                let mut result = Ok(());
                for index in 0..500u64 {
                    let permissions = if index % 2 == 0 {
                        acl::READ | acl::WRITE
                    } else {
                        acl::READ
                    };
                    if let Err(error) = futures::executor::block_on(db.set_acl(
                        "alice",
                        "Shared",
                        "bob",
                        permissions,
                    )) {
                        result = Err(error.to_string());
                        break;
                    }
                }
                let _ = tx.send(result);
            })
        };
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("shared_folders/apply deadlock");
        stop.store(true, Ordering::Relaxed);
        let _ = reader.join();
        let _ = writer.join();
        result.unwrap();
    }

    #[test]
    fn apply_recovers_missing_seq_from_lane() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let raw_message = message("gap", "alice", "Gap message", "body");
        let batch = NewBatch::single(Record::message(
            "gap",
            encode_message(&raw_message).unwrap(),
        ));
        let lane = db.lane_for_account("alice");
        let receipt = futures::executor::block_on(lane.append(Arc::new(batch))).unwrap();
        assert_eq!(receipt.seq, 1);
        futures::executor::block_on(db.append_message_fast(message(
            "after",
            "alice",
            "After gap",
            "body",
        )))
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = db.clone();
        std::thread::spawn(move || {
            let result = futures::executor::block_on(waiter.wait_applied())
                .map_err(|error| error.to_string());
            let _ = tx.send(result);
        });
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("apply barrier hung after gap");
        result.unwrap();
        assert!(db.get_message("gap").unwrap().is_some());
        assert!(db.get_message("after").unwrap().is_some());
        assert_eq!(db.index_size(), 2);
    }

    #[test]
    fn lane_header_slots_survive_torn_first_copy() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Header", "body"))
            .unwrap();
        drop(db);
        let mut bytes = std::fs::read(&path).unwrap();
        let lane_capacity = options().lane_capacity;
        for lane_id in FIRST_DATA_LANE..options().data_lanes + FIRST_DATA_LANE {
            let base = crate::format::LANES_OFFSET + u64::from(lane_id) * lane_capacity;
            let start = base as usize;
            bytes[start..start + 64].fill(0xAA);
        }
        std::fs::write(&path, &bytes).unwrap();
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.get_message("1").unwrap().unwrap().subject, "Header");
        assert_eq!(db.index_size(), 1);
    }

    #[test]
    fn lane_header_scan_recovers_when_all_copies_invalid() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Recovered", "body"))
            .unwrap();
        drop(db);
        let mut bytes = std::fs::read(&path).unwrap();
        let lane_capacity = options().lane_capacity;
        for lane_id in FIRST_DATA_LANE..options().data_lanes + FIRST_DATA_LANE {
            let base = crate::format::LANES_OFFSET + u64::from(lane_id) * lane_capacity;
            let start = base as usize;
            bytes[start..start + LANE_HEADER_SIZE as usize].fill(0xCC);
        }
        std::fs::write(&path, &bytes).unwrap();
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.get_message("1").unwrap().unwrap().subject, "Recovered");
        assert_eq!(db.index_size(), 1);
    }

    #[test]
    fn corrupt_snapshot_falls_back_to_data_replay() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Snapshot", "body"))
            .unwrap();
        futures::executor::block_on(db.flush()).unwrap();
        drop(db);
        let mut bytes = std::fs::read(&path).unwrap();
        let lane_capacity = options().lane_capacity;
        let index_base = crate::format::LANES_OFFSET + u64::from(INDEX_LANE) * lane_capacity;
        let index_data = (index_base + LANE_HEADER_SIZE) as usize;
        bytes[index_data + 80] ^= 0xFF;
        std::fs::write(&path, &bytes).unwrap();
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.get_message("1").unwrap().unwrap().subject, "Snapshot");
        assert_eq!(db.index_size(), 1);
    }

    #[test]
    fn rejects_corrupt_middle_header_and_last_batch_byte() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let first = db
            .append_message_blocking(message("1", "alice", "First", "body"))
            .unwrap();
        db.append_message_blocking(message("2", "alice", "Second", "body"))
            .unwrap();
        let last = db
            .append_message_blocking(message("3", "alice", "Third", "body"))
            .unwrap();
        drop(db);
        let bytes = std::fs::read(&path).unwrap();
        let mut header_corrupt = bytes.clone();
        header_corrupt[first.offset as usize + 10] ^= 0xFF;
        std::fs::write(&path, &header_corrupt).unwrap();
        assert!(Db::open(&path, options()).is_err());
        let mut last_corrupt = bytes;
        last_corrupt[last.offset as usize + 80] ^= 0xFF;
        std::fs::write(&path, &last_corrupt).unwrap();
        assert!(Db::open(&path, options()).is_err());
    }

    #[test]
    fn rejects_oversized_batch_keys_before_append() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        futures::executor::block_on(db.create_folder("alice", "Shared")).unwrap();
        let huge_grantee = "g".repeat(1024 * 1024 + 1);
        let error =
            futures::executor::block_on(db.set_acl("alice", "Shared", &huge_grantee, acl::READ))
                .unwrap_err();
        assert!(matches!(error, StoreError::InvalidBatch(_)));
        let huge_id = "m".repeat(1024 * 1024 + 1);
        let error = futures::executor::block_on(
            db.append_message(message(&huge_id, "alice", "Huge", "body")),
        )
        .unwrap_err();
        assert!(matches!(error, StoreError::InvalidBatch(_)));
        assert_eq!(db.index_size(), 0);
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert!(
            db.list_folders("alice")
                .iter()
                .any(|folder| folder.name == "Shared")
        );
    }

    #[test]
    fn bulk_blob_append_respects_record_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options().with_lane_capacity(32 * 1024 * 1024)).unwrap();
        let mut messages = Vec::new();
        for index in 0..500u64 {
            let mut message = message(&format!("blob-{index}"), "alice", "Bulk blobs", "body");
            for attachment in 0..10u32 {
                message.attachments.push(tide_core::Attachment {
                    filename: format!("file{attachment}.bin"),
                    content_type: "application/octet-stream".into(),
                    size: 1,
                    data: b"x".to_vec(),
                });
            }
            messages.push(message);
        }
        let receipts =
            futures::executor::block_on(db.append_messages_with_blobs(messages)).unwrap();
        assert!(receipts.len() >= 2);
        assert_eq!(db.index_size(), 500);
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(db.index_size(), 500);
        assert_eq!(
            futures::executor::block_on(db.get_attachment("blob-0", 0)).unwrap(),
            Some(b"x".to_vec())
        );
    }

    #[test]
    fn validate_batch_rejects_account_scope_mismatches() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let folder = FolderRecord::create("bob", "X", "custom").encode().unwrap();
        let error = futures::executor::block_on(db.append_batch(
            "alice",
            NewBatch::single(Record::new(KIND_META, "folder:X", folder)),
        ))
        .unwrap_err();
        assert!(matches!(error, StoreError::Config(_)));

        let acl_payload = bincode::serialize(&AclRecord {
            permissions: acl::READ,
        })
        .unwrap();
        let error = futures::executor::block_on(db.append_batch(
            "alice",
            NewBatch::single(Record::new(
                KIND_META,
                "acl:bob\u{0}INBOX\u{0}alice",
                acl_payload,
            )),
        ))
        .unwrap_err();
        assert!(matches!(error, StoreError::Config(_)));

        let move_payload = MovePayload {
            account_id: "bob".into(),
            mailbox: "Archive".into(),
        }
        .encode()
        .unwrap();
        let error = futures::executor::block_on(db.append_batch(
            "alice",
            NewBatch::single(Record::new(KIND_MOVE, "m1", move_payload)),
        ))
        .unwrap_err();
        assert!(matches!(error, StoreError::Config(_)));

        let error = futures::executor::block_on(
            db.append_batch("alice", NewBatch::single(Record::new(99, "x", Vec::new()))),
        )
        .unwrap_err();
        assert!(matches!(error, StoreError::InvalidBatch(_)));
        assert_eq!(db.index_size(), 0);
    }

    #[test]
    fn sync_cursor_epoch_detects_compaction() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "First", "body"))
            .unwrap();
        let cursor = db.sync_cursor("alice");
        assert_eq!(cursor.seq, 1);
        let page = db.sync_changes_from_cursor("alice", &cursor, 10);
        assert!(!page.history_lost);
        assert_eq!(page.epoch, cursor.epoch);
        futures::executor::block_on(db.compact()).unwrap();
        let next = db.sync_cursor("alice");
        assert_ne!(cursor.epoch, next.epoch);
        let stale = db.sync_changes_from_cursor("alice", &cursor, 10);
        assert!(stale.history_lost);
        assert_eq!(stale.epoch, next.epoch);
        let fresh = db.sync_changes_from_cursor(
            "alice",
            &SyncCursor {
                lane: next.lane,
                seq: 0,
                epoch: next.epoch,
            },
            100,
        );
        assert!(!fresh.history_lost);
        assert!(!fresh.entries.is_empty());
        let ahead = db.sync_changes("alice", 10_000, 10);
        assert!(ahead.history_lost);
    }

    #[test]
    fn duplicate_id_across_accounts_keeps_single_entry_and_counters() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        db.append_message_blocking(message("1", "alice", "Old", "oldbody"))
            .unwrap();
        db.append_message_blocking(message("1", "bob", "New", "newbody"))
            .unwrap();
        assert_eq!(db.index_size(), 1);
        assert_eq!(db.message_account("1").as_deref(), Some("bob"));
        assert_eq!(db.account_stats("alice").total, 0);
        assert_eq!(db.account_stats("bob").total, 1);
        assert_eq!(
            db.search(&SearchQuery::new().account("bob").text("newbody"))
                .len(),
            1
        );
    }

    #[test]
    fn raw_with_attachments_survives_reopen_and_compaction() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let mut message = message("raw1", "alice", "Raw", "body");
        message.raw =
            b"From: sender@example.com\r\nSubject: Original\r\n\r\noriginal body".to_vec();
        message.attachments.push(tide_core::Attachment {
            filename: "file.bin".into(),
            content_type: "application/octet-stream".into(),
            size: 5,
            data: b"hello".to_vec(),
        });
        let expected_raw = message.raw.clone();
        futures::executor::block_on(db.append_message_with_blobs(message)).unwrap();
        assert!(db.get_message("raw1").unwrap().unwrap().raw.is_empty());
        assert_eq!(
            db.render_message("raw1").unwrap().unwrap().raw,
            expected_raw
        );
        drop(db);
        let db = Db::open(&path, options()).unwrap();
        assert_eq!(
            db.render_message("raw1").unwrap().unwrap().raw,
            expected_raw
        );
        futures::executor::block_on(db.compact()).unwrap();
        assert_eq!(
            db.render_message("raw1").unwrap().unwrap().raw,
            expected_raw
        );
        assert_eq!(
            futures::executor::block_on(db.get_attachment("raw1", 0)).unwrap(),
            Some(b"hello".to_vec())
        );
    }

    #[test]
    fn upserting_message_with_attachments_drops_stale_blob_refs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        let mut first = message("upsert1", "alice", "First", "body");
        for data in [b"one".as_slice(), b"two".as_slice()] {
            first.attachments.push(tide_core::Attachment {
                filename: "file.bin".into(),
                content_type: "application/octet-stream".into(),
                size: data.len() as u64,
                data: data.to_vec(),
            });
        }
        futures::executor::block_on(db.append_message_with_blobs(first)).unwrap();
        let mut second = message("upsert1", "alice", "Second", "body");
        second.attachments.push(tide_core::Attachment {
            filename: "new.bin".into(),
            content_type: "application/octet-stream".into(),
            size: 5,
            data: b"three".to_vec(),
        });
        futures::executor::block_on(db.append_message_with_blobs(second)).unwrap();
        assert!(db.state().blob_refs.read().get("upsert1:1").is_none());
        assert_eq!(
            futures::executor::block_on(db.get_attachment("upsert1", 1)).unwrap(),
            None
        );
        assert_eq!(
            futures::executor::block_on(db.get_attachment("upsert1", 0)).unwrap(),
            Some(b"three".to_vec())
        );
        assert_eq!(
            futures::executor::block_on(db.gc_blobs(std::time::Duration::ZERO)).unwrap(),
            2
        );
    }

    #[test]
    fn compaction_limits_batch_memory_and_keeps_large_attachments() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options().with_lane_capacity(64 * 1024 * 1024)).unwrap();
        let payload = vec![b'z'; 900 * 1024];
        for index in 0..12 {
            let mut message = message(&format!("big{index}"), "alice", "Big attachment", "body");
            message.attachments.push(tide_core::Attachment {
                filename: "big.bin".into(),
                content_type: "application/octet-stream".into(),
                size: payload.len() as u64,
                data: payload.clone(),
            });
            futures::executor::block_on(db.append_message_with_blobs(message)).unwrap();
        }
        futures::executor::block_on(db.compact()).unwrap();
        for index in 0..12 {
            let data = futures::executor::block_on(db.get_attachment(&format!("big{index}"), 0))
                .unwrap()
                .unwrap();
            assert_eq!(data.len(), payload.len());
        }
    }

    #[test]
    fn folder_operations_keep_messages_in_existing_folders_under_concurrency() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let db = Db::open(&path, options()).unwrap();
        futures::executor::block_on(db.create_folder("alice", "Source")).unwrap();
        for index in 0..40 {
            let id = format!("f{index}");
            db.append_message_blocking(message(&id, "alice", "Folder", "body"))
                .unwrap();
            futures::executor::block_on(db.move_message(&id, "alice", "Source")).unwrap();
        }
        let first = db.clone();
        let rename = std::thread::spawn(move || {
            futures::executor::block_on(first.rename_folder("alice", "Source", "Target"))
        });
        let second = db.clone();
        let acl = std::thread::spawn(move || {
            futures::executor::block_on(second.set_acl("alice", "Target", "bob", acl::READ))
        });
        let renamed = rename.join().unwrap().unwrap();
        assert_eq!(renamed, 40);
        match acl.join().unwrap() {
            Ok(_) => {}
            Err(StoreError::NotFound(_)) => {}
            Err(error) => panic!("unexpected acl error: {error}"),
        }
        futures::executor::block_on(db.delete_folder("alice", "Target")).unwrap();
        let folders = db
            .list_folders("alice")
            .into_iter()
            .map(|folder| folder.name)
            .collect::<std::collections::HashSet<_>>();
        for index in 0..40 {
            let id = format!("f{index}");
            let mailbox = db.get_message(&id).unwrap().unwrap().mailbox;
            assert!(folders.contains(&mailbox), "unknown mailbox {mailbox}");
        }
    }
}
