use std::collections::VecDeque;
use std::fs::File;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::mpsc;

use crossbeam_channel::{Receiver, Sender, unbounded};
use futures_channel::oneshot;
use io_uring::{IoUring, opcode, types};

use crate::batch::{DecodedBatch, NewBatch, encode_batch};
use crate::error::StoreError;
use crate::format::{BATCH_FOOTER_SIZE, BATCH_HEADER_SIZE, LANE_HEADER_SIZE, LaneHeader};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Durability {
    None,
    #[default]
    DataSync,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneInfo {
    pub head: u64,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub lane_id: u16,
    pub seq: u64,
    pub offset: u64,
    pub total_len: u64,
    pub records: usize,
    pub durable: bool,
}

pub(crate) type CommitHook = Box<dyn FnOnce(Receipt) -> Result<(), StoreError> + Send + 'static>;

enum LaneCommand {
    Write {
        batch: Arc<NewBatch>,
        reply: oneshot::Sender<Result<Receipt, StoreError>>,
        on_commit: Option<CommitHook>,
    },
    Checkpoint {
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    Info {
        reply: oneshot::Sender<LaneInfo>,
    },
    SetCheckpoint {
        head: u64,
        seq: u64,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    Shutdown,
}

pub struct LaneHandle {
    lane_id: u16,
    tx: Sender<LaneCommand>,
    join: parking_lot::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl LaneHandle {
    pub fn lane_id(&self) -> u16 {
        self.lane_id
    }
}

impl Drop for LaneHandle {
    fn drop(&mut self) {
        let _ = self.tx.send(LaneCommand::Shutdown);
        if let Some(join) = self.join.lock().take() {
            let _ = join.join();
        }
    }
}

#[derive(Clone)]
pub struct LaneWriter {
    handle: Arc<LaneHandle>,
}

impl LaneWriter {
    pub fn lane_id(&self) -> u16 {
        self.handle.lane_id
    }

    pub async fn append(&self, batch: Arc<NewBatch>) -> Result<Receipt, StoreError> {
        self.append_with_commit(batch, None).await
    }

    pub(crate) async fn append_with_hook(
        &self,
        batch: Arc<NewBatch>,
        on_commit: CommitHook,
    ) -> Result<Receipt, StoreError> {
        self.append_with_commit(batch, Some(on_commit)).await
    }

    async fn append_with_commit(
        &self,
        batch: Arc<NewBatch>,
        on_commit: Option<CommitHook>,
    ) -> Result<Receipt, StoreError> {
        let (reply, receiver) = oneshot::channel();
        self.handle
            .tx
            .send(LaneCommand::Write {
                batch,
                reply,
                on_commit,
            })
            .map_err(|_| StoreError::LaneClosed {
                lane: self.handle.lane_id,
            })?;
        receiver.await.map_err(|_| StoreError::LaneClosed {
            lane: self.handle.lane_id,
        })?
    }

    pub fn append_blocking(&self, batch: Arc<NewBatch>) -> Result<Receipt, StoreError> {
        futures::executor::block_on(self.append(batch))
    }

    pub async fn checkpoint(&self) -> Result<(), StoreError> {
        let (reply, receiver) = oneshot::channel();
        self.handle
            .tx
            .send(LaneCommand::Checkpoint { reply })
            .map_err(|_| StoreError::LaneClosed {
                lane: self.handle.lane_id,
            })?;
        receiver.await.map_err(|_| StoreError::LaneClosed {
            lane: self.handle.lane_id,
        })?
    }

    pub fn checkpoint_blocking(&self) -> Result<(), StoreError> {
        futures::executor::block_on(self.checkpoint())
    }

    pub async fn info(&self) -> Result<LaneInfo, StoreError> {
        let (reply, receiver) = oneshot::channel();
        self.handle
            .tx
            .send(LaneCommand::Info { reply })
            .map_err(|_| StoreError::LaneClosed {
                lane: self.handle.lane_id,
            })?;
        receiver.await.map_err(|_| StoreError::LaneClosed {
            lane: self.handle.lane_id,
        })
    }

    pub async fn set_checkpoint(&self, head: u64, seq: u64) -> Result<(), StoreError> {
        let (reply, receiver) = oneshot::channel();
        self.handle
            .tx
            .send(LaneCommand::SetCheckpoint { head, seq, reply })
            .map_err(|_| StoreError::LaneClosed {
                lane: self.handle.lane_id,
            })?;
        receiver.await.map_err(|_| StoreError::LaneClosed {
            lane: self.handle.lane_id,
        })?
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_lane(
    lane_id: u16,
    file: Arc<File>,
    base: u64,
    capacity: u64,
    head: u64,
    seq: u64,
    checkpoint_head: u64,
    checkpoint_seq: u64,
    generation: u64,
    durability: Durability,
) -> Result<LaneWriter, StoreError> {
    let (tx, rx) = unbounded();
    let (init_tx, init_rx) = mpsc::channel();
    let thread_name = format!("tide-lane-{lane_id}");
    let join = std::thread::Builder::new()
        .name(thread_name)
        .spawn(move || {
            run_lane(
                lane_id,
                file,
                base,
                capacity,
                head,
                seq,
                checkpoint_head,
                checkpoint_seq,
                generation,
                durability,
                rx,
                init_tx,
            )
        })
        .map_err(StoreError::Io)?;
    match init_rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            let _ = join.join();
            return Err(error);
        }
        Err(_) => {
            let _ = join.join();
            return Err(StoreError::Internal(format!(
                "lane {lane_id} failed to start"
            )));
        }
    }
    Ok(LaneWriter {
        handle: Arc::new(LaneHandle {
            lane_id,
            tx,
            join: parking_lot::Mutex::new(Some(join)),
        }),
    })
}

struct LaneState {
    lane_id: u16,
    fd: RawFd,
    base: u64,
    capacity: u64,
    head: u64,
    seq: u64,
    checkpoint_head: u64,
    checkpoint_seq: u64,
    generation: u64,
    durability: Durability,
    poisoned: bool,
}

#[allow(clippy::too_many_arguments)]
fn run_lane(
    lane_id: u16,
    file: Arc<File>,
    base: u64,
    capacity: u64,
    head: u64,
    seq: u64,
    checkpoint_head: u64,
    checkpoint_seq: u64,
    generation: u64,
    durability: Durability,
    rx: Receiver<LaneCommand>,
    init_tx: mpsc::Sender<Result<(), StoreError>>,
) {
    let data_start = base + LANE_HEADER_SIZE;
    let data_end = base + capacity;
    let head = head.clamp(data_start, data_end);
    let mut state = LaneState {
        lane_id,
        fd: file.as_raw_fd(),
        base,
        capacity,
        head,
        seq,
        checkpoint_head,
        checkpoint_seq,
        generation,
        durability,
        poisoned: false,
    };
    let mut ring = match IoUring::new(8) {
        Ok(ring) => Some(ring),
        Err(error) => {
            eprintln!("lane {lane_id}: io_uring unavailable ({error}), using pwritev2");
            None
        }
    };
    if init_tx.send(Ok(())).is_err() {
        return;
    }
    drop(init_tx);

    let mut pending: VecDeque<LaneCommand> = VecDeque::new();
    loop {
        let command = if let Some(command) = pending.pop_front() {
            command
        } else {
            match rx.recv() {
                Ok(command) => command,
                Err(_) => break,
            }
        };
        let (batch, reply, on_commit) = match command {
            LaneCommand::Write {
                batch,
                reply,
                on_commit,
            } if !state.poisoned => (batch, reply, on_commit),
            LaneCommand::Write { reply, .. } => {
                let _ = reply.send(Err(StoreError::Internal(
                    "lane is poisoned after a write failure".into(),
                )));
                continue;
            }
            other => {
                if matches!(other, LaneCommand::Shutdown) {
                    break;
                }
                handle_lane_command(&file, &mut state, other);
                continue;
            }
        };
        let mut group: Vec<GroupWrite> = Vec::new();
        let mut current = Some((batch, reply, on_commit));
        let mut total_bytes = 0u64;
        let mut group_seq = state.seq;
        while let Some((batch, reply, on_commit)) = current.take() {
            let encoded = match encode_batch(state.lane_id, group_seq, &batch) {
                Ok(encoded) => encoded,
                Err(error) => {
                    let _ = reply.send(Err(error));
                    continue;
                }
            };
            let length = encoded.len() as u64;
            let available = (state.base + state.capacity).saturating_sub(state.head + total_bytes);
            if length > available {
                if group.is_empty() {
                    let _ = reply.send(Err(StoreError::LaneFull {
                        lane: state.lane_id,
                        need: length,
                        available,
                    }));
                } else {
                    pending.push_front(LaneCommand::Write {
                        batch,
                        reply,
                        on_commit,
                    });
                    break;
                }
                continue;
            }
            if !group.is_empty() && total_bytes + length > MAX_GROUP_BYTES {
                pending.push_front(LaneCommand::Write {
                    batch,
                    reply,
                    on_commit,
                });
                break;
            }
            group.push(GroupWrite {
                encoded,
                seq: group_seq,
                offset: state.head + total_bytes,
                length,
                records: batch.records.len(),
                reply,
                on_commit,
            });
            total_bytes += length;
            group_seq += 1;
            if group.len() >= MAX_GROUP_WRITES {
                break;
            }
            match rx.try_recv() {
                Ok(LaneCommand::Write {
                    batch,
                    reply,
                    on_commit,
                }) => current = Some((batch, reply, on_commit)),
                Ok(other) => {
                    pending.push_back(other);
                    break;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => break,
                Err(crossbeam_channel::TryRecvError::Disconnected) => break,
            }
        }
        if group.is_empty() {
            continue;
        }
        let parts = group
            .iter()
            .map(|item| item.encoded.as_slice())
            .collect::<Vec<_>>();
        if let Err(error) = write_iovecs_at(
            ring.as_mut(),
            state.fd,
            &parts,
            state.head,
            state.durability == Durability::DataSync,
        ) {
            let cleared = zero_range(state.fd, state.head, total_bytes).is_ok();
            state.poisoned = true;
            let message = if cleared {
                error.to_string()
            } else {
                format!("{error}; failed to clear partial tail")
            };
            for item in group {
                let _ = item.reply.send(Err(StoreError::Internal(message.clone())));
            }
            continue;
        }
        state.head += total_bytes;
        state.seq = group_seq;
        for item in group {
            let receipt = Receipt {
                lane_id: state.lane_id,
                seq: item.seq,
                offset: item.offset,
                total_len: item.length,
                records: item.records,
                durable: state.durability == Durability::DataSync,
            };
            let result = match item.on_commit {
                Some(hook) => hook(receipt.clone()).map(|_| receipt),
                None => Ok(receipt),
            };
            let _ = item.reply.send(result);
        }
    }
    let _ = persist_lane_header(&file, &mut state);
}

fn handle_lane_command(file: &File, state: &mut LaneState, command: LaneCommand) {
    match command {
        LaneCommand::Checkpoint { reply } => {
            let result = persist_lane_header(file, state);
            let _ = reply.send(result);
        }
        LaneCommand::Info { reply } => {
            let _ = reply.send(LaneInfo {
                head: state.head,
                seq: state.seq,
            });
        }
        LaneCommand::SetCheckpoint { head, seq, reply } => {
            state.checkpoint_head = head;
            state.checkpoint_seq = seq;
            let result = persist_lane_header(file, state);
            let _ = reply.send(result);
        }
        LaneCommand::Shutdown => {}
        LaneCommand::Write { reply, .. } => {
            let _ = reply.send(Err(StoreError::Internal("unexpected write".into())));
        }
    }
}

struct GroupWrite {
    encoded: Vec<u8>,
    seq: u64,
    offset: u64,
    length: u64,
    records: usize,
    reply: oneshot::Sender<Result<Receipt, StoreError>>,
    on_commit: Option<CommitHook>,
}

const MAX_GROUP_WRITES: usize = 64;
const MAX_GROUP_BYTES: u64 = 8 * 1024 * 1024;

fn persist_lane_header(file: &File, state: &mut LaneState) -> Result<(), StoreError> {
    state.generation = state.generation.saturating_add(1);
    let header = LaneHeader {
        lane_id: state.lane_id,
        capacity: state.capacity,
        head: state.head,
        seq: state.seq,
        checkpoint_seq: state.checkpoint_seq,
        checkpoint_head: state.checkpoint_head,
        generation: state.generation,
    };
    write_all_at(file.as_raw_fd(), &header.encode(), state.base, true)?;
    Ok(())
}

pub(crate) fn write_iovecs_at(
    ring: Option<&mut IoUring>,
    fd: RawFd,
    parts: &[&[u8]],
    offset: u64,
    durable: bool,
) -> Result<(), StoreError> {
    match ring {
        Some(ring) => write_iovecs_uring(ring, fd, parts, offset, durable),
        None => write_iovecs_sync(fd, parts, offset, durable),
    }
}

fn write_iovecs_uring(
    ring: &mut IoUring,
    fd: RawFd,
    parts: &[&[u8]],
    offset: u64,
    durable: bool,
) -> Result<(), StoreError> {
    let mut iovecs = parts
        .iter()
        .map(|slice| libc::iovec {
            iov_base: slice.as_ptr() as *mut libc::c_void,
            iov_len: slice.len(),
        })
        .collect::<Vec<_>>();
    let mut offset = offset;
    let mut start = 0usize;
    while start < iovecs.len() {
        let entry = opcode::Writev::new(
            types::Fd(fd),
            iovecs[start..].as_ptr(),
            (iovecs.len() - start) as u32,
        )
        .offset(offset)
        .rw_flags(if durable { libc::RWF_DSYNC } else { 0 })
        .build()
        .user_data(1);
        unsafe {
            ring.submission()
                .push(&entry)
                .map_err(|error| StoreError::Internal(format!("io_uring submit: {error}")))?;
        }
        submit_and_wait(ring, 1)?;
        let completion = ring
            .completion()
            .next()
            .ok_or_else(|| StoreError::Internal("io_uring completion queue is empty".into()))?;
        let result = completion.result();
        if result < 0 {
            return Err(StoreError::Io(std::io::Error::from_raw_os_error(-result)));
        }
        let mut written = result as usize;
        if written == 0 {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "io_uring write returned zero",
            )));
        }
        offset += written as u64;
        while written > 0 && start < iovecs.len() {
            let length = iovecs[start].iov_len;
            if written >= length {
                written -= length;
                start += 1;
            } else {
                iovecs[start].iov_base = unsafe {
                    (iovecs[start].iov_base as *mut u8).add(written) as *mut libc::c_void
                };
                iovecs[start].iov_len -= written;
                written = 0;
            }
        }
    }
    Ok(())
}

fn write_iovecs_sync(
    fd: RawFd,
    parts: &[&[u8]],
    offset: u64,
    durable: bool,
) -> Result<(), StoreError> {
    let mut iovecs = parts
        .iter()
        .map(|slice| libc::iovec {
            iov_base: slice.as_ptr() as *mut libc::c_void,
            iov_len: slice.len(),
        })
        .collect::<Vec<_>>();
    let mut offset = offset;
    let mut start = 0usize;
    while start < iovecs.len() {
        let flags = if durable { libc::RWF_DSYNC } else { 0 };
        let result = unsafe {
            libc::pwritev2(
                fd,
                iovecs[start..].as_ptr(),
                (iovecs.len() - start) as i32,
                offset as i64,
                flags,
            )
        };
        if result < 0 {
            return Err(StoreError::Io(std::io::Error::last_os_error()));
        }
        let mut written = result as usize;
        if written == 0 {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "pwritev2 returned zero",
            )));
        }
        offset += written as u64;
        while written > 0 && start < iovecs.len() {
            let length = iovecs[start].iov_len;
            if written >= length {
                written -= length;
                start += 1;
            } else {
                iovecs[start].iov_base = unsafe {
                    (iovecs[start].iov_base as *mut u8).add(written) as *mut libc::c_void
                };
                iovecs[start].iov_len -= written;
                written = 0;
            }
        }
    }
    Ok(())
}

fn submit_and_wait(ring: &mut IoUring, count: usize) -> Result<(), StoreError> {
    loop {
        match ring.submit_and_wait(count) {
            Ok(_) => return Ok(()),
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => continue,
            Err(error) => return Err(StoreError::Io(error)),
        }
    }
}

fn zero_range(fd: RawFd, offset: u64, length: u64) -> Result<(), StoreError> {
    if length == 0 {
        return Ok(());
    }
    let zeros = vec![0u8; 64 * 1024];
    let mut remaining = length;
    let mut cursor = offset;
    while remaining > 0 {
        let chunk = remaining.min(zeros.len() as u64) as usize;
        write_all_at(fd, &zeros[..chunk], cursor, true)?;
        cursor = cursor.saturating_add(chunk as u64);
        remaining -= chunk as u64;
    }
    Ok(())
}

pub(crate) fn write_all_at(
    fd: RawFd,
    bytes: &[u8],
    offset: u64,
    durable: bool,
) -> Result<(), StoreError> {
    write_iovecs_sync(fd, &[bytes], offset, durable)
}

pub(crate) fn replay_lane_with<F>(
    mmap: &[u8],
    base: u64,
    capacity: u64,
    start_head: u64,
    start_seq: u64,
    mut on_batch: F,
) -> Result<(u64, u64), StoreError>
where
    F: FnMut(DecodedBatch, u64) -> Result<(), StoreError>,
{
    let data_start = base + LANE_HEADER_SIZE;
    let data_end = base + capacity;
    let mut head = start_head.clamp(data_start, data_end);
    let mut seq = start_seq;
    while head + BATCH_HEADER_SIZE as u64 <= data_end {
        let offset = usize::try_from(head).map_err(|_| StoreError::corrupt("offset overflow"))?;
        let end = usize::try_from(data_end).map_err(|_| StoreError::corrupt("offset overflow"))?;
        if offset + BATCH_HEADER_SIZE > mmap.len() || end > mmap.len() {
            return Err(StoreError::corrupt("lane outside mmap"));
        }
        let header = &mmap[offset..offset + BATCH_HEADER_SIZE];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let total_len = match crate::batch::peek_batch_len(header) {
            Ok(value) => value,
            Err(error) => {
                if zero_suffix_start(&mmap[offset..end]) <= BATCH_HEADER_SIZE {
                    break;
                }
                return Err(StoreError::corrupt(format!(
                    "corrupt batch header at {head}: {error}"
                )));
            }
        };
        if head + total_len > data_end {
            return Err(StoreError::corrupt(format!(
                "batch at {head} exceeds lane capacity"
            )));
        }
        let total_len_usize =
            usize::try_from(total_len).map_err(|_| StoreError::corrupt("batch length overflow"))?;
        let batch_end = offset
            .checked_add(total_len_usize)
            .ok_or_else(|| StoreError::corrupt("batch end overflow"))?;
        if batch_end > mmap.len() {
            return Err(StoreError::corrupt("batch outside mmap"));
        }
        let footer_offset = total_len_usize - BATCH_FOOTER_SIZE;
        let footer_zero = mmap[offset + footer_offset..batch_end]
            .iter()
            .all(|byte| *byte == 0);
        let decoded = match crate::batch::decode_batch(&mmap[offset..batch_end]) {
            Ok(value) => value,
            Err(error) => {
                if footer_zero && zero_suffix_start(&mmap[offset..end]) <= footer_offset {
                    break;
                }
                return Err(StoreError::corrupt(format!(
                    "corrupt batch at {head}: {error}"
                )));
            }
        };
        let batch_offset = head;
        head += total_len;
        seq = decoded.seq.saturating_add(1);
        on_batch(decoded, batch_offset)?;
    }
    Ok((head, seq))
}

#[cfg(test)]
pub(crate) fn replay_lane(
    mmap: &[u8],
    base: u64,
    capacity: u64,
    start_head: u64,
    start_seq: u64,
) -> Result<(u64, u64, Vec<DecodedBatch>), StoreError> {
    let mut batches = Vec::new();
    let (head, seq) = replay_lane_with(mmap, base, capacity, start_head, start_seq, |batch, _| {
        batches.push(batch);
        Ok(())
    })?;
    Ok((head, seq, batches))
}

pub(crate) fn replay_lane_tolerant_with<F>(
    mmap: &[u8],
    base: u64,
    capacity: u64,
    start_head: u64,
    start_seq: u64,
    mut on_batch: F,
) -> (u64, u64)
where
    F: FnMut(DecodedBatch, u64),
{
    let data_start = base + LANE_HEADER_SIZE;
    let data_end = base + capacity;
    let mut head = start_head.clamp(data_start, data_end);
    let mut seq = start_seq;
    while head + BATCH_HEADER_SIZE as u64 <= data_end {
        let Ok(offset) = usize::try_from(head) else {
            break;
        };
        let Ok(end) = usize::try_from(data_end) else {
            break;
        };
        if offset + BATCH_HEADER_SIZE > mmap.len() || end > mmap.len() {
            break;
        }
        let header = &mmap[offset..offset + BATCH_HEADER_SIZE];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let Ok(total_len) = crate::batch::peek_batch_len(header) else {
            break;
        };
        if head + total_len > data_end {
            break;
        }
        let Ok(total_len_usize) = usize::try_from(total_len) else {
            break;
        };
        let Some(batch_end) = offset.checked_add(total_len_usize) else {
            break;
        };
        if batch_end > mmap.len() {
            break;
        }
        let Ok(decoded) = crate::batch::decode_batch(&mmap[offset..batch_end]) else {
            break;
        };
        let batch_offset = head;
        head += total_len;
        seq = decoded.seq.saturating_add(1);
        on_batch(decoded, batch_offset);
    }
    (head, seq)
}

#[cfg(test)]
pub(crate) fn replay_lane_tolerant(
    mmap: &[u8],
    base: u64,
    capacity: u64,
    start_head: u64,
    start_seq: u64,
) -> (u64, u64, Vec<DecodedBatch>) {
    let mut batches = Vec::new();
    let (head, seq) =
        replay_lane_tolerant_with(mmap, base, capacity, start_head, start_seq, |batch, _| {
            batches.push(batch)
        });
    (head, seq, batches)
}

fn zero_suffix_start(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |index| index + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::LANE_HEADER_SIZE;
    use std::os::unix::fs::FileExt;

    #[test]
    fn writes_and_replays_batches() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lane.bin");
        let file = File::create(&path).unwrap();
        file.set_len(LANE_HEADER_SIZE + 1024 * 1024).unwrap();
        let header = LaneHeader {
            lane_id: 2,
            capacity: LANE_HEADER_SIZE + 1024 * 1024,
            head: LANE_HEADER_SIZE,
            seq: 1,
            checkpoint_seq: 0,
            checkpoint_head: LANE_HEADER_SIZE,
            generation: 1,
        };
        file.write_all_at(&header.encode(), 0).unwrap();
        let file = Arc::new(file);
        let writer = spawn_lane(
            2,
            Arc::clone(&file),
            0,
            LANE_HEADER_SIZE + 1024 * 1024,
            LANE_HEADER_SIZE,
            1,
            LANE_HEADER_SIZE,
            0,
            1,
            Durability::DataSync,
        )
        .unwrap();
        let receipt = writer
            .append_blocking(Arc::new(NewBatch::single(crate::batch::Record::note(
                "key",
                vec![1, 2, 3],
            ))))
            .unwrap();
        assert_eq!(receipt.seq, 1);
        assert!(receipt.durable);
        drop(writer);
        let bytes = std::fs::read(&path).unwrap();
        let (head, seq, batches) = replay_lane(
            &bytes,
            0,
            LANE_HEADER_SIZE + 1024 * 1024,
            LANE_HEADER_SIZE,
            1,
        )
        .unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(head, receipt.offset + receipt.total_len);
        assert_eq!(seq, 2);
    }

    fn lane_buffer(capacity: u64) -> Vec<u8> {
        vec![0u8; (LANE_HEADER_SIZE + capacity) as usize]
    }

    fn write_encoded(buffer: &mut [u8], offset: usize, encoded: &[u8]) {
        buffer[offset..offset + encoded.len()].copy_from_slice(encoded);
    }

    fn encoded_note(seq: u64, key: &str) -> Vec<u8> {
        encode_batch(
            2,
            seq,
            &NewBatch::single(crate::batch::Record::note(key, vec![1, 2, 3])),
        )
        .unwrap()
    }

    #[test]
    fn replay_rejects_corrupt_middle_header() {
        let capacity = 1024 * 1024;
        let mut buffer = lane_buffer(capacity);
        let first = encoded_note(1, "a");
        let second = encoded_note(2, "b");
        let third = encoded_note(3, "c");
        let offset1 = LANE_HEADER_SIZE as usize;
        let offset2 = offset1 + first.len();
        let offset3 = offset2 + second.len();
        write_encoded(&mut buffer, offset1, &first);
        write_encoded(&mut buffer, offset2, &second);
        write_encoded(&mut buffer, offset3, &third);
        buffer[offset2 + 10] ^= 0xFF;
        let result = replay_lane(&buffer, 0, LANE_HEADER_SIZE + capacity, LANE_HEADER_SIZE, 1);
        assert!(matches!(result, Err(StoreError::Corrupt(_))));
    }

    #[test]
    fn replay_rejects_corrupt_last_batch_and_footer() {
        let capacity = 1024 * 1024;
        let mut buffer = lane_buffer(capacity);
        let first = encoded_note(1, "a");
        let second = encoded_note(2, "b");
        let offset1 = LANE_HEADER_SIZE as usize;
        let offset2 = offset1 + first.len();
        write_encoded(&mut buffer, offset1, &first);
        write_encoded(&mut buffer, offset2, &second);
        buffer[offset2 + 80] ^= 0xFF;
        assert!(matches!(
            replay_lane(&buffer, 0, LANE_HEADER_SIZE + capacity, LANE_HEADER_SIZE, 1),
            Err(StoreError::Corrupt(_))
        ));
        let mut footer_corrupt = lane_buffer(capacity);
        write_encoded(&mut footer_corrupt, offset1, &first);
        write_encoded(&mut footer_corrupt, offset2, &second);
        let footer_byte = offset2 + second.len() - 40;
        footer_corrupt[footer_byte] ^= 0xFF;
        assert!(matches!(
            replay_lane(
                &footer_corrupt,
                0,
                LANE_HEADER_SIZE + capacity,
                LANE_HEADER_SIZE,
                1
            ),
            Err(StoreError::Corrupt(_))
        ));
    }

    #[test]
    fn replay_discards_true_torn_tail_and_keeps_valid_prefix() {
        let capacity = 1024 * 1024;
        let mut buffer = lane_buffer(capacity);
        let first = encoded_note(1, "a");
        let second = encoded_note(2, "b");
        let offset1 = LANE_HEADER_SIZE as usize;
        let offset2 = offset1 + first.len();
        write_encoded(&mut buffer, offset1, &first);
        write_encoded(&mut buffer, offset2, &second);
        buffer[offset2 + 80..].fill(0);
        let (head, seq, batches) =
            replay_lane(&buffer, 0, LANE_HEADER_SIZE + capacity, LANE_HEADER_SIZE, 1).unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].seq, 1);
        assert_eq!(head, offset2 as u64);
        assert_eq!(seq, 2);
    }

    #[test]
    fn clears_partial_write_tail_before_reusing_head() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lane.bin");
        let capacity = 1024 * 1024;
        let file = File::create(&path).unwrap();
        file.set_len(LANE_HEADER_SIZE + capacity).unwrap();
        let first = encoded_note(1, "a");
        let second = encoded_note(2, "b");
        let offset1 = LANE_HEADER_SIZE as usize;
        let offset2 = offset1 + first.len();
        file.write_all_at(&first, offset1 as u64).unwrap();
        let partial = &second[..second.len() / 2];
        file.write_all_at(partial, offset2 as u64).unwrap();
        zero_range(file.as_raw_fd(), offset2 as u64, second.len() as u64).unwrap();
        file.write_all_at(&second, offset2 as u64).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let (head, seq, batches) =
            replay_lane(&bytes, 0, LANE_HEADER_SIZE + capacity, LANE_HEADER_SIZE, 1).unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(seq, 3);
        assert_eq!(head, (offset2 + second.len()) as u64);
    }

    #[test]
    fn tolerant_replay_stops_at_corruption() {
        let capacity = 1024 * 1024;
        let mut buffer = lane_buffer(capacity);
        let first = encoded_note(1, "a");
        let second = encoded_note(2, "b");
        let offset1 = LANE_HEADER_SIZE as usize;
        let offset2 = offset1 + first.len();
        write_encoded(&mut buffer, offset1, &first);
        write_encoded(&mut buffer, offset2, &second);
        buffer[offset2 + 80] ^= 0xFF;
        let (head, _, batches) =
            replay_lane_tolerant(&buffer, 0, LANE_HEADER_SIZE + capacity, LANE_HEADER_SIZE, 1);
        assert_eq!(batches.len(), 1);
        assert_eq!(head, offset2 as u64);
    }
}
