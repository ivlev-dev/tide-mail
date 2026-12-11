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
use crate::format::{LANE_HEADER_SIZE, LaneHeader};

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

enum LaneCommand {
    Write {
        batch: Arc<NewBatch>,
        reply: oneshot::Sender<Result<Receipt, StoreError>>,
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
        let (reply, receiver) = oneshot::channel();
        self.handle
            .tx
            .send(LaneCommand::Write { batch, reply })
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
    durability: Durability,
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
        durability,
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
        let LaneCommand::Write { batch, reply } = command else {
            if matches!(command, LaneCommand::Shutdown) {
                break;
            }
            handle_lane_command(&file, &mut state, command);
            continue;
        };
        let mut group: Vec<GroupWrite> = Vec::new();
        let mut current = Some((batch, reply));
        let mut total_bytes = 0u64;
        let mut group_seq = state.seq;
        while let Some((batch, reply)) = current.take() {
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
                    pending.push_front(LaneCommand::Write { batch, reply });
                    break;
                }
                continue;
            }
            if !group.is_empty() && total_bytes + length > MAX_GROUP_BYTES {
                pending.push_front(LaneCommand::Write { batch, reply });
                break;
            }
            group.push(GroupWrite {
                encoded,
                seq: group_seq,
                offset: state.head + total_bytes,
                length,
                records: batch.records.len(),
                reply,
            });
            total_bytes += length;
            group_seq += 1;
            if group.len() >= MAX_GROUP_WRITES {
                break;
            }
            match rx.try_recv() {
                Ok(LaneCommand::Write { batch, reply }) => current = Some((batch, reply)),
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
            let message = error.to_string();
            for item in group {
                let _ = item.reply.send(Err(StoreError::Internal(message.clone())));
            }
            continue;
        }
        state.head += total_bytes;
        state.seq = group_seq;
        for item in group {
            let _ = item.reply.send(Ok(Receipt {
                lane_id: state.lane_id,
                seq: item.seq,
                offset: item.offset,
                total_len: item.length,
                records: item.records,
                durable: state.durability == Durability::DataSync,
            }));
        }
    }
    let _ = persist_lane_header(&file, &state);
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
}

const MAX_GROUP_WRITES: usize = 64;
const MAX_GROUP_BYTES: u64 = 8 * 1024 * 1024;

fn persist_lane_header(file: &File, state: &LaneState) -> Result<(), StoreError> {
    let header = LaneHeader {
        lane_id: state.lane_id,
        capacity: state.capacity,
        head: state.head,
        seq: state.seq,
        checkpoint_seq: state.checkpoint_seq,
        checkpoint_head: state.checkpoint_head,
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
        .rw_flags(if durable { libc::RWF_DSYNC as i32 } else { 0 })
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

pub(crate) fn write_all_at(
    fd: RawFd,
    bytes: &[u8],
    offset: u64,
    durable: bool,
) -> Result<(), StoreError> {
    write_iovecs_sync(fd, &[bytes], offset, durable)
}

pub(crate) fn replay_lane(
    mmap: &[u8],
    base: u64,
    capacity: u64,
    start_head: u64,
    start_seq: u64,
) -> Result<(u64, u64, Vec<DecodedBatch>), StoreError> {
    let data_start = base + LANE_HEADER_SIZE;
    let data_end = base + capacity;
    let mut head = start_head.clamp(data_start, data_end);
    let mut seq = start_seq;
    let mut batches = Vec::new();
    while head + 64 <= data_end {
        let offset = usize::try_from(head).map_err(|_| StoreError::corrupt("offset overflow"))?;
        let end = usize::try_from(data_end).map_err(|_| StoreError::corrupt("offset overflow"))?;
        if offset + 64 > mmap.len() || end > mmap.len() {
            return Err(StoreError::corrupt("lane outside mmap"));
        }
        let header = &mmap[offset..offset + 64];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let remaining = &mmap[offset..end];
        let total_len = match crate::batch::peek_batch_len(header) {
            Ok(value) => value,
            Err(error) => {
                if zero_suffix_start(&remaining[..64]) < 64 {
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
        let batch_end = usize::try_from(head + total_len)
            .map_err(|_| StoreError::corrupt("batch end overflow"))?;
        if batch_end > mmap.len() {
            return Err(StoreError::corrupt("batch outside mmap"));
        }
        let decoded = match crate::batch::decode_batch(&mmap[offset..batch_end]) {
            Ok(value) => value,
            Err(error) => {
                let total_len = usize::try_from(total_len)
                    .map_err(|_| StoreError::corrupt("batch length overflow"))?;
                if zero_suffix_start(remaining) < total_len {
                    break;
                }
                return Err(StoreError::corrupt(format!(
                    "corrupt batch at {head}: {error}"
                )));
            }
        };
        head += total_len;
        seq = decoded.seq.saturating_add(1);
        batches.push(decoded);
    }
    Ok((head, seq, batches))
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
}
