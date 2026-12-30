use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use object_store::aws::AmazonS3Builder;
use object_store::path::Path as ObjectPath;
use object_store::{GetOptions, GetRange, ObjectStore, ObjectStoreExt};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::StoreError;

#[derive(Debug, Clone, Default)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub prefix: String,
    pub allow_http: bool,
}

type S3Job = Box<dyn FnOnce(&tokio::runtime::Runtime) + Send + 'static>;

struct S3Worker {
    tx: std::sync::Mutex<Option<crossbeam_channel::Sender<S3Job>>>,
    join: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl S3Worker {
    fn new() -> Result<Self, StoreError> {
        let (tx, rx) = crossbeam_channel::unbounded::<S3Job>();
        let (init_tx, init_rx) = std::sync::mpsc::channel::<Result<(), StoreError>>();
        let join = std::thread::Builder::new()
            .name("tide-s3".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => {
                        let _ = init_tx.send(Ok(()));
                        runtime
                    }
                    Err(error) => {
                        let _ = init_tx.send(Err(StoreError::Io(error)));
                        return;
                    }
                };
                while let Ok(job) = rx.recv() {
                    job(&runtime);
                }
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
                return Err(StoreError::Internal("s3 worker failed to start".into()));
            }
        }
        Ok(Self {
            tx: std::sync::Mutex::new(Some(tx)),
            join: std::sync::Mutex::new(Some(join)),
        })
    }

    fn run<T, F>(&self, job: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&tokio::runtime::Runtime) -> Result<T, object_store::Error> + Send + 'static,
    {
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let wrapped: S3Job = Box::new(move |runtime| {
            let _ = reply_tx.send(job(runtime));
        });
        let sender = self
            .tx
            .lock()
            .map_err(|_| StoreError::Internal("s3 worker lock poisoned".into()))?
            .clone()
            .ok_or_else(|| StoreError::Internal("s3 worker stopped".into()))?;
        sender
            .send(wrapped)
            .map_err(|_| StoreError::Internal("s3 worker stopped".into()))?;
        reply_rx
            .recv()
            .map_err(|_| StoreError::Internal("s3 worker stopped".into()))?
            .map_err(|error| StoreError::Internal(error.to_string()))
    }
}

impl Drop for S3Worker {
    fn drop(&mut self) {
        if let Ok(mut tx) = self.tx.lock() {
            tx.take();
        }
        if let Ok(mut join) = self.join.lock() {
            if let Some(join) = join.take() {
                let _ = join.join();
            }
        }
    }
}

enum Backend {
    Local(PathBuf),
    S3 {
        store: Arc<dyn ObjectStore>,
        worker: S3Worker,
        prefix: String,
    },
}

#[derive(Clone)]
pub struct BlobStore {
    backend: Arc<Backend>,
}

impl BlobStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root.join("tmp"))?;
        Ok(Self {
            backend: Arc::new(Backend::Local(root)),
        })
    }

    pub fn s3(config: S3Config) -> Result<Self, StoreError> {
        if config.bucket.is_empty() {
            return Err(StoreError::Config("S3 bucket is empty".into()));
        }
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(config.bucket.clone())
            .with_region(config.region.clone());
        if let Some(endpoint) = &config.endpoint {
            builder = builder.with_endpoint(endpoint.clone());
        }
        if let Some(key) = &config.access_key_id {
            builder = builder.with_access_key_id(key.clone());
        }
        if let Some(secret) = &config.secret_access_key {
            builder = builder.with_secret_access_key(secret.clone());
        }
        if config.allow_http {
            builder = builder.with_allow_http(true);
        }
        let store = builder
            .build()
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        Self::from_store(Arc::new(store), config.prefix.trim_matches('/').to_string())
    }

    fn from_store(store: Arc<dyn ObjectStore>, prefix: String) -> Result<Self, StoreError> {
        let worker = S3Worker::new()?;
        Ok(Self {
            backend: Arc::new(Backend::S3 {
                store,
                worker,
                prefix,
            }),
        })
    }

    #[cfg(test)]
    fn memory(prefix: &str) -> Result<Self, StoreError> {
        Self::from_store(
            Arc::new(object_store::memory::InMemory::new()),
            prefix.to_string(),
        )
    }

    pub fn put(&self, data: &[u8]) -> Result<String, StoreError> {
        let id = hash(data);
        match self.backend.as_ref() {
            Backend::Local(root) => {
                let path = local_path(root, &id);
                if path.exists() {
                    if fs::read(&path).is_ok_and(|existing| hash(&existing) == id) {
                        return Ok(id);
                    }
                    fs::remove_file(&path)?;
                }
                if let Some(parent) = path.parent() {
                    DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                }
                let temp = root.join("tmp").join(format!("{}-{}", id, Uuid::new_v4()));
                let write_result = (|| -> Result<(), StoreError> {
                    {
                        let mut file = OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .mode(0o600)
                            .open(&temp)?;
                        file.write_all(data)?;
                        file.sync_all()?;
                    }
                    fs::rename(&temp, &path)?;
                    if let Some(parent) = path.parent() {
                        File::open(parent)?.sync_all()?;
                    }
                    Ok(())
                })();
                if let Err(error) = write_result {
                    let _ = fs::remove_file(&temp);
                    return Err(error);
                }
            }
            Backend::S3 {
                store,
                worker,
                prefix,
            } => {
                let store = Arc::clone(store);
                let path = object_path(prefix, &id);
                let payload = bytes::Bytes::from(data.to_vec());
                worker.run(move |runtime| {
                    runtime.block_on(async move { store.put(&path, payload.into()).await })
                })?;
            }
        }
        Ok(id)
    }

    pub fn get(&self, id: &str) -> Result<Vec<u8>, StoreError> {
        if !valid_id(id) {
            return Err(StoreError::Config("invalid blob id".into()));
        }
        let data = match self.backend.as_ref() {
            Backend::Local(root) => {
                let mut file = File::open(local_path(root, id))?;
                let mut data = Vec::new();
                file.read_to_end(&mut data)?;
                data
            }
            Backend::S3 {
                store,
                worker,
                prefix,
            } => {
                let store = Arc::clone(store);
                let path = object_path(prefix, id);
                worker.run(move |runtime| {
                    runtime.block_on(async move {
                        let result = store.get(&path).await?;
                        let bytes = result.bytes().await?;
                        Ok(bytes.to_vec())
                    })
                })?
            }
        };
        if hash(&data) != id {
            return Err(StoreError::corrupt(format!("blob {id} hash mismatch")));
        }
        Ok(data)
    }

    pub fn size(&self, id: &str) -> Result<u64, StoreError> {
        if !valid_id(id) {
            return Err(StoreError::Config("invalid blob id".into()));
        }
        match self.backend.as_ref() {
            Backend::Local(root) => Ok(fs::metadata(local_path(root, id))?.len()),
            Backend::S3 {
                store,
                worker,
                prefix,
            } => {
                let store = Arc::clone(store);
                let path = object_path(prefix, id);
                worker.run(move |runtime| {
                    runtime.block_on(async move { store.head(&path).await.map(|meta| meta.size) })
                })
            }
        }
    }

    pub fn get_range(&self, id: &str, offset: u64, length: u64) -> Result<Vec<u8>, StoreError> {
        if !valid_id(id) {
            return Err(StoreError::Config("invalid blob id".into()));
        }
        match self.backend.as_ref() {
            Backend::Local(root) => {
                let mut file = File::open(local_path(root, id))?;
                file.seek(SeekFrom::Start(offset))?;
                let mut data = Vec::with_capacity(length.min(16 * 1024 * 1024) as usize);
                file.take(length).read_to_end(&mut data)?;
                Ok(data)
            }
            Backend::S3 {
                store,
                worker,
                prefix,
            } => {
                let store = Arc::clone(store);
                let path = object_path(prefix, id);
                worker.run(move |runtime| {
                    runtime.block_on(async move {
                        let size = store.head(&path).await?.size;
                        let end = offset.saturating_add(length).min(size);
                        if offset >= end {
                            return Ok(Vec::new());
                        }
                        let options = GetOptions {
                            range: Some(GetRange::Bounded(offset..end)),
                            ..GetOptions::default()
                        };
                        let result = store.get_opts(&path, options).await?;
                        Ok(result.bytes().await?.to_vec())
                    })
                })
            }
        }
    }

    pub fn path_for(&self, id: &str) -> Option<PathBuf> {
        if !valid_id(id) {
            return None;
        }
        match self.backend.as_ref() {
            Backend::Local(root) => Some(local_path(root, id)),
            Backend::S3 { .. } => None,
        }
    }

    pub fn remove(&self, id: &str) -> Result<(), StoreError> {
        if !valid_id(id) {
            return Ok(());
        }
        match self.backend.as_ref() {
            Backend::Local(root) => {
                let path = local_path(root, id);
                if path.exists() {
                    fs::remove_file(path)?;
                }
            }
            Backend::S3 {
                store,
                worker,
                prefix,
            } => {
                let store = Arc::clone(store);
                let path = object_path(prefix, id);
                worker.run(move |runtime| {
                    runtime.block_on(async move { store.delete(&path).await })
                })?;
            }
        }
        Ok(())
    }

    pub fn list_ids(&self) -> Result<Vec<String>, StoreError> {
        match self.backend.as_ref() {
            Backend::Local(root) => {
                let mut ids = Vec::new();
                for first in fs::read_dir(root)? {
                    let first = first?;
                    if !first.file_type()?.is_dir() || first.file_name() == "tmp" {
                        continue;
                    }
                    for second in fs::read_dir(first.path())? {
                        let second = second?;
                        if !second.file_type()?.is_dir() {
                            continue;
                        }
                        for entry in fs::read_dir(second.path())? {
                            let entry = entry?;
                            let name = entry.file_name().to_string_lossy().to_string();
                            if valid_id(&name) {
                                ids.push(name);
                            }
                        }
                    }
                }
                Ok(ids)
            }
            Backend::S3 {
                store,
                worker,
                prefix,
            } => {
                let store = Arc::clone(store);
                let prefix_path = if prefix.is_empty() {
                    None
                } else {
                    Some(ObjectPath::from(prefix.as_str()))
                };
                worker.run(move |runtime| {
                    runtime.block_on(async move {
                        let mut stream = store.list(prefix_path.as_ref());
                        let mut ids = Vec::new();
                        while let Some(item) = stream.next().await {
                            let meta = item?;
                            let name = meta.location.filename().unwrap_or_default().to_string();
                            if valid_id(&name) {
                                ids.push(name);
                            }
                        }
                        Ok(ids)
                    })
                })
            }
        }
    }

    pub fn modified(&self, id: &str) -> Result<SystemTime, StoreError> {
        if !valid_id(id) {
            return Err(StoreError::Config("invalid blob id".into()));
        }
        match self.backend.as_ref() {
            Backend::Local(root) => Ok(fs::metadata(local_path(root, id))?.modified()?),
            Backend::S3 {
                store,
                worker,
                prefix,
            } => {
                let store = Arc::clone(store);
                let path = object_path(prefix, id);
                worker.run(move |runtime| {
                    runtime.block_on(async move {
                        let meta = store.head(&path).await?;
                        let seconds = meta.last_modified.timestamp().max(0) as u64;
                        Ok(UNIX_EPOCH + Duration::from_secs(seconds))
                    })
                })
            }
        }
    }

    pub fn copy_to(&self, target: &Path) -> Result<(), StoreError> {
        match self.backend.as_ref() {
            Backend::Local(root) => {
                fs::create_dir_all(target)?;
                for entry in fs::read_dir(root)? {
                    let entry = entry?;
                    let name = entry.file_name();
                    if name == "tmp" {
                        continue;
                    }
                    let destination = target.join(name);
                    if entry.file_type()?.is_dir() {
                        copy_dir(&entry.path(), &destination)?;
                    }
                }
                Ok(())
            }
            Backend::S3 { .. } => {
                fs::create_dir_all(target)?;
                for id in self.list_ids()? {
                    let data = self.get(&id)?;
                    let destination = target.join(&id[..2]).join(&id[2..4]);
                    fs::create_dir_all(&destination)?;
                    fs::write(destination.join(&id), data)?;
                }
                Ok(())
            }
        }
    }
}

fn local_path(root: &Path, id: &str) -> PathBuf {
    root.join(&id[..2]).join(&id[2..4]).join(id)
}

fn object_path(prefix: &str, id: &str) -> ObjectPath {
    if prefix.is_empty() {
        ObjectPath::from(id)
    } else {
        ObjectPath::from(format!("{prefix}/{id}"))
    }
}

fn copy_dir(source: &Path, target: &Path) -> Result<(), StoreError> {
    fs::create_dir_all(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let destination = target.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &destination)?;
        } else {
            fs::copy(entry.path(), destination)?;
        }
    }
    Ok(())
}

fn hash(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex(&digest)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_and_reads() {
        let directory = tempfile::tempdir().unwrap();
        let store = BlobStore::new(directory.path()).unwrap();
        let first = store.put(b"hello").unwrap();
        let second = store.put(b"hello").unwrap();
        assert_eq!(first, second);
        assert_eq!(store.get(&first).unwrap(), b"hello");
        assert!(store.get("../etc/passwd").is_err());
        assert!(store.path_for("../etc/passwd").is_none());
        assert!(store.modified("../etc/passwd").is_err());
    }

    #[test]
    fn detects_corrupted_blob_and_repairs_existing_put() {
        let directory = tempfile::tempdir().unwrap();
        let store = BlobStore::new(directory.path()).unwrap();
        let id = store.put(b"hello").unwrap();
        let path = store.path_for(&id).unwrap();
        std::fs::write(&path, b"tampered").unwrap();
        assert!(matches!(store.get(&id), Err(StoreError::Corrupt(_))));
        assert_eq!(store.put(b"hello").unwrap(), id);
        assert_eq!(store.get(&id).unwrap(), b"hello");
    }

    #[test]
    fn memory_backend_works_inside_async_runtime() {
        let store = BlobStore::memory("mail").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let id = store.put(b"payload").unwrap();
            assert_eq!(store.size(&id).unwrap(), 7);
            assert_eq!(store.get(&id).unwrap(), b"payload");
            assert_eq!(store.get_range(&id, 1, 3).unwrap(), b"ayl");
            assert_eq!(store.list_ids().unwrap(), vec![id.clone()]);
            assert!(store.modified(&id).is_ok());
            store.remove(&id).unwrap();
            assert!(store.get(&id).is_err());
        });
    }
}
