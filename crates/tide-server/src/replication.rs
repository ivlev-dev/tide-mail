use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tide_store::{BlobStore, Db, ReplicationStatus, StoreError, StoreOptions};

use crate::config::Config;

const CHUNK_SIZE: u64 = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ReplicationError {
    #[error("replication is not configured")]
    NotConfigured,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("primary rejected admin token")]
    Unauthorized,
    #[error("replication uuid changed")]
    Stale,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplicaState {
    uuid: String,
    generation: u64,
    lanes: Vec<LaneOffset>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct LaneOffset {
    lane: u16,
    offset: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReadRequest {
    pub uuid: String,
    pub generation: u64,
    pub lane: u16,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BlobRequest {
    pub id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BlobList {
    pub ids: Vec<String>,
}

pub struct Promoted {
    pub db: Db,
    pub fence: Option<FenceGuard>,
}

pub struct FenceGuard {
    _file: File,
}

pub fn acquire_fence(path: &Path) -> Result<Option<FenceGuard>, ReplicationError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        return Ok(Some(FenceGuard { _file: file }));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(None)
    } else {
        Err(ReplicationError::Io(error))
    }
}

pub fn run(config: &Config, options: StoreOptions) -> Result<Promoted, ReplicationError> {
    let replica = &config.replica;
    if replica.primary_url.is_empty() {
        return Err(ReplicationError::NotConfigured);
    }
    let client = Client::new(config)?;
    let data_path = config.server.data_path.clone();
    let state_path = data_path.with_file_name("replica.state.json");
    let blob_dir = config
        .server
        .blob_dir
        .clone()
        .unwrap_or_else(|| data_path.with_file_name("blobs"));
    let mut last_contact = Instant::now();
    let mut synced = data_path.exists() && state_path.exists();
    loop {
        if crate::shutdown::is_shutdown_requested() {
            std::process::exit(0);
        }
        match tail_once(
            &client,
            config,
            &data_path,
            &state_path,
            &blob_dir,
            &options,
        ) {
            Ok(()) => {
                last_contact = Instant::now();
                synced = true;
            }
            Err(ReplicationError::Unauthorized) => {
                eprintln!("replica: primary rejected the admin token");
                last_contact = Instant::now();
            }
            Err(error) => {
                eprintln!("replica: {error}");
            }
        }
        if synced
            && replica.auto_promote
            && last_contact.elapsed() >= Duration::from_secs(replica.promote_after_secs)
        {
            let fence_path = replica
                .fencing_path
                .as_ref()
                .or(config.server.fencing_path.as_ref());
            let Some(fence_path) = fence_path else {
                eprintln!("replica: auto promotion requires a fencing path");
                std::thread::sleep(Duration::from_secs(1));
                continue;
            };
            if let Some(fence) = acquire_fence(fence_path)? {
                match Db::open(&data_path, options.clone()) {
                    Ok(db) => {
                        eprintln!("replica: promoted to primary");
                        return Ok(Promoted {
                            db,
                            fence: Some(fence),
                        });
                    }
                    Err(StoreError::Locked) => {
                        eprintln!("replica: database is locked, staying replica");
                    }
                    Err(error) => {
                        eprintln!("replica: promotion failed: {error}");
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(replica.poll_interval_ms.max(100)));
    }
}

fn tail_once(
    client: &Client,
    config: &Config,
    data_path: &Path,
    state_path: &Path,
    blob_dir: &Path,
    _options: &StoreOptions,
) -> Result<(), ReplicationError> {
    let status = client.status()?;
    let state = load_state(state_path);
    let needs_bootstrap = !data_path.exists()
        || std::fs::metadata(data_path)?.len() < status.file_size
        || state.as_ref().is_none_or(|state| state.uuid != status.uuid);
    if needs_bootstrap {
        bootstrap(client, config, data_path, state_path, blob_dir)?;
        return Ok(());
    }
    let mut state = state.expect("state checked above");
    for lane in &status.lanes {
        let offset = state
            .lanes
            .iter()
            .find(|entry| entry.lane == lane.lane)
            .map(|entry| entry.offset)
            .unwrap_or(0);
        if lane.head < offset {
            bootstrap(client, config, data_path, state_path, blob_dir)?;
            return Ok(());
        }
        if lane.head == offset {
            continue;
        }
        let file = OpenOptions::new().write(true).open(data_path)?;
        let mut offset = offset;
        while offset < lane.head {
            let length = (lane.head - offset).min(CHUNK_SIZE);
            let bytes =
                client.read_lane(&status.uuid, status.generation, lane.lane, offset, length)?;
            if bytes.is_empty() {
                return Err(ReplicationError::Protocol("empty lane chunk".into()));
            }
            file.write_all_at(&bytes, offset)?;
            offset += bytes.len() as u64;
            file.sync_data()?;
        }
        if let Some(entry) = state.lanes.iter_mut().find(|entry| entry.lane == lane.lane) {
            entry.offset = offset;
        } else {
            state.lanes.push(LaneOffset {
                lane: lane.lane,
                offset,
            });
        }
    }
    state.generation = status.generation;
    write_state(state_path, &state)?;
    if config.replica.replicate_blobs && !config.blob.backend.eq_ignore_ascii_case("s3") {
        replicate_blobs(client, blob_dir)?;
    }
    Ok(())
}

fn bootstrap(
    client: &Client,
    config: &Config,
    data_path: &Path,
    state_path: &Path,
    blob_dir: &Path,
) -> Result<(), ReplicationError> {
    let parent = data_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let temp = data_path.with_file_name(format!(
        "{}.replica",
        data_path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("mail.tide")
    ));
    let status = client.snapshot(&temp)?;
    std::fs::rename(&temp, data_path)?;
    sync_dir(parent)?;
    let state = ReplicaState {
        uuid: status.uuid.clone(),
        generation: status.generation,
        lanes: status
            .lanes
            .iter()
            .map(|lane| LaneOffset {
                lane: lane.lane,
                offset: lane.head,
            })
            .collect(),
    };
    write_state(state_path, &state)?;
    if config.replica.replicate_blobs && !config.blob.backend.eq_ignore_ascii_case("s3") {
        replicate_blobs(client, blob_dir)?;
    }
    Ok(())
}

fn replicate_blobs(client: &Client, blob_dir: &Path) -> Result<(), ReplicationError> {
    let local = BlobStore::new(blob_dir)?;
    for id in client.blob_ids()? {
        if local.path_for(&id).is_some_and(|path| path.exists()) {
            continue;
        }
        let data = client.blob(&id)?;
        let stored = local.put(&data)?;
        if stored != id {
            return Err(ReplicationError::Protocol(format!(
                "blob hash mismatch: {stored} != {id}"
            )));
        }
    }
    Ok(())
}

fn load_state(path: &Path) -> Option<ReplicaState> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_state(path: &Path, state: &ReplicaState) -> Result<(), ReplicationError> {
    let bytes =
        serde_json::to_vec(state).map_err(|error| ReplicationError::Protocol(error.to_string()))?;
    let temp = path.with_extension("json.tmp");
    {
        let mut file = File::create(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&temp, path)?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

fn sync_dir(path: &Path) -> Result<(), ReplicationError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

struct Client {
    http: reqwest::blocking::Client,
    base: String,
    token: String,
}

impl Client {
    fn new(config: &Config) -> Result<Self, ReplicationError> {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(300))
            .build()?;
        let token = config
            .replica
            .admin_token
            .as_deref()
            .or(config.server.admin_token.as_deref())
            .ok_or(ReplicationError::Unauthorized)?
            .to_string();
        let base = config.replica.primary_url.trim_end_matches('/').to_string();
        if base.starts_with("http://") && !config.replica.allow_http {
            return Err(ReplicationError::Protocol(
                "replica.allow_http must be true for http:// primary_url".into(),
            ));
        }
        Ok(Self { http, base, token })
    }

    fn response(&self, path: &str) -> Result<reqwest::blocking::Response, ReplicationError> {
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .header("X-Admin-Token", &self.token)
            .send()?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED
            || response.status() == reqwest::StatusCode::FORBIDDEN
        {
            return Err(ReplicationError::Unauthorized);
        }
        if !response.status().is_success() {
            return Err(ReplicationError::Protocol(format!(
                "primary returned {}",
                response.status()
            )));
        }
        Ok(response)
    }

    fn status(&self) -> Result<ReplicationStatus, ReplicationError> {
        let response = self.response("/v1/admin/replica/status")?;
        response.json().map_err(ReplicationError::Http)
    }

    fn read_lane(
        &self,
        uuid: &str,
        generation: u64,
        lane: u16,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, ReplicationError> {
        let response = self
            .http
            .post(format!("{}/v1/admin/replica/read", self.base))
            .header("X-Admin-Token", &self.token)
            .json(&ReadRequest {
                uuid: uuid.to_string(),
                generation,
                lane,
                offset,
                length,
            })
            .send()?;
        if response.status() == reqwest::StatusCode::CONFLICT {
            return Err(ReplicationError::Stale);
        }
        if response.status() == reqwest::StatusCode::UNAUTHORIZED
            || response.status() == reqwest::StatusCode::FORBIDDEN
        {
            return Err(ReplicationError::Unauthorized);
        }
        if !response.status().is_success() {
            return Err(ReplicationError::Protocol(format!(
                "primary returned {}",
                response.status()
            )));
        }
        Ok(response.bytes()?.to_vec())
    }

    fn snapshot(&self, target: &Path) -> Result<ReplicationStatus, ReplicationError> {
        let response = self.response("/v1/admin/replica/snapshot")?;
        let status = response
            .headers()
            .get("x-tide-replica")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| ReplicationError::Protocol("missing replica status".into()))?;
        let status: ReplicationStatus = serde_json::from_str(status)
            .map_err(|error| ReplicationError::Protocol(error.to_string()))?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = File::create(target)?;
        let mut response = response;
        std::io::copy(&mut response, &mut file)?;
        file.sync_all()?;
        Ok(status)
    }

    fn blob_ids(&self) -> Result<Vec<String>, ReplicationError> {
        let response = self.response("/v1/admin/replica/blobs")?;
        let list: BlobList = response.json().map_err(ReplicationError::Http)?;
        Ok(list.ids)
    }

    fn blob(&self, id: &str) -> Result<Vec<u8>, ReplicationError> {
        let response = self
            .http
            .post(format!("{}/v1/admin/replica/blob", self.base))
            .header("X-Admin-Token", &self.token)
            .json(&BlobRequest { id: id.to_string() })
            .send()?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED
            || response.status() == reqwest::StatusCode::FORBIDDEN
        {
            return Err(ReplicationError::Unauthorized);
        }
        if !response.status().is_success() {
            return Err(ReplicationError::Protocol(format!(
                "primary returned {}",
                response.status()
            )));
        }
        Ok(response.bytes()?.to_vec())
    }
}
