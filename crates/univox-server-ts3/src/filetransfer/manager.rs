//! File transfer ticket manager and filesystem storage (channel files,
//! avatars, and icons).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use univox_server_core::storage::random_token;
use univox_server_core::{ServerError, ServerResult};
use univox_ts3_proto::Ts3Error;

pub const FTKEY_LEN: usize = 16;

#[derive(Debug, Clone)]
pub enum TransferKind {
    Upload {
        temp_path: PathBuf,
        final_path: PathBuf,
        expected_size: u64,
    },
    Download {
        final_path: PathBuf,
        seek_pos: u64,
        size: u64,
    },
}

#[derive(Debug, Clone)]
pub struct TransferTicket {
    pub serverftfid: u32,
    pub ftkey: String,
    pub kind: TransferKind,
    pub aborted: bool,
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    pub datetime: u64,
    /// `0` = directory, `1` = regular file.
    pub entry_type: u8,
}

#[derive(Debug, Clone)]
pub struct TransferStart {
    pub serverftfid: u32,
    pub ftkey: String,
    pub port: u16,
    pub ip: String,
    pub size: u64,
}

pub struct FileTransferManager {
    root_dir: PathBuf,
    advertise_ip: String,
    listen_port: AtomicU16,
    next_ftfid: AtomicU32,
    tickets: Mutex<HashMap<String, TransferTicket>>,
    ftfid_to_key: Mutex<HashMap<u32, String>>,
}

impl FileTransferManager {
    pub fn new(root_dir: impl Into<PathBuf>, advertise_ip: impl Into<String>) -> Self {
        let root_dir = root_dir.into();
        let _ = std::fs::create_dir_all(&root_dir);
        Self {
            root_dir,
            advertise_ip: advertise_ip.into(),
            listen_port: AtomicU16::new(30033),
            next_ftfid: AtomicU32::new(1),
            tickets: Mutex::new(HashMap::new()),
            ftfid_to_key: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_listen_port(&self, port: u16) {
        self.listen_port.store(port, Ordering::Relaxed);
    }

    pub fn listen_port(&self) -> u16 {
        self.listen_port.load(Ordering::Relaxed)
    }

    pub fn advertise_ip(&self) -> &str {
        &self.advertise_ip
    }

    fn channel_dir(&self, cid: u64) -> PathBuf {
        if cid == 0 {
            self.root_dir.join("internal")
        } else {
            self.root_dir.join(format!("channel_{cid}"))
        }
    }

    fn sanitize_rel(raw: &str) -> ServerResult<PathBuf> {
        if raw.contains('\0') || raw.contains('\\') {
            return Err(ServerError::from_code(Ts3Error::FILE_INVALID_PATH));
        }
        let trimmed = raw.trim_start_matches('/');
        let mut clean = PathBuf::new();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::Normal(seg) => clean.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(ServerError::from_code(Ts3Error::FILE_INVALID_PATH));
                }
            }
        }
        Ok(clean)
    }

    fn resolve_path(&self, cid: u64, raw: &str, require_nonempty: bool) -> ServerResult<PathBuf> {
        let rel = Self::sanitize_rel(raw)?;
        if require_nonempty && rel.as_os_str().is_empty() {
            return Err(ServerError::from_code(Ts3Error::FILE_INVALID_PATH));
        }
        Ok(self.channel_dir(cid).join(rel))
    }

    pub fn init_upload(
        &self,
        cid: u64,
        name: &str,
        size: u64,
        overwrite: bool,
    ) -> ServerResult<TransferStart> {
        let final_path = self.resolve_path(cid, name, true)?;
        if !overwrite && final_path.exists() {
            return Err(ServerError::new(Ts3Error::FILE_INVALID_PATH, "file already exists"));
        }
        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ServerError::internal(format!("mkdir ft parent: {e}")))?;
        }
        let serverftfid = self.next_ftfid.fetch_add(1, Ordering::Relaxed);
        let ftkey = random_token(FTKEY_LEN);
        let temp_path = final_path.with_extension(format!("part.{serverftfid}"));

        let ticket = TransferTicket {
            serverftfid,
            ftkey: ftkey.clone(),
            kind: TransferKind::Upload {
                temp_path,
                final_path,
                expected_size: size,
            },
            aborted: false,
        };
        self.tickets.lock().unwrap().insert(ftkey.clone(), ticket);
        self.ftfid_to_key
            .lock()
            .unwrap()
            .insert(serverftfid, ftkey.clone());

        Ok(TransferStart {
            serverftfid,
            ftkey,
            port: self.listen_port(),
            ip: self.advertise_ip.clone(),
            size,
        })
    }

    pub fn init_download(
        &self,
        cid: u64,
        name: &str,
        seek_pos: u64,
    ) -> ServerResult<TransferStart> {
        let final_path = self.resolve_path(cid, name, true)?;
        let meta = match std::fs::metadata(&final_path) {
            Ok(m) if m.is_file() => m,
            _ => {
                // `download_avatar` (cid=0) treats 2054 as "no avatar"; normal files use 2051.
                let code = if cid == 0 {
                    Ts3Error::FILE_INVALID_PATH
                } else {
                    Ts3Error::FILE_NOT_FOUND
                };
                return Err(ServerError::from_code(code));
            }
        };
        let size = meta.len();
        let serverftfid = self.next_ftfid.fetch_add(1, Ordering::Relaxed);
        let ftkey = random_token(FTKEY_LEN);

        let ticket = TransferTicket {
            serverftfid,
            ftkey: ftkey.clone(),
            kind: TransferKind::Download {
                final_path,
                seek_pos: seek_pos.min(size),
                size,
            },
            aborted: false,
        };
        self.tickets.lock().unwrap().insert(ftkey.clone(), ticket);
        self.ftfid_to_key
            .lock()
            .unwrap()
            .insert(serverftfid, ftkey.clone());

        Ok(TransferStart {
            serverftfid,
            ftkey,
            port: self.listen_port(),
            ip: self.advertise_ip.clone(),
            size,
        })
    }

    pub fn take_ticket(&self, ftkey: &str) -> Option<TransferTicket> {
        let t = self.tickets.lock().unwrap().get(ftkey).cloned();
        t
    }

    pub fn is_aborted(&self, ftkey: &str) -> bool {
        self.tickets
            .lock()
            .unwrap()
            .get(ftkey)
            .map(|t| t.aborted)
            .unwrap_or(true)
    }

    pub fn finish_ticket(&self, ftkey: &str) {
        if let Some(t) = self.tickets.lock().unwrap().remove(ftkey) {
            self.ftfid_to_key.lock().unwrap().remove(&t.serverftfid);
        }
    }

    pub fn stop_transfer(&self, serverftfid: u32, delete: bool) {
        let key_opt = self.ftfid_to_key.lock().unwrap().get(&serverftfid).cloned();
        if let Some(key) = key_opt {
            let mut tickets = self.tickets.lock().unwrap();
            if let Some(t) = tickets.get_mut(&key) {
                if delete {
                    t.aborted = true;
                    if let TransferKind::Upload { ref temp_path, .. } = t.kind {
                        let _ = std::fs::remove_file(temp_path);
                    }
                }
            }
        }
    }

    pub fn list_files(&self, cid: u64, path: &str) -> ServerResult<Vec<FileEntry>> {
        let dir = self.resolve_path(cid, path, false)?;
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains(".part.") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue; };
            let entry_type = if meta.is_dir() { 0 } else { 1 };
            let size = if meta.is_dir() { 0 } else { meta.len() };
            let datetime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            out.push(FileEntry {
                name,
                size,
                datetime,
                entry_type,
            });
        }
        if out.is_empty() {
            return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
        }
        out.sort_by(|a, b| a.entry_type.cmp(&b.entry_type).then(a.name.cmp(&b.name)));
        Ok(out)
    }

    pub fn create_dir(&self, cid: u64, dirname: &str) -> ServerResult<()> {
        let target = self.resolve_path(cid, dirname, true)?;
        std::fs::create_dir_all(&target)
            .map_err(|e| ServerError::internal(format!("ftcreatedir: {e}")))
    }

    pub fn delete_file(&self, cid: u64, name: &str) -> ServerResult<()> {
        let target = self.resolve_path(cid, name, true)?;
        if !target.exists() {
            return Err(ServerError::from_code(Ts3Error::FILE_NOT_FOUND));
        }
        if target.is_dir() {
            std::fs::remove_dir_all(&target)
        } else {
            std::fs::remove_file(&target)
        }
        .map_err(|e| ServerError::internal(format!("ftdeletefile: {e}")))
    }

    pub fn rename_file(
        &self,
        old_cid: u64,
        old_name: &str,
        new_cid: u64,
        new_name: &str,
    ) -> ServerResult<()> {
        let src = self.resolve_path(old_cid, old_name, true)?;
        let dst = self.resolve_path(new_cid, new_name, true)?;
        if !src.exists() {
            return Err(ServerError::from_code(Ts3Error::FILE_NOT_FOUND));
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ServerError::internal(format!("mkdir rename: {e}")))?;
        }
        std::fs::rename(&src, &dst)
            .map_err(|e| ServerError::internal(format!("ftrenamefile: {e}")))
    }

    pub fn avatar_exists(&self, uid_hash: &str) -> bool {
        self.resolve_path(0, &format!("avatar_{uid_hash}"), true)
            .is_ok_and(|p| p.is_file())
    }
}
