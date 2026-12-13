//! Channel-scoped file repository and TCP transfer ticket manager.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use voxcore_proto::{random_token, ErrorCode, WireFileTicket};

use crate::error::{ServerError, ServerResult};
use crate::model::FileEntry;

pub const DEFAULT_MAX_FILE_SIZE: u64 = 512 * 1024 * 1024;
const TICKET_TTL_SECS: u64 = 60;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub enum TransferKind {
    Upload {
        dest_path: PathBuf,
        temp_path: PathBuf,
        expected_size: u64,
    },
    Download {
        src_path: PathBuf,
        size: u64,
    },
}

#[derive(Debug, Clone)]
pub struct PendingTransfer {
    pub token: String,
    pub cid: u64,
    pub member_id: u64,
    pub created_at: u64,
    pub kind: TransferKind,
}

struct FileState {
    root_dir: PathBuf,
    advertise_host: String,
    listen_port: u16,
    max_file_size: u64,
    tickets: HashMap<String, PendingTransfer>,
}

pub struct FileTransferManager {
    state: Mutex<FileState>,
}

impl FileTransferManager {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        let root_dir = root_dir.into();
        let _ = std::fs::create_dir_all(&root_dir);
        Self {
            state: Mutex::new(FileState {
                root_dir,
                advertise_host: String::new(),
                listen_port: 0,
                max_file_size: DEFAULT_MAX_FILE_SIZE,
                tickets: HashMap::new(),
            }),
        }
    }

    pub fn configure(&self, advertise_host: impl Into<String>, listen_port: u16) {
        let mut st = self.state.lock().unwrap();
        st.advertise_host = advertise_host.into();
        st.listen_port = listen_port;
    }

    pub fn set_max_file_size(&self, max_bytes: u64) {
        self.state.lock().unwrap().max_file_size = max_bytes;
    }

    fn channel_root(root_dir: &Path, cid: u64) -> PathBuf {
        root_dir.join(format!("channel_{cid}"))
    }

    fn resolve_path(root_dir: &Path, cid: u64, rel: &str, allow_root: bool) -> ServerResult<PathBuf> {
        if rel.contains('\0') {
            return Err(ServerError::from_code(ErrorCode::InvalidFilePath));
        }
        let ch_root = Self::channel_root(root_dir, cid);
        let mut resolved = ch_root.clone();
        let normalized = rel.replace('\\', "/");
        for comp in Path::new(&normalized).components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(seg) => resolved.push(seg),
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(ServerError::from_code(ErrorCode::InvalidFilePath));
                }
            }
        }
        if !allow_root && resolved == ch_root {
            return Err(ServerError::from_code(ErrorCode::InvalidFilePath));
        }
        Ok(resolved)
    }

    pub fn list_files(&self, cid: u64, rel_dir: &str) -> ServerResult<Vec<FileEntry>> {
        let root_dir = self.state.lock().unwrap().root_dir.clone();
        let ch_root = Self::channel_root(&root_dir, cid);
        let target = Self::resolve_path(&root_dir, cid, rel_dir, true)?;
        if !target.exists() {
            if target == ch_root {
                return Ok(Vec::new());
            }
            return Err(ServerError::from_code(ErrorCode::FileNotFound));
        }
        if !target.is_dir() {
            return Err(ServerError::with_message(
                ErrorCode::BadRequest,
                "target path is not a directory",
            ));
        }
        let mut entries = Vec::new();
        let rd = std::fs::read_dir(&target)
            .map_err(|e| ServerError::internal(format!("read_dir failed: {e}")))?;
        for item in rd {
            let entry = item.map_err(|e| ServerError::internal(format!("dir entry error: {e}")))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp_") {
                continue;
            }
            let meta = entry
                .metadata()
                .map_err(|e| ServerError::internal(format!("metadata failed: {e}")))?;
            let modified_at = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            entries.push(FileEntry {
                name,
                is_dir: meta.is_dir(),
                size: if meta.is_dir() { 0 } else { meta.len() },
                modified_at,
            });
        }
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(entries)
    }

    pub fn make_dir(&self, cid: u64, rel_path: &str) -> ServerResult<()> {
        let root_dir = self.state.lock().unwrap().root_dir.clone();
        let target = Self::resolve_path(&root_dir, cid, rel_path, false)?;
        std::fs::create_dir_all(&target)
            .map_err(|e| ServerError::internal(format!("mkdir failed: {e}")))
    }

    pub fn delete_path(&self, cid: u64, rel_path: &str) -> ServerResult<()> {
        let root_dir = self.state.lock().unwrap().root_dir.clone();
        let target = Self::resolve_path(&root_dir, cid, rel_path, false)?;
        if !target.exists() {
            return Err(ServerError::from_code(ErrorCode::FileNotFound));
        }
        if target.is_dir() {
            std::fs::remove_dir_all(&target)
        } else {
            std::fs::remove_file(&target)
        }
        .map_err(|e| ServerError::internal(format!("delete failed: {e}")))
    }

    pub fn rename_path(&self, cid: u64, old_rel: &str, new_rel: &str) -> ServerResult<()> {
        let root_dir = self.state.lock().unwrap().root_dir.clone();
        let src = Self::resolve_path(&root_dir, cid, old_rel, false)?;
        let dst = Self::resolve_path(&root_dir, cid, new_rel, false)?;
        if !src.exists() {
            return Err(ServerError::from_code(ErrorCode::FileNotFound));
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ServerError::internal(format!("create parent dir failed: {e}")))?;
        }
        std::fs::rename(&src, &dst)
            .map_err(|e| ServerError::internal(format!("rename failed: {e}")))
    }

    pub fn init_upload(
        &self,
        member_id: u64,
        cid: u64,
        rel_path: &str,
        size: u64,
        overwrite: bool,
    ) -> ServerResult<WireFileTicket> {
        let now = unix_now();
        let mut st = self.state.lock().unwrap();
        st.tickets.retain(|_, t| now.saturating_sub(t.created_at) < TICKET_TTL_SECS);
        if st.listen_port == 0 {
            return Err(ServerError::with_message(
                ErrorCode::Internal,
                "file transfer listener not configured",
            ));
        }
        if size > st.max_file_size {
            return Err(ServerError::from_code(ErrorCode::FileTooLarge));
        }
        let dest_path = Self::resolve_path(&st.root_dir, cid, rel_path, false)?;
        if dest_path.exists() && (!overwrite || dest_path.is_dir()) {
            return Err(ServerError::conflict("file already exists"));
        }
        let parent = dest_path
            .parent()
            .ok_or_else(|| ServerError::from_code(ErrorCode::InvalidFilePath))?;
        std::fs::create_dir_all(parent)
            .map_err(|e| ServerError::internal(format!("create upload dir failed: {e}")))?;

        let token = random_token(24);
        let temp_path = st.root_dir.join(format!(".tmp_{token}.part"));
        st.tickets.insert(
            token.clone(),
            PendingTransfer {
                token: token.clone(),
                cid,
                member_id,
                created_at: now,
                kind: TransferKind::Upload {
                    dest_path,
                    temp_path,
                    expected_size: size,
                },
            },
        );
        Ok(WireFileTicket {
            token,
            host: st.advertise_host.clone(),
            port: st.listen_port,
            size,
        })
    }

    pub fn init_download(
        &self,
        member_id: u64,
        cid: u64,
        rel_path: &str,
    ) -> ServerResult<WireFileTicket> {
        let now = unix_now();
        let mut st = self.state.lock().unwrap();
        st.tickets.retain(|_, t| now.saturating_sub(t.created_at) < TICKET_TTL_SECS);
        if st.listen_port == 0 {
            return Err(ServerError::with_message(
                ErrorCode::Internal,
                "file transfer listener not configured",
            ));
        }
        let src_path = Self::resolve_path(&st.root_dir, cid, rel_path, false)?;
        if !src_path.is_file() {
            return Err(ServerError::from_code(ErrorCode::FileNotFound));
        }
        let size = std::fs::metadata(&src_path)
            .map_err(|e| ServerError::internal(format!("stat failed: {e}")))?
            .len();

        let token = random_token(24);
        st.tickets.insert(
            token.clone(),
            PendingTransfer {
                token: token.clone(),
                cid,
                member_id,
                created_at: now,
                kind: TransferKind::Download { src_path, size },
            },
        );
        Ok(WireFileTicket {
            token,
            host: st.advertise_host.clone(),
            port: st.listen_port,
            size,
        })
    }

    pub fn take_ticket(&self, token: &str) -> Option<PendingTransfer> {
        let now = unix_now();
        let mut st = self.state.lock().unwrap();
        st.tickets.retain(|_, t| now.saturating_sub(t.created_at) < TICKET_TTL_SECS);
        st.tickets.remove(token)
    }

    pub fn delete_channel_dir(&self, cid: u64) {
        let root_dir = self.state.lock().unwrap().root_dir.clone();
        let dir = Self::channel_root(&root_dir, cid);
        if dir.exists() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_traversal_rejected_and_crud_works() {
        let dir = std::env::temp_dir().join(format!("voxcore_ft_test_{}", random_token(8)));
        let mgr = FileTransferManager::new(&dir);
        mgr.configure("127.0.0.1", 30033);

        assert_eq!(
            mgr.list_files(1, "../../etc").unwrap_err().code,
            ErrorCode::InvalidFilePath
        );
        mgr.make_dir(1, "docs").unwrap();
        let ticket = mgr.init_upload(1, 1, "docs/hello.txt", 5, false).unwrap();
        let pending = mgr.take_ticket(&ticket.token).unwrap();
        match pending.kind {
            TransferKind::Upload { dest_path, .. } => {
                std::fs::write(&dest_path, b"hello").unwrap();
            }
            _ => panic!("expected upload"),
        }
        let entries = mgr.list_files(1, "docs").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
        assert_eq!(entries[0].size, 5);

        mgr.rename_path(1, "docs/hello.txt", "docs/world.txt").unwrap();
        assert_eq!(mgr.list_files(1, "docs").unwrap()[0].name, "world.txt");
        mgr.delete_path(1, "docs/world.txt").unwrap();
        assert!(mgr.list_files(1, "docs").unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
