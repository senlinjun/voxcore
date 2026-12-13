//! Lightweight TCP binary file transfer server for VoxCore.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use voxcore_proto::{read_ft_handshake, write_ft_status};
use voxcore_server_core::{FileTransferManager, ServerEngine, TransferKind};

pub struct VoxCoreFileServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl VoxCoreFileServer {
    pub async fn bind(addr: &str, engine: Arc<ServerEngine>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let files = Arc::clone(engine.file_manager());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = listener.accept() => {
                        let Ok((stream, _peer)) = res else { continue };
                        let mgr = Arc::clone(&files);
                        tokio::spawn(async move {
                            let _ = handle_ft_conn(stream, mgr).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn handle_ft_conn(
    mut stream: TcpStream,
    mgr: Arc<FileTransferManager>,
) -> std::io::Result<()> {
    let token = match read_ft_handshake(&mut stream).await {
        Ok(tok) => tok,
        Err(_) => return Ok(()),
    };
    let Some(pending) = mgr.take_ticket(&token) else {
        let _ = write_ft_status(&mut stream, false, Err("invalid or expired transfer token")).await;
        return Ok(());
    };

    match pending.kind {
        TransferKind::Upload {
            dest_path,
            temp_path,
            expected_size,
        } => {
            let mut file = match tokio::fs::File::create(&temp_path).await {
                Ok(f) => f,
                Err(e) => {
                    let msg = format!("create temp file failed: {e}");
                    let _ = write_ft_status(&mut stream, false, Err(&msg)).await;
                    return Ok(());
                }
            };
            let mut remaining = expected_size;
            let mut buf = [0u8; 16384];
            let mut failed = None;
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                match stream.read(&mut buf[..want]).await {
                    Ok(0) => {
                        failed = Some("unexpected EOF before upload completed".to_string());
                        break;
                    }
                    Ok(n) => {
                        if let Err(e) = file.write_all(&buf[..n]).await {
                            failed = Some(format!("write file failed: {e}"));
                            break;
                        }
                        remaining -= n as u64;
                    }
                    Err(e) => {
                        failed = Some(format!("read socket failed: {e}"));
                        break;
                    }
                }
            }
            if failed.is_none() {
                if let Err(e) = file.flush().await {
                    failed = Some(format!("flush file failed: {e}"));
                }
            }
            drop(file);
            if let Some(err) = failed {
                let _ = tokio::fs::remove_file(&temp_path).await;
                let _ = write_ft_status(&mut stream, false, Err(&err)).await;
                return Ok(());
            }
            if let Err(e) = tokio::fs::rename(&temp_path, &dest_path).await {
                let _ = tokio::fs::remove_file(&temp_path).await;
                let msg = format!("commit upload failed: {e}");
                let _ = write_ft_status(&mut stream, false, Err(&msg)).await;
                return Ok(());
            }
            let _ = write_ft_status(&mut stream, true, Ok(expected_size)).await;
        }
        TransferKind::Download { src_path, size } => {
            let mut file = match tokio::fs::File::open(&src_path).await {
                Ok(f) => f,
                Err(e) => {
                    let msg = format!("open file failed: {e}");
                    let _ = write_ft_status(&mut stream, false, Err(&msg)).await;
                    return Ok(());
                }
            };
            if write_ft_status(&mut stream, true, Ok(size)).await.is_err() {
                return Ok(());
            }
            let mut buf = [0u8; 16384];
            let mut remaining = size;
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                match file.read(&mut buf[..want]).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        remaining -= n as u64;
                    }
                    Err(_) => break,
                }
            }
            let _ = stream.flush().await;
        }
    }
    Ok(())
}
