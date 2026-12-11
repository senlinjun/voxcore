//! TS3 FileTransfer TCP server (port 30033).

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::filetransfer::manager::{FileTransferManager, TransferKind, FTKEY_LEN};

pub struct Ts3FileTransferServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Ts3FileTransferServer {
    pub async fn bind(addr: &str, manager: Arc<FileTransferManager>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        manager.set_listen_port(local_addr.port());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(run_accept_loop(listener, manager, shutdown_rx));
        Ok(Self {
            local_addr,
            shutdown_tx,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    manager: Arc<FileTransferManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            res = listener.accept() => {
                let Ok((stream, _peer)) = res else { break; };
                let mgr = manager.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, mgr).await;
                });
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    manager: Arc<FileTransferManager>,
) -> std::io::Result<()> {
    let mut key_buf = [0u8; FTKEY_LEN];
    stream.read_exact(&mut key_buf).await?;
    let ftkey = String::from_utf8_lossy(&key_buf).to_string();

    let Some(ticket) = manager.take_ticket(&ftkey) else {
        return Ok(());
    };

    match ticket.kind {
        TransferKind::Upload {
            temp_path,
            final_path,
            ..
        } => {
            let mut file = tokio::fs::File::create(&temp_path).await?;
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if manager.is_aborted(&ftkey) {
                    let _ = tokio::fs::remove_file(&temp_path).await;
                    manager.finish_ticket(&ftkey);
                    return Ok(());
                }
                file.write_all(&buf[..n]).await?;
            }
            file.flush().await?;
            drop(file);

            if manager.is_aborted(&ftkey) {
                let _ = tokio::fs::remove_file(&temp_path).await;
            } else {
                tokio::fs::rename(&temp_path, &final_path).await?;
            }
            manager.finish_ticket(&ftkey);
        }
        TransferKind::Download {
            final_path,
            seek_pos,
            ..
        } => {
            let mut file = tokio::fs::File::open(&final_path).await?;
            if seek_pos > 0 {
                file.seek(std::io::SeekFrom::Start(seek_pos)).await?;
            }
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).await?;
            }
            stream.flush().await?;
            let _ = stream.shutdown().await;
            manager.finish_ticket(&ftkey);
        }
    }
    Ok(())
}
