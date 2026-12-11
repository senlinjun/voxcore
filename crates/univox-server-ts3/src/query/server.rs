use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;
use univox_server_core::ServerEngine;

use crate::query::session::run_query_session;

#[derive(Debug, Clone)]
pub struct Ts3QueryConfig {
    pub voice_port: u16,
    pub filetransfer_port: u16,
    pub advertise_ip: String,
    pub max_line_bytes: usize,
}

impl Default for Ts3QueryConfig {
    fn default() -> Self {
        Self {
            voice_port: 9987,
            filetransfer_port: 30033,
            advertise_ip: "0.0.0.0".to_string(),
            max_line_bytes: 64 * 1024,
        }
    }
}

pub struct Ts3QueryServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl Ts3QueryServer {
    pub async fn bind(
        addr: &str,
        engine: Arc<ServerEngine>,
        config: Ts3QueryConfig,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let eng = Arc::clone(&engine);
                                let cfg = config.clone();
                                let rx = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    run_query_session(stream, eng, cfg, rx).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            join_handle,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}
