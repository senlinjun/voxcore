//! Encrypted TCP control connection for `voxcore-client`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use voxcore_core::error::{Error, Result};
use voxcore_core::platform::Platform;
use voxcore_proto::{
    client_handshake, read_encrypted_frame, write_encrypted_frame, ClientFrame, ClientOp,
    ErrorCode, ResponsePayload, RpcResult, ServerEvent, ServerFrame, SessionKeys,
};

pub struct VoxCoreControlConn {
    peer_addr: SocketAddr,
    session_keys: SessionKeys,
    next_id: AtomicU64,
    out_tx: mpsc::Sender<ClientFrame>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<RpcResult>>>>,
    events_tx: broadcast::Sender<ServerEvent>,
    shutdown_tx: watch::Sender<bool>,
}

impl VoxCoreControlConn {
    pub async fn connect(address: &str) -> Result<Arc<Self>> {
        let mut stream = TcpStream::connect(address).await.map_err(|e| {
            Error::Network(format!("connect {address} failed: {e}"))
        })?;
        let _ = stream.set_nodelay(true);
        let peer_addr = stream
            .peer_addr()
            .map_err(|e| Error::Network(format!("peer_addr failed: {e}")))?;

        let (mut tx_cipher, mut rx_cipher, session_keys) = client_handshake(&mut stream)
            .await
            .map_err(|e| Error::Network(format!("handshake failed: {e}")))?;

        let (mut reader, mut writer) = stream.into_split();
        let (out_tx, mut out_rx) = mpsc::channel::<ClientFrame>(128);
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<RpcResult>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (events_tx, _) = broadcast::channel(512);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let conn = Arc::new(Self {
            peer_addr,
            session_keys,
            next_id: AtomicU64::new(1),
            out_tx: out_tx.clone(),
            pending: Arc::clone(&pending),
            events_tx: events_tx.clone(),
            shutdown_tx,
        });

        // Writer + keepalive ping task
        let mut ping_interval = tokio::time::interval(Duration::from_secs(10));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut writer_shutdown = conn.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut ts = 1u64;
            loop {
                tokio::select! {
                    biased;
                    _ = writer_shutdown.changed() => {
                        if *writer_shutdown.borrow() {
                            break;
                        }
                    }
                    msg = out_rx.recv() => {
                        let Some(frame) = msg else { break };
                        let Ok(raw) = serde_json::to_vec(&frame) else { continue };
                        if write_encrypted_frame(&mut writer, &mut tx_cipher, &raw).await.is_err() {
                            break;
                        }
                    }
                    _ = ping_interval.tick() => {
                        let ping = ClientFrame::Ping { ts };
                        ts = ts.wrapping_add(1);
                        let Ok(raw) = serde_json::to_vec(&ping) else { continue };
                        if write_encrypted_frame(&mut writer, &mut tx_cipher, &raw).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // Reader task
        let reader_shutdown_tx = conn.shutdown_tx.clone();
        tokio::spawn(async move {
            let mut unexpected_drop = false;
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = read_encrypted_frame(&mut reader, &mut rx_cipher) => {
                        let Ok(raw) = res else {
                            unexpected_drop = !*shutdown_rx.borrow();
                            break;
                        };
                        let Ok(frame) = serde_json::from_slice::<ServerFrame>(&raw) else { continue };
                        match frame {
                            ServerFrame::Response { id, result } => {
                                if let Some(tx) = pending.lock().unwrap().remove(&id) {
                                    let _ = tx.send(result);
                                }
                            }
                            ServerFrame::Event { event } => {
                                let _ = events_tx.send(event);
                            }
                            ServerFrame::Pong { .. } => {}
                        }
                    }
                }
            }
            if unexpected_drop {
                let _ = events_tx.send(ServerEvent::ServerShutdown {
                    reason: "connection lost".into(),
                });
                let _ = reader_shutdown_tx.send(true);
            }
            let mut map = pending.lock().unwrap();
            for (_, tx) in map.drain() {
                let _ = tx.send(RpcResult::err(ErrorCode::Internal, "connection closed"));
            }
        });

        Ok(conn)
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn session_keys(&self) -> &SessionKeys {
        &self.session_keys
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ServerEvent> {
        self.events_tx.subscribe()
    }

    pub async fn request(&self, op: ClientOp) -> Result<ResponsePayload> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);

        if self
            .out_tx
            .send(ClientFrame::Request { id, op })
            .await
            .is_err()
        {
            self.pending.lock().unwrap().remove(&id);
            return Err(Error::Closed);
        }

        let rpc = match tokio::time::timeout(Duration::from_secs(10), rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => return Err(Error::Closed),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                return Err(Error::Timeout);
            }
        };

        match rpc {
            RpcResult::Ok { payload } => Ok(payload),
            RpcResult::Err { code, message } => Err(map_wire_error(code, message)),
        }
    }

    pub fn close(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub fn map_wire_error(code: u32, message: String) -> Error {
    match ErrorCode::from_u32(code) {
        Some(ErrorCode::Unauthorized) => Error::Auth(message),
        Some(ErrorCode::Forbidden) => Error::Permission { missing: message },
        Some(ErrorCode::NotFound) | Some(ErrorCode::FileNotFound) => Error::NotFound(message),
        Some(ErrorCode::RateLimited) => Error::Flood(message),
        Some(ErrorCode::BadRequest) | Some(ErrorCode::InvalidFilePath) => {
            Error::InvalidArgument(message)
        }
        _ => Error::Platform {
            platform: Platform::VoxCore,
            code: code as i32,
            message,
        },
    }
}
