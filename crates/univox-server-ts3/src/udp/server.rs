//! TS3 UDP listener & stateless `Init0..4` dispatcher.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, RwLock};
use univox_server_core::ServerEngine;
use univox_ts3_proto as proto;
use proto::{
    build_s2c_init1, build_s2c_init127, build_s2c_init3, parse_c2s_init_full, C2SInitData,
    Command, EccKeyPrivP256, EccKeyPubP256, Header, PacketType, RsaPuzzleEngine, Direction,
};

use crate::filetransfer::FileTransferManager;
use crate::license::LicenseProvider;
use crate::udp::session::{run_client_session, SessionContext};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HandshakeMode {
    #[default]
    InitIvExpand2,
    Legacy,
}

#[derive(Debug, Clone)]
pub struct Ts3UdpConfig {
    pub rsa_puzzle_level: u32,
    pub handshake_mode: HandshakeMode,
}

impl Default for Ts3UdpConfig {
    fn default() -> Self {
        Self {
            rsa_puzzle_level: 1000,
            handshake_mode: HandshakeMode::InitIvExpand2,
        }
    }
}

/// Running TS3 UDP server handle. Dropping or calling `shutdown()` stops it.
pub struct Ts3UdpServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Ts3UdpServer {
    pub async fn bind(
        addr: &str,
        engine: Arc<ServerEngine>,
        license_provider: Arc<dyn LicenseProvider>,
        config: Ts3UdpConfig,
    ) -> std::io::Result<Self> {
        Self::bind_with_ft(addr, engine, license_provider, config, None).await
    }

    pub async fn bind_with_ft(
        addr: &str,
        engine: Arc<ServerEngine>,
        license_provider: Arc<dyn LicenseProvider>,
        config: Ts3UdpConfig,
        ft_manager: Option<Arc<FileTransferManager>>,
    ) -> std::io::Result<Self> {
        let sock = Arc::new(UdpSocket::bind(addr).await?);
        let local_addr = sock.local_addr()?;
        let boot = engine.bootstrap_info().await;
        let server_identity = Arc::new(
            EccKeyPrivP256::from_ts(&boot.server_identity_der_b64)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?,
        );
        let puzzle = Arc::new(RsaPuzzleEngine::new(config.rsa_puzzle_level));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(run_udp_loop(
            sock,
            engine,
            license_provider,
            server_identity,
            puzzle,
            config.handshake_mode,
            ft_manager,
            shutdown_rx,
        ));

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

async fn run_udp_loop(
    sock: Arc<UdpSocket>,
    engine: Arc<ServerEngine>,
    license_provider: Arc<dyn LicenseProvider>,
    server_identity: Arc<EccKeyPrivP256>,
    puzzle: Arc<RsaPuzzleEngine>,
    handshake_mode: HandshakeMode,
    ft_manager: Option<Arc<FileTransferManager>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let sessions: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> = Default::default();
    let mut buf = vec![0u8; 2048];
    let mut temp_sweep = tokio::time::interval(std::time::Duration::from_secs(1));
    temp_sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            res = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = res else { break; };
                let datagram = buf[..n].to_vec();
                let Ok(header) = Header::new(Direction::C2S, &datagram) else { continue; };
                let Ok(p_type) = header.packet_type() else { continue; };

                if p_type == PacketType::Init {
                    handle_init_packet(
                        &datagram,
                        peer,
                        &sock,
                        &puzzle,
                        &engine,
                        &license_provider,
                        &server_identity,
                        handshake_mode,
                        &ft_manager,
                        &sessions,
                        &shutdown_rx,
                    )
                    .await;
                    continue;
                }

                let tx = sessions.read().await.get(&peer).cloned();
                if let Some(tx) = tx {
                    let _ = tx.try_send(datagram);
                }
            }
            _ = temp_sweep.tick() => {
                engine.cleanup_expired_temp_channels().await;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_init_packet(
    datagram: &[u8],
    peer: SocketAddr,
    sock: &Arc<UdpSocket>,
    puzzle: &RsaPuzzleEngine,
    engine: &Arc<ServerEngine>,
    license_provider: &Arc<dyn LicenseProvider>,
    server_identity: &Arc<EccKeyPrivP256>,
    handshake_mode: HandshakeMode,
    ft_manager: &Option<Arc<FileTransferManager>>,
    sessions: &Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let Ok((_, _, init_data)) = parse_c2s_init_full(datagram) else {
        return;
    };
    let peer_key = peer.to_string().into_bytes();
    let now = unix_now();

    match init_data {
        C2SInitData::Init0 { random0, .. } => {
            let (random1, random0_r) = puzzle.issue_init1(&peer_key, &random0, now);
            let reply = build_s2c_init1(&random1, &random0_r);
            let _ = sock.send_to(&reply, peer).await;
        }
        C2SInitData::Init2 { random1, random0_r } => {
            let reply = match puzzle.verify_init2_and_issue_init3(&peer_key, &random1, &random0_r, now) {
                Some((x, n, level, random2)) => build_s2c_init3(&x, &n, level, &random2),
                None => build_s2c_init127(),
            };
            let _ = sock.send_to(&reply, peer).await;
        }
        C2SInitData::Init4 {
            x,
            n,
            level,
            random2,
            y,
            clientinitiv,
        } => {
            if let Err(e) = puzzle.verify_init4(&peer_key, &x, &n, level, &random2, &y, now) {
                tracing::info!(%peer, error = %e, "rejected init4 puzzle");
                let _ = sock.send_to(&build_s2c_init127(), peer).await;
                return;
            }
            let Ok(cmd) = Command::parse(&clientinitiv) else {
                tracing::warn!(%peer, "init4 invalid clientinitiv command");
                return;
            };
            if cmd.name != "clientinitiv" {
                return;
            }
            let b64 = base64::engine::general_purpose::STANDARD;
            let Some(alpha_b64) = cmd.get("alpha") else { return; };
            let Some(omega_b64) = cmd.get("omega") else { return; };
            let Ok(alpha_vec) = b64.decode(alpha_b64) else { return; };
            let Ok(alpha) = <[u8; 10]>::try_from(alpha_vec.as_slice()) else { return; };
            let Ok(omega_raw) = b64.decode(omega_b64) else { return; };
            tracing::debug!(%peer, ?handshake_mode, "init4 clientinitiv accepted");
            let Ok(client_pub_key) = EccKeyPubP256::from_tomcrypt(&omega_raw) else {
                // Also allow double-base64 if a non-standard client passes string-encoded omega.
                let Ok(s) = std::str::from_utf8(&omega_raw) else { return; };
                let Ok(pk) = EccKeyPubP256::from_ts(s) else { return; };
                spawn_session_for_peer(
                    peer,
                    sock,
                    engine,
                    license_provider,
                    server_identity,
                    handshake_mode,
                    ft_manager,
                    alpha,
                    pk,
                    sessions,
                    shutdown_rx,
                )
                .await;
                return;
            };
            spawn_session_for_peer(
                peer,
                sock,
                engine,
                license_provider,
                server_identity,
                handshake_mode,
                ft_manager,
                alpha,
                client_pub_key,
                sessions,
                shutdown_rx,
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_session_for_peer(
    peer: SocketAddr,
    sock: &Arc<UdpSocket>,
    engine: &Arc<ServerEngine>,
    license_provider: &Arc<dyn LicenseProvider>,
    server_identity: &Arc<EccKeyPrivP256>,
    handshake_mode: HandshakeMode,
    ft_manager: &Option<Arc<FileTransferManager>>,
    alpha: [u8; 10],
    client_pub_key: EccKeyPubP256,
    sessions: &Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let (pkt_tx, pkt_rx) = mpsc::channel(256);
    sessions.write().await.insert(peer, pkt_tx);
    let ctx = SessionContext {
        peer_addr: peer,
        sock: sock.clone(),
        engine: engine.clone(),
        license_provider: license_provider.clone(),
        server_identity: server_identity.clone(),
        handshake_mode,
        ft_manager: ft_manager.clone(),
        alpha,
        client_pub_key,
        pkt_rx,
        sessions_by_addr: sessions.clone(),
        shutdown_rx: shutdown_rx.clone(),
    };
    tokio::spawn(run_client_session(ctx));
}
