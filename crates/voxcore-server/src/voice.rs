//! Encrypted UDP voice & whisper server for VoxCore.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, RwLock};

use tokio::net::UdpSocket;
use tokio::sync::watch;
use voxcore_proto::{
    decode_c2s_voice, encode_s2c_voice, parse_voice_header, SessionKeys, VoiceTargetKind,
    VOICE_FLAG_BIND, VOICE_FLAG_EOS,
};
use voxcore_server_core::{ServerEngine, VoiceTarget};

struct VoiceSessionEntry {
    member_id: u64,
    c2s_key: [u8; 16],
    s2c_key: [u8; 16],
    peer_addr: Option<SocketAddr>,
    s2c_seq: AtomicU32,
}

#[derive(Default)]
pub struct VoiceSessionRegistry {
    sessions: RwLock<HashMap<u32, Arc<VoiceSessionEntry>>>,
}

impl VoiceSessionRegistry {
    pub fn register(&self, session_id: u32, member_id: u64, keys: &SessionKeys) {
        self.sessions.write().unwrap().insert(
            session_id,
            Arc::new(VoiceSessionEntry {
                member_id,
                c2s_key: keys.c2s_voice,
                s2c_key: keys.s2c_voice,
                peer_addr: None,
                s2c_seq: AtomicU32::new(1),
            }),
        );
    }

    pub fn unregister(&self, session_id: u32) {
        self.sessions.write().unwrap().remove(&session_id);
    }
}

pub struct VoxCoreVoiceServer {
    local_addr: SocketAddr,
    registry: Arc<VoiceSessionRegistry>,
    shutdown_tx: watch::Sender<bool>,
}

impl VoxCoreVoiceServer {
    pub async fn bind(addr: &str, engine: Arc<ServerEngine>) -> std::io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        let local_addr = socket.local_addr()?;
        let registry = Arc::new(VoiceSessionRegistry::default());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let reg = Arc::clone(&registry);
        let sock = Arc::clone(&socket);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { continue };
                        let Ok((session_id, _seq)) = parse_voice_header(&buf[..n]) else {
                            continue;
                        };
                        let entry = reg.sessions.read().unwrap().get(&session_id).cloned();
                        let Some(entry) = entry else { continue };
                        let Ok(pkt) = decode_c2s_voice(&entry.c2s_key, &buf[..n]) else {
                            continue;
                        };
                        if entry.peer_addr != Some(peer) {
                            let mut guard = reg.sessions.write().unwrap();
                            if let Some(existing) = guard.get_mut(&session_id) {
                                let updated = Arc::new(VoiceSessionEntry {
                                    member_id: existing.member_id,
                                    c2s_key: existing.c2s_key,
                                    s2c_key: existing.s2c_key,
                                    peer_addr: Some(peer),
                                    s2c_seq: AtomicU32::new(
                                        existing.s2c_seq.load(Ordering::Relaxed),
                                    ),
                                });
                                *existing = updated;
                            }
                        }

                        if (pkt.flags & VOICE_FLAG_BIND) != 0 && pkt.opus.is_empty() {
                            continue;
                        }

                        let target = match pkt.target_kind {
                            VoiceTargetKind::Channel => VoiceTarget::Channel,
                            VoiceTargetKind::WhisperMembers => {
                                VoiceTarget::WhisperMembers(pkt.targets)
                            }
                            VoiceTargetKind::WhisperChannels => {
                                VoiceTarget::WhisperChannels(pkt.targets)
                            }
                        };
                        let is_eos = (pkt.flags & VOICE_FLAG_EOS) != 0;
                        let recips = engine
                            .voice_router()
                            .recipients(entry.member_id, &target, is_eos);
                        if recips.is_empty() {
                            continue;
                        }

                        let targets: Vec<(u32, Arc<VoiceSessionEntry>)> = {
                            let map = reg.sessions.read().unwrap();
                            recips
                                .into_iter()
                                .filter_map(|(_, sid)| map.get(&sid).cloned().map(|e| (sid, e)))
                                .collect()
                        };
                        for (dst_sid, dst) in targets {
                            let Some(dst_addr) = dst.peer_addr else { continue };
                            let out_seq = dst.s2c_seq.fetch_add(1, Ordering::Relaxed);
                            if let Ok(frame) = encode_s2c_voice(
                                &dst.s2c_key,
                                dst_sid,
                                out_seq,
                                pkt.flags & VOICE_FLAG_EOS,
                                entry.member_id,
                                &pkt.opus,
                            ) {
                                let _ = sock.send_to(&frame, dst_addr).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            registry,
            shutdown_tx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn registry(&self) -> &Arc<VoiceSessionRegistry> {
        &self.registry
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
    }
}
