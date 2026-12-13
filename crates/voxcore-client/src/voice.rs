//! Encrypted UDP voice pipeline for `voxcore-client`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
#[cfg(feature = "voice")]
use std::sync::Mutex;

use tokio::net::UdpSocket;
use tokio::sync::{broadcast, watch};
use voxcore_core::error::{Error, Result};
use voxcore_proto::{
    decode_s2c_voice, encode_c2s_voice, DecodedS2cVoice, SessionKeys, VoiceTargetKind,
    VOICE_FLAG_BIND,
};

#[cfg(feature = "voice")]
use std::collections::HashMap;
#[cfg(feature = "voice")]
use std::time::Duration;
#[cfg(feature = "voice")]
use voxcore_core::audio::{AudioPacket, AudioSink, AudioSource};
#[cfg(feature = "voice")]
use voxcore_core::event::{Event, EventBus};
#[cfg(feature = "voice")]
use voxcore_core::id::MemberId;
#[cfg(feature = "voice")]
use voxcore_proto::VOICE_FLAG_EOS;
#[cfg(feature = "voice")]
use voxcore_voice::{Mixer, OpusDecoder, OpusEncoder, Vec3, FRAME_MS, FRAME_SAMPLES};

pub struct VoiceClient {
    socket: Arc<UdpSocket>,
    session_id: u32,
    c2s_key: [u8; 16],
    send_seq: AtomicU32,
    raw_tx: broadcast::Sender<DecodedS2cVoice>,
    shutdown_tx: watch::Sender<bool>,
    #[cfg(feature = "voice")]
    mixer: Arc<Mutex<Mixer>>,
    #[cfg(feature = "voice")]
    send_stop: Mutex<Option<watch::Sender<bool>>>,
    #[cfg(feature = "voice")]
    recv_stop: Mutex<Option<watch::Sender<bool>>>,
}

impl VoiceClient {
    pub async fn bind(
        server_addr: SocketAddr,
        session_id: u32,
        keys: &SessionKeys,
    ) -> Result<Arc<Self>> {
        let local_bind = match server_addr {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0",
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let socket = UdpSocket::bind(local_bind)
            .await
            .map_err(|e| Error::Network(format!("bind voice udp failed: {e}")))?;
        socket
            .connect(server_addr)
            .await
            .map_err(|e| Error::Network(format!("connect voice udp {server_addr} failed: {e}")))?;
        let socket = Arc::new(socket);
        let (raw_tx, _) = broadcast::channel(256);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        #[cfg(feature = "voice")]
        let mixer = Arc::new(Mutex::new(Mixer::new(16)));

        let vc = Arc::new(Self {
            socket: Arc::clone(&socket),
            session_id,
            c2s_key: keys.c2s_voice,
            send_seq: AtomicU32::new(1),
            raw_tx: raw_tx.clone(),
            shutdown_tx,
            #[cfg(feature = "voice")]
            mixer: Arc::clone(&mixer),
            #[cfg(feature = "voice")]
            send_stop: Mutex::new(None),
            #[cfg(feature = "voice")]
            recv_stop: Mutex::new(None),
        });

        // Immediately send an empty encrypted BIND packet so the server maps `session_id` -> UDP peer addr.
        let _ = vc
            .send_voice(VOICE_FLAG_BIND, VoiceTargetKind::Channel, &[], &[])
            .await;

        let s2c_key = keys.s2c_voice;
        #[cfg(feature = "voice")]
        let mixer_recv = Arc::clone(&mixer);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            #[cfg(feature = "voice")]
            let mut decoders: HashMap<u64, OpusDecoder> = HashMap::new();
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = socket.recv(&mut buf) => {
                        let Ok(n) = res else { break };
                        let Ok(pkt) = decode_s2c_voice(&s2c_key, &buf[..n]) else {
                            continue;
                        };
                        let _ = raw_tx.send(pkt.clone());
                        #[cfg(feature = "voice")]
                        if !pkt.opus.is_empty() {
                            let dec = match decoders.entry(pkt.sender_id) {
                                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                                std::collections::hash_map::Entry::Vacant(e) => {
                                    let Ok(d) = OpusDecoder::new() else { continue };
                                    e.insert(d)
                                }
                            };
                            if let Ok(samples) = dec.decode(Some(&pkt.opus)) {
                                mixer_recv.lock().unwrap().push(
                                    MemberId::from_u64(pkt.sender_id),
                                    pkt.seq as u16,
                                    samples,
                                );
                            }
                        } else if (pkt.flags & VOICE_FLAG_EOS) != 0 {
                            mixer_recv
                                .lock()
                                .unwrap()
                                .remove(&MemberId::from_u64(pkt.sender_id));
                        }
                    }
                }
            }
        });

        Ok(vc)
    }

    pub async fn send_voice(
        &self,
        flags: u8,
        target_kind: VoiceTargetKind,
        targets: &[u64],
        opus: &[u8],
    ) -> Result<()> {
        let seq = self.send_seq.fetch_add(1, Ordering::Relaxed);
        let pkt = encode_c2s_voice(
            &self.c2s_key,
            self.session_id,
            seq,
            flags,
            target_kind,
            targets,
            opus,
        )
        .map_err(|e| Error::Audio(e.to_string()))?;
        self.socket
            .send(&pkt)
            .await
            .map_err(|e| Error::Network(format!("udp send failed: {e}")))?;
        Ok(())
    }

    pub fn subscribe_raw(&self) -> broadcast::Receiver<DecodedS2cVoice> {
        self.raw_tx.subscribe()
    }

    #[cfg(feature = "voice")]
    pub fn start_sending(
        self: &Arc<Self>,
        mut source: Box<dyn AudioSource>,
        bus: EventBus,
        self_id: MemberId,
    ) -> Result<()> {
        self.stop_sending();
        let encoder = OpusEncoder::new()?;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        *self.send_stop.lock().unwrap() = Some(stop_tx);
        let vc = Arc::clone(self);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(u64::from(FRAME_MS)));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut pcm = vec![0.0f32; FRAME_SAMPLES];
            let mut speaking = false;
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let Ok(n) = source.read(&mut pcm).await else { break };
                        if n == 0 {
                            if speaking {
                                let _ = vc.send_voice(VOICE_FLAG_EOS, VoiceTargetKind::Channel, &[], &[]).await;
                                speaking = false;
                                bus.send(Event::SpeakingStopped {
                                    member: self_id.clone(),
                                    whispering: false,
                                });
                            }
                            break;
                        }
                        if n < FRAME_SAMPLES {
                            pcm[n..].fill(0.0);
                        }
                        let Ok(opus) = encoder.encode(&pcm) else { continue };
                        if vc.send_voice(0, VoiceTargetKind::Channel, &[], &opus).await.is_ok() {
                            if !speaking {
                                speaking = true;
                                bus.send(Event::SpeakingStarted {
                                    member: self_id.clone(),
                                    whispering: false,
                                });
                            }
                        }
                    }
                }
            }
            if speaking {
                let _ = vc
                    .send_voice(VOICE_FLAG_EOS, VoiceTargetKind::Channel, &[], &[])
                    .await;
                bus.send(Event::SpeakingStopped {
                    member: self_id,
                    whispering: false,
                });
            }
        });
        Ok(())
    }

    #[cfg(feature = "voice")]
    pub fn stop_sending(&self) {
        if let Some(tx) = self.send_stop.lock().unwrap().take() {
            let _ = tx.send(true);
        }
    }

    #[cfg(feature = "voice")]
    pub fn start_receiving(&self, mut sink: Box<dyn AudioSink>, bus: EventBus) -> Result<()> {
        self.stop_receiving();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        *self.recv_stop.lock().unwrap() = Some(stop_tx);
        let mixer = Arc::clone(&self.mixer);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(u64::from(FRAME_MS)));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut was_active: Vec<MemberId> = Vec::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let (samples, contributors) = {
                            let mut guard = mixer.lock().unwrap();
                            guard.mix_frame(FRAME_SAMPLES)
                        };
                        for id in &contributors {
                            if !was_active.contains(id) {
                                bus.send(Event::SpeakingStarted {
                                    member: id.clone(),
                                    whispering: false,
                                });
                            }
                        }
                        for old in &was_active {
                            if !contributors.contains(old) {
                                bus.send(Event::SpeakingStopped {
                                    member: old.clone(),
                                    whispering: false,
                                });
                            }
                        }
                        was_active = contributors.clone();
                        if !contributors.is_empty() {
                            let who = if contributors.len() == 1 {
                                Some(contributors[0].clone())
                            } else {
                                None
                            };
                            if sink
                                .write(AudioPacket {
                                    member: who,
                                    samples,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });
        Ok(())
    }

    #[cfg(feature = "voice")]
    pub fn stop_receiving(&self) {
        if let Some(tx) = self.recv_stop.lock().unwrap().take() {
            let _ = tx.send(true);
        }
    }

    #[cfg(feature = "voice")]
    pub fn set_listener_position(&self, pos: Vec3, forward: Vec3, up: Vec3) {
        self.mixer.lock().unwrap().set_listener(pos, forward, up);
    }

    #[cfg(feature = "voice")]
    pub fn set_member_position(&self, member: &MemberId, pos: Vec3) {
        self.mixer.lock().unwrap().set_member_position(member, pos);
    }

    pub fn close(&self) {
        #[cfg(feature = "voice")]
        {
            self.stop_sending();
            self.stop_receiving();
        }
        let _ = self.shutdown_tx.send(true);
    }
}
