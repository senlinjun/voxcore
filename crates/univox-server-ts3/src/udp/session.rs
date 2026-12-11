//! Per-client TS3 UDP session actor (handshake + connected state).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use curve25519_dalek::edwards::CompressedEdwardsY;
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc, RwLock};
use univox_server_core::{
    ClientConnectParams, DomainEvent, ServerEngine, VoiceTarget,
};
use univox_ts3_proto as proto;
use proto::{
    Command, Direction, EccKeyPrivP256, EccKeyPubP256, Flags, Header, PacketType, ReasonId,
    VoiceData,
};

use crate::commands_common::unix_now;
use crate::filetransfer::FileTransferManager;
use crate::license::LicenseProvider;
use crate::udp::codec::{CryptoParams, ServerCodec};
use crate::udp::commands::{
    build_channellist_dumps, build_initserver, build_notify_enterview, error_command,
    handle_client_command, project_event_for_client,
};
use crate::udp::server::HandshakeMode;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const PING_INTERVAL: Duration = Duration::from_secs(5);

pub struct SessionContext {
    pub peer_addr: SocketAddr,
    pub sock: Arc<UdpSocket>,
    pub engine: Arc<ServerEngine>,
    pub license_provider: Arc<dyn LicenseProvider>,
    pub server_identity: Arc<EccKeyPrivP256>,
    pub handshake_mode: HandshakeMode,
    pub ft_manager: Option<Arc<FileTransferManager>>,
    pub alpha: [u8; 10],
    pub client_pub_key: EccKeyPubP256,
    pub pkt_rx: mpsc::Receiver<Vec<u8>>,
    pub sessions_by_addr: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
    pub shutdown_rx: tokio::sync::watch::Receiver<bool>,
}

pub async fn run_client_session(mut ctx: SessionContext) {
    let peer = ctx.peer_addr;
    if let Err(reason) = run_session_inner(&mut ctx).await {
        tracing::info!(%peer, %reason, "ts3 session ended");
    }
    ctx.sessions_by_addr.write().await.remove(&peer);
}

async fn send_datagrams(sock: &UdpSocket, addr: SocketAddr, datagrams: Vec<Vec<u8>>) {
    for d in datagrams {
        let _ = sock.send_to(&d, addr).await;
    }
}

async fn run_session_inner(ctx: &mut SessionContext) -> Result<(), String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut codec = ServerCodec::new();

    let server_info = ctx.engine.server_info().await;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut params = match ctx.handshake_mode {
        HandshakeMode::InitIvExpand2 => {
            // 1. Issue license chain + beta + initivexpand2 (S2C Command PId 0, Fake EAX).
            let chain = ctx.license_provider.issue_chain(server_info.max_clients)?;
            let mut beta = [0u8; 54];
            rand::thread_rng().fill_bytes(&mut beta);
            let proof = ctx.server_identity.sign(&chain.license_bytes);

            let mut initiv2 = Command::new("initivexpand2")
                .param("l", b64.encode(&chain.license_bytes))
                .param("beta", b64.encode(beta))
                .param("time", unix_now())
                .param("omega", ctx.server_identity.to_pub().to_ts())
                .param("ot", 1)
                .param("proof", b64.encode(&proof))
                .param("tvd", "");
            if let Some(root_pub) = chain.root_pub {
                initiv2 = initiv2.param("root", b64.encode(root_pub));
            }
            let dgrams = codec.encode_s2c_command(None, PacketType::Command, &initiv2, true);
            tracing::debug!(
                peer = %ctx.peer_addr,
                has_root = chain.root_pub.is_some(),
                chunks = dgrams.len(),
                "sending initivexpand2"
            );
            send_datagrams(&ctx.sock, ctx.peer_addr, dgrams).await;

            // 2. Wait for clientek (C2S Command PId 1, Fake EAX) -> compute SharedIV/SharedMac.
            let mut crypto_params: Option<CryptoParams> = None;

            while crypto_params.is_none() {
                let now = Instant::now();
                if now >= deadline {
                    return Err("handshake timeout waiting for clientek".into());
                }
                tokio::select! {
                    pkt = ctx.pkt_rx.recv() => {
                        let Some(data) = pkt else {
                            return Err("session replaced".into());
                        };
                        let Ok(header) = Header::new(Direction::C2S, &data) else { continue; };
                        let Ok(p_type) = header.packet_type() else { continue; };
                        let p_id = header.packet_id();
                        tracing::debug!(
                            peer = %ctx.peer_addr,
                            ?p_type,
                            p_id,
                            flags = ?header.flags(),
                            len = data.len(),
                            "handshake packet received (awaiting clientek)"
                        );
                        match p_type {
                            PacketType::Ack | PacketType::AckLow => {
                                if let Some(plain) = codec.decrypt_c2s(None, &data, p_type, p_id, true) {
                                    if plain.len() >= 2 {
                                        let acked = u16::from_be_bytes([plain[0], plain[1]]);
                                        let for_type = if p_type == PacketType::Ack { PacketType::Command } else { PacketType::CommandLow };
                                        codec.remove_pending(for_type, acked);
                                    }
                                }
                            }
                            PacketType::Command => {
                                if !codec.in_receive_window(p_type, p_id) {
                                    let ack = codec.encode_s2c_ack(None, p_type, p_id);
                                    let _ = ctx.sock.send_to(&ack, ctx.peer_addr).await;
                                    continue;
                                }
                                let Some(plain) = codec.decrypt_c2s(None, &data, p_type, p_id, true) else {
                                    continue;
                                };
                                let mut raw = data;
                                raw[Direction::C2S.header_len()..].copy_from_slice(&plain);
                                let Ok((consumed, cmds)) = codec.push_incoming_command(&raw, p_type, p_id) else {
                                    continue;
                                };
                                for cmd in cmds {
                                    tracing::debug!(
                                        peer = %ctx.peer_addr,
                                        cmd = %cmd.name,
                                        "handshake command received before clientek"
                                    );
                                    if cmd.name == "clientek" {
                                        let ek_b64 = cmd.get("ek").ok_or("clientek missing ek")?;
                                        let proof_b64 = cmd.get("proof").ok_or("clientek missing proof")?;
                                        let ek_bytes = b64.decode(ek_b64).map_err(|e| format!("bad ek b64: {e}"))?;
                                        let proof_bytes = b64.decode(proof_b64).map_err(|e| format!("bad ek proof b64: {e}"))?;
                                        if ek_bytes.len() != 32 {
                                            return Err("clientek ek length != 32".into());
                                        }
                                        let mut signed = Vec::with_capacity(32 + 54);
                                        signed.extend_from_slice(&ek_bytes);
                                        signed.extend_from_slice(&beta);
                                        EccKeyPrivP256::ecdsa_verify(&ctx.client_pub_key, &signed, &proof_bytes)
                                            .map_err(|e| format!("clientek proof invalid: {e}"))?;

                                        let ek_arr: [u8; 32] = ek_bytes.try_into().unwrap();
                                        let client_ek = CompressedEdwardsY(ek_arr)
                                            .decompress()
                                            .ok_or_else(|| "invalid client ek point".to_string())?;
                                        let (shared_iv, shared_mac) = proto::compute_iv_mac_server(
                                            &ctx.alpha,
                                            &beta,
                                            &chain.ephemeral_priv,
                                            &client_ek,
                                        );
                                        let p = CryptoParams {
                                            voice_encryption: server_info.codec_encryption_mode != 0,
                                            shared_iv: shared_iv.to_vec(),
                                            shared_mac,
                                            key_cache: proto::new_key_cache(),
                                        };
                                        // Acknowledge clientek (S2C Ack PId 0, Real EAX).
                                        for pid in &consumed {
                                            let ack = codec.encode_s2c_ack(Some(&p), p_type, *pid);
                                            let _ = ctx.sock.send_to(&ack, ctx.peer_addr).await;
                                        }
                                        tracing::debug!(peer = %ctx.peer_addr, "clientek verified, awaiting clientinit");
                                        crypto_params = Some(p);
                                        break;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ = tick.tick() => {
                        if let Ok(resends) = codec.collect_resends(Instant::now()) {
                            send_datagrams(&ctx.sock, ctx.peer_addr, resends).await;
                        } else {
                            return Err("initivexpand2 resend limit exceeded".into());
                        }
                    }
                }
            }
            crypto_params.unwrap()
        }
        HandshakeMode::Legacy => {
            // Legacy (< 3.1): send `initivexpand` (S2C Command PId 0, Fake EAX) and derive 20-byte SharedIV from P-256 ECDH.
            let mut beta = [0u8; 10];
            rand::thread_rng().fill_bytes(&mut beta);
            let initiv = Command::new("initivexpand")
                .param("alpha", b64.encode(ctx.alpha))
                .param("beta", b64.encode(beta))
                .param("omega", ctx.server_identity.to_pub().to_ts());
            tracing::debug!(peer = %ctx.peer_addr, "sending legacy initivexpand");
            let dgrams = codec.encode_s2c_command(None, PacketType::Command, &initiv, true);
            send_datagrams(&ctx.sock, ctx.peer_addr, dgrams).await;

            let shared_x = proto::compute_p256_shared_secret(&ctx.server_identity, &ctx.client_pub_key);
            let (shared_iv, shared_mac) =
                proto::compute_iv_mac_legacy(&ctx.alpha, &beta, &shared_x);
            CryptoParams {
                voice_encryption: server_info.codec_encryption_mode != 0,
                shared_iv: shared_iv.to_vec(),
                shared_mac,
                key_cache: proto::new_key_cache(),
            }
        }
    };

    // 3. Wait for clientinit (Real EAX: C2S Command PId 2 for initivexpand2, PId 1 for legacy).
    let (client_init_cmd, client_init_rc) = loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("handshake timeout waiting for clientinit".into());
        }
        tokio::select! {
            pkt = ctx.pkt_rx.recv() => {
                let Some(data) = pkt else {
                    return Err("session replaced".into());
                };
                let Ok(header) = Header::new(Direction::C2S, &data) else { continue; };
                let Ok(p_type) = header.packet_type() else { continue; };
                let p_id = header.packet_id();
                tracing::debug!(
                    peer = %ctx.peer_addr,
                    ?p_type,
                    p_id,
                    flags = ?header.flags(),
                    len = data.len(),
                    "handshake packet received (awaiting clientinit)"
                );
                match p_type {
                    PacketType::Ping => {
                        let pong = codec.encode_s2c_ping_or_pong(Some(&params), PacketType::Pong, Some(p_id));
                        let _ = ctx.sock.send_to(&pong, ctx.peer_addr).await;
                    }
                    PacketType::Ack | PacketType::AckLow => {
                        let unenc = header.flags().map(|f| f.contains(Flags::UNENCRYPTED)).unwrap_or(false);
                        let plain = if unenc {
                            Some(header.content().to_vec())
                        } else {
                            codec.decrypt_c2s(Some(&mut params), &data, p_type, p_id, true)
                        };
                        if let Some(c) = plain {
                            if c.len() >= 2 {
                                let acked = u16::from_be_bytes([c[0], c[1]]);
                                let for_type = if p_type == PacketType::Ack { PacketType::Command } else { PacketType::CommandLow };
                                codec.remove_pending(for_type, acked);
                            }
                        }
                    }
                    PacketType::Command => {
                        if !codec.in_receive_window(p_type, p_id) {
                            let ack = codec.encode_s2c_ack(Some(&params), p_type, p_id);
                            let _ = ctx.sock.send_to(&ack, ctx.peer_addr).await;
                            continue;
                        }
                        let Some(plain) = codec.decrypt_c2s(Some(&mut params), &data, p_type, p_id, false) else {
                            tracing::warn!(
                                peer = %ctx.peer_addr,
                                ?p_type,
                                p_id,
                                "failed to decrypt packet while awaiting clientinit (possible key/license mismatch)"
                            );
                            continue;
                        };
                        let mut raw = data;
                        raw[Direction::C2S.header_len()..].copy_from_slice(&plain);
                        let Ok((consumed, cmds)) = codec.push_incoming_command(&raw, p_type, p_id) else {
                            continue;
                        };
                        for pid in &consumed {
                            let ack = codec.encode_s2c_ack(Some(&params), p_type, *pid);
                            let _ = ctx.sock.send_to(&ack, ctx.peer_addr).await;
                        }
                        if let Some(c) = cmds.into_iter().find(|c| c.name == "clientinit") {
                            let rc = c.get("return_code").map(String::from);
                            tracing::info!(
                                peer = %ctx.peer_addr,
                                nickname = c.get("client_nickname").unwrap_or(""),
                                version = c.get("client_version").unwrap_or(""),
                                "ts3 clientinit received"
                            );
                            break (c, rc);
                        }
                    }
                    _ => {}
                }
            }
            _ = tick.tick() => {
                if let Ok(resends) = codec.collect_resends(Instant::now()) {
                    send_datagrams(&ctx.sock, ctx.peer_addr, resends).await;
                }
            }
        }
    };

    // 4. Subscribe to events BEFORE client_connect so no concurrent joins are missed.
    let mut events_rx = ctx.engine.subscribe_events();
    let (voice_tx, mut voice_rx) = mpsc::channel(128);

    let connect_params = ClientConnectParams {
        uid: ctx.client_pub_key.get_uid(),
        omega_b64: ctx.client_pub_key.to_ts(),
        key_offset: client_init_cmd
            .get("client_key_offset")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        nickname: client_init_cmd
            .get("client_nickname")
            .unwrap_or("TeamSpeakUser")
            .to_string(),
        version: client_init_cmd
            .get("client_version")
            .unwrap_or("")
            .to_string(),
        platform: client_init_cmd
            .get("client_platform")
            .unwrap_or("")
            .to_string(),
        input_hardware: client_init_cmd.get("client_input_hardware") == Some("1"),
        output_hardware: client_init_cmd.get("client_output_hardware") == Some("1"),
        input_muted: client_init_cmd.get("client_input_muted") == Some("1"),
        output_muted: client_init_cmd.get("client_output_muted") == Some("1"),
        default_channel: client_init_cmd
            .get("client_default_channel")
            .unwrap_or("")
            .to_string(),
        channel_password_hash: client_init_cmd
            .get("client_default_channel_password")
            .unwrap_or("")
            .to_string(),
        server_password_hash: client_init_cmd
            .get("client_server_password")
            .unwrap_or("")
            .to_string(),
        default_token: client_init_cmd
            .get("client_default_token")
            .unwrap_or("")
            .to_string(),
        meta_data: client_init_cmd
            .get("client_meta_data")
            .unwrap_or("")
            .to_string(),
        peer_ip: ctx.peer_addr.ip().to_string(),
    };

    let connect_res = match ctx.engine.client_connect(connect_params, voice_tx).await {
        Ok(res) => res,
        Err(err) => {
            let err_cmd = error_command(
                err.code,
                &err.msg,
                err.failed_permid,
                client_init_rc.as_deref(),
            );
            let dgrams = codec.encode_s2c_command(Some(&mut params), PacketType::Command, &err_cmd, false);
            send_datagrams(&ctx.sock, ctx.peer_addr, dgrams).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            return Err(format!("client_connect rejected: {}", err));
        }
    };

    let clid = connect_res.client.clid;
    let boot = ctx.engine.bootstrap_info().await;
    let online_count = ctx.engine.online_client_count().await;

    // 5. Emit initserver -> channellist -> channellistfinished -> visible clients -> self.
    let initserver = build_initserver(
        &connect_res.client,
        &connect_res.server_info,
        &boot.server_uid,
        online_count,
    );
    let mut initial_cmds = vec![initserver];
    initial_cmds.extend(build_channellist_dumps(&connect_res.channels));
    initial_cmds.push(Command::new("channellistfinished"));
    initial_cmds.push(build_notify_enterview(&connect_res.client));
    for peer_client in &connect_res.visible_clients {
        initial_cmds.push(build_notify_enterview(peer_client));
    }
    for c in &initial_cmds {
        let dgrams = codec.encode_s2c_command(Some(&mut params), PacketType::Command, c, false);
        send_datagrams(&ctx.sock, ctx.peer_addr, dgrams).await;
    }
    tracing::debug!(peer = %ctx.peer_addr, clid, "ts3 initserver and login dump sent");

    // 6. Connected select loop.
    let mut last_packet = Instant::now();
    let mut last_ping_sent = Instant::now();
    let mut disconnect_reason = (ReasonId::Timeout.as_u8(), "connection lost".to_string());
    let mut already_disconnected_in_engine = false;

    loop {
        tokio::select! {
            pkt = ctx.pkt_rx.recv() => {
                let Some(data) = pkt else {
                    break;
                };
                last_packet = Instant::now();
                let Ok(header) = Header::new(Direction::C2S, &data) else { continue; };
                let Ok(p_type) = header.packet_type() else { continue; };
                let p_id = header.packet_id();

                match p_type {
                    PacketType::Ping => {
                        let pong = codec.encode_s2c_ping_or_pong(Some(&params), PacketType::Pong, Some(p_id));
                        let _ = ctx.sock.send_to(&pong, ctx.peer_addr).await;
                    }
                    PacketType::Pong => {}
                    PacketType::Ack | PacketType::AckLow => {
                        let unenc = header.flags().map(|f| f.contains(Flags::UNENCRYPTED)).unwrap_or(false);
                        let plain = if unenc {
                            Some(header.content().to_vec())
                        } else {
                            codec.decrypt_c2s(Some(&mut params), &data, p_type, p_id, false)
                        };
                        if let Some(c) = plain {
                            if c.len() >= 2 {
                                let acked = u16::from_be_bytes([c[0], c[1]]);
                                let for_type = if p_type == PacketType::Ack { PacketType::Command } else { PacketType::CommandLow };
                                codec.remove_pending(for_type, acked);
                            }
                        }
                    }
                    PacketType::Voice | PacketType::VoiceWhisper => {
                        let flags = header.flags().unwrap_or(Flags::empty());
                        let plain = if flags.contains(Flags::UNENCRYPTED) {
                            Some(header.content().to_vec())
                        } else {
                            codec.decrypt_c2s(Some(&mut params), &data, p_type, p_id, false)
                        };
                        if let Some(content) = plain {
                            if let Ok(v) = proto::parse_voice(Direction::C2S, p_type, flags, &content) {
                                match v {
                                    VoiceData::C2S { id, codec: c, data: audio } => {
                                        ctx.engine.voice_router().route_voice(
                                            clid,
                                            id,
                                            c,
                                            VoiceTarget::Channel,
                                            audio,
                                        );
                                    }
                                    VoiceData::C2SWhisper { id, codec: c, channels, clients, data: audio } => {
                                        ctx.engine.voice_router().route_voice(
                                            clid,
                                            id,
                                            c,
                                            VoiceTarget::WhisperList { channels, clients },
                                            audio,
                                        );
                                    }
                                    VoiceData::C2SWhisperNew { id, codec: c, whisper_type, target, target_id, data: audio } => {
                                        ctx.engine.voice_router().route_voice(
                                            clid,
                                            id,
                                            c,
                                            VoiceTarget::WhisperGroup { whisper_type, target, target_id },
                                            audio,
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    PacketType::Command | PacketType::CommandLow => {
                        if !codec.in_receive_window(p_type, p_id) {
                            let ack = codec.encode_s2c_ack(Some(&params), p_type, p_id);
                            let _ = ctx.sock.send_to(&ack, ctx.peer_addr).await;
                            continue;
                        }
                        let Some(plain) = codec.decrypt_c2s(Some(&mut params), &data, p_type, p_id, false) else {
                            continue;
                        };
                        let mut raw = data;
                        raw[Direction::C2S.header_len()..].copy_from_slice(&plain);
                        let Ok((consumed, cmds)) = codec.push_incoming_command(&raw, p_type, p_id) else {
                            continue;
                        };
                        for pid in &consumed {
                            let ack = codec.encode_s2c_ack(Some(&params), p_type, *pid);
                            let _ = ctx.sock.send_to(&ack, ctx.peer_addr).await;
                        }
                        let mut should_exit = false;
                        for cmd in cmds {
                            let (responses, disconnect) = handle_client_command(
                                &ctx.engine,
                                ctx.ft_manager.as_deref(),
                                clid,
                                &cmd,
                            )
                            .await;
                            for resp in &responses {
                                let dgrams = codec.encode_s2c_command(Some(&mut params), p_type, resp, false);
                                send_datagrams(&ctx.sock, ctx.peer_addr, dgrams).await;
                            }
                            if disconnect {
                                already_disconnected_in_engine = true;
                                should_exit = true;
                                break;
                            }
                        }
                        if should_exit {
                            break;
                        }
                    }
                    PacketType::Init => {}
                }
            }
            frame = voice_rx.recv() => {
                if let Some(f) = frame {
                    let pkt = codec.encode_s2c_voice(
                        Some(&mut params),
                        f.from_clid,
                        f.codec,
                        f.is_whisper,
                        &f.data,
                    );
                    let _ = ctx.sock.send_to(&pkt, ctx.peer_addr).await;
                }
            }
            ev = events_rx.recv() => {
                match ev {
                    Ok(ev) => {
                        if let Some(viewer) = ctx.engine.client(clid).await {
                            let (cmds, close) = project_event_for_client(&ev, &viewer);
                            for c in &cmds {
                                let dgrams = codec.encode_s2c_command(Some(&mut params), PacketType::Command, c, false);
                                send_datagrams(&ctx.sock, ctx.peer_addr, dgrams).await;
                            }
                            if close {
                                already_disconnected_in_engine = true;
                                break;
                            }
                        } else if matches!(&*ev, DomainEvent::ClientLeft { clid: c, .. } if *c == clid) {
                            // Kicked from server and already removed from engine state; still
                            // forward the kick notification using a minimal viewer stub.
                            let stub = univox_server_core::OnlineClient {
                                clid,
                                ..connect_res.client.clone()
                            };
                            let (cmds, _) = project_event_for_client(&ev, &stub);
                            for c in &cmds {
                                let dgrams = codec.encode_s2c_command(Some(&mut params), PacketType::Command, c, false);
                                send_datagrams(&ctx.sock, ctx.peer_addr, dgrams).await;
                            }
                            already_disconnected_in_engine = true;
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                if let Ok(resends) = codec.collect_resends(now) {
                    send_datagrams(&ctx.sock, ctx.peer_addr, resends).await;
                } else {
                    disconnect_reason = (ReasonId::Timeout.as_u8(), "command ack timeout".into());
                    break;
                }
                if now.duration_since(last_packet) > IDLE_TIMEOUT {
                    disconnect_reason = (ReasonId::Timeout.as_u8(), "connection timed out".into());
                    break;
                }
                if now.duration_since(last_ping_sent) >= PING_INTERVAL {
                    last_ping_sent = now;
                    let ping = codec.encode_s2c_ping_or_pong(Some(&params), PacketType::Ping, None);
                    let _ = ctx.sock.send_to(&ping, ctx.peer_addr).await;
                }
            }
            _ = ctx.shutdown_rx.changed() => {
                if *ctx.shutdown_rx.borrow() {
                    disconnect_reason = (ReasonId::ServerShutdown.as_u8(), "Server shutting down".into());
                    break;
                }
            }
        }
    }

    if !already_disconnected_in_engine {
        ctx.engine
            .client_disconnect(clid, disconnect_reason.0, &disconnect_reason.1)
            .await;
    }
    Ok(())
}
