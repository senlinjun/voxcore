//! Encrypted TCP control server for VoxCore.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use voxcore_proto::{
    read_encrypted_frame, server_handshake, write_encrypted_frame, ClientFrame, ClientOp,
    ErrorCode, ResponsePayload, RpcResult, ServerFrame,
};
use voxcore_server_core::{
    ChannelCreateParams, ChannelEditParams, ClientAuthParams, DomainEvent, MemberUpdateParams,
    ServerEditParams, ServerEngine, ServerError, ServerResult,
};

use crate::voice::VoiceSessionRegistry;

pub struct VoxCoreControlServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl VoxCoreControlServer {
    pub async fn bind(
        addr: &str,
        engine: Arc<ServerEngine>,
        voice_registry: Arc<VoiceSessionRegistry>,
        voice_port: u16,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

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
                        let Ok((stream, peer)) = res else { continue };
                        let eng = Arc::clone(&engine);
                        let reg = Arc::clone(&voice_registry);
                        tokio::spawn(async move {
                            handle_client(stream, peer, eng, reg, voice_port).await;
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

async fn send_frame<W>(
    writer: &mut W,
    cipher: &mut voxcore_proto::FrameCipher,
    frame: &ServerFrame,
) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let Ok(raw) = serde_json::to_vec(frame) else {
        return false;
    };
    write_encrypted_frame(writer, cipher, &raw).await.is_ok()
}

fn to_rpc(res: ServerResult<ResponsePayload>) -> RpcResult {
    match res {
        Ok(payload) => RpcResult::ok(payload),
        Err(err) => RpcResult::err(err.code, err.message),
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    engine: Arc<ServerEngine>,
    voice_registry: Arc<VoiceSessionRegistry>,
    voice_port: u16,
) {
    let _ = stream.set_nodelay(true);
    let Ok((mut tx_cipher, mut rx_cipher, keys)) = server_handshake(&mut stream).await else {
        return;
    };
    let (mut reader, mut writer) = stream.into_split();

    // First request must authenticate.
    let (member_id, session_id) = loop {
        let Ok(raw) = read_encrypted_frame(&mut reader, &mut rx_cipher).await else {
            return;
        };
        let Ok(frame) = serde_json::from_slice::<ClientFrame>(&raw) else {
            return;
        };
        match frame {
            ClientFrame::Ping { ts } => {
                if !send_frame(&mut writer, &mut tx_cipher, &ServerFrame::Pong { ts }).await {
                    return;
                }
            }
            ClientFrame::Request {
                id,
                op:
                    ClientOp::Auth {
                        nickname,
                        server_password,
                        admin_token,
                        client_uid,
                    },
            } => {
                let auth = engine
                    .authenticate(ClientAuthParams {
                        nickname,
                        server_password,
                        admin_token,
                        client_uid,
                        peer_ip: peer.ip(),
                    })
                    .await;
                match auth {
                    Ok(res) => {
                        let mid = res.member.member_id;
                        let sid = res.member.session_id;
                        voice_registry.register(sid, mid, &keys);
                        let frame = ServerFrame::Response {
                            id,
                            result: RpcResult::ok(ResponsePayload::AuthOk {
                                member_id: mid,
                                session_id: sid,
                                voice_port,
                                server: res.server,
                                channels: res.channels,
                                members: res.members,
                                rtmp_streams: res.rtmp_streams,
                            }),
                        };
                        if !send_frame(&mut writer, &mut tx_cipher, &frame).await {
                            voice_registry.unregister(sid);
                            engine.disconnect(mid, "connection lost").await;
                            return;
                        }
                        break (mid, sid);
                    }
                    Err(e) => {
                        let _ = send_frame(
                            &mut writer,
                            &mut tx_cipher,
                            &ServerFrame::Response {
                                id,
                                result: RpcResult::err(e.code, e.message),
                            },
                        )
                        .await;
                        return;
                    }
                }
            }
            ClientFrame::Request { id, .. } => {
                let _ = send_frame(
                    &mut writer,
                    &mut tx_cipher,
                    &ServerFrame::Response {
                        id,
                        result: RpcResult::err(ErrorCode::Unauthorized, "authenticate first"),
                    },
                )
                .await;
                return;
            }
        }
    };

    let mut events_rx = engine.subscribe_events();
    let mut disconnect_reason = "disconnected".to_string();

    loop {
        tokio::select! {
            biased;
            res = read_encrypted_frame(&mut reader, &mut rx_cipher) => {
                let Ok(raw) = res else { break };
                let Ok(frame) = serde_json::from_slice::<ClientFrame>(&raw) else { break };
                match frame {
                    ClientFrame::Ping { ts } => {
                        if !send_frame(&mut writer, &mut tx_cipher, &ServerFrame::Pong { ts }).await {
                            break;
                        }
                    }
                    ClientFrame::Request { id, op } => {
                        if let ClientOp::Disconnect { reason } = &op {
                            if !reason.is_empty() {
                                disconnect_reason = reason.clone();
                            }
                            let _ = send_frame(
                                &mut writer,
                                &mut tx_cipher,
                                &ServerFrame::Response {
                                    id,
                                    result: RpcResult::ok(ResponsePayload::Empty),
                                },
                            )
                            .await;
                            break;
                        }
                        let resp = dispatch_op(&engine, member_id, op).await;
                        if !send_frame(
                            &mut writer,
                            &mut tx_cipher,
                            &ServerFrame::Response {
                                id,
                                result: to_rpc(resp),
                            },
                        )
                        .await
                        {
                            break;
                        }
                    }
                }
            }
            ev = events_rx.recv() => {
                match ev {
                    Ok(domain_ev) => {
                        if let Some(wire_ev) = domain_ev.to_wire_for_member(member_id) {
                            let kick_self = matches!(
                                &*domain_ev,
                                DomainEvent::MemberLeft { member_id: mid, kicked_by: Some(_), .. }
                                    if *mid == member_id
                            ) || matches!(&*domain_ev, DomainEvent::ServerShutdown { .. });
                            if !send_frame(
                                &mut writer,
                                &mut tx_cipher,
                                &ServerFrame::Event { event: wire_ev },
                            )
                            .await
                            {
                                break;
                            }
                            if kick_self {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    voice_registry.unregister(session_id);
    engine.disconnect(member_id, &disconnect_reason).await;
}

async fn dispatch_op(
    engine: &ServerEngine,
    member_id: u64,
    op: ClientOp,
) -> ServerResult<ResponsePayload> {
    match op {
        ClientOp::Auth { .. } => Err(ServerError::bad_request("already authenticated")),
        ClientOp::Disconnect { .. } => Ok(ResponsePayload::Empty),
        ClientOp::GetSnapshot => engine.snapshot(member_id).await,
        ClientOp::UpdateSelf {
            nickname,
            input_muted,
            output_muted,
        } => {
            engine
                .update_self(
                    member_id,
                    MemberUpdateParams {
                        nickname,
                        input_muted,
                        output_muted,
                    },
                )
                .await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::EditServer {
            name,
            welcome_message,
            max_clients,
        } => {
            engine
                .edit_server(
                    member_id,
                    ServerEditParams {
                        name,
                        welcome_message,
                        max_clients,
                    },
                )
                .await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::CreateChannel {
            name,
            parent_id,
            topic,
            description,
            password,
            permanent,
            user_limit,
            order,
        } => {
            let cid = engine
                .create_channel(
                    member_id,
                    ChannelCreateParams {
                        name,
                        parent_id,
                        topic,
                        description,
                        password,
                        permanent,
                        user_limit,
                        order,
                    },
                )
                .await?;
            Ok(ResponsePayload::ChannelCreated { cid })
        }
        ClientOp::EditChannel {
            cid,
            name,
            topic,
            description,
            password,
            permanent,
            user_limit,
            order,
        } => {
            engine
                .edit_channel(
                    member_id,
                    cid,
                    ChannelEditParams {
                        name,
                        topic,
                        description,
                        password,
                        permanent,
                        user_limit,
                        order,
                    },
                )
                .await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::DeleteChannel { cid } => {
            engine.delete_channel(member_id, cid).await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::JoinChannel { cid, password } => {
            engine
                .join_channel(member_id, cid, password.as_deref())
                .await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::MoveMember {
            member_id: target,
            cid,
        } => {
            engine.move_member(member_id, target, cid).await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::KickMember {
            member_id: target,
            reason,
        } => {
            engine.kick_member(member_id, target, &reason).await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::SetMemberRole {
            member_id: target,
            role,
        } => {
            engine.set_member_role(member_id, target, role).await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::SendMessage { target, text } => {
            engine.send_message(member_id, target, &text).await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::Poke {
            member_id: target,
            message,
        } => {
            engine.poke(member_id, target, &message).await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::FileList { cid, path } => {
            let entries = engine.file_list(member_id, cid, &path).await?;
            Ok(ResponsePayload::FileList { entries })
        }
        ClientOp::FileMakeDir { cid, path } => {
            engine.file_make_dir(member_id, cid, &path).await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::FileDelete { cid, path } => {
            engine.file_delete(member_id, cid, &path).await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::FileRename {
            cid,
            old_path,
            new_path,
        } => {
            engine
                .file_rename(member_id, cid, &old_path, &new_path)
                .await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::FileInitUpload {
            cid,
            path,
            size,
            overwrite,
        } => {
            let ticket = engine
                .file_init_upload(member_id, cid, &path, size, overwrite)
                .await?;
            Ok(ResponsePayload::FileTicket { ticket })
        }
        ClientOp::FileInitDownload { cid, path } => {
            let ticket = engine.file_init_download(member_id, cid, &path).await?;
            Ok(ResponsePayload::FileTicket { ticket })
        }
        ClientOp::RtmpPublishInit {
            cid,
            title,
            password,
        } => {
            let ticket = engine
                .rtmp_publish_init(member_id, cid, &title, password.as_deref())
                .await?;
            Ok(ResponsePayload::RtmpTicket { ticket })
        }
        ClientOp::RtmpPlayInit { cid, password } => {
            let ticket = engine
                .rtmp_play_init(member_id, cid, password.as_deref())
                .await?;
            Ok(ResponsePayload::RtmpTicket { ticket })
        }
        ClientOp::RtmpStop { cid, reason } => {
            engine.rtmp_stop(member_id, cid, &reason).await?;
            Ok(ResponsePayload::Empty)
        }
        ClientOp::RtmpList { cid } => {
            let streams = engine.rtmp_list(member_id, cid).await?;
            Ok(ResponsePayload::RtmpStreams { streams })
        }
    }
}
