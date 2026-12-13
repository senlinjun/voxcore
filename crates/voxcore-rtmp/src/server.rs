//! RTMP 1.0 TCP server supporting OBS / FFmpeg / VLC / `voxcore-rtmp` clients,
//! delegated authorization, sequence header caching, and instantaneous admin force-stop.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};

use crate::amf0::{decode_values, encode_values, Amf0Value};
use crate::chunk::{
    ChunkReader, ChunkWriter, MSG_AUDIO, MSG_COMMAND_AMF0, MSG_DATA_AMF0, MSG_USER_CONTROL,
    MSG_VIDEO, SERVER_CHUNK_SIZE, USER_CONTROL_PING_REQUEST, USER_CONTROL_PING_RESPONSE,
    USER_CONTROL_STREAM_BEGIN, USER_CONTROL_STREAM_EOF,
};
use crate::error::{Result, RtmpError};
use crate::handshake::server_handshake;
use crate::media::{MediaKind, RtmpMediaFrame, StreamHub};

pub struct PublishGrant {
    pub stream_id: String,
    pub hub: Arc<StreamHub>,
}

pub struct PlayGrant {
    pub stream_id: String,
    pub viewer_id: u64,
    pub hub: Arc<StreamHub>,
    pub viewer_cancel_rx: watch::Receiver<Option<String>>,
}

#[async_trait]
pub trait RtmpAuthHandler: Send + Sync {
    async fn authorize_publish(
        &self,
        app: &str,
        stream_key: &str,
    ) -> std::result::Result<PublishGrant, String>;

    async fn authorize_play(
        &self,
        app: &str,
        stream_key: &str,
    ) -> std::result::Result<PlayGrant, String>;

    async fn on_publish_ended(&self, stream_id: &str, reason: &str);
    async fn on_play_ended(&self, stream_id: &str, viewer_id: u64);
}

pub struct RtmpServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl RtmpServer {
    pub async fn bind(addr: &str, auth: Arc<dyn RtmpAuthHandler>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = listener.accept() => {
                        let Ok((stream, peer)) = res else { break; };
                        let auth = Arc::clone(&auth);
                        let rx = shutdown_rx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(stream, peer, auth, rx).await {
                                tracing::debug!(%peer, error = %e, "rtmp connection ended");
                            }
                        });
                    }
                }
            }
        });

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

async fn send_on_status<W: tokio::io::AsyncWriteExt + Unpin>(
    writer: &mut ChunkWriter<W>,
    stream_id: u32,
    level: &str,
    code: &str,
    description: &str,
) -> Result<()> {
    let payload = encode_values(&[
        Amf0Value::String("onStatus".into()),
        Amf0Value::Number(0.0),
        Amf0Value::Null,
        Amf0Value::Object(vec![
            ("level".into(), Amf0Value::String(level.into())),
            ("code".into(), Amf0Value::String(code.into())),
            ("description".into(), Amf0Value::String(description.into())),
        ]),
    ]);
    writer
        .write_message(5, MSG_COMMAND_AMF0, 0, stream_id, &payload)
        .await
}

async fn send_result<W: tokio::io::AsyncWriteExt + Unpin>(
    writer: &mut ChunkWriter<W>,
    tx_id: f64,
    props: Amf0Value,
    info: Amf0Value,
) -> Result<()> {
    let payload = encode_values(&[
        Amf0Value::String("_result".into()),
        Amf0Value::Number(tx_id),
        props,
        info,
    ]);
    writer.write_message(3, MSG_COMMAND_AMF0, 0, 0, &payload).await
}

fn normalize_metadata_payload(payload: Bytes) -> Bytes {
    if let Ok(mut vals) = decode_values(&payload) {
        if vals.first().and_then(Amf0Value::as_str) == Some("@setDataFrame") && vals.len() >= 2 {
            vals.remove(0);
            return Bytes::from(encode_values(&vals));
        }
    }
    payload
}

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    auth: Arc<dyn RtmpAuthHandler>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    server_handshake(&mut stream).await?;

    let (read_half, write_half) = stream.into_split();
    let mut reader = ChunkReader::new(read_half);
    let mut writer = ChunkWriter::new(write_half);

    let mut app = String::from("live");

    loop {
        let msg = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
            m = reader.read_message() => m?,
        };

        if msg.msg_type_id == MSG_USER_CONTROL && msg.payload.len() >= 6 {
            let ev = u16::from_be_bytes([msg.payload[0], msg.payload[1]]);
            if ev == USER_CONTROL_PING_REQUEST {
                let ts = u32::from_be_bytes([
                    msg.payload[2],
                    msg.payload[3],
                    msg.payload[4],
                    msg.payload[5],
                ]);
                writer
                    .write_user_control(USER_CONTROL_PING_RESPONSE, ts)
                    .await?;
            }
            continue;
        }

        if msg.msg_type_id != MSG_COMMAND_AMF0 {
            continue;
        }

        let vals = decode_values(&msg.payload)?;
        let Some(cmd_name) = vals.first().and_then(Amf0Value::as_str) else {
            continue;
        };
        let tx_id = vals.get(1).and_then(Amf0Value::as_number).unwrap_or(0.0);

        match cmd_name {
            "connect" => {
                if let Some(obj) = vals.get(2) {
                    if let Some(a) = obj.get_prop("app").and_then(Amf0Value::as_str) {
                        app = a.trim_matches('/').to_string();
                    }
                }
                writer.write_window_ack_size(2_500_000).await?;
                writer.write_set_peer_bandwidth(2_500_000, 2).await?;
                writer.write_set_chunk_size(SERVER_CHUNK_SIZE as u32).await?;
                writer.write_user_control(USER_CONTROL_STREAM_BEGIN, 0).await?;

                let props = Amf0Value::Object(vec![
                    ("fmsVer".into(), Amf0Value::String("FMS/3,5,7,7009".into())),
                    ("capabilities".into(), Amf0Value::Number(31.0)),
                ]);
                let info = Amf0Value::Object(vec![
                    ("level".into(), Amf0Value::String("status".into())),
                    (
                        "code".into(),
                        Amf0Value::String("NetConnection.Connect.Success".into()),
                    ),
                    (
                        "description".into(),
                        Amf0Value::String("Connection succeeded.".into()),
                    ),
                    ("objectEncoding".into(), Amf0Value::Number(0.0)),
                ]);
                send_result(&mut writer, tx_id, props, info).await?;
            }
            "releaseStream" | "FCPublish" | "FCUnpublish" => {
                if tx_id != 0.0 {
                    send_result(&mut writer, tx_id, Amf0Value::Null, Amf0Value::Undefined).await?;
                }
            }
            "createStream" => {
                send_result(&mut writer, tx_id, Amf0Value::Null, Amf0Value::Number(1.0)).await?;
            }
            "publish" => {
                let raw_key = vals.get(3).and_then(Amf0Value::as_str).unwrap_or("");
                let stream_key = raw_key
                    .split('?')
                    .next()
                    .unwrap_or(raw_key)
                    .trim()
                    .trim_matches('/');
                match auth.authorize_publish(&app, stream_key).await {
                    Ok(grant) => {
                        tracing::info!(%peer, stream_id = %grant.stream_id, %app, "rtmp publisher authorized");
                        send_on_status(
                            &mut writer,
                            1,
                            "status",
                            "NetStream.Publish.Start",
                            "Publishing live stream",
                        )
                        .await?;
                        run_publish_loop(reader, writer, grant, auth, shutdown_rx).await;
                        return Ok(());
                    }
                    Err(reason) => {
                        tracing::warn!(%peer, %app, key_len = stream_key.len(), %reason, "rtmp publish rejected");
                        let _ = send_on_status(
                            &mut writer,
                            1,
                            "error",
                            "NetStream.Publish.BadName",
                            &reason,
                        )
                        .await;
                        let _ = writer.shutdown().await;
                        return Err(RtmpError::Rejected(reason));
                    }
                }
            }
            "play" => {
                let raw_key = vals.get(3).and_then(Amf0Value::as_str).unwrap_or("");
                let stream_key = raw_key
                    .split('?')
                    .next()
                    .unwrap_or(raw_key)
                    .trim()
                    .trim_matches('/');
                match auth.authorize_play(&app, stream_key).await {
                    Ok(grant) => {
                        tracing::info!(
                            %peer,
                            stream_id = %grant.stream_id,
                            viewer_id = grant.viewer_id,
                            "rtmp subscriber authorized"
                        );
                        run_play_loop(reader, writer, grant, auth, shutdown_rx).await;
                        return Ok(());
                    }
                    Err(reason) => {
                        tracing::warn!(%peer, %reason, "rtmp play rejected");
                        let _ = send_on_status(
                            &mut writer,
                            1,
                            "error",
                            "NetStream.Play.Failed",
                            &reason,
                        )
                        .await;
                        let _ = writer.shutdown().await;
                        return Err(RtmpError::Rejected(reason));
                    }
                }
            }
            "deleteStream" => {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            _ => {}
        }
    }
}

async fn run_publish_loop(
    mut reader: ChunkReader<tokio::net::tcp::OwnedReadHalf>,
    mut writer: ChunkWriter<tokio::net::tcp::OwnedWriteHalf>,
    grant: PublishGrant,
    auth: Arc<dyn RtmpAuthHandler>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut cancel_rx = grant.hub.subscribe_cancel();
    let mut ended_reason = "publisher disconnected".to_string();

    loop {
        let already_cancelled = cancel_rx.borrow().clone();
        if let Some(reason) = already_cancelled {
            ended_reason = reason;
            let _ = send_on_status(
                &mut writer,
                1,
                "status",
                "NetStream.Publish.UnpublishNotify",
                &ended_reason,
            )
            .await;
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    ended_reason = "server shutting down".into();
                    break;
                }
            }
            _ = cancel_rx.changed() => {
                let cancelled = cancel_rx.borrow().clone();
                if let Some(reason) = cancelled {
                    ended_reason = reason;
                    let _ = send_on_status(
                        &mut writer,
                        1,
                        "status",
                        "NetStream.Publish.UnpublishNotify",
                        &ended_reason,
                    )
                    .await;
                    break;
                }
            }
            res = reader.read_message() => {
                match res {
                    Ok(msg) => match msg.msg_type_id {
                        MSG_AUDIO => {
                            grant.hub.publish_frame(RtmpMediaFrame {
                                kind: MediaKind::Audio,
                                timestamp: msg.timestamp,
                                payload: msg.payload,
                            });
                        }
                        MSG_VIDEO => {
                            grant.hub.publish_frame(RtmpMediaFrame {
                                kind: MediaKind::Video,
                                timestamp: msg.timestamp,
                                payload: msg.payload,
                            });
                        }
                        MSG_DATA_AMF0 => {
                            grant.hub.publish_frame(RtmpMediaFrame {
                                kind: MediaKind::Metadata,
                                timestamp: msg.timestamp,
                                payload: normalize_metadata_payload(msg.payload),
                            });
                        }
                        MSG_COMMAND_AMF0 => {
                            if let Ok(vals) = decode_values(&msg.payload) {
                                if matches!(
                                    vals.first().and_then(Amf0Value::as_str),
                                    Some("deleteStream" | "FCUnpublish")
                                ) {
                                    ended_reason = "publisher unpublished".into();
                                    break;
                                }
                            }
                        }
                        _ => {}
                    },
                    Err(_) => break,
                }
            }
        }
    }

    let _ = writer.shutdown().await;
    auth.on_publish_ended(&grant.stream_id, &ended_reason).await;
}

async fn write_media_frame<W: tokio::io::AsyncWriteExt + Unpin>(
    writer: &mut ChunkWriter<W>,
    frame: &RtmpMediaFrame,
) -> Result<()> {
    let (csid, msg_type) = match frame.kind {
        MediaKind::Metadata => (4, MSG_DATA_AMF0),
        MediaKind::Audio => (4, MSG_AUDIO),
        MediaKind::Video => (6, MSG_VIDEO),
    };
    writer
        .write_message(csid, msg_type, frame.timestamp, 1, &frame.payload)
        .await
}

async fn run_play_loop(
    mut reader: ChunkReader<tokio::net::tcp::OwnedReadHalf>,
    mut writer: ChunkWriter<tokio::net::tcp::OwnedWriteHalf>,
    mut grant: PlayGrant,
    auth: Arc<dyn RtmpAuthHandler>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    grant.hub.inc_viewers();
    let (headers, mut frame_rx, mut stream_cancel_rx) = grant.hub.subscribe();

    let init_ok = async {
        writer
            .write_user_control(USER_CONTROL_STREAM_BEGIN, 1)
            .await?;
        send_on_status(
            &mut writer,
            1,
            "status",
            "NetStream.Play.Reset",
            "Playing and resetting stream",
        )
        .await?;
        send_on_status(
            &mut writer,
            1,
            "status",
            "NetStream.Play.Start",
            "Started playing stream",
        )
        .await?;
        if let Some(meta) = &headers.metadata {
            write_media_frame(&mut writer, meta).await?;
        }
        if let Some(vseq) = &headers.video_seq_header {
            write_media_frame(&mut writer, vseq).await?;
        }
        if let Some(aseq) = &headers.audio_seq_header {
            write_media_frame(&mut writer, aseq).await?;
        }
        Ok::<(), RtmpError>(())
    }
    .await;

    if init_ok.is_ok() {
        loop {
            let early_reason = stream_cancel_rx
                .borrow()
                .clone()
                .or_else(|| grant.viewer_cancel_rx.borrow().clone());
            if let Some(reason) = early_reason {
                let _ = writer.write_user_control(USER_CONTROL_STREAM_EOF, 1).await;
                let _ = send_on_status(&mut writer, 1, "status", "NetStream.Play.Stop", &reason)
                    .await;
                break;
            }

            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = stream_cancel_rx.changed() => {
                    let cancelled = stream_cancel_rx.borrow().clone();
                    if let Some(reason) = cancelled {
                        let _ = writer.write_user_control(USER_CONTROL_STREAM_EOF, 1).await;
                        let _ = send_on_status(&mut writer, 1, "status", "NetStream.Play.Stop", &reason).await;
                        break;
                    }
                }
                _ = grant.viewer_cancel_rx.changed() => {
                    let cancelled = grant.viewer_cancel_rx.borrow().clone();
                    if let Some(reason) = cancelled {
                        let _ = writer.write_user_control(USER_CONTROL_STREAM_EOF, 1).await;
                        let _ = send_on_status(&mut writer, 1, "status", "NetStream.Play.Stop", &reason).await;
                        break;
                    }
                }
                ev = frame_rx.recv() => {
                    match ev {
                        Ok(frame) => {
                            if write_media_frame(&mut writer, &frame).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => {
                            let _ = writer.write_user_control(USER_CONTROL_STREAM_EOF, 1).await;
                            let _ = send_on_status(&mut writer, 1, "status", "NetStream.Play.Stop", "stream ended").await;
                            break;
                        }
                    }
                }
                ctrl = reader.read_message() => {
                    match ctrl {
                        Ok(msg) if msg.msg_type_id == MSG_COMMAND_AMF0 => {
                            if let Ok(vals) = decode_values(&msg.payload) {
                                if matches!(vals.first().and_then(Amf0Value::as_str), Some("deleteStream" | "closeStream")) {
                                    break;
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
    }

    let _ = writer.shutdown().await;
    grant.hub.dec_viewers();
    auth.on_play_ended(&grant.stream_id, grant.viewer_id).await;
}
