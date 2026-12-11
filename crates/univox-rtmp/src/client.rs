//! RTMP 1.0 client publisher (`RtmpPublisher`) and subscriber (`RtmpSubscriber`).

use bytes::Bytes;
use tokio::net::TcpStream;

use crate::amf0::{decode_values, encode_values, Amf0Value};
use crate::chunk::{
    ChunkReader, ChunkWriter, MSG_AUDIO, MSG_COMMAND_AMF0, MSG_DATA_AMF0, MSG_USER_CONTROL,
    MSG_VIDEO, SERVER_CHUNK_SIZE, USER_CONTROL_PING_REQUEST, USER_CONTROL_PING_RESPONSE,
    USER_CONTROL_STREAM_EOF,
};
use crate::error::{Result, RtmpError};
use crate::handshake::client_handshake;
use crate::media::{MediaKind, RtmpMediaFrame};

pub struct RtmpPublisher {
    reader: ChunkReader<tokio::net::tcp::OwnedReadHalf>,
    writer: ChunkWriter<tokio::net::tcp::OwnedWriteHalf>,
    stream_id: u32,
}

impl RtmpPublisher {
    pub async fn connect(addr: &str, app: &str, stream_key: &str) -> Result<Self> {
        let mut stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        client_handshake(&mut stream).await?;

        let (read_half, write_half) = stream.into_split();
        let mut reader = ChunkReader::new(read_half);
        let mut writer = ChunkWriter::new(write_half);

        writer.write_set_chunk_size(SERVER_CHUNK_SIZE as u32).await?;
        let tc_url = format!("rtmp://{addr}/{app}");
        let connect_payload = encode_values(&[
            Amf0Value::String("connect".into()),
            Amf0Value::Number(1.0),
            Amf0Value::Object(vec![
                ("app".into(), Amf0Value::String(app.into())),
                ("type".into(), Amf0Value::String("nonprivate".into())),
                ("tcUrl".into(), Amf0Value::String(tc_url)),
            ]),
        ]);
        writer
            .write_message(3, MSG_COMMAND_AMF0, 0, 0, &connect_payload)
            .await?;

        wait_for_result(&mut reader, 1.0).await?;

        let create_payload = encode_values(&[
            Amf0Value::String("createStream".into()),
            Amf0Value::Number(2.0),
            Amf0Value::Null,
        ]);
        writer
            .write_message(3, MSG_COMMAND_AMF0, 0, 0, &create_payload)
            .await?;
        let stream_id = wait_for_result(&mut reader, 2.0)
            .await?
            .as_number()
            .unwrap_or(1.0) as u32;

        let publish_payload = encode_values(&[
            Amf0Value::String("publish".into()),
            Amf0Value::Number(0.0),
            Amf0Value::Null,
            Amf0Value::String(stream_key.into()),
            Amf0Value::String("live".into()),
        ]);
        writer
            .write_message(8, MSG_COMMAND_AMF0, 0, stream_id, &publish_payload)
            .await?;

        wait_for_status(&mut reader, "NetStream.Publish.Start").await?;

        Ok(Self {
            reader,
            writer,
            stream_id,
        })
    }

    pub async fn send_metadata(&mut self, props: Vec<(String, Amf0Value)>) -> Result<()> {
        let payload = encode_values(&[
            Amf0Value::String("@setDataFrame".into()),
            Amf0Value::String("onMetaData".into()),
            Amf0Value::EcmaArray(props),
        ]);
        self.writer
            .write_message(4, MSG_DATA_AMF0, 0, self.stream_id, &payload)
            .await
    }

    pub async fn send_audio(&mut self, timestamp: u32, payload: impl Into<Bytes>) -> Result<()> {
        let data = payload.into();
        self.writer
            .write_message(4, MSG_AUDIO, timestamp, self.stream_id, &data)
            .await
    }

    pub async fn send_video(&mut self, timestamp: u32, payload: impl Into<Bytes>) -> Result<()> {
        let data = payload.into();
        self.writer
            .write_message(6, MSG_VIDEO, timestamp, self.stream_id, &data)
            .await
    }

    /// Poll server control messages (e.g. detect an admin force-stop notification).
    pub async fn poll_server_closed(&mut self) -> Result<Option<String>> {
        match self.reader.read_message().await {
            Ok(msg) if msg.msg_type_id == MSG_COMMAND_AMF0 => {
                if let Ok(vals) = decode_values(&msg.payload) {
                    if vals.first().and_then(Amf0Value::as_str) == Some("onStatus") {
                        if let Some(info) = vals.get(3) {
                            let code = info.get_prop("code").and_then(Amf0Value::as_str).unwrap_or("");
                            if code == "NetStream.Publish.UnpublishNotify" {
                                let desc = info
                                    .get_prop("description")
                                    .and_then(Amf0Value::as_str)
                                    .unwrap_or("stopped")
                                    .to_string();
                                return Ok(Some(desc));
                            }
                        }
                    }
                }
                Ok(None)
            }
            Ok(_) => Ok(None),
            Err(RtmpError::Closed) | Err(RtmpError::Io(_)) => Ok(Some("connection closed".into())),
            Err(e) => Err(e),
        }
    }

    pub async fn close(mut self) -> Result<()> {
        let payload = encode_values(&[
            Amf0Value::String("deleteStream".into()),
            Amf0Value::Number(0.0),
            Amf0Value::Null,
            Amf0Value::Number(self.stream_id as f64),
        ]);
        let _ = self
            .writer
            .write_message(3, MSG_COMMAND_AMF0, 0, 0, &payload)
            .await;
        self.writer.shutdown().await
    }
}

pub struct RtmpSubscriber {
    reader: ChunkReader<tokio::net::tcp::OwnedReadHalf>,
    writer: ChunkWriter<tokio::net::tcp::OwnedWriteHalf>,
    stream_id: u32,
    closed: bool,
}

impl RtmpSubscriber {
    pub async fn connect(addr: &str, app: &str, stream_key: &str) -> Result<Self> {
        let mut stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        client_handshake(&mut stream).await?;

        let (read_half, write_half) = stream.into_split();
        let mut reader = ChunkReader::new(read_half);
        let mut writer = ChunkWriter::new(write_half);

        writer.write_set_chunk_size(SERVER_CHUNK_SIZE as u32).await?;
        let tc_url = format!("rtmp://{addr}/{app}");
        let connect_payload = encode_values(&[
            Amf0Value::String("connect".into()),
            Amf0Value::Number(1.0),
            Amf0Value::Object(vec![
                ("app".into(), Amf0Value::String(app.into())),
                ("type".into(), Amf0Value::String("nonprivate".into())),
                ("tcUrl".into(), Amf0Value::String(tc_url)),
            ]),
        ]);
        writer
            .write_message(3, MSG_COMMAND_AMF0, 0, 0, &connect_payload)
            .await?;
        wait_for_result(&mut reader, 1.0).await?;

        let create_payload = encode_values(&[
            Amf0Value::String("createStream".into()),
            Amf0Value::Number(2.0),
            Amf0Value::Null,
        ]);
        writer
            .write_message(3, MSG_COMMAND_AMF0, 0, 0, &create_payload)
            .await?;
        let stream_id = wait_for_result(&mut reader, 2.0)
            .await?
            .as_number()
            .unwrap_or(1.0) as u32;

        let play_payload = encode_values(&[
            Amf0Value::String("play".into()),
            Amf0Value::Number(0.0),
            Amf0Value::Null,
            Amf0Value::String(stream_key.into()),
            Amf0Value::Number(-2000.0),
        ]);
        writer
            .write_message(8, MSG_COMMAND_AMF0, 0, stream_id, &play_payload)
            .await?;

        wait_for_status(&mut reader, "NetStream.Play.Start").await?;

        Ok(Self {
            reader,
            writer,
            stream_id,
            closed: false,
        })
    }

    /// Receive the next media frame, or `Ok(None)` when the stream ends or is
    /// forcibly stopped by the server/admin.
    pub async fn next_frame(&mut self) -> Result<Option<RtmpMediaFrame>> {
        if self.closed {
            return Ok(None);
        }
        loop {
            let msg = match self.reader.read_message().await {
                Ok(m) => m,
                Err(RtmpError::Closed) | Err(RtmpError::Io(_)) => {
                    self.closed = true;
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };
            match msg.msg_type_id {
                MSG_AUDIO => {
                    return Ok(Some(RtmpMediaFrame {
                        kind: MediaKind::Audio,
                        timestamp: msg.timestamp,
                        payload: msg.payload,
                    }));
                }
                MSG_VIDEO => {
                    return Ok(Some(RtmpMediaFrame {
                        kind: MediaKind::Video,
                        timestamp: msg.timestamp,
                        payload: msg.payload,
                    }));
                }
                MSG_DATA_AMF0 => {
                    return Ok(Some(RtmpMediaFrame {
                        kind: MediaKind::Metadata,
                        timestamp: msg.timestamp,
                        payload: msg.payload,
                    }));
                }
                MSG_USER_CONTROL if msg.payload.len() >= 6 => {
                    let ev = u16::from_be_bytes([msg.payload[0], msg.payload[1]]);
                    if ev == USER_CONTROL_STREAM_EOF {
                        self.closed = true;
                        return Ok(None);
                    } else if ev == USER_CONTROL_PING_REQUEST {
                        let ts = u32::from_be_bytes([
                            msg.payload[2],
                            msg.payload[3],
                            msg.payload[4],
                            msg.payload[5],
                        ]);
                        let _ = self
                            .writer
                            .write_user_control(USER_CONTROL_PING_RESPONSE, ts)
                            .await;
                    }
                }
                MSG_COMMAND_AMF0 => {
                    if let Ok(vals) = decode_values(&msg.payload) {
                        if vals.first().and_then(Amf0Value::as_str) == Some("onStatus") {
                            if let Some(info) = vals.get(3) {
                                let code =
                                    info.get_prop("code").and_then(Amf0Value::as_str).unwrap_or("");
                                if code == "NetStream.Play.Stop"
                                    || code == "NetStream.Play.UnpublishNotify"
                                {
                                    self.closed = true;
                                    return Ok(None);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub async fn close(mut self) -> Result<()> {
        self.closed = true;
        let payload = encode_values(&[
            Amf0Value::String("deleteStream".into()),
            Amf0Value::Number(0.0),
            Amf0Value::Null,
            Amf0Value::Number(self.stream_id as f64),
        ]);
        let _ = self
            .writer
            .write_message(3, MSG_COMMAND_AMF0, 0, 0, &payload)
            .await;
        self.writer.shutdown().await
    }
}

async fn wait_for_result<R: tokio::io::AsyncReadExt + Unpin>(
    reader: &mut ChunkReader<R>,
    expected_tx: f64,
) -> Result<Amf0Value> {
    loop {
        let msg = reader.read_message().await?;
        if msg.msg_type_id != MSG_COMMAND_AMF0 {
            continue;
        }
        let vals = decode_values(&msg.payload)?;
        let name = vals.first().and_then(Amf0Value::as_str).unwrap_or("");
        let tx = vals.get(1).and_then(Amf0Value::as_number).unwrap_or(-1.0);
        if name == "_result" && (tx - expected_tx).abs() < 0.001 {
            return Ok(vals.get(3).cloned().unwrap_or(Amf0Value::Null));
        }
        if name == "_error" && (tx - expected_tx).abs() < 0.001 {
            return Err(RtmpError::Rejected(format!("server returned _error: {vals:?}")));
        }
    }
}

async fn wait_for_status<R: tokio::io::AsyncReadExt + Unpin>(
    reader: &mut ChunkReader<R>,
    expected_code: &str,
) -> Result<()> {
    loop {
        let msg = reader.read_message().await?;
        if msg.msg_type_id != MSG_COMMAND_AMF0 {
            continue;
        }
        let vals = decode_values(&msg.payload)?;
        if vals.first().and_then(Amf0Value::as_str) != Some("onStatus") {
            continue;
        }
        if let Some(info) = vals.get(3) {
            let level = info.get_prop("level").and_then(Amf0Value::as_str).unwrap_or("");
            let code = info.get_prop("code").and_then(Amf0Value::as_str).unwrap_or("");
            let desc = info
                .get_prop("description")
                .and_then(Amf0Value::as_str)
                .unwrap_or(code);
            if level == "error" {
                return Err(RtmpError::Rejected(format!("{code}: {desc}")));
            }
            if code == expected_code {
                return Ok(());
            }
        }
    }
}
