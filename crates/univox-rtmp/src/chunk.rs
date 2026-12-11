//! RTMP 1.0 Chunk Stream reader and writer (`fmt = 0..=3`, extended timestamps,
//! dynamic `SetChunkSize`).

use std::collections::HashMap;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{Result, RtmpError};

pub const DEFAULT_CHUNK_SIZE: usize = 128;
pub const SERVER_CHUNK_SIZE: usize = 4096;
const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;

pub const MSG_SET_CHUNK_SIZE: u8 = 1;
pub const MSG_ABORT: u8 = 2;
pub const MSG_ACK: u8 = 3;
pub const MSG_USER_CONTROL: u8 = 4;
pub const MSG_WINDOW_ACK_SIZE: u8 = 5;
pub const MSG_SET_PEER_BANDWIDTH: u8 = 6;
pub const MSG_AUDIO: u8 = 8;
pub const MSG_VIDEO: u8 = 9;
pub const MSG_DATA_AMF0: u8 = 18;
pub const MSG_COMMAND_AMF0: u8 = 20;

pub const USER_CONTROL_STREAM_BEGIN: u16 = 0;
pub const USER_CONTROL_STREAM_EOF: u16 = 1;
pub const USER_CONTROL_PING_REQUEST: u16 = 6;
pub const USER_CONTROL_PING_RESPONSE: u16 = 7;

#[derive(Debug, Clone)]
pub struct RtmpMessage {
    pub msg_type_id: u8,
    pub timestamp: u32,
    pub msg_stream_id: u32,
    pub payload: Bytes,
}

#[derive(Debug, Default)]
struct ChunkStreamState {
    timestamp: u32,
    ts_delta: u32,
    has_ext_ts: bool,
    msg_len: usize,
    msg_type_id: u8,
    msg_stream_id: u32,
    buf: BytesMut,
}

pub struct ChunkReader<R> {
    reader: R,
    in_chunk_size: usize,
    streams: HashMap<u32, ChunkStreamState>,
}

impl<R: AsyncReadExt + Unpin> ChunkReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            in_chunk_size: DEFAULT_CHUNK_SIZE,
            streams: HashMap::new(),
        }
    }

    pub fn set_chunk_size(&mut self, size: usize) {
        self.in_chunk_size = size.clamp(1, 0x00FF_FFFF);
    }

    pub async fn read_message(&mut self) -> Result<RtmpMessage> {
        let Self {
            reader,
            in_chunk_size,
            streams,
        } = self;
        loop {
            let b0 = match reader.read_u8().await {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(RtmpError::Closed);
                }
                Err(e) => return Err(RtmpError::Io(e)),
            };
            let fmt = (b0 >> 6) & 0x03;
            let csid_low = (b0 & 0x3F) as u32;
            let csid = match csid_low {
                0 => 64 + reader.read_u8().await? as u32,
                1 => {
                    let b1 = reader.read_u8().await? as u32;
                    let b2 = reader.read_u8().await? as u32;
                    64 + b1 + 256 * b2
                }
                other => other,
            };

            let state = streams.entry(csid).or_default();
            let starting_new = state.buf.is_empty();

            match fmt {
                0 => {
                    let ts_raw = read_u24_be(reader).await?;
                    let msg_len = read_u24_be(reader).await? as usize;
                    let msg_type_id = reader.read_u8().await?;
                    let mut sid_bytes = [0u8; 4];
                    reader.read_exact(&mut sid_bytes).await?;
                    let msg_stream_id = u32::from_le_bytes(sid_bytes);
                    let (ts, ext) = if ts_raw == 0x00FF_FFFF {
                        (reader.read_u32().await?, true)
                    } else {
                        (ts_raw, false)
                    };
                    state.timestamp = ts;
                    state.ts_delta = 0;
                    state.has_ext_ts = ext;
                    state.msg_len = msg_len;
                    state.msg_type_id = msg_type_id;
                    state.msg_stream_id = msg_stream_id;
                }
                1 => {
                    let delta_raw = read_u24_be(reader).await?;
                    let msg_len = read_u24_be(reader).await? as usize;
                    let msg_type_id = reader.read_u8().await?;
                    let (delta, ext) = if delta_raw == 0x00FF_FFFF {
                        (reader.read_u32().await?, true)
                    } else {
                        (delta_raw, false)
                    };
                    state.ts_delta = delta;
                    state.timestamp = state.timestamp.wrapping_add(delta);
                    state.has_ext_ts = ext;
                    state.msg_len = msg_len;
                    state.msg_type_id = msg_type_id;
                }
                2 => {
                    let delta_raw = read_u24_be(reader).await?;
                    let (delta, ext) = if delta_raw == 0x00FF_FFFF {
                        (reader.read_u32().await?, true)
                    } else {
                        (delta_raw, false)
                    };
                    state.ts_delta = delta;
                    state.timestamp = state.timestamp.wrapping_add(delta);
                    state.has_ext_ts = ext;
                }
                3 => {
                    if state.has_ext_ts {
                        let ext_ts = reader.read_u32().await?;
                        if starting_new {
                            state.ts_delta = ext_ts;
                            state.timestamp = state.timestamp.wrapping_add(ext_ts);
                        }
                    } else if starting_new {
                        state.timestamp = state.timestamp.wrapping_add(state.ts_delta);
                    }
                }
                _ => unreachable!(),
            }

            if state.msg_len > MAX_MESSAGE_LEN {
                return Err(RtmpError::Protocol(format!(
                    "rtmp message too large: {} bytes",
                    state.msg_len
                )));
            }

            let remaining = state.msg_len.saturating_sub(state.buf.len());
            let to_read = remaining.min(*in_chunk_size);
            if to_read > 0 {
                let start = state.buf.len();
                state.buf.resize(start + to_read, 0);
                reader.read_exact(&mut state.buf[start..]).await?;
            }

            if state.buf.len() >= state.msg_len {
                let payload = state.buf.split().freeze();
                let msg = RtmpMessage {
                    msg_type_id: state.msg_type_id,
                    timestamp: state.timestamp,
                    msg_stream_id: state.msg_stream_id,
                    payload,
                };
                if msg.msg_type_id == MSG_SET_CHUNK_SIZE && msg.payload.len() >= 4 {
                    let size = u32::from_be_bytes([
                        msg.payload[0],
                        msg.payload[1],
                        msg.payload[2],
                        msg.payload[3],
                    ]) & 0x7FFF_FFFF;
                    if size >= 1 {
                        *in_chunk_size = (size as usize).clamp(1, 0x00FF_FFFF);
                    }
                } else if msg.msg_type_id == MSG_ABORT && msg.payload.len() >= 4 {
                    let abort_csid = u32::from_be_bytes([
                        msg.payload[0],
                        msg.payload[1],
                        msg.payload[2],
                        msg.payload[3],
                    ]);
                    if let Some(st) = streams.get_mut(&abort_csid) {
                        st.buf.clear();
                    }
                    continue;
                }
                return Ok(msg);
            }
        }
    }
}

async fn read_u24_be<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<u32> {
    let mut b = [0u8; 3];
    reader.read_exact(&mut b).await?;
    Ok(((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32))
}

pub struct ChunkWriter<W> {
    writer: W,
    out_chunk_size: usize,
}

impl<W: AsyncWriteExt + Unpin> ChunkWriter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            out_chunk_size: DEFAULT_CHUNK_SIZE,
        }
    }

    pub fn set_chunk_size(&mut self, size: usize) {
        self.out_chunk_size = size.clamp(1, 0x00FF_FFFF);
    }

    pub async fn write_message(
        &mut self,
        csid: u32,
        msg_type_id: u8,
        timestamp: u32,
        msg_stream_id: u32,
        payload: &[u8],
    ) -> Result<()> {
        let mut out = BytesMut::with_capacity(payload.len() + 64);
        let msg_len = payload.len();
        let has_ext = timestamp >= 0x00FF_FFFF;
        let ts_field = if has_ext { 0x00FF_FFFF } else { timestamp };

        let mut offset = 0usize;
        let mut first = true;
        loop {
            let chunk_len = (msg_len - offset).min(self.out_chunk_size);
            if first {
                write_basic_header(&mut out, 0, csid);
                put_u24_be(&mut out, ts_field);
                put_u24_be(&mut out, msg_len as u32);
                out.put_u8(msg_type_id);
                out.put_u32_le(msg_stream_id);
                if has_ext {
                    out.put_u32(timestamp);
                }
                first = false;
            } else {
                write_basic_header(&mut out, 3, csid);
                if has_ext {
                    out.put_u32(timestamp);
                }
            }
            out.put_slice(&payload[offset..offset + chunk_len]);
            offset += chunk_len;
            if offset >= msg_len {
                break;
            }
        }

        self.writer.write_all(&out).await?;
        self.writer.flush().await?;
        Ok(())
    }

    pub async fn write_set_chunk_size(&mut self, size: u32) -> Result<()> {
        self.write_message(2, MSG_SET_CHUNK_SIZE, 0, 0, &size.to_be_bytes())
            .await?;
        self.set_chunk_size(size as usize);
        Ok(())
    }

    pub async fn write_window_ack_size(&mut self, size: u32) -> Result<()> {
        self.write_message(2, MSG_WINDOW_ACK_SIZE, 0, 0, &size.to_be_bytes())
            .await
    }

    pub async fn write_set_peer_bandwidth(&mut self, size: u32, limit_type: u8) -> Result<()> {
        let mut buf = [0u8; 5];
        buf[..4].copy_from_slice(&size.to_be_bytes());
        buf[4] = limit_type;
        self.write_message(2, MSG_SET_PEER_BANDWIDTH, 0, 0, &buf)
            .await
    }

    pub async fn write_user_control(&mut self, event_type: u16, data: u32) -> Result<()> {
        let mut buf = [0u8; 6];
        buf[..2].copy_from_slice(&event_type.to_be_bytes());
        buf[2..6].copy_from_slice(&data.to_be_bytes());
        self.write_message(2, MSG_USER_CONTROL, 0, 0, &buf).await
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        let _ = self.writer.shutdown().await;
        Ok(())
    }
}

fn write_basic_header(out: &mut BytesMut, fmt: u8, csid: u32) {
    let f = (fmt & 0x03) << 6;
    if csid < 64 {
        out.put_u8(f | (csid as u8));
    } else if csid < 320 {
        out.put_u8(f);
        out.put_u8((csid - 64) as u8);
    } else {
        let rem = csid - 64;
        out.put_u8(f | 1);
        out.put_u8((rem & 0xFF) as u8);
        out.put_u8(((rem >> 8) & 0xFF) as u8);
    }
}

fn put_u24_be(out: &mut BytesMut, val: u32) {
    out.put_u8(((val >> 16) & 0xFF) as u8);
    out.put_u8(((val >> 8) & 0xFF) as u8);
    out.put_u8((val & 0xFF) as u8);
}
