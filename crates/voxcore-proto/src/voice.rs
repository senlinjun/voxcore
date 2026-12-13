//! Encrypted UDP voice framing for VoxCore.
//!
//! Wire format:
//! - Clear header (9 bytes, authenticated as AEAD AAD):
//!   `[magic: 1B = 0x55 ('U')][session_id: 4B BE][seq: 4B BE]`
//! - Encrypted body (`Eax<Aes128>` using `DOMAIN_C2S_VOICE` or `DOMAIN_S2C_VOICE` + `seq`):
//!   - C2S inner payload: `[flags: 1B][target_kind: 1B][target_count: 1B][targets: count * 8B BE][opus...]`
//!   - S2C inner payload: `[flags: 1B][sender_id: 8B BE][opus...]`

use bytes::{BufMut, Bytes, BytesMut};

use crate::crypto::{FrameCipher, DOMAIN_C2S_VOICE, DOMAIN_S2C_VOICE, EAX_TAG_LEN};
use crate::error::{ProtoError, Result};

pub const VOICE_MAGIC: u8 = 0x55;
pub const VOICE_HEADER_LEN: usize = 9;
pub const VOICE_FLAG_EOS: u8 = 0x01;
pub const VOICE_FLAG_BIND: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VoiceTargetKind {
    Channel = 0,
    WhisperMembers = 1,
    WhisperChannels = 2,
}

impl VoiceTargetKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Channel),
            1 => Some(Self::WhisperMembers),
            2 => Some(Self::WhisperChannels),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedC2sVoice {
    pub session_id: u32,
    pub seq: u32,
    pub flags: u8,
    pub target_kind: VoiceTargetKind,
    pub targets: Vec<u64>,
    pub opus: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedS2cVoice {
    pub session_id: u32,
    pub seq: u32,
    pub flags: u8,
    pub sender_id: u64,
    pub opus: Bytes,
}

/// Parse just the 9-byte cleartext header `[magic][session_id][seq]` for routing.
pub fn parse_voice_header(datagram: &[u8]) -> Result<(u32, u32)> {
    if datagram.len() < VOICE_HEADER_LEN + EAX_TAG_LEN + 3 {
        return Err(ProtoError::InvalidFrame("voice datagram too short".into()));
    }
    if datagram[0] != VOICE_MAGIC {
        return Err(ProtoError::InvalidFrame("invalid voice magic".into()));
    }
    let session_id = u32::from_be_bytes(datagram[1..5].try_into().unwrap());
    let seq = u32::from_be_bytes(datagram[5..9].try_into().unwrap());
    Ok((session_id, seq))
}

pub fn encode_c2s_voice(
    c2s_voice_key: &[u8; 16],
    session_id: u32,
    seq: u32,
    flags: u8,
    target_kind: VoiceTargetKind,
    targets: &[u64],
    opus: &[u8],
) -> Result<Vec<u8>> {
    if targets.len() > 32 {
        return Err(ProtoError::InvalidFrame("too many whisper targets".into()));
    }
    let mut header = [0u8; VOICE_HEADER_LEN];
    header[0] = VOICE_MAGIC;
    header[1..5].copy_from_slice(&session_id.to_be_bytes());
    header[5..9].copy_from_slice(&seq.to_be_bytes());

    let mut inner = BytesMut::with_capacity(3 + targets.len() * 8 + opus.len());
    inner.put_u8(flags);
    inner.put_u8(target_kind as u8);
    inner.put_u8(targets.len() as u8);
    for &t in targets {
        inner.put_u64(t);
    }
    inner.extend_from_slice(opus);

    let cipher = FrameCipher::new(c2s_voice_key, DOMAIN_C2S_VOICE);
    let sealed = cipher.seal_at(u64::from(seq), &inner, &header)?;

    let mut out = Vec::with_capacity(VOICE_HEADER_LEN + sealed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn decode_c2s_voice(c2s_voice_key: &[u8; 16], datagram: &[u8]) -> Result<DecodedC2sVoice> {
    let (session_id, seq) = parse_voice_header(datagram)?;
    let (header, body) = datagram.split_at(VOICE_HEADER_LEN);
    let cipher = FrameCipher::new(c2s_voice_key, DOMAIN_C2S_VOICE);
    let plain = cipher.open_at(u64::from(seq), body, header)?;
    if plain.len() < 3 {
        return Err(ProtoError::InvalidFrame("c2s voice payload truncated".into()));
    }
    let flags = plain[0];
    let target_kind = VoiceTargetKind::from_u8(plain[1])
        .ok_or_else(|| ProtoError::InvalidFrame("invalid voice target kind".into()))?;
    let count = usize::from(plain[2]);
    let header_end = 3 + count * 8;
    if plain.len() < header_end {
        return Err(ProtoError::InvalidFrame("voice targets truncated".into()));
    }
    let mut targets = Vec::with_capacity(count);
    for i in 0..count {
        let start = 3 + i * 8;
        targets.push(u64::from_be_bytes(
            plain[start..start + 8].try_into().unwrap(),
        ));
    }
    let opus = Bytes::copy_from_slice(&plain[header_end..]);
    Ok(DecodedC2sVoice {
        session_id,
        seq,
        flags,
        target_kind,
        targets,
        opus,
    })
}

pub fn encode_s2c_voice(
    s2c_voice_key: &[u8; 16],
    session_id: u32,
    seq: u32,
    flags: u8,
    sender_id: u64,
    opus: &[u8],
) -> Result<Vec<u8>> {
    let mut header = [0u8; VOICE_HEADER_LEN];
    header[0] = VOICE_MAGIC;
    header[1..5].copy_from_slice(&session_id.to_be_bytes());
    header[5..9].copy_from_slice(&seq.to_be_bytes());

    let mut inner = BytesMut::with_capacity(9 + opus.len());
    inner.put_u8(flags);
    inner.put_u64(sender_id);
    inner.extend_from_slice(opus);

    let cipher = FrameCipher::new(s2c_voice_key, DOMAIN_S2C_VOICE);
    let sealed = cipher.seal_at(u64::from(seq), &inner, &header)?;

    let mut out = Vec::with_capacity(VOICE_HEADER_LEN + sealed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn decode_s2c_voice(s2c_voice_key: &[u8; 16], datagram: &[u8]) -> Result<DecodedS2cVoice> {
    let (session_id, seq) = parse_voice_header(datagram)?;
    if datagram.len() < VOICE_HEADER_LEN + EAX_TAG_LEN + 9 {
        return Err(ProtoError::InvalidFrame("s2c voice datagram too short".into()));
    }
    let (header, body) = datagram.split_at(VOICE_HEADER_LEN);
    let cipher = FrameCipher::new(s2c_voice_key, DOMAIN_S2C_VOICE);
    let plain = cipher.open_at(u64::from(seq), body, header)?;
    if plain.len() < 9 {
        return Err(ProtoError::InvalidFrame("s2c voice payload truncated".into()));
    }
    let flags = plain[0];
    let sender_id = u64::from_be_bytes(plain[1..9].try_into().unwrap());
    let opus = Bytes::copy_from_slice(&plain[9..]);
    Ok(DecodedS2cVoice {
        session_id,
        seq,
        flags,
        sender_id,
        opus,
    })
}
