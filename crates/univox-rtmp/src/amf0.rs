//! Minimal, compliant AMF0 encoder & decoder for RTMP 1.0 command/data messages.

use bytes::{Buf, BufMut, BytesMut};

use crate::error::{Result, RtmpError};

const MARKER_NUMBER: u8 = 0x00;
const MARKER_BOOLEAN: u8 = 0x01;
const MARKER_STRING: u8 = 0x02;
const MARKER_OBJECT: u8 = 0x03;
const MARKER_NULL: u8 = 0x05;
const MARKER_UNDEFINED: u8 = 0x06;
const MARKER_ECMA_ARRAY: u8 = 0x08;
const MARKER_OBJECT_END: u8 = 0x09;
const MARKER_STRICT_ARRAY: u8 = 0x0A;

#[derive(Debug, Clone, PartialEq)]
pub enum Amf0Value {
    Number(f64),
    Boolean(bool),
    String(String),
    Object(Vec<(String, Amf0Value)>),
    Null,
    Undefined,
    EcmaArray(Vec<(String, Amf0Value)>),
    StrictArray(Vec<Amf0Value>),
}

impl Amf0Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Amf0Value::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_number(&self) -> Option<f64> {
        match self {
            Amf0Value::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn get_prop(&self, key: &str) -> Option<&Amf0Value> {
        match self {
            Amf0Value::Object(props) | Amf0Value::EcmaArray(props) => {
                props.iter().find(|(k, _)| k == key).map(|(_, v)| v)
            }
            _ => None,
        }
    }
}

pub fn encode_values(values: &[Amf0Value]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    for v in values {
        encode_value(v, &mut buf);
    }
    buf.to_vec()
}

pub fn encode_value(val: &Amf0Value, out: &mut BytesMut) {
    match val {
        Amf0Value::Number(n) => {
            out.put_u8(MARKER_NUMBER);
            out.put_f64(*n);
        }
        Amf0Value::Boolean(b) => {
            out.put_u8(MARKER_BOOLEAN);
            out.put_u8(u8::from(*b));
        }
        Amf0Value::String(s) => {
            out.put_u8(MARKER_STRING);
            let bytes = s.as_bytes();
            let len = bytes.len().min(u16::MAX as usize) as u16;
            out.put_u16(len);
            out.put_slice(&bytes[..len as usize]);
        }
        Amf0Value::Object(props) => {
            out.put_u8(MARKER_OBJECT);
            encode_props(props, out);
        }
        Amf0Value::Null => out.put_u8(MARKER_NULL),
        Amf0Value::Undefined => out.put_u8(MARKER_UNDEFINED),
        Amf0Value::EcmaArray(props) => {
            out.put_u8(MARKER_ECMA_ARRAY);
            out.put_u32(props.len() as u32);
            encode_props(props, out);
        }
        Amf0Value::StrictArray(items) => {
            out.put_u8(MARKER_STRICT_ARRAY);
            out.put_u32(items.len() as u32);
            for item in items {
                encode_value(item, out);
            }
        }
    }
}

fn encode_props(props: &[(String, Amf0Value)], out: &mut BytesMut) {
    for (k, v) in props {
        let kb = k.as_bytes();
        let len = kb.len().min(u16::MAX as usize) as u16;
        out.put_u16(len);
        out.put_slice(&kb[..len as usize]);
        encode_value(v, out);
    }
    out.put_u16(0);
    out.put_u8(MARKER_OBJECT_END);
}

pub fn decode_values(mut data: &[u8]) -> Result<Vec<Amf0Value>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        out.push(decode_one(&mut data)?);
    }
    Ok(out)
}

fn decode_short_str(data: &mut &[u8]) -> Result<String> {
    if data.remaining() < 2 {
        return Err(RtmpError::Amf0("truncated string length".into()));
    }
    let len = data.get_u16() as usize;
    if data.remaining() < len {
        return Err(RtmpError::Amf0("truncated string payload".into()));
    }
    let slice = &data[..len];
    data.advance(len);
    String::from_utf8(slice.to_vec()).map_err(|e| RtmpError::Amf0(format!("utf8: {e}")))
}

fn decode_props(data: &mut &[u8]) -> Result<Vec<(String, Amf0Value)>> {
    let mut props = Vec::new();
    loop {
        if data.remaining() < 2 {
            return Err(RtmpError::Amf0("truncated object property key".into()));
        }
        let key_len = data.get_u16() as usize;
        if key_len == 0 {
            if !data.is_empty() && data[0] == MARKER_OBJECT_END {
                data.advance(1);
                break;
            }
            return Err(RtmpError::Amf0("missing object end marker".into()));
        }
        if data.remaining() < key_len {
            return Err(RtmpError::Amf0("truncated object key payload".into()));
        }
        let key = String::from_utf8(data[..key_len].to_vec())
            .map_err(|e| RtmpError::Amf0(format!("utf8 key: {e}")))?;
        data.advance(key_len);
        let val = decode_one(data)?;
        props.push((key, val));
    }
    Ok(props)
}

fn decode_one(data: &mut &[u8]) -> Result<Amf0Value> {
    if data.is_empty() {
        return Err(RtmpError::Amf0("unexpected EOF".into()));
    }
    let marker = data.get_u8();
    match marker {
        MARKER_NUMBER => {
            if data.remaining() < 8 {
                return Err(RtmpError::Amf0("truncated number".into()));
            }
            Ok(Amf0Value::Number(data.get_f64()))
        }
        MARKER_BOOLEAN => {
            if data.remaining() < 1 {
                return Err(RtmpError::Amf0("truncated boolean".into()));
            }
            Ok(Amf0Value::Boolean(data.get_u8() != 0))
        }
        MARKER_STRING => Ok(Amf0Value::String(decode_short_str(data)?)),
        MARKER_OBJECT => Ok(Amf0Value::Object(decode_props(data)?)),
        MARKER_NULL => Ok(Amf0Value::Null),
        MARKER_UNDEFINED => Ok(Amf0Value::Undefined),
        MARKER_ECMA_ARRAY => {
            if data.remaining() < 4 {
                return Err(RtmpError::Amf0("truncated ecma array count".into()));
            }
            data.advance(4);
            Ok(Amf0Value::EcmaArray(decode_props(data)?))
        }
        MARKER_STRICT_ARRAY => {
            if data.remaining() < 4 {
                return Err(RtmpError::Amf0("truncated strict array count".into()));
            }
            let count = data.get_u32() as usize;
            let mut items = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                items.push(decode_one(data)?);
            }
            Ok(Amf0Value::StrictArray(items))
        }
        other => Err(RtmpError::Amf0(format!("unsupported AMF0 marker 0x{other:02x}"))),
    }
}
