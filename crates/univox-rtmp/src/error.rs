use thiserror::Error;

#[derive(Debug, Error)]
pub enum RtmpError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("rtmp handshake error: {0}")]
    Handshake(String),
    #[error("rtmp protocol error: {0}")]
    Protocol(String),
    #[error("amf0 decode/encode error: {0}")]
    Amf0(String),
    #[error("rtmp rejected: {0}")]
    Rejected(String),
    #[error("rtmp connection closed")]
    Closed,
}

pub type Result<T> = std::result::Result<T, RtmpError>;
