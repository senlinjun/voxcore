//! Pure VoxCore protocol error codes.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical VoxCore wire protocol error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum ErrorCode {
    Ok = 0,
    BadRequest = 400,
    Unauthorized = 401,
    Forbidden = 403,
    NotFound = 404,
    Conflict = 409,
    RateLimited = 429,
    Internal = 500,
    // RTMP channel streaming errors (4096..=4100)
    RtmpAlreadyActive = 4096,
    RtmpNotFound = 4097,
    RtmpInvalidPassword = 4098,
    RtmpDisabled = 4099,
    RtmpNotInChannel = 4100,
    // File transfer errors (4201..=4203)
    FileNotFound = 4201,
    FileTooLarge = 4202,
    InvalidFilePath = 4203,
}

impl ErrorCode {
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    pub fn from_u32(code: u32) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            400 => Self::BadRequest,
            401 => Self::Unauthorized,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            409 => Self::Conflict,
            429 => Self::RateLimited,
            500 => Self::Internal,
            4096 => Self::RtmpAlreadyActive,
            4097 => Self::RtmpNotFound,
            4098 => Self::RtmpInvalidPassword,
            4099 => Self::RtmpDisabled,
            4100 => Self::RtmpNotInChannel,
            4201 => Self::FileNotFound,
            4202 => Self::FileTooLarge,
            4203 => Self::InvalidFilePath,
            _ => return None,
        })
    }

    pub fn default_message(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::BadRequest => "bad request",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "permission denied",
            Self::NotFound => "not found",
            Self::Conflict => "conflict",
            Self::RateLimited => "rate limited",
            Self::Internal => "internal error",
            Self::RtmpAlreadyActive => "channel already has an active RTMP stream",
            Self::RtmpNotFound => "RTMP stream not found in channel",
            Self::RtmpInvalidPassword => "invalid RTMP stream password",
            Self::RtmpDisabled => "RTMP streaming is disabled on this server",
            Self::RtmpNotInChannel => "you must be in the target channel for RTMP streaming",
            Self::FileNotFound => "file not found",
            Self::FileTooLarge => "file exceeds maximum allowed size",
            Self::InvalidFilePath => "invalid file path",
        }
    }
}

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json codec error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("handshake failed: {0}")]
    Handshake(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("invalid frame: {0}")]
    InvalidFrame(String),
    #[error("connection closed")]
    Closed,
}

pub type Result<T> = std::result::Result<T, ProtoError>;
