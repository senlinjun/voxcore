//! Domain errors mapped cleanly to TS3 error codes.

use thiserror::Error;
use univox_ts3_proto::Ts3Error;

pub type ServerResult<T> = std::result::Result<T, ServerError>;

#[derive(Debug, Clone, Error)]
#[error("server error {code}: {msg}")]
pub struct ServerError {
    pub code: i32,
    pub msg: String,
    pub failed_permid: Option<u16>,
    pub extra: Vec<(String, String)>,
}

impl ServerError {
    pub fn new(code: i32, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            failed_permid: None,
            extra: Vec::new(),
        }
    }

    pub fn from_code(code: i32) -> Self {
        Self::new(code, Ts3Error::message(code))
    }

    pub fn permission(permid: u16) -> Self {
        Self {
            code: Ts3Error::INSUFFICIENT_CLIENT_PERMISSIONS,
            msg: Ts3Error::message(Ts3Error::INSUFFICIENT_CLIENT_PERMISSIONS).into(),
            failed_permid: Some(permid),
            extra: Vec::new(),
        }
    }

    pub fn invalid_param(msg: impl Into<String>) -> Self {
        Self::new(Ts3Error::PARAMETER_INVALID, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(Ts3Error::UNDEFINED, msg)
    }
}
