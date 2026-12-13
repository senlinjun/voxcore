//! Supported voice platform identifier for VoxCore.

use std::fmt;

/// Supported platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Platform {
    #[default]
    VoxCore,
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Platform::VoxCore => write!(f, "voxcore"),
        }
    }
}

impl std::str::FromStr for Platform {
    type Err = crate::error::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "voxcore" => Ok(Platform::VoxCore),
            other => Err(crate::error::Error::InvalidArgument(format!(
                "unknown platform: {other}"
            ))),
        }
    }
}
