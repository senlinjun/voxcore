//! Supported voice platform identifier for Univox.

use std::fmt;

/// Supported platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Platform {
    #[default]
    Univox,
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Platform::Univox => write!(f, "univox"),
        }
    }
}

impl std::str::FromStr for Platform {
    type Err = crate::error::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "univox" => Ok(Platform::Univox),
            other => Err(crate::error::Error::InvalidArgument(format!(
                "unknown platform: {other}"
            ))),
        }
    }
}
