//! TeamSpeak 3 native protocol adapter for [`univox_server_core::ServerEngine`].

pub mod commands_common;
pub mod filetransfer;
pub mod license;
pub mod query;
pub mod udp;

pub use filetransfer::{FileTransferManager, Ts3FileTransferServer};
pub use license::{ExternalLicenseProvider, LicenseProvider, SelfSignedLicenseProvider};
pub use query::{Ts3QueryConfig, Ts3QueryServer};
pub use udp::{HandshakeMode, Ts3UdpConfig, Ts3UdpServer};
