//! Lightweight pure-VoxCore single-instance server core.

pub mod engine;
pub mod error;
pub mod event;
pub mod media;
pub mod model;
pub mod storage;

pub use engine::ServerEngine;
pub use error::{ServerError, ServerResult};
pub use event::DomainEvent;
pub use media::{
    FileTransferManager, PendingTransfer, RtmpManager, RtmpPlayTicket, RtmpPublishTicket,
    RtmpStoppedInfo, RtmpStreamInfo, TransferKind, VoicePeerSnapshot, VoiceRouter, VoiceTarget,
};
pub use model::{
    BootstrapInfo, Channel, ChannelCreateParams, ChannelEditParams, ClientAuthParams,
    ClientAuthResult, FileEntry, MemberUpdateParams, OnlineMember, ServerEditParams, ServerInfo,
};
pub use storage::memory::MemoryStore;
#[cfg(feature = "sqlite")]
pub use storage::sqlite::SqliteStore;
pub use storage::{BootstrapDefaults, PersistedState, Storage};
