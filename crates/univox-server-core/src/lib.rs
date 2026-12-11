//! Protocol-agnostic single-instance server core for Univox.

pub mod engine;
pub mod error;
pub mod event;
pub mod hooks;
pub mod media;
pub mod model;
pub mod permissions;
pub mod storage;

pub use engine::ServerEngine;
pub use error::{ServerError, ServerResult};
pub use event::{DomainEvent, InvokerInfo, TextTargetMode};
pub use hooks::ServerHook;
pub use media::{
    ChannelVoiceMeta, OutboundVoiceFrame, RtmpManager, RtmpPlayTicket, RtmpPublishTicket,
    RtmpStoppedInfo, RtmpStreamInfo, VoicePeerSnapshot, VoiceRouter, VoiceTarget,
};
pub use model::{
    base64_hash_client_uid, BanRule, BootstrapInfo, Channel, ChannelCreateParams,
    ChannelEditParams, ChannelGroup, ChannelGroupAssignment, ClientConnectParams,
    ClientConnectResult, ClientConnectionStats, ClientDbRecord, ClientUpdateParams, ComplainEntry,
    OfflineMessage, OnlineClient, Permanence, PrivilegeKey, QueryLogin, ServerEditParams,
    ServerGroup, ServerInfo, TempPassword,
};
pub use permissions::{
    all_perm_defs, permid, permid_by_name, permname_by_id, ActorContext, PermDef, PermEntry,
    PermissionEngine, PermissionStore, CGID_CHANNEL_ADMIN, CGID_GUEST, CGID_OPERATOR, CGID_VOICE,
    SGID_GUEST, SGID_NORMAL, SGID_QUERY_ADMIN, SGID_SERVER_ADMIN,
};
pub use storage::memory::MemoryStore;
#[cfg(feature = "sqlite")]
pub use storage::sqlite::SqliteStore;
pub use storage::{BootstrapDefaults, PermScope, PersistedState, Storage};
