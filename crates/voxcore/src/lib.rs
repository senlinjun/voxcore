//! # voxcore
//!
//! Pure VoxCore facade crate:
//!
//! - [`core`] — Unified state model, session lifecycle, events, bookkeeping, audio traits
//! - [`proto`] — Encrypted wire protocol (X25519+AES-128-EAX control/voice + file transfer)
//! - [`client`] — Native VoxCore driver & session (`VoxCoreDriver`, `VoxCoreSession`)
//! - [`rtmp`] — Pure-Rust RTMP 1.0 streaming client/server (`RtmpPublisher`, `RtmpSubscriber`)
//! - [`voice`] — Opus + jitter + 3D mixer pipeline (`voice` feature, enabled by default)

pub use voxcore_client as client;
pub use voxcore_core as core;
pub use voxcore_proto as proto;
pub use voxcore_rtmp as rtmp;
#[cfg(feature = "voice")]
pub use voxcore_voice as voice;

// --- voxcore-core re-exports ---
pub use voxcore_core::{
    audio::{AudioCapability, AudioFormat, AudioPacket, AudioSink, AudioSource},
    bookkeeping::{Book, BookConfig, PropertyChange},
    connect::{
        BookkeepingConfig, Capabilities, ConnectOptions, InitialChannel, InitialState,
        NetworkConfig, ReconnectPolicy, SessionRequest,
    },
    credential::{Credential, CredentialProvider, CredentialStore},
    error::{Error, Result},
    event::{CallbackHandle, Category, Event, EventBus, EventFilter, EventStream, RawEvent},
    id::{ChannelId, DbId, MemberId, MessageId, RoleId, ServerId, SessionId},
    message::{Attachment, MessageContent, RichText, Span},
    model::{
        Channel, ChannelKind, ChannelOptions, ConnectionStats, DisconnectReason, FileEntry,
        HostMessageMode, Member, MemberState, Message, MessageTarget, OnlineState, Permanence,
        Role, RtmpStreamInfo, SelfMember, Server, VoiceState,
    },
    platform::Platform,
    ratelimit::{RateLimiter, RateLimits, TokenBucket},
    session::{Driver, Session, SessionCore, SessionManager, StateCell},
};

// --- voxcore-client re-exports ---
pub use voxcore_client::{
    RtmpStreamTicket, VoxCoreConnectOptions, VoxCoreDriver, VoxCoreSession,
};

// --- voxcore-proto re-exports ---
pub use voxcore_proto::{ErrorCode, MemberRole};

// --- voxcore-rtmp re-exports ---
pub use voxcore_rtmp::{Amf0Value, MediaKind, RtmpMediaFrame, RtmpPublisher, RtmpSubscriber};
