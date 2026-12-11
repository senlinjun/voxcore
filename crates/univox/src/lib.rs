//! # univox
//!
//! Pure Univox facade crate:
//!
//! - [`core`] — Unified state model, session lifecycle, events, bookkeeping, audio traits
//! - [`proto`] — Encrypted wire protocol (X25519+AES-128-EAX control/voice + file transfer)
//! - [`client`] — Native Univox driver & session (`UnivoxDriver`, `UnivoxSession`)
//! - [`rtmp`] — Pure-Rust RTMP 1.0 streaming client/server (`RtmpPublisher`, `RtmpSubscriber`)
//! - [`voice`] — Opus + jitter + 3D mixer pipeline (`voice` feature, enabled by default)

pub use univox_client as client;
pub use univox_core as core;
pub use univox_proto as proto;
pub use univox_rtmp as rtmp;
#[cfg(feature = "voice")]
pub use univox_voice as voice;

// --- univox-core re-exports ---
pub use univox_core::{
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

// --- univox-client re-exports ---
pub use univox_client::{
    RtmpStreamTicket, UnivoxConnectOptions, UnivoxDriver, UnivoxSession,
};

// --- univox-proto re-exports ---
pub use univox_proto::{ErrorCode, MemberRole};

// --- univox-rtmp re-exports ---
pub use univox_rtmp::{Amf0Value, MediaKind, RtmpMediaFrame, RtmpPublisher, RtmpSubscriber};
