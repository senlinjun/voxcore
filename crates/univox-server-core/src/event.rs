//! Typed domain events emitted by [`crate::engine::ServerEngine`].
//!
//! Protocol adapters (TS3 UDP, future Query/WebSocket/QUIC/media adapters)
//! subscribe to this stream and project events into wire notifications.

use crate::media::rtmp::RtmpStreamInfo;
use crate::model::{Channel, OnlineClient, ServerInfo};

/// Who triggered an action (for `invoker*` fields in notifications).
#[derive(Debug, Clone)]
pub struct InvokerInfo {
    pub clid: u16,
    pub nickname: String,
    pub uid: String,
}

/// Text message target mode (mirrors TS3 `TextMessageTargetMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextTargetMode {
    Client = 1,
    Channel = 2,
    Server = 3,
}

#[derive(Debug, Clone)]
pub enum DomainEvent {
    ClientJoined {
        client: OnlineClient,
        /// Channel the client spawned in (`ctid`).
        cid: u64,
    },
    ClientLeft {
        clid: u16,
        cldbid: u64,
        cid: u64,
        reason_id: u8,
        reason_msg: String,
        invoker: Option<InvokerInfo>,
    },
    ClientMoved {
        clid: u16,
        from_cid: u64,
        to_cid: u64,
        reason_id: u8,
        reason_msg: String,
        invoker: Option<InvokerInfo>,
    },
    ClientUpdated {
        client: OnlineClient,
        changed_keys: Vec<String>,
    },
    ChannelCreated {
        channel: Channel,
        invoker: Option<InvokerInfo>,
    },
    ChannelEdited {
        channel: Channel,
        changed_keys: Vec<String>,
        invoker: Option<InvokerInfo>,
    },
    ChannelDeleted {
        cid: u64,
        invoker: Option<InvokerInfo>,
    },
    ChannelMoved {
        cid: u64,
        new_pid: u64,
        new_order: u64,
        invoker: Option<InvokerInfo>,
    },
    TextMessage {
        target_mode: TextTargetMode,
        /// Target clid (mode 1) or cid (mode 2) or 0 (mode 3).
        target_id: u64,
        invoker: InvokerInfo,
        msg: String,
    },
    ClientPoked {
        target_clid: u16,
        invoker: InvokerInfo,
        msg: String,
    },
    ServerEdited {
        server: ServerInfo,
        changed_keys: Vec<String>,
        invoker: Option<InvokerInfo>,
    },
    PluginCommand {
        target_mode: u8,
        target_clids: Vec<u16>,
        target_cid: Option<u64>,
        invoker: InvokerInfo,
        name: String,
        data: String,
    },
    RtmpStreamStarted {
        stream: RtmpStreamInfo,
    },
    RtmpStreamStopped {
        cid: u64,
        stream_id: String,
        publisher_clid: u16,
        reason: String,
        forced_by: Option<InvokerInfo>,
    },
    ServerShutdown {
        reason: String,
    },
}
