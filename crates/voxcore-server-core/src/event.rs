//! Typed server domain events broadcast to connected sessions.

use voxcore_proto::{
    ServerEvent, WireChannelInfo, WireMemberInfo, WireMessageTarget, WireRtmpStreamInfo,
    WireServerInfo,
};

#[derive(Debug, Clone)]
pub enum DomainEvent {
    ServerUpdated {
        server: WireServerInfo,
    },
    ChannelCreated {
        channel: WireChannelInfo,
        invoker_id: Option<u64>,
    },
    ChannelUpdated {
        channel: WireChannelInfo,
        invoker_id: Option<u64>,
    },
    ChannelDeleted {
        cid: u64,
        invoker_id: Option<u64>,
    },
    MemberJoined {
        member: WireMemberInfo,
    },
    MemberUpdated {
        member: WireMemberInfo,
    },
    MemberMoved {
        member_id: u64,
        from_cid: u64,
        to_cid: u64,
        invoker_id: Option<u64>,
    },
    MemberLeft {
        member_id: u64,
        cid: u64,
        reason: String,
        kicked_by: Option<u64>,
    },
    MessageReceived {
        target: WireMessageTarget,
        author_id: u64,
        author_name: String,
        text: String,
        timestamp: u64,
    },
    Poked {
        target_member_id: u64,
        from_id: u64,
        from_name: String,
        message: String,
    },
    RtmpStreamStarted {
        stream: WireRtmpStreamInfo,
    },
    RtmpStreamStopped {
        cid: u64,
        stream_id: String,
        publisher_id: u64,
        reason: String,
        forced_by: Option<u64>,
    },
    ServerShutdown {
        reason: String,
    },
}

impl DomainEvent {
    /// Project a domain event to a recipient's wire `ServerEvent` if visible to `viewer_id`.
    pub fn to_wire_for_member(&self, viewer_id: u64) -> Option<ServerEvent> {
        match self {
            Self::ServerUpdated { server } => Some(ServerEvent::ServerUpdated {
                server: server.clone(),
            }),
            Self::ChannelCreated {
                channel,
                invoker_id,
            } => Some(ServerEvent::ChannelCreated {
                channel: channel.clone(),
                invoker_id: *invoker_id,
            }),
            Self::ChannelUpdated {
                channel,
                invoker_id,
            } => Some(ServerEvent::ChannelUpdated {
                channel: channel.clone(),
                invoker_id: *invoker_id,
            }),
            Self::ChannelDeleted { cid, invoker_id } => Some(ServerEvent::ChannelDeleted {
                cid: *cid,
                invoker_id: *invoker_id,
            }),
            Self::MemberJoined { member } => {
                if member.member_id == viewer_id {
                    None
                } else {
                    Some(ServerEvent::MemberJoined {
                        member: member.clone(),
                    })
                }
            }
            Self::MemberUpdated { member } => Some(ServerEvent::MemberUpdated {
                member: member.clone(),
            }),
            Self::MemberMoved {
                member_id,
                from_cid,
                to_cid,
                invoker_id,
            } => Some(ServerEvent::MemberMoved {
                member_id: *member_id,
                from_cid: *from_cid,
                to_cid: *to_cid,
                invoker_id: *invoker_id,
            }),
            Self::MemberLeft {
                member_id,
                cid,
                reason,
                kicked_by,
            } => Some(ServerEvent::MemberLeft {
                member_id: *member_id,
                cid: *cid,
                reason: reason.clone(),
                kicked_by: *kicked_by,
            }),
            Self::MessageReceived {
                target,
                author_id,
                author_name,
                text,
                timestamp,
            } => {
                let deliver = match target {
                    WireMessageTarget::Direct(dst) => {
                        *dst == viewer_id || *author_id == viewer_id
                    }
                    _ => true,
                };
                if deliver {
                    Some(ServerEvent::MessageReceived {
                        target: target.clone(),
                        author_id: *author_id,
                        author_name: author_name.clone(),
                        text: text.clone(),
                        timestamp: *timestamp,
                    })
                } else {
                    None
                }
            }
            Self::Poked {
                target_member_id,
                from_id,
                from_name,
                message,
            } => {
                if *target_member_id == viewer_id {
                    Some(ServerEvent::Poked {
                        from_id: *from_id,
                        from_name: from_name.clone(),
                        message: message.clone(),
                    })
                } else {
                    None
                }
            }
            Self::RtmpStreamStarted { stream } => Some(ServerEvent::RtmpStreamStarted {
                stream: stream.clone(),
            }),
            Self::RtmpStreamStopped {
                cid,
                stream_id,
                publisher_id,
                reason,
                forced_by,
            } => Some(ServerEvent::RtmpStreamStopped {
                cid: *cid,
                stream_id: stream_id.clone(),
                publisher_id: *publisher_id,
                reason: reason.clone(),
                forced_by: *forced_by,
            }),
            Self::ServerShutdown { reason } => Some(ServerEvent::ServerShutdown {
                reason: reason.clone(),
            }),
        }
    }
}
