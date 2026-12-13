//! `VoxCoreDriver` and `VoxCoreSession` implementing [`voxcore_core::Session`]
//! plus native VoxCore file-transfer, RTMP 1.0 streaming, and Whisper methods.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::broadcast;
use voxcore_core::audio::AudioCapability;
use voxcore_core::bookkeeping::{Book, BookConfig};
use voxcore_core::connect::{Capabilities, ConnectOptions, HasExtensions};
use voxcore_core::credential::Credential;
use voxcore_core::error::{Error, Result};
use voxcore_core::event::{Event, EventFilter, EventStream};
use voxcore_core::id::{ChannelId, MemberId, MessageId, RoleId, ServerId};
use voxcore_core::message::MessageContent;
use voxcore_core::model::{
    Channel, ChannelKind, ChannelOptions, ClientMoveReason, ConnectionStats, DisconnectReason,
    FileEntry, Member, MemberLeftReason, MemberState, Message, MessageTarget, OnlineState,
    Permanence, RtmpStreamInfo, Server, VoiceState,
};
use voxcore_core::platform::Platform;
use voxcore_core::session::{Driver, Session, SessionCore, SessionState};
use voxcore_core::time::Timestamp;
use voxcore_proto::{
    ClientOp, DecodedS2cVoice, MemberRole, ResponsePayload, ServerEvent, VoiceTargetKind,
    WireChannelInfo, WireFileTicket, WireMemberInfo, WireMessageTarget, WireRtmpStreamInfo,
    WireRtmpTicket, WireServerInfo,
};
use voxcore_rtmp::{RtmpPublisher, RtmpSubscriber};

use crate::connection::VoxCoreControlConn;
use crate::filetransfer;
use crate::voice::VoiceClient;

#[derive(Debug, Clone, Default)]
pub struct VoxCoreConnectOptions {
    pub server_password: Option<String>,
    pub admin_token: Option<String>,
    pub client_uid: Option<String>,
}

/// Ticket returned by [`VoxCoreSession::init_rtmp_publish`] / [`VoxCoreSession::init_rtmp_play`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtmpStreamTicket {
    pub stream_id: String,
    pub channel: ChannelId,
    pub app: String,
    pub stream_key: String,
    pub rtmp_host: String,
    pub rtmp_port: u16,
    pub rtmp_url: String,
    pub has_password: bool,
    pub publisher: Option<MemberId>,
    pub publisher_nickname: Option<String>,
    pub title: Option<String>,
    pub expires_in_secs: u64,
}

pub struct VoxCoreDriver;

#[async_trait]
impl Driver for VoxCoreDriver {
    fn platform(&self) -> Platform {
        Platform::VoxCore
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            platform: Platform::VoxCore,
            audio: if cfg!(feature = "voice") {
                AudioCapability::FullDuplex
            } else {
                AudioCapability::None
            },
            message_history: false,
            message_edit: false,
            message_delete: false,
            reactions: false,
            mentions: true,
            channel_management: true,
            server_management: true,
            role_management: true,
            file_transfer: true,
            kicks: true,
            bans: false,
        }
    }

    async fn connect(&self, opts: ConnectOptions) -> Result<Arc<dyn Session>> {
        let session = VoxCoreSession::connect(opts).await?;
        Ok(session as Arc<dyn Session>)
    }
}

pub struct VoxCoreSession {
    core: SessionCore,
    conn: Arc<VoxCoreControlConn>,
    voice: Arc<VoiceClient>,
    self_member_id: MemberId,
}

impl VoxCoreSession {
    pub async fn connect(opts: ConnectOptions) -> Result<Arc<Self>> {
        let caps = VoxCoreDriver.capabilities();
        let book = Book::new(BookConfig {
            enabled: opts.bookkeeping.enabled,
            member_states: opts.bookkeeping.member_states,
        });
        let core = SessionCore::new(caps, book);
        core.set_state(SessionState::Connecting);

        let conn = VoxCoreControlConn::connect(&opts.address).await?;
        core.set_state(SessionState::Authenticating);

        let ext = opts.ext::<VoxCoreConnectOptions>().cloned().unwrap_or_default();
        let admin_token = match (&ext.admin_token, &opts.credential) {
            (Some(t), _) => t.clone(),
            (None, Some(Credential::Token { token })) => token.clone(),
            _ => String::new(),
        };
        let nickname = opts
            .nickname
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "VoxCoreUser".into());

        let auth_resp = conn
            .request(ClientOp::Auth {
                nickname,
                server_password: ext.server_password.unwrap_or_default(),
                admin_token,
                client_uid: ext.client_uid.unwrap_or_default(),
            })
            .await?;

        let (member_id, session_id, voice_port, server, channels, members) = match auth_resp {
            ResponsePayload::AuthOk {
                member_id,
                session_id,
                voice_port,
                server,
                channels,
                members,
                ..
            } => (member_id, session_id, voice_port, server, channels, members),
            _ => return Err(Error::Other("unexpected auth response".into())),
        };

        let self_id = MemberId::from_u64(member_id);
        let voice_addr = SocketAddr::new(conn.peer_addr().ip(), voice_port);
        let voice = VoiceClient::bind(voice_addr, session_id, conn.session_keys()).await?;

        seed_book(&core.book, member_id, &server, &channels, &members);
        core.set_state(SessionState::Connected);
        core.bus.send(Event::RosterSynced);

        let session = Arc::new(Self {
            core,
            conn,
            voice,
            self_member_id: self_id,
        });

        let mut ev_rx = session.conn.subscribe_events();
        let weak = Arc::downgrade(&session);
        tokio::spawn(async move {
            loop {
                match ev_rx.recv().await {
                    Ok(ev) => {
                        let Some(sess) = weak.upgrade() else { break };
                        let closed = apply_server_event(&sess.core, sess.self_member_id.clone(), ev);
                        if closed {
                            sess.voice.close();
                            sess.conn.close();
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Ok(session)
    }

    pub fn self_member_id(&self) -> MemberId {
        self.self_member_id.clone()
    }

    pub async fn update_self(
        &self,
        nickname: Option<&str>,
        input_muted: Option<bool>,
        output_muted: Option<bool>,
    ) -> Result<()> {
        self.conn
            .request(ClientOp::UpdateSelf {
                nickname: nickname.map(ToString::to_string),
                input_muted,
                output_muted,
            })
            .await?;
        Ok(())
    }

    pub async fn set_member_role(&self, member: &MemberId, role: MemberRole) -> Result<()> {
        self.conn
            .request(ClientOp::SetMemberRole {
                member_id: member.as_u64().unwrap_or(0),
                role,
            })
            .await?;
        Ok(())
    }

    // ---- File Transfer ----

    pub async fn list_files(&self, channel: &ChannelId, path: &str) -> Result<Vec<FileEntry>> {
        match self
            .conn
            .request(ClientOp::FileList {
                cid: channel.as_u64().unwrap_or(0),
                path: path.to_string(),
            })
            .await?
        {
            ResponsePayload::FileList { entries } => Ok(entries
                .into_iter()
                .map(|e| FileEntry {
                    name: e.name,
                    is_dir: e.is_dir,
                    size: e.size,
                    modified_at: e.modified_at,
                })
                .collect()),
            _ => Err(Error::Other("unexpected file list response".into())),
        }
    }

    pub async fn make_dir(&self, channel: &ChannelId, path: &str) -> Result<()> {
        self.conn
            .request(ClientOp::FileMakeDir {
                cid: channel.as_u64().unwrap_or(0),
                path: path.to_string(),
            })
            .await?;
        Ok(())
    }

    pub async fn delete_file(&self, channel: &ChannelId, path: &str) -> Result<()> {
        self.conn
            .request(ClientOp::FileDelete {
                cid: channel.as_u64().unwrap_or(0),
                path: path.to_string(),
            })
            .await?;
        Ok(())
    }

    pub async fn rename_file(
        &self,
        channel: &ChannelId,
        old_path: &str,
        new_path: &str,
    ) -> Result<()> {
        self.conn
            .request(ClientOp::FileRename {
                cid: channel.as_u64().unwrap_or(0),
                old_path: old_path.to_string(),
                new_path: new_path.to_string(),
            })
            .await?;
        Ok(())
    }

    pub fn control_peer_addr(&self) -> SocketAddr {
        self.conn.peer_addr()
    }

    pub async fn init_upload_ticket(
        &self,
        channel: &ChannelId,
        path: &str,
        size: u64,
        overwrite: bool,
    ) -> Result<WireFileTicket> {
        match self
            .conn
            .request(ClientOp::FileInitUpload {
                cid: channel.as_u64().unwrap_or(0),
                path: path.to_string(),
                size,
                overwrite,
            })
            .await?
        {
            ResponsePayload::FileTicket { ticket } => Ok(ticket),
            _ => Err(Error::Other("unexpected file upload ticket".into())),
        }
    }

    pub async fn init_download_ticket(
        &self,
        channel: &ChannelId,
        path: &str,
    ) -> Result<WireFileTicket> {
        match self
            .conn
            .request(ClientOp::FileInitDownload {
                cid: channel.as_u64().unwrap_or(0),
                path: path.to_string(),
            })
            .await?
        {
            ResponsePayload::FileTicket { ticket } => Ok(ticket),
            _ => Err(Error::Other("unexpected file download ticket".into())),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_channel(
        &self,
        cid: u64,
        name: Option<String>,
        topic: Option<String>,
        description: Option<String>,
        password: Option<String>,
        permanent: Option<bool>,
        user_limit: Option<u64>,
        order: Option<u64>,
    ) -> Result<()> {
        self.conn
            .request(ClientOp::EditChannel {
                cid,
                name,
                topic,
                description,
                password,
                permanent,
                user_limit,
                order,
            })
            .await?;
        Ok(())
    }

    pub async fn upload_file(
        &self,
        channel: &ChannelId,
        path: &str,
        data: &[u8],
        overwrite: bool,
    ) -> Result<()> {
        let ticket = self
            .init_upload_ticket(channel, path, data.len() as u64, overwrite)
            .await?;
        filetransfer::upload_bytes(&ticket, self.conn.peer_addr(), data).await
    }

    pub async fn download_file(&self, channel: &ChannelId, path: &str) -> Result<Vec<u8>> {
        let ticket = self.init_download_ticket(channel, path).await?;
        filetransfer::download_bytes(&ticket, self.conn.peer_addr()).await
    }

    // ---- RTMP 1.0 Channel Streaming ----

    pub async fn init_rtmp_publish(
        &self,
        channel: &ChannelId,
        title: &str,
        password: Option<&str>,
    ) -> Result<RtmpStreamTicket> {
        match self
            .conn
            .request(ClientOp::RtmpPublishInit {
                cid: channel.as_u64().unwrap_or(0),
                title: title.to_string(),
                password: password.map(ToString::to_string),
            })
            .await?
        {
            ResponsePayload::RtmpTicket { ticket } => {
                Ok(ticket_from_wire(ticket, self.conn.peer_addr()))
            }
            _ => Err(Error::Other("unexpected rtmp publish ticket".into())),
        }
    }

    pub async fn publish_rtmp(
        &self,
        channel: &ChannelId,
        title: &str,
        password: Option<&str>,
    ) -> Result<(RtmpStreamTicket, RtmpPublisher)> {
        let ticket = self.init_rtmp_publish(channel, title, password).await?;
        let addr = filetransfer::resolve_transfer_addr(
            &ticket.rtmp_host,
            ticket.rtmp_port,
            self.conn.peer_addr(),
        );
        let pub_conn = RtmpPublisher::connect(&addr, &ticket.app, &ticket.stream_key)
            .await
            .map_err(|e| Error::Network(e.to_string()))?;
        Ok((ticket, pub_conn))
    }

    pub async fn init_rtmp_play(
        &self,
        channel: &ChannelId,
        password: Option<&str>,
    ) -> Result<RtmpStreamTicket> {
        match self
            .conn
            .request(ClientOp::RtmpPlayInit {
                cid: channel.as_u64().unwrap_or(0),
                password: password.map(ToString::to_string),
            })
            .await?
        {
            ResponsePayload::RtmpTicket { ticket } => {
                Ok(ticket_from_wire(ticket, self.conn.peer_addr()))
            }
            _ => Err(Error::Other("unexpected rtmp play ticket".into())),
        }
    }

    pub async fn play_rtmp(
        &self,
        channel: &ChannelId,
        password: Option<&str>,
    ) -> Result<(RtmpStreamTicket, RtmpSubscriber)> {
        let ticket = self.init_rtmp_play(channel, password).await?;
        let addr = filetransfer::resolve_transfer_addr(
            &ticket.rtmp_host,
            ticket.rtmp_port,
            self.conn.peer_addr(),
        );
        let sub_conn = RtmpSubscriber::connect(&addr, &ticket.app, &ticket.stream_key)
            .await
            .map_err(|e| Error::Network(e.to_string()))?;
        Ok((ticket, sub_conn))
    }

    pub async fn stop_rtmp_stream(&self, channel: &ChannelId, reason: Option<&str>) -> Result<()> {
        self.conn
            .request(ClientOp::RtmpStop {
                cid: channel.as_u64().unwrap_or(0),
                reason: reason.unwrap_or_default().to_string(),
            })
            .await?;
        Ok(())
    }

    pub async fn rtmp_streams(&self, channel: Option<&ChannelId>) -> Result<Vec<RtmpStreamInfo>> {
        match self
            .conn
            .request(ClientOp::RtmpList {
                cid: channel.and_then(ChannelId::as_u64),
            })
            .await?
        {
            ResponsePayload::RtmpStreams { streams } => {
                Ok(streams.into_iter().map(rtmp_info_from_wire).collect())
            }
            _ => Err(Error::Other("unexpected rtmp list response".into())),
        }
    }

    // ---- Low-level / Whisper Voice ----

    pub async fn send_raw_voice(&self, opus: &[u8]) -> Result<()> {
        self.voice
            .send_voice(0, VoiceTargetKind::Channel, &[], opus)
            .await
    }

    pub async fn send_whisper_members(&self, targets: &[MemberId], opus: &[u8]) -> Result<()> {
        let ids: Vec<u64> = targets.iter().filter_map(MemberId::as_u64).collect();
        self.voice
            .send_voice(0, VoiceTargetKind::WhisperMembers, &ids, opus)
            .await
    }

    pub async fn send_whisper_channels(&self, targets: &[ChannelId], opus: &[u8]) -> Result<()> {
        let ids: Vec<u64> = targets.iter().filter_map(ChannelId::as_u64).collect();
        self.voice
            .send_voice(0, VoiceTargetKind::WhisperChannels, &ids, opus)
            .await
    }

    pub fn subscribe_raw_voice(&self) -> broadcast::Receiver<DecodedS2cVoice> {
        self.voice.subscribe_raw()
    }

    #[cfg(feature = "voice")]
    pub fn set_listener_position(
        &self,
        pos: voxcore_voice::Vec3,
        forward: voxcore_voice::Vec3,
        up: voxcore_voice::Vec3,
    ) {
        self.voice.set_listener_position(pos, forward, up);
    }

    #[cfg(feature = "voice")]
    pub fn set_member_position(&self, member: &MemberId, pos: voxcore_voice::Vec3) {
        self.voice.set_member_position(member, pos);
    }
}

#[async_trait]
impl Session for VoxCoreSession {
    fn id(&self) -> &voxcore_core::id::SessionId {
        &self.core.id
    }

    fn platform(&self) -> Platform {
        Platform::VoxCore
    }

    fn state(&self) -> SessionState {
        self.core.state.get()
    }

    fn capabilities(&self) -> &Capabilities {
        &self.core.capabilities
    }

    fn tag(&self) -> Option<String> {
        self.core.tag.read().unwrap().clone()
    }

    fn set_tag(&self, tag: Option<String>) {
        *self.core.tag.write().unwrap() = tag;
    }

    fn events(&self) -> EventStream {
        self.core.bus.subscribe(EventFilter::default())
    }

    fn book(&self) -> Book {
        self.core.book.clone()
    }

    fn stats(&self) -> ConnectionStats {
        self.core.stats.read().unwrap().clone()
    }

    async fn disconnect(&self, message: Option<String>) -> Result<()> {
        let _ = self
            .conn
            .request(ClientOp::Disconnect {
                reason: message.clone().unwrap_or_default(),
            })
            .await;
        self.voice.close();
        self.conn.close();
        self.core.state.set(SessionState::Disconnected);
        self.core.bus.send(Event::Closed {
            reason: DisconnectReason::Requested { message },
        });
        Ok(())
    }

    async fn send_message(
        &self,
        target: MessageTarget,
        content: &MessageContent,
    ) -> Result<MessageId> {
        let wire_target = match target {
            MessageTarget::Server => WireMessageTarget::Server,
            MessageTarget::Channel(cid) => WireMessageTarget::Channel(cid.as_u64().unwrap_or(1)),
            MessageTarget::Direct(mid) => WireMessageTarget::Direct(mid.as_u64().unwrap_or(0)),
            MessageTarget::Poke(mid) => {
                self.poke(&mid, &content.plain_text()).await?;
                return Ok(MessageId::from_u64(0));
            }
            MessageTarget::Global => WireMessageTarget::Server,
        };
        self.conn
            .request(ClientOp::SendMessage {
                target: wire_target,
                text: content.plain_text(),
            })
            .await?;
        Ok(MessageId::from_u64(0))
    }

    async fn poke(&self, member: &MemberId, message: &str) -> Result<()> {
        self.conn
            .request(ClientOp::Poke {
                member_id: member.as_u64().unwrap_or(0),
                message: message.to_string(),
            })
            .await?;
        Ok(())
    }

    async fn join_voice(&self, channel: &ChannelId, password: Option<&str>) -> Result<()> {
        self.conn
            .request(ClientOp::JoinChannel {
                cid: channel.as_u64().unwrap_or(1),
                password: password.map(ToString::to_string),
            })
            .await?;
        Ok(())
    }

    async fn leave_voice(&self) -> Result<()> {
        self.join_voice(&ChannelId::from_u64(1), None).await
    }

    #[cfg(feature = "voice")]
    async fn start_sending(&self, source: Box<dyn voxcore_core::audio::AudioSource>) -> Result<()> {
        self.voice
            .start_sending(source, self.core.bus.clone(), self.self_member_id.clone())
    }

    #[cfg(feature = "voice")]
    async fn stop_sending(&self) -> Result<()> {
        self.voice.stop_sending();
        Ok(())
    }

    #[cfg(feature = "voice")]
    async fn start_receiving(&self, sink: Box<dyn voxcore_core::audio::AudioSink>) -> Result<()> {
        self.voice.start_receiving(sink, self.core.bus.clone())
    }

    #[cfg(feature = "voice")]
    async fn stop_receiving(&self) -> Result<()> {
        self.voice.stop_receiving();
        Ok(())
    }

    async fn create_channel(&self, options: ChannelOptions) -> Result<ChannelId> {
        let permanent = options.permanence == Permanence::Permanent
            || options.permanence == Permanence::SemiPermanent;
        match self
            .conn
            .request(ClientOp::CreateChannel {
                name: options.name,
                parent_id: options.parent.and_then(|c| c.as_u64()),
                topic: options.topic.unwrap_or_default(),
                description: options.description.unwrap_or_default(),
                password: options.password,
                permanent,
                user_limit: options.user_limit.unwrap_or(0),
                order: 0,
            })
            .await?
        {
            ResponsePayload::ChannelCreated { cid } => Ok(ChannelId::from_u64(cid)),
            _ => Err(Error::Other("unexpected create_channel response".into())),
        }
    }

    async fn edit_channel(&self, id: &ChannelId, options: ChannelOptions) -> Result<()> {
        let name = if options.name.is_empty() {
            None
        } else {
            Some(options.name)
        };
        let order = options
            .extra
            .get("channel_order")
            .and_then(|v| v.parse::<u64>().ok());
        self.conn
            .request(ClientOp::EditChannel {
                cid: id.as_u64().unwrap_or(0),
                name,
                topic: options.topic,
                description: options.description,
                password: options.password,
                permanent: Some(options.permanence != Permanence::Temporary),
                user_limit: options.user_limit,
                order,
            })
            .await?;
        Ok(())
    }

    async fn delete_channel(&self, id: &ChannelId, _force: bool) -> Result<()> {
        self.conn
            .request(ClientOp::DeleteChannel {
                cid: id.as_u64().unwrap_or(0),
            })
            .await?;
        Ok(())
    }

    async fn move_member(&self, member: &MemberId, channel: &ChannelId) -> Result<()> {
        self.conn
            .request(ClientOp::MoveMember {
                member_id: member.as_u64().unwrap_or(0),
                cid: channel.as_u64().unwrap_or(1),
            })
            .await?;
        Ok(())
    }

    async fn kick_member(
        &self,
        member: &MemberId,
        _from_channel: bool,
        reason: Option<&str>,
    ) -> Result<()> {
        self.conn
            .request(ClientOp::KickMember {
                member_id: member.as_u64().unwrap_or(0),
                reason: reason.unwrap_or_default().to_string(),
            })
            .await?;
        Ok(())
    }

    async fn edit_server(&self, options: &Server) -> Result<()> {
        let name = if options.name.is_empty() {
            None
        } else {
            Some(options.name.clone())
        };
        let max_clients = if options.member_limit == 0 {
            None
        } else {
            Some(options.member_limit as u32)
        };
        self.conn
            .request(ClientOp::EditServer {
                name,
                welcome_message: options.host_message.clone(),
                max_clients,
            })
            .await?;
        Ok(())
    }
}

fn channel_from_wire(c: &WireChannelInfo) -> Channel {
    let mut ch = Channel {
        id: ChannelId::from_u64(c.cid),
        server_id: ServerId::from_u64(1),
        kinds: 0,
        name: c.name.clone(),
        topic: (!c.topic.is_empty()).then(|| c.topic.clone()),
        description: (!c.description.is_empty()).then(|| c.description.clone()),
        parent_id: c.parent_id.map(ChannelId::from_u64),
        order: c.order,
        position: 0,
        password_protected: c.password_protected,
        user_limit: c.user_limit,
        is_default: c.is_default,
        permanence: if c.permanent {
            Permanence::Permanent
        } else {
            Permanence::Temporary
        },
        extra: Default::default(),
    };
    ch.set_kind(ChannelKind::Voice, true);
    ch.set_kind(ChannelKind::Text, true);
    ch
}

fn member_from_wire(m: &WireMemberInfo) -> (Member, MemberState, VoiceState) {
    let id = MemberId::from_u64(m.member_id);
    let cid = ChannelId::from_u64(m.cid);
    let mut extra = std::collections::BTreeMap::new();
    if !m.uid.is_empty() {
        extra.insert("uid".into(), m.uid.clone());
    }
    extra.insert(
        "role".into(),
        match m.role {
            MemberRole::Admin => "admin",
            MemberRole::Member => "member",
        }
        .into(),
    );
    let role_ids = if m.role == MemberRole::Admin {
        vec![RoleId::from_u64(1)]
    } else {
        vec![]
    };
    let member = Member {
        id: id.clone(),
        server_id: ServerId::from_u64(1),
        nickname: m.nickname.clone(),
        avatar: None,
        is_bot: false,
        online: OnlineState::Online,
        role_ids,
        channel_id: Some(cid.clone()),
        joined_at: Some(Timestamp::from_unix_secs(m.joined_at as i64)),
        extra,
    };
    let state = MemberState {
        input_muted: m.input_muted,
        output_muted: m.output_muted,
        ..Default::default()
    };
    let vs = VoiceState {
        member_id: id,
        channel_id: Some(cid),
        self_mute: m.input_muted,
        self_deaf: m.output_muted,
        speaking: false,
    };
    (member, state, vs)
}

fn server_from_wire(s: &WireServerInfo) -> Server {
    Server {
        id: ServerId::from_u64(1),
        name: s.name.clone(),
        icon: None,
        description: None,
        host_message: (!s.welcome_message.is_empty()).then(|| s.welcome_message.clone()),
        host_message_mode: None,
        member_count: u64::from(s.online_clients),
        member_limit: u64::from(s.max_clients),
        created_at: None,
        version: Some("voxcore-1".into()),
        platform: Some("voxcore".into()),
        region: None,
        extra: Default::default(),
    }
}

fn rtmp_info_from_wire(s: WireRtmpStreamInfo) -> RtmpStreamInfo {
    RtmpStreamInfo {
        stream_id: s.stream_id,
        channel: ChannelId::from_u64(s.cid),
        publisher: MemberId::from_u64(s.publisher_id),
        publisher_dbid: s.publisher_id,
        publisher_uid: s.publisher_uid,
        publisher_nickname: s.publisher_nickname,
        title: s.title,
        has_password: s.has_password,
        viewer_count: s.viewer_count,
        started_at: s.started_at,
    }
}

fn ticket_from_wire(t: WireRtmpTicket, control_peer: SocketAddr) -> RtmpStreamTicket {
    let trimmed = t.rtmp_host.trim();
    let (rtmp_host, rtmp_url) = if trimmed.is_empty() || trimmed == "0.0.0.0" || trimmed == "::" {
        let host = control_peer.ip().to_string();
        let url = if host.contains(':') && !host.starts_with('[') {
            format!("rtmp://[{host}]:{}/{}/{}", t.rtmp_port, t.app, t.stream_key)
        } else {
            format!("rtmp://{host}:{}/{}/{}", t.rtmp_port, t.app, t.stream_key)
        };
        (host, url)
    } else {
        (t.rtmp_host, t.rtmp_url)
    };
    RtmpStreamTicket {
        stream_id: t.stream_id,
        channel: ChannelId::from_u64(t.cid),
        app: t.app,
        stream_key: t.stream_key,
        rtmp_host,
        rtmp_port: t.rtmp_port,
        rtmp_url,
        has_password: t.has_password,
        publisher: t.publisher_id.map(MemberId::from_u64),
        publisher_nickname: t.publisher_nickname,
        title: t.title,
        expires_in_secs: t.expires_in_secs,
    }
}

fn seed_book(
    book: &Book,
    self_id: u64,
    server: &WireServerInfo,
    channels: &[WireChannelInfo],
    members: &[WireMemberInfo],
) {
    let self_member_id = MemberId::from_u64(self_id);
    book.with_mut(|b| {
        b.server = Some(server_from_wire(server));
        for ch in channels {
            let c = channel_from_wire(ch);
            b.channels.insert(c.id.clone(), c);
        }
        for m in members {
            let (member, state, vs) = member_from_wire(m);
            if member.id == self_member_id {
                b.self_member.member_id = Some(self_member_id.clone());
                b.self_member.server_id = Some(ServerId::from_u64(1));
                b.self_member.channel_id = member.channel_id.clone();
                b.self_member.nickname = member.nickname.clone();
                b.self_member.state = state.clone();
            }
            b.members.insert(member.id.clone(), member);
            if book.config().member_states {
                b.member_states.insert(vs.member_id.clone(), state);
                b.voice_states.insert(vs.member_id.clone(), vs);
            }
        }
    });
}

fn apply_server_event(core: &SessionCore, self_id: MemberId, ev: ServerEvent) -> bool {
    match ev {
        ServerEvent::ServerUpdated { server } => {
            let s = server_from_wire(&server);
            core.book.with_mut(|b| b.server = Some(s.clone()));
            core.bus.send(Event::ServerUpdated { server: s });
            false
        }
        ServerEvent::ChannelCreated { channel, .. } => {
            let ch = channel_from_wire(&channel);
            core.book
                .with_mut(|b| b.channels.insert(ch.id.clone(), ch.clone()));
            core.bus.send(Event::ChannelCreated { channel: ch });
            false
        }
        ServerEvent::ChannelUpdated { channel, .. } => {
            let ch = channel_from_wire(&channel);
            core.book
                .with_mut(|b| b.channels.insert(ch.id.clone(), ch.clone()));
            core.bus.send(Event::ChannelUpdated { channel: ch });
            false
        }
        ServerEvent::ChannelDeleted { cid, .. } => {
            let id = ChannelId::from_u64(cid);
            core.book.with_mut(|b| b.channels.remove(&id));
            core.bus.send(Event::ChannelDeleted { id });
            false
        }
        ServerEvent::MemberJoined { member } => {
            let (mem, st, vs) = member_from_wire(&member);
            core.book.with_mut(|b| {
                b.members.insert(mem.id.clone(), mem.clone());
                if core.book.config().member_states {
                    b.member_states.insert(mem.id.clone(), st);
                    b.voice_states.insert(mem.id.clone(), vs);
                }
            });
            if let Some(ref cid) = mem.channel_id {
                core.bus.send(Event::MemberVoiceJoined {
                    member: mem.id.clone(),
                    channel: cid.clone(),
                });
            }
            core.bus.send(Event::MemberJoined { member: mem });
            false
        }
        ServerEvent::MemberUpdated { member } => {
            let (mem, st, vs) = member_from_wire(&member);
            core.book.with_mut(|b| {
                b.members.insert(mem.id.clone(), mem.clone());
                if mem.id == self_id {
                    b.self_member.nickname = mem.nickname.clone();
                    b.self_member.state = st.clone();
                }
                if core.book.config().member_states {
                    b.member_states.insert(mem.id.clone(), st);
                    b.voice_states.insert(mem.id.clone(), vs);
                }
            });
            core.bus.send(Event::MemberUpdated { member: mem });
            false
        }
        ServerEvent::MemberMoved {
            member_id,
            to_cid,
            invoker_id,
            ..
        } => {
            let mid = MemberId::from_u64(member_id);
            let ch = ChannelId::from_u64(to_cid);
            core.book.with_mut(|b| {
                if let Some(m) = b.members.get_mut(&mid) {
                    m.channel_id = Some(ch.clone());
                }
                if mid == self_id {
                    b.self_member.channel_id = Some(ch.clone());
                }
                if let Some(vs) = b.voice_states.get_mut(&mid) {
                    vs.channel_id = Some(ch.clone());
                }
            });
            if mid == self_id {
                core.bus.send(Event::SelfVoiceJoined {
                    channel: ch.clone(),
                });
            } else {
                core.bus.send(Event::MemberVoiceJoined {
                    member: mid.clone(),
                    channel: ch.clone(),
                });
            }
            core.bus.send(Event::ClientMoved {
                member: mid,
                channel: ch,
                invoker: invoker_id.map(MemberId::from_u64),
                reason: ClientMoveReason::Moved,
            });
            false
        }
        ServerEvent::MemberLeft {
            member_id,
            cid,
            reason,
            kicked_by,
        } => {
            let mid = MemberId::from_u64(member_id);
            if mid == self_id {
                let disc_reason = if let Some(inv) = kicked_by {
                    DisconnectReason::Kicked {
                        by: Some(inv.to_string()),
                        message: Some(reason),
                    }
                } else {
                    DisconnectReason::Requested {
                        message: (!reason.is_empty()).then_some(reason),
                    }
                };
                core.state.set(SessionState::Disconnected);
                core.bus.send(Event::Closed {
                    reason: disc_reason,
                });
                return true;
            }
            core.book.with_mut(|b| {
                b.members.remove(&mid);
                b.member_states.remove(&mid);
                b.voice_states.remove(&mid);
            });
            let left_reason = if let Some(inv) = kicked_by {
                core.bus.send(Event::MemberKicked {
                    id: mid.clone(),
                    by: Some(MemberId::from_u64(inv)),
                    reason: (!reason.is_empty()).then(|| reason.clone()),
                });
                MemberLeftReason::ServerKicked {
                    by: Some(MemberId::from_u64(inv)),
                    message: reason,
                }
            } else {
                MemberLeftReason::Quit
            };
            core.bus.send(Event::MemberVoiceLeft {
                member: mid.clone(),
                channel: ChannelId::from_u64(cid),
            });
            core.bus.send(Event::MemberLeft {
                id: mid,
                reason: left_reason,
            });
            false
        }
        ServerEvent::MessageReceived {
            target,
            author_id,
            author_name,
            text,
            timestamp,
        } => {
            let msg_target = match target {
                WireMessageTarget::Server => MessageTarget::Server,
                WireMessageTarget::Channel(cid) => {
                    MessageTarget::Channel(ChannelId::from_u64(cid))
                }
                WireMessageTarget::Direct(uid) => MessageTarget::Direct(MemberId::from_u64(uid)),
            };
            let message = Message {
                id: MessageId::from_u64(timestamp),
                target: Some(msg_target),
                author: Some(MemberId::from_u64(author_id)),
                author_name,
                content: text,
                created_at: Some(Timestamp::from_unix_secs(timestamp as i64)),
                extra: Default::default(),
            };
            core.bus.send(Event::MessageCreated { message });
            false
        }
        ServerEvent::Poked {
            from_id,
            from_name,
            message,
        } => {
            let msg = Message {
                id: MessageId::from_u64(0),
                target: Some(MessageTarget::Poke(self_id)),
                author: Some(MemberId::from_u64(from_id)),
                author_name: from_name,
                content: message,
                created_at: None,
                extra: Default::default(),
            };
            core.bus.send(Event::MessageCreated { message: msg });
            false
        }
        ServerEvent::RtmpStreamStarted { stream } => {
            core.bus.send(Event::RtmpStreamStarted {
                stream: rtmp_info_from_wire(stream),
            });
            false
        }
        ServerEvent::RtmpStreamStopped {
            cid,
            stream_id,
            publisher_id,
            reason,
            forced_by,
        } => {
            core.bus.send(Event::RtmpStreamStopped {
                channel: ChannelId::from_u64(cid),
                stream_id,
                publisher: MemberId::from_u64(publisher_id),
                reason,
                forced_by: forced_by.map(MemberId::from_u64),
            });
            false
        }
        ServerEvent::ServerShutdown { reason } => {
            core.state.set(SessionState::Disconnected);
            let disc_reason = if reason == "connection lost" {
                DisconnectReason::Network(reason)
            } else {
                DisconnectReason::ServerStop
            };
            core.bus.send(Event::Closed {
                reason: disc_reason,
            });
            true
        }
    }
}
