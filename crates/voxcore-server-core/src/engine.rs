//! Core state engine for VoxCore (`ServerEngine`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, RwLock};
use voxcore_proto::{
    hash_password, random_token, ErrorCode, MemberRole, ResponsePayload, WireFileTicket,
    WireMessageTarget,
};

use crate::error::{ServerError, ServerResult};
use crate::event::DomainEvent;
use crate::media::{
    FileTransferManager, RtmpManager, RtmpPlayTicket, RtmpPublishTicket, RtmpStoppedInfo,
    RtmpStreamInfo, VoicePeerSnapshot, VoiceRouter,
};
use crate::model::{
    BootstrapInfo, Channel, ChannelCreateParams, ChannelEditParams, ClientAuthParams,
    ClientAuthResult, FileEntry, MemberUpdateParams, OnlineMember, ServerEditParams, ServerInfo,
};
use crate::storage::{BootstrapDefaults, Storage};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct EngineState {
    server: ServerInfo,
    bootstrap_admin_token: String,
    channels: HashMap<u64, Channel>,
    next_cid: u64,
    members: HashMap<u64, OnlineMember>,
    next_member_id: u64,
    next_session_id: u32,
}

impl EngineState {
    fn default_cid(&self) -> u64 {
        self.channels
            .values()
            .find(|c| c.is_default)
            .map(|c| c.cid)
            .unwrap_or(1)
    }

    fn require_member(&self, member_id: u64) -> ServerResult<&OnlineMember> {
        self.members
            .get(&member_id)
            .ok_or_else(|| ServerError::unauthorized("session not authenticated"))
    }

    fn require_admin(&self, member_id: u64) -> ServerResult<&OnlineMember> {
        let m = self.require_member(member_id)?;
        if m.role != MemberRole::Admin {
            return Err(ServerError::forbidden("admin permission required"));
        }
        Ok(m)
    }

    fn require_channel(&self, cid: u64) -> ServerResult<&Channel> {
        self.channels
            .get(&cid)
            .ok_or_else(|| ServerError::not_found(format!("channel {cid} not found")))
    }

    fn channel_member_count(&self, cid: u64) -> u64 {
        self.members.values().filter(|m| m.cid == cid).count() as u64
    }

    fn check_channel_file_access(&self, member_id: u64, cid: u64) -> ServerResult<()> {
        let member = self.require_member(member_id)?;
        let ch = self.require_channel(cid)?;
        if !ch.password_hash.is_empty() && member.cid != cid && member.role != MemberRole::Admin {
            return Err(ServerError::forbidden(
                "join password-protected channel to access its files",
            ));
        }
        Ok(())
    }

    fn sorted_channels_wire(&self) -> Vec<voxcore_proto::WireChannelInfo> {
        let mut chs: Vec<&Channel> = self.channels.values().collect();
        chs.sort_by_key(|c| (c.order, c.cid));
        chs.into_iter().map(Channel::to_wire).collect()
    }

    fn sorted_members_wire(&self) -> Vec<voxcore_proto::WireMemberInfo> {
        let mut ms: Vec<&OnlineMember> = self.members.values().collect();
        ms.sort_by_key(|m| m.member_id);
        ms.into_iter().map(OnlineMember::to_wire).collect()
    }

    fn sync_voice_peer(&self, router: &VoiceRouter, member_id: u64) {
        if let Some(m) = self.members.get(&member_id) {
            router.upsert_peer(VoicePeerSnapshot {
                member_id: m.member_id,
                session_id: m.session_id,
                cid: m.cid,
                input_muted: m.input_muted,
                output_muted: m.output_muted,
            });
        }
    }
}

pub struct ServerEngine {
    store: Arc<dyn Storage>,
    state: RwLock<EngineState>,
    events_tx: broadcast::Sender<Arc<DomainEvent>>,
    voice: Arc<VoiceRouter>,
    files: Arc<FileTransferManager>,
    rtmp: Arc<RtmpManager>,
}

impl ServerEngine {
    pub async fn start(
        store: Arc<dyn Storage>,
        defaults: BootstrapDefaults,
        files_dir: impl Into<PathBuf>,
    ) -> ServerResult<Arc<Self>> {
        let persisted = store.bootstrap(&defaults).await?;
        let mut channels = HashMap::new();
        let mut max_cid = 1u64;
        for ch in persisted.channels {
            max_cid = max_cid.max(ch.cid);
            channels.insert(ch.cid, ch);
        }
        let bootstrap_admin_token = persisted.bootstrap_admin_token.unwrap_or_default();

        let (events_tx, _) = broadcast::channel(512);
        let voice = Arc::new(VoiceRouter::new());
        let files = Arc::new(FileTransferManager::new(files_dir));
        let rtmp = Arc::new(RtmpManager::new(Some(events_tx.clone())));

        Ok(Arc::new(Self {
            store,
            state: RwLock::new(EngineState {
                server: persisted.server,
                bootstrap_admin_token,
                channels,
                next_cid: max_cid + 1,
                members: HashMap::new(),
                next_member_id: 1,
                next_session_id: 1,
            }),
            events_tx,
            voice,
            files,
            rtmp,
        }))
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<Arc<DomainEvent>> {
        self.events_tx.subscribe()
    }

    pub fn voice_router(&self) -> &Arc<VoiceRouter> {
        &self.voice
    }

    pub fn file_manager(&self) -> &Arc<FileTransferManager> {
        &self.files
    }

    pub fn rtmp_manager(&self) -> &Arc<RtmpManager> {
        &self.rtmp
    }

    pub async fn bootstrap_info(&self) -> BootstrapInfo {
        let st = self.state.read().await;
        BootstrapInfo {
            server_uid: st.server.uid.clone(),
            admin_token: st.bootstrap_admin_token.clone(),
        }
    }

    fn emit(&self, ev: DomainEvent) {
        let _ = self.events_tx.send(Arc::new(ev));
    }

    fn emit_rtmp_stopped(&self, info: RtmpStoppedInfo) {
        self.emit(DomainEvent::RtmpStreamStopped {
            cid: info.cid,
            stream_id: info.stream_id,
            publisher_id: info.publisher_id,
            reason: info.reason,
            forced_by: info.forced_by,
        });
    }

    async fn cleanup_empty_temp_channel(&self, cid: u64) {
        let removed = {
            let mut st = self.state.write().await;
            let should_remove = st
                .channels
                .get(&cid)
                .is_some_and(|c| !c.is_default && !c.permanent)
                && st.channel_member_count(cid) == 0;
            if should_remove {
                st.channels.remove(&cid)
            } else {
                None
            }
        };
        if let Some(ch) = removed {
            if let Some(stopped) = self
                .rtmp
                .stop_channel_stream(ch.cid, "temporary channel closed", None)
            {
                self.emit_rtmp_stopped(stopped);
            }
            self.files.delete_channel_dir(ch.cid);
            let _ = self.store.delete_channel(ch.cid).await;
            self.emit(DomainEvent::ChannelDeleted {
                cid: ch.cid,
                invoker_id: None,
            });
        }
    }

    pub async fn authenticate(&self, params: ClientAuthParams) -> ServerResult<ClientAuthResult> {
        let nickname = params.nickname.trim().to_string();
        if nickname.is_empty() {
            return Err(ServerError::bad_request("nickname must not be empty"));
        }

        let mut st = self.state.write().await;
        if st.members.len() as u32 >= st.server.max_clients {
            return Err(ServerError::with_message(
                ErrorCode::Conflict,
                "server client limit reached",
            ));
        }

        if !st.server.password_hash.is_empty() {
            let provided = if params.server_password.is_empty() {
                String::new()
            } else {
                hash_password(&params.server_password)
            };
            if provided != st.server.password_hash {
                return Err(ServerError::unauthorized("invalid server password"));
            }
        }

        let role = if !params.admin_token.is_empty()
            && !st.server.admin_token_hash.is_empty()
            && hash_password(&params.admin_token) == st.server.admin_token_hash
        {
            MemberRole::Admin
        } else {
            MemberRole::Member
        };

        let member_id = st.next_member_id;
        st.next_member_id += 1;
        let session_id = st.next_session_id;
        st.next_session_id = st.next_session_id.wrapping_add(1).max(1);

        let default_cid = st.default_cid();
        let uid = if params.client_uid.trim().is_empty() {
            random_token(12)
        } else {
            params.client_uid.trim().to_string()
        };

        let member = OnlineMember {
            member_id,
            session_id,
            uid,
            nickname,
            cid: default_cid,
            role,
            input_muted: false,
            output_muted: false,
            peer_ip: params.peer_ip,
            joined_at: unix_now(),
        };
        st.members.insert(member_id, member.clone());
        st.sync_voice_peer(&self.voice, member_id);

        let online_count = st.members.len() as u32;
        let server = st.server.to_wire(online_count);
        let channels = st.sorted_channels_wire();
        let members = st.sorted_members_wire();
        drop(st);

        let rtmp_streams = self.rtmp.list_streams(None);
        self.emit(DomainEvent::MemberJoined {
            member: member.to_wire(),
        });

        Ok(ClientAuthResult {
            member,
            server,
            channels,
            members,
            rtmp_streams,
        })
    }

    pub async fn disconnect(&self, member_id: u64, reason: &str) {
        let removed = {
            let mut st = self.state.write().await;
            st.members.remove(&member_id)
        };
        let Some(member) = removed else {
            return;
        };

        self.voice.remove_peer(member_id);
        for stopped in self.rtmp.handle_member_disconnected(member_id, reason) {
            self.emit_rtmp_stopped(stopped);
        }

        self.emit(DomainEvent::MemberLeft {
            member_id,
            cid: member.cid,
            reason: reason.to_string(),
            kicked_by: None,
        });
        self.cleanup_empty_temp_channel(member.cid).await;
    }

    pub async fn snapshot(&self, member_id: u64) -> ServerResult<ResponsePayload> {
        let st = self.state.read().await;
        st.require_member(member_id)?;
        let online = st.members.len() as u32;
        let server = st.server.to_wire(online);
        let channels = st.sorted_channels_wire();
        let members = st.sorted_members_wire();
        drop(st);

        let rtmp_streams = self.rtmp.list_streams(None);
        Ok(ResponsePayload::Snapshot {
            server,
            channels,
            members,
            rtmp_streams,
        })
    }

    pub async fn update_self(
        &self,
        member_id: u64,
        params: MemberUpdateParams,
    ) -> ServerResult<()> {
        let updated = {
            let mut st = self.state.write().await;
            let member = st
                .members
                .get_mut(&member_id)
                .ok_or_else(|| ServerError::unauthorized("session not authenticated"))?;
            if let Some(nick) = params.nickname {
                let t = nick.trim();
                if t.is_empty() {
                    return Err(ServerError::bad_request("nickname must not be empty"));
                }
                member.nickname = t.to_string();
            }
            if let Some(m) = params.input_muted {
                member.input_muted = m;
            }
            if let Some(m) = params.output_muted {
                member.output_muted = m;
            }
            let wire = member.to_wire();
            st.sync_voice_peer(&self.voice, member_id);
            wire
        };

        self.emit(DomainEvent::MemberUpdated { member: updated });
        Ok(())
    }

    pub async fn edit_server(
        &self,
        member_id: u64,
        params: ServerEditParams,
    ) -> ServerResult<()> {
        let (server_info, wire) = {
            let mut st = self.state.write().await;
            st.require_admin(member_id)?;
            if let Some(name) = params.name {
                let t = name.trim();
                if t.is_empty() {
                    return Err(ServerError::bad_request("server name must not be empty"));
                }
                st.server.name = t.to_string();
            }
            if let Some(msg) = params.welcome_message {
                st.server.welcome_message = msg;
            }
            if let Some(max) = params.max_clients {
                st.server.max_clients = max.max(1);
            }
            let wire = st.server.to_wire(st.members.len() as u32);
            (st.server.clone(), wire)
        };
        self.store.save_server(&server_info).await?;
        self.emit(DomainEvent::ServerUpdated { server: wire });
        Ok(())
    }

    pub async fn create_channel(
        &self,
        member_id: u64,
        params: ChannelCreateParams,
    ) -> ServerResult<u64> {
        let name = params.name.trim().to_string();
        if name.is_empty() {
            return Err(ServerError::bad_request("channel name must not be empty"));
        }
        let ch = {
            let mut st = self.state.write().await;
            let actor = st.require_member(member_id)?;
            if params.permanent && actor.role != MemberRole::Admin {
                return Err(ServerError::forbidden(
                    "only admins can create permanent channels",
                ));
            }
            if let Some(pid) = params.parent_id {
                if pid != 0 && !st.channels.contains_key(&pid) {
                    return Err(ServerError::not_found("parent channel not found"));
                }
            }
            let cid = st.next_cid;
            st.next_cid += 1;
            let password_hash = params
                .password
                .as_deref()
                .filter(|p| !p.is_empty())
                .map(hash_password)
                .unwrap_or_default();
            let ch = Channel {
                cid,
                parent_id: params.parent_id.filter(|&p| p != 0),
                name,
                topic: params.topic,
                description: params.description,
                password_hash,
                is_default: false,
                permanent: params.permanent,
                user_limit: params.user_limit,
                order: params.order,
            };
            st.channels.insert(cid, ch.clone());
            ch
        };
        if ch.permanent {
            self.store.upsert_channel(&ch).await?;
        }
        let cid = ch.cid;
        self.emit(DomainEvent::ChannelCreated {
            channel: ch.to_wire(),
            invoker_id: Some(member_id),
        });
        Ok(cid)
    }

    pub async fn edit_channel(
        &self,
        member_id: u64,
        cid: u64,
        params: ChannelEditParams,
    ) -> ServerResult<()> {
        let ch = {
            let mut st = self.state.write().await;
            st.require_admin(member_id)?;
            let ch = st
                .channels
                .get_mut(&cid)
                .ok_or_else(|| ServerError::not_found("channel not found"))?;
            if let Some(name) = params.name {
                let t = name.trim();
                if t.is_empty() {
                    return Err(ServerError::bad_request("channel name must not be empty"));
                }
                ch.name = t.to_string();
            }
            if let Some(topic) = params.topic {
                ch.topic = topic;
            }
            if let Some(desc) = params.description {
                ch.description = desc;
            }
            if let Some(pw) = params.password {
                ch.password_hash = if pw.is_empty() {
                    String::new()
                } else {
                    hash_password(&pw)
                };
            }
            if let Some(perm) = params.permanent {
                ch.permanent = perm;
            }
            if let Some(limit) = params.user_limit {
                ch.user_limit = limit;
            }
            if let Some(order) = params.order {
                ch.order = order;
            }
            ch.clone()
        };
        if ch.permanent {
            self.store.upsert_channel(&ch).await?;
        } else {
            let _ = self.store.delete_channel(ch.cid).await;
        }
        self.emit(DomainEvent::ChannelUpdated {
            channel: ch.to_wire(),
            invoker_id: Some(member_id),
        });
        Ok(())
    }

    pub async fn delete_channel(&self, member_id: u64, cid: u64) -> ServerResult<()> {
        let (default_cid, displaced) = {
            let mut st = self.state.write().await;
            st.require_admin(member_id)?;
            let ch = st.require_channel(cid)?;
            if ch.is_default {
                return Err(ServerError::bad_request("cannot delete the default channel"));
            }
            let default_cid = st.default_cid();
            st.channels.remove(&cid);

            let mut moved = Vec::new();
            let ids: Vec<u64> = st
                .members
                .values()
                .filter(|m| m.cid == cid)
                .map(|m| m.member_id)
                .collect();
            for id in ids {
                if let Some(m) = st.members.get_mut(&id) {
                    m.cid = default_cid;
                }
                st.sync_voice_peer(&self.voice, id);
                moved.push(id);
            }
            (default_cid, moved)
        };

        if let Some(stopped) = self
            .rtmp
            .stop_channel_stream(cid, "channel deleted", Some(member_id))
        {
            self.emit_rtmp_stopped(stopped);
        }
        self.files.delete_channel_dir(cid);
        let _ = self.store.delete_channel(cid).await;

        for id in displaced {
            self.emit(DomainEvent::MemberMoved {
                member_id: id,
                from_cid: cid,
                to_cid: default_cid,
                invoker_id: Some(member_id),
            });
        }
        self.emit(DomainEvent::ChannelDeleted {
            cid,
            invoker_id: Some(member_id),
        });
        Ok(())
    }

    pub async fn join_channel(
        &self,
        member_id: u64,
        cid: u64,
        password: Option<&str>,
    ) -> ServerResult<()> {
        let from_cid = {
            let mut st = self.state.write().await;
            let actor = st.require_member(member_id)?.clone();
            if actor.cid == cid {
                return Ok(());
            }
            let target = st.require_channel(cid)?.clone();
            if target.user_limit > 0 && st.channel_member_count(cid) >= target.user_limit {
                return Err(ServerError::conflict("target channel is full"));
            }
            if !target.password_hash.is_empty() && actor.role != MemberRole::Admin {
                let provided = password
                    .filter(|p| !p.is_empty())
                    .map(hash_password)
                    .unwrap_or_default();
                if provided != target.password_hash {
                    return Err(ServerError::unauthorized("invalid channel password"));
                }
            }

            if let Some(m) = st.members.get_mut(&member_id) {
                m.cid = cid;
            }
            st.sync_voice_peer(&self.voice, member_id);
            actor.cid
        };

        if let Some(stopped) =
            self.rtmp
                .handle_member_left_channel(member_id, from_cid, "left channel")
        {
            self.emit_rtmp_stopped(stopped);
        }

        self.emit(DomainEvent::MemberMoved {
            member_id,
            from_cid,
            to_cid: cid,
            invoker_id: None,
        });
        self.cleanup_empty_temp_channel(from_cid).await;
        Ok(())
    }

    pub async fn move_member(
        &self,
        invoker_id: u64,
        target_member_id: u64,
        to_cid: u64,
    ) -> ServerResult<()> {
        let from_cid = {
            let mut st = self.state.write().await;
            st.require_admin(invoker_id)?;
            st.require_channel(to_cid)?;
            let target = st
                .members
                .get(&target_member_id)
                .ok_or_else(|| ServerError::not_found("target member not found"))?
                .clone();
            if target.cid == to_cid {
                return Ok(());
            }
            if let Some(m) = st.members.get_mut(&target_member_id) {
                m.cid = to_cid;
            }
            st.sync_voice_peer(&self.voice, target_member_id);
            target.cid
        };

        if let Some(stopped) = self.rtmp.handle_member_left_channel(
            target_member_id,
            from_cid,
            "moved out of channel",
        ) {
            self.emit_rtmp_stopped(stopped);
        }

        self.emit(DomainEvent::MemberMoved {
            member_id: target_member_id,
            from_cid,
            to_cid,
            invoker_id: Some(invoker_id),
        });
        self.cleanup_empty_temp_channel(from_cid).await;
        Ok(())
    }

    pub async fn kick_member(
        &self,
        invoker_id: u64,
        target_member_id: u64,
        reason: &str,
    ) -> ServerResult<()> {
        if invoker_id == target_member_id {
            return Err(ServerError::bad_request("cannot kick yourself"));
        }
        let target = {
            let mut st = self.state.write().await;
            st.require_admin(invoker_id)?;
            st.members
                .remove(&target_member_id)
                .ok_or_else(|| ServerError::not_found("target member not found"))?
        };

        self.voice.remove_peer(target_member_id);
        let msg = if reason.is_empty() {
            "kicked by admin"
        } else {
            reason
        };
        for stopped in self.rtmp.handle_member_disconnected(target_member_id, msg) {
            self.emit_rtmp_stopped(stopped);
        }

        self.emit(DomainEvent::MemberLeft {
            member_id: target_member_id,
            cid: target.cid,
            reason: msg.to_string(),
            kicked_by: Some(invoker_id),
        });
        self.cleanup_empty_temp_channel(target.cid).await;
        Ok(())
    }

    pub async fn set_member_role(
        &self,
        invoker_id: u64,
        target_member_id: u64,
        role: MemberRole,
    ) -> ServerResult<()> {
        let updated = {
            let mut st = self.state.write().await;
            st.require_admin(invoker_id)?;
            let target = st
                .members
                .get_mut(&target_member_id)
                .ok_or_else(|| ServerError::not_found("target member not found"))?;
            target.role = role;
            target.to_wire()
        };
        self.emit(DomainEvent::MemberUpdated { member: updated });
        Ok(())
    }

    pub async fn send_message(
        &self,
        member_id: u64,
        target: WireMessageTarget,
        text: &str,
    ) -> ServerResult<()> {
        let author_name = {
            let st = self.state.read().await;
            let sender = st.require_member(member_id)?;
            match &target {
                WireMessageTarget::Server => {}
                WireMessageTarget::Channel(cid) => {
                    st.require_channel(*cid)?;
                }
                WireMessageTarget::Direct(dst) => {
                    st.members
                        .get(dst)
                        .ok_or_else(|| ServerError::not_found("target member not found"))?;
                }
            }
            sender.nickname.clone()
        };
        self.emit(DomainEvent::MessageReceived {
            target,
            author_id: member_id,
            author_name,
            text: text.to_string(),
            timestamp: unix_now(),
        });
        Ok(())
    }

    pub async fn poke(
        &self,
        member_id: u64,
        target_member_id: u64,
        message: &str,
    ) -> ServerResult<()> {
        let from_name = {
            let st = self.state.read().await;
            let sender = st.require_member(member_id)?;
            st.members
                .get(&target_member_id)
                .ok_or_else(|| ServerError::not_found("target member not found"))?;
            sender.nickname.clone()
        };
        self.emit(DomainEvent::Poked {
            target_member_id,
            from_id: member_id,
            from_name,
            message: message.to_string(),
        });
        Ok(())
    }

    // ---- File Transfer ----

    pub async fn file_list(
        &self,
        member_id: u64,
        cid: u64,
        path: &str,
    ) -> ServerResult<Vec<FileEntry>> {
        self.state
            .read()
            .await
            .check_channel_file_access(member_id, cid)?;
        self.files.list_files(cid, path)
    }

    pub async fn file_make_dir(&self, member_id: u64, cid: u64, path: &str) -> ServerResult<()> {
        self.state
            .read()
            .await
            .check_channel_file_access(member_id, cid)?;
        self.files.make_dir(cid, path)
    }

    pub async fn file_delete(&self, member_id: u64, cid: u64, path: &str) -> ServerResult<()> {
        self.state
            .read()
            .await
            .check_channel_file_access(member_id, cid)?;
        self.files.delete_path(cid, path)
    }

    pub async fn file_rename(
        &self,
        member_id: u64,
        cid: u64,
        old_path: &str,
        new_path: &str,
    ) -> ServerResult<()> {
        self.state
            .read()
            .await
            .check_channel_file_access(member_id, cid)?;
        self.files.rename_path(cid, old_path, new_path)
    }

    pub async fn file_init_upload(
        &self,
        member_id: u64,
        cid: u64,
        path: &str,
        size: u64,
        overwrite: bool,
    ) -> ServerResult<WireFileTicket> {
        self.state
            .read()
            .await
            .check_channel_file_access(member_id, cid)?;
        self.files.init_upload(member_id, cid, path, size, overwrite)
    }

    pub async fn file_init_download(
        &self,
        member_id: u64,
        cid: u64,
        path: &str,
    ) -> ServerResult<WireFileTicket> {
        self.state
            .read()
            .await
            .check_channel_file_access(member_id, cid)?;
        self.files.init_download(member_id, cid, path)
    }

    // ---- RTMP 1.0 Channel Streaming ----

    pub async fn rtmp_publish_init(
        &self,
        member_id: u64,
        cid: u64,
        title: &str,
        password: Option<&str>,
    ) -> ServerResult<RtmpPublishTicket> {
        let actor = {
            let st = self.state.read().await;
            let actor = st.require_member(member_id)?.clone();
            st.require_channel(cid)?;
            actor
        };
        self.rtmp.reserve_publish(&actor, cid, title, password)
    }

    pub async fn rtmp_play_init(
        &self,
        member_id: u64,
        cid: u64,
        password: Option<&str>,
    ) -> ServerResult<RtmpPlayTicket> {
        let actor = {
            let st = self.state.read().await;
            let actor = st.require_member(member_id)?.clone();
            st.require_channel(cid)?;
            actor
        };
        self.rtmp.issue_play_ticket(&actor, cid, password)
    }

    pub async fn rtmp_stop(
        &self,
        member_id: u64,
        cid: u64,
        reason: &str,
    ) -> ServerResult<()> {
        let actor = {
            let st = self.state.read().await;
            st.require_member(member_id)?.clone()
        };
        let pub_id = self
            .rtmp
            .publisher_id_for_channel(cid)
            .ok_or_else(|| ServerError::from_code(ErrorCode::RtmpNotFound))?;

        if actor.member_id != pub_id && actor.role != MemberRole::Admin {
            return Err(ServerError::forbidden(
                "only stream publisher or admin can stop RTMP stream",
            ));
        }

        let stop_reason = if reason.is_empty() {
            if actor.role == MemberRole::Admin && actor.member_id != pub_id {
                "stopped by admin"
            } else {
                "stopped by publisher"
            }
        } else {
            reason
        };

        let forced_by = if actor.member_id != pub_id {
            Some(actor.member_id)
        } else {
            None
        };

        if let Some(info) = self.rtmp.stop_channel_stream(cid, stop_reason, forced_by) {
            self.emit_rtmp_stopped(info);
        }
        Ok(())
    }

    pub async fn rtmp_list(
        &self,
        member_id: u64,
        cid: Option<u64>,
    ) -> ServerResult<Vec<RtmpStreamInfo>> {
        self.state.read().await.require_member(member_id)?;
        Ok(self.rtmp.list_streams(cid))
    }

    pub async fn shutdown(&self, reason: &str) {
        for stopped in self.rtmp.stop_all(reason) {
            self.emit_rtmp_stopped(stopped);
        }
        self.emit(DomainEvent::ServerShutdown {
            reason: reason.to_string(),
        });
        let mut st = self.state.write().await;
        let ids: Vec<u64> = st.members.keys().copied().collect();
        for id in ids {
            self.voice.remove_peer(id);
        }
        st.members.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::{MemoryStore, SqliteStore};

    fn auth(nick: &str, admin_token: &str) -> ClientAuthParams {
        ClientAuthParams {
            nickname: nick.into(),
            server_password: String::new(),
            admin_token: admin_token.into(),
            client_uid: String::new(),
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        }
    }

    #[tokio::test]
    async fn channels_roles_temp_cleanup_and_sqlite_persistence() {
        let dir = std::env::temp_dir().join(format!("voxcore_engine_test_{}", random_token(8)));
        let db_path = dir.join("voxcore.db");
        let files_dir = dir.join("files");

        let defaults = BootstrapDefaults {
            name: "PersistSrv".into(),
            admin_token: Some("adm_fixed".into()),
            ..Default::default()
        };

        let perm_cid;
        {
            let store = Arc::new(SqliteStore::open(&db_path).unwrap());
            let engine = ServerEngine::start(store, defaults.clone(), &files_dir)
                .await
                .unwrap();

            let adm = engine.authenticate(auth("Admin", "adm_fixed")).await.unwrap();
            assert_eq!(adm.member.role, MemberRole::Admin);

            let user = engine.authenticate(auth("User", "")).await.unwrap();
            assert_eq!(user.member.role, MemberRole::Member);

            perm_cid = engine
                .create_channel(
                    adm.member.member_id,
                    ChannelCreateParams {
                        name: "PermanentRoom".into(),
                        permanent: true,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();

            // User creates a temporary channel; disappears once empty.
            let temp_cid = engine
                .create_channel(
                    user.member.member_id,
                    ChannelCreateParams {
                        name: "TempRoom".into(),
                        permanent: false,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            engine
                .join_channel(user.member.member_id, temp_cid, None)
                .await
                .unwrap();
            engine
                .join_channel(user.member.member_id, perm_cid, None)
                .await
                .unwrap();

            let snap = engine.snapshot(adm.member.member_id).await.unwrap();
            match snap {
                ResponsePayload::Snapshot { channels, .. } => {
                    assert!(channels.iter().any(|c| c.cid == perm_cid));
                    assert!(!channels.iter().any(|c| c.cid == temp_cid));
                }
                _ => panic!("unexpected snapshot"),
            }
            engine.shutdown("restart").await;
        }

        // Reopen SQLite and verify permanent channel survived while temp did not.
        let store2 = Arc::new(SqliteStore::open(&db_path).unwrap());
        let engine2 = ServerEngine::start(store2, defaults, &files_dir)
            .await
            .unwrap();
        let adm2 = engine2
            .authenticate(auth("Admin2", "adm_fixed"))
            .await
            .unwrap();
        assert!(adm2.channels.iter().any(|c| c.cid == perm_cid && c.name == "PermanentRoom"));

        // Verify MemoryStore also boots cleanly.
        let mem_engine =
            ServerEngine::start(Arc::new(MemoryStore::new()), BootstrapDefaults::default(), &files_dir)
                .await
                .unwrap();
        assert_eq!(
            mem_engine.authenticate(auth("MemUser", "")).await.unwrap().channels.len(),
            1
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
