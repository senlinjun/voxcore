//! Single-instance protocol-agnostic server engine (P1 + P2 + P3).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, RwLock};
use univox_ts3_proto::crypto::get_hash_cash_level;
use univox_ts3_proto::{hash_password, ReasonId, Ts3Error};

use crate::error::{ServerError, ServerResult};
use crate::event::{DomainEvent, InvokerInfo, TextTargetMode};
use crate::hooks::ServerHook;
use crate::media::{
    ChannelVoiceMeta, OutboundVoiceFrame, RtmpManager, RtmpPlayTicket, RtmpPublishTicket,
    RtmpStoppedInfo, RtmpStreamInfo, VoicePeerSnapshot, VoiceRouter,
};
use crate::model::{
    BanRule, BootstrapInfo, Channel, ChannelCreateParams, ChannelEditParams, ChannelGroup,
    ChannelGroupAssignment, ClientConnectParams, ClientConnectResult, ClientConnectionStats,
    ClientDbRecord, ClientUpdateParams, ComplainEntry, OfflineMessage, OnlineClient, Permanence,
    PrivilegeKey, QueryLogin, ServerEditParams, ServerGroup, ServerInfo, TempPassword,
};
use crate::permissions::{
    permid, permname_by_id, resolve_permid_arg, ActorContext, PermEntry, PermissionEngine,
    PermissionStore, CGID_CHANNEL_ADMIN,
};
use crate::storage::{random_token, BootstrapDefaults, PermScope, Storage};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Serialize, Deserialize)]
struct ServerSnapshotPayload {
    server_info: ServerInfo,
    channels: Vec<Channel>,
    server_groups: Vec<ServerGroup>,
    channel_groups: Vec<ChannelGroup>,
    server_group_perms: HashMap<u64, Vec<PermEntry>>,
    channel_perms: HashMap<u64, Vec<PermEntry>>,
    channel_group_perms: HashMap<u64, Vec<PermEntry>>,
}

struct LiveState {
    server_info: ServerInfo,
    bootstrap: BootstrapInfo,
    channels: BTreeMap<u64, Channel>,
    next_cid: u64,
    clients: HashMap<u16, OnlineClient>,
    next_clid: u16,
    server_groups: BTreeMap<u64, ServerGroup>,
    next_sgid: u64,
    channel_groups: BTreeMap<u64, ChannelGroup>,
    channel_group_assignments: HashMap<(u64, u64), u64>,
    permissions: PermissionStore,
    bans: Vec<BanRule>,
    complaints: Vec<ComplainEntry>,
    offline_messages: Vec<OfflineMessage>,
    temp_passwords: Vec<TempPassword>,
    query_logins: Vec<QueryLogin>,
    voice_txs: HashMap<u16, mpsc::Sender<OutboundVoiceFrame>>,
    temp_empty_since: HashMap<u64, u64>,
}

/// Core single-instance server coordinator.
pub struct ServerEngine {
    storage: Arc<dyn Storage>,
    state: RwLock<LiveState>,
    voice: Arc<VoiceRouter>,
    rtmp: Arc<RtmpManager>,
    events_tx: broadcast::Sender<Arc<DomainEvent>>,
    hooks: RwLock<Vec<Arc<dyn ServerHook>>>,
}

impl ServerEngine {
    /// Boot the server engine from `storage`, seeding defaults on an empty DB.
    pub async fn start(
        storage: Arc<dyn Storage>,
        defaults: BootstrapDefaults,
    ) -> ServerResult<Arc<Self>> {
        let now = unix_now();
        let persisted = storage.load_or_init(&defaults, now).await?;
        let mut channels = BTreeMap::new();
        let mut max_cid = 0u64;
        for ch in persisted.channels {
            max_cid = max_cid.max(ch.cid);
            channels.insert(ch.cid, ch);
        }
        let mut server_groups = BTreeMap::new();
        let mut max_sgid = 8u64;
        for g in persisted.server_groups {
            max_sgid = max_sgid.max(g.sgid);
            server_groups.insert(g.sgid, g);
        }
        let mut channel_groups = BTreeMap::new();
        for g in persisted.channel_groups {
            channel_groups.insert(g.cgid, g);
        }
        let mut channel_group_assignments = HashMap::new();
        for a in persisted.channel_group_assignments {
            channel_group_assignments.insert((a.cldbid, a.cid), a.cgid);
        }

        let voice = Arc::new(VoiceRouter::new());
        voice.replace_channels(channels.values().map(|c| ChannelVoiceMeta {
            cid: c.cid,
            pid: c.pid,
            needed_talk_power: c.needed_talk_power,
        }));

        let (events_tx, _) = broadcast::channel(1024);
        let rtmp = Arc::new(RtmpManager::new(Some(events_tx.clone())));

        Ok(Arc::new(Self {
            storage,
            state: RwLock::new(LiveState {
                server_info: persisted.server_info,
                bootstrap: persisted.bootstrap,
                channels,
                next_cid: max_cid + 1,
                clients: HashMap::new(),
                next_clid: 1,
                server_groups,
                next_sgid: max_sgid + 1,
                channel_groups,
                channel_group_assignments,
                permissions: persisted.permissions,
                bans: persisted.bans,
                complaints: persisted.complaints,
                offline_messages: persisted.offline_messages,
                temp_passwords: persisted.temp_passwords,
                query_logins: persisted.query_logins,
                voice_txs: HashMap::new(),
                temp_empty_since: HashMap::new(),
            }),
            voice,
            rtmp,
            events_tx,
            hooks: RwLock::new(Vec::new()),
        }))
    }

    pub async fn register_hook(&self, hook: Arc<dyn ServerHook>) {
        self.hooks.write().await.push(hook);
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<Arc<DomainEvent>> {
        self.events_tx.subscribe()
    }

    pub fn voice_router(&self) -> &Arc<VoiceRouter> {
        &self.voice
    }

    pub fn rtmp_manager(&self) -> &Arc<RtmpManager> {
        &self.rtmp
    }

    async fn emit_rtmp_stopped(&self, info: Option<RtmpStoppedInfo>) {
        if let Some(s) = info {
            self.emit(DomainEvent::RtmpStreamStopped {
                cid: s.cid,
                stream_id: s.stream_id,
                publisher_clid: s.publisher_clid,
                reason: s.reason,
                forced_by: s.forced_by,
            })
            .await;
        }
    }

    async fn emit_rtmp_stopped_all(&self, items: Vec<RtmpStoppedInfo>) {
        for s in items {
            self.emit_rtmp_stopped(Some(s)).await;
        }
    }

    pub async fn rtmp_publish_init(
        &self,
        actor: &ActorContext,
        cid: u64,
        title: &str,
        password_plain: Option<&str>,
    ) -> ServerResult<RtmpPublishTicket> {
        if !self.rtmp.is_enabled() {
            return Err(ServerError::from_code(Ts3Error::RTMP_NOT_ENABLED));
        }
        if actor.is_query || actor.cid != cid {
            return Err(ServerError::from_code(Ts3Error::RTMP_NOT_IN_CHANNEL));
        }
        {
            let st = self.state.read().await;
            if !st.channels.contains_key(&cid) {
                return Err(ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID));
            }
            PermissionEngine::require_bool(&st.permissions, actor, permid::B_RTMP_STREAM_PUBLISH)?;
        }
        self.rtmp.reserve_publish(actor, cid, title, password_plain)
    }

    pub async fn rtmp_play_init(
        &self,
        actor: &ActorContext,
        cid: u64,
        password_plain: Option<&str>,
    ) -> ServerResult<RtmpPlayTicket> {
        if !self.rtmp.is_enabled() {
            return Err(ServerError::from_code(Ts3Error::RTMP_NOT_ENABLED));
        }
        if actor.is_query || actor.cid != cid {
            return Err(ServerError::from_code(Ts3Error::RTMP_NOT_IN_CHANNEL));
        }
        {
            let st = self.state.read().await;
            if !st.channels.contains_key(&cid) {
                return Err(ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID));
            }
        }
        self.rtmp.issue_play_ticket(actor, cid, password_plain)
    }

    pub async fn rtmp_stop(
        &self,
        actor: &ActorContext,
        cid: u64,
        reason: &str,
    ) -> ServerResult<()> {
        let Some(pub_dbid) = self.rtmp.publisher_cldbid_for_channel(cid) else {
            return Err(ServerError::from_code(Ts3Error::RTMP_STREAM_NOT_FOUND));
        };
        let is_owner = !actor.is_query && actor.cldbid == pub_dbid;
        if !is_owner {
            let st = self.state.read().await;
            let target_cgid = st
                .channel_group_assignments
                .get(&(actor.cldbid, cid))
                .copied()
                .unwrap_or(st.server_info.default_channel_group);
            if !st.permissions.has_bool(
                actor.cldbid,
                &actor.server_groups,
                cid,
                target_cgid,
                permid::B_RTMP_STREAM_FORCE_STOP,
            ) {
                return Err(ServerError::permission(permid::B_RTMP_STREAM_FORCE_STOP));
            }
        }
        let clean_reason = if reason.trim().is_empty() {
            "stopped by administrator"
        } else {
            reason
        };
        let invoker = InvokerInfo {
            clid: actor.clid,
            nickname: actor.nickname.clone(),
            uid: actor.uid.clone(),
        };
        let stopped = self
            .rtmp
            .stop_channel_stream(cid, clean_reason, Some(invoker));
        self.emit_rtmp_stopped(stopped).await;
        Ok(())
    }

    pub async fn rtmp_list(&self, cid: Option<u64>) -> Vec<RtmpStreamInfo> {
        self.rtmp.list_streams(cid)
    }

    pub async fn bootstrap_info(&self) -> BootstrapInfo {
        self.state.read().await.bootstrap.clone()
    }

    pub async fn server_info(&self) -> ServerInfo {
        self.state.read().await.server_info.clone()
    }

    pub async fn online_client_count(&self) -> usize {
        self.state
            .read()
            .await
            .clients
            .values()
            .filter(|c| c.client_type == 0)
            .count()
    }

    pub async fn channels(&self) -> Vec<Channel> {
        self.state.read().await.channels.values().cloned().collect()
    }

    pub async fn channel(&self, cid: u64) -> Option<Channel> {
        self.state.read().await.channels.get(&cid).cloned()
    }

    pub async fn clients(&self) -> Vec<OnlineClient> {
        self.state.read().await.clients.values().cloned().collect()
    }

    pub async fn client(&self, clid: u16) -> Option<OnlineClient> {
        self.state.read().await.clients.get(&clid).cloned()
    }

    pub async fn actor_for_clid(&self, clid: u16) -> ServerResult<ActorContext> {
        let st = self.state.read().await;
        let c = st
            .clients
            .get(&clid)
            .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
        Ok(ActorContext::from(c))
    }

    pub async fn server_groups(&self) -> Vec<ServerGroup> {
        self.state
            .read()
            .await
            .server_groups
            .values()
            .cloned()
            .collect()
    }

    pub async fn channel_groups(&self) -> Vec<ChannelGroup> {
        self.state
            .read()
            .await
            .channel_groups
            .values()
            .cloned()
            .collect()
    }

    async fn emit(&self, ev: DomainEvent) {
        let ev = Arc::new(ev);
        let _ = self.events_tx.send(ev.clone());
        let hooks = self.hooks.read().await.clone();
        for h in hooks {
            h.on_event(&ev).await;
        }
    }

    fn refresh_online_powers(st: &mut LiveState, voice: &VoiceRouter, target_cldbid: Option<u64>) {
        let affected: Vec<u16> = st
            .clients
            .values()
            .filter(|c| target_cldbid.map_or(true, |db| c.cldbid == db))
            .map(|c| c.clid)
            .collect();
        for clid in affected {
            let tx_opt = st.voice_txs.get(&clid).cloned();
            if let Some(c) = st.clients.get_mut(&clid) {
                let powers = PermissionEngine::effective_powers(
                    &st.permissions,
                    c.cldbid,
                    &c.server_groups,
                    c.cid,
                    c.channel_group,
                );
                c.talk_power = powers.talk_power;
                if let Some(tx) = tx_opt {
                    voice.upsert_peer(to_voice_snapshot(c, &st.permissions, tx));
                }
            }
        }
    }

    /// Authenticate and admit a new client session.
    pub async fn client_connect(
        &self,
        params: ClientConnectParams,
        voice_tx: mpsc::Sender<OutboundVoiceFrame>,
    ) -> ServerResult<ClientConnectResult> {
        let now = unix_now();
        let (needed_level, server_pw_hash, max_clients, default_sgid, default_cgid, matched_temp_cid) = {
            let mut st = self.state.write().await;

            // Prune expired bans & check active bans.
            st.bans
                .retain(|b| b.duration_secs == 0 || b.created_at + b.duration_secs > now);
            for b in &mut st.bans {
                let uid_hit = !b.uid.is_empty() && b.uid == params.uid;
                let ip_hit = !b.ip.is_empty() && b.ip == params.peer_ip;
                let name_hit = !b.name.is_empty() && ban_name_matches(&params.nickname, &b.name);
                if uid_hit || ip_hit || name_hit {
                    b.enforcements += 1;
                    return Err(ServerError::new(
                        Ts3Error::BAN_ACTIVE,
                        if b.reason.is_empty() {
                            Ts3Error::message(Ts3Error::BAN_ACTIVE).to_string()
                        } else {
                            format!("you are banned ({})", b.reason)
                        },
                    ));
                }
            }

            // Prune expired temp passwords & check match.
            st.temp_passwords.retain(|p| p.end == 0 || p.end > now);
            let temp_cid = if !params.server_password_hash.is_empty() {
                st.temp_passwords
                    .iter()
                    .find(|p| p.pw_hash == params.server_password_hash)
                    .map(|p| p.tcid)
            } else {
                None
            };

            (
                st.server_info.needed_identity_security_level,
                st.server_info.password_hash.clone(),
                st.server_info.max_clients,
                st.server_info.default_server_group,
                st.server_info.default_channel_group,
                temp_cid,
            )
        };

        // 1. Validate hash-cash security level.
        if needed_level > 0 {
            if params.omega_b64.is_empty()
                || get_hash_cash_level(&params.omega_b64, params.key_offset) < needed_level
            {
                return Err(ServerError::from_code(
                    Ts3Error::CLIENT_COULD_NOT_VALIDATE_IDENTITY,
                ));
            }
        }

        // 2. Run connect hooks.
        let hooks = self.hooks.read().await.clone();
        for h in hooks {
            h.on_client_connect(&params).await?;
        }

        // 3. Server password (or temp password bypass).
        if matched_temp_cid.is_none()
            && !server_pw_hash.is_empty()
            && params.server_password_hash != server_pw_hash
        {
            return Err(ServerError::from_code(Ts3Error::CLIENT_INVALID_PASSWORD));
        }

        // 4. Upsert persistent client DB record.
        let mut db_rec = self
            .storage
            .get_or_create_client(&params.uid, &params.nickname, &params.peer_ip, now, default_sgid)
            .await?;

        // 5. Consume privilege key if provided via `client_default_token`.
        let mut granted_channel_group: Option<(u64, u64)> = None;
        if !params.default_token.is_empty() {
            if let Some(key) = self
                .storage
                .consume_privilege_key(&params.default_token)
                .await?
            {
                if key.token_type == 0 {
                    if !db_rec.server_groups.contains(&key.id1) {
                        db_rec.server_groups.push(key.id1);
                        self.storage
                            .set_client_server_groups(db_rec.cldbid, &db_rec.server_groups)
                            .await?;
                    }
                } else if key.token_type == 1 {
                    granted_channel_group = Some((key.id2, key.id1));
                }
            }
        }

        if let Some((cid, cgid)) = granted_channel_group {
            self.storage
                .set_client_channel_group(db_rec.cldbid, cid, cgid, default_cgid)
                .await?;
        }

        // 6. Allocate clid, resolve channel & nickname, insert into LiveState.
        let (client, server_info, channels, visible_clients) = {
            let mut st = self.state.write().await;

            let online_regular = st.clients.values().filter(|c| c.client_type == 0).count();
            if online_regular >= max_clients as usize
                && !PermissionEngine::is_admin(&db_rec.server_groups)
            {
                return Err(ServerError::from_code(
                    Ts3Error::CLIENT_PROTOCOL_LIMIT_REACHED,
                ));
            }

            if let Some((cid, cgid)) = granted_channel_group {
                st.channel_group_assignments
                    .insert((db_rec.cldbid, cid), cgid);
            }

            let default_cid = st
                .channels
                .values()
                .find(|c| c.is_default)
                .or_else(|| st.channels.values().next())
                .map(|c| c.cid)
                .unwrap_or(1);

            let target_cid = matched_temp_cid
                .filter(|cid| st.channels.contains_key(cid))
                .or_else(|| {
                    resolve_channel_spec(&st.channels, &params.default_channel).filter(|cid| {
                        st.channels.get(cid).is_some_and(|ch| {
                            ch.password_hash.is_empty()
                                || ch.password_hash == params.channel_password_hash
                        })
                    })
                })
                .filter(|cid| {
                    let ch = &st.channels[cid];
                    if ch.max_clients < 0 {
                        return true;
                    }
                    let occ = st.clients.values().filter(|c| c.cid == *cid).count() as i32;
                    occ < ch.max_clients
                })
                .unwrap_or(default_cid);

            st.temp_empty_since.remove(&target_cid);

            let st = &mut *st;
            let clid = alloc_clid(&mut st.next_clid, &st.clients)?;
            let base_nick = if params.nickname.trim().is_empty() {
                "TeamSpeakUser".to_string()
            } else {
                params.nickname.trim().to_string()
            };
            let nickname = deduplicate_nickname(&base_nick, &st.clients);

            let channel_group = st
                .channel_group_assignments
                .get(&(db_rec.cldbid, target_cid))
                .copied()
                .unwrap_or(default_cgid);
            let powers = PermissionEngine::effective_powers(
                &st.permissions,
                db_rec.cldbid,
                &db_rec.server_groups,
                target_cid,
                channel_group,
            );
            let icon_id = st
                .permissions
                .resolve(
                    db_rec.cldbid,
                    &db_rec.server_groups,
                    target_cid,
                    channel_group,
                    permid::I_ICON_ID,
                )
                .unwrap_or(0) as u32;

            let mut subscribed_channels = HashSet::new();
            subscribed_channels.insert(target_cid);

            let client = OnlineClient {
                clid,
                cldbid: db_rec.cldbid,
                uid: db_rec.uid.clone(),
                cid: target_cid,
                nickname,
                client_type: 0,
                input_hardware: params.input_hardware,
                output_hardware: params.output_hardware,
                input_muted: params.input_muted,
                output_muted: params.output_muted,
                away: false,
                away_message: String::new(),
                talk_power: powers.talk_power,
                talk_request_time: 0,
                talk_request_msg: String::new(),
                is_channel_commander: false,
                is_priority_speaker: false,
                is_recording: false,
                badges: String::new(),
                meta_data: params.meta_data,
                description: db_rec.description.clone(),
                avatar_md5: db_rec.avatar_md5.clone(),
                icon_id,
                version: params.version,
                platform: params.platform,
                subscribed_channels,
                local_muted: HashSet::new(),
                server_groups: db_rec.server_groups.clone(),
                channel_group,
                connected_at: now,
                last_active_at: now,
                peer_ip: params.peer_ip,
                connection_stats: ClientConnectionStats::default(),
            };

            st.voice_txs.insert(clid, voice_tx.clone());
            self.voice
                .upsert_peer(to_voice_snapshot(&client, &st.permissions, voice_tx));
            st.clients.insert(clid, client.clone());

            let visible_clients: Vec<OnlineClient> = st
                .clients
                .values()
                .filter(|c| c.clid != clid && c.cid == target_cid)
                .cloned()
                .collect();

            (
                client,
                st.server_info.clone(),
                st.channels.values().cloned().collect(),
                visible_clients,
            )
        };

        self.emit(DomainEvent::ClientJoined {
            cid: client.cid,
            client: client.clone(),
        })
        .await;

        Ok(ClientConnectResult {
            client,
            server_info,
            channels,
            visible_clients,
            client_db: db_rec,
        })
    }

    pub async fn client_disconnect(&self, clid: u16, reason_id: u8, reason_msg: &str) {
        let removed = {
            let mut st = self.state.write().await;
            st.voice_txs.remove(&clid);
            self.voice.remove_peer(clid);
            let client = st.clients.remove(&clid);
            if let Some(ref c) = client {
                Self::mark_channel_empty_if_temp(&mut st, c.cid, unix_now());
            }
            client
        };

        if let Some(client) = removed {
            let stopped = self
                .rtmp
                .handle_client_disconnected(clid, "publisher disconnected");
            self.emit_rtmp_stopped_all(stopped).await;
            self.emit(DomainEvent::ClientLeft {
                clid,
                cldbid: client.cldbid,
                cid: client.cid,
                reason_id,
                reason_msg: reason_msg.to_string(),
                invoker: None,
            })
            .await;
            self.cleanup_expired_temp_channels().await;
        }
    }

    pub async fn client_update(&self, clid: u16, params: ClientUpdateParams) -> ServerResult<()> {
        let mut changed = Vec::new();
        let (updated_client, avatar_update) = {
            let mut st = self.state.write().await;
            if let Some(ref new_nick) = params.nickname {
                let taken = st
                    .clients
                    .values()
                    .any(|c| c.clid != clid && c.nickname == *new_nick);
                if taken {
                    return Err(ServerError::from_code(Ts3Error::CLIENT_NICKNAME_INUSE));
                }
            }

            let mut avatar_update = None;
            let snapshot = {
                let client = st
                    .clients
                    .get_mut(&clid)
                    .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;

                if let Some(nick) = params.nickname {
                    client.nickname = nick;
                    changed.push("client_nickname".into());
                }
                if let Some(v) = params.input_muted {
                    client.input_muted = v;
                    changed.push("client_input_muted".into());
                }
                if let Some(v) = params.output_muted {
                    client.output_muted = v;
                    changed.push("client_output_muted".into());
                }
                if let Some(v) = params.away {
                    client.away = v;
                    changed.push("client_away".into());
                }
                if let Some(v) = params.away_message {
                    client.away_message = v;
                    changed.push("client_away_message".into());
                }
                if let Some(v) = params.is_channel_commander {
                    client.is_channel_commander = v;
                    changed.push("client_is_channel_commander".into());
                }
                if let Some(v) = params.is_priority_speaker {
                    client.is_priority_speaker = v;
                    changed.push("client_is_priority_speaker".into());
                }
                if let Some(v) = params.is_recording {
                    client.is_recording = v;
                    changed.push("client_is_recording".into());
                }
                if let Some(v) = params.badges {
                    client.badges = v;
                    changed.push("client_badges".into());
                }
                if let Some(v) = params.meta_data {
                    client.meta_data = v;
                    changed.push("client_meta_data".into());
                }
                if let Some(md5) = params.avatar_md5 {
                    client.avatar_md5 = md5.clone();
                    avatar_update = Some((client.cldbid, md5));
                    changed.push("client_flag_avatar".into());
                }
                if let Some(ts) = params.talk_request_time {
                    client.talk_request_time = ts;
                    if let Some(m) = params.talk_request_msg {
                        client.talk_request_msg = m;
                    }
                    changed.push("client_talk_request".into());
                } else if params.talk_request_clear {
                    client.talk_request_time = 0;
                    client.talk_request_msg.clear();
                    changed.push("client_talk_request".into());
                }
                client.last_active_at = unix_now();
                client.clone()
            };

            if let Some(tx) = st.voice_txs.get(&clid).cloned() {
                self.voice
                    .upsert_peer(to_voice_snapshot(&snapshot, &st.permissions, tx));
            }
            (snapshot, avatar_update)
        };

        if let Some((cldbid, md5)) = avatar_update {
            self.storage.update_client_avatar(cldbid, &md5).await?;
        }
        if !changed.is_empty() {
            self.emit(DomainEvent::ClientUpdated {
                client: updated_client,
                changed_keys: changed,
            })
            .await;
        }
        Ok(())
    }

    pub async fn client_move(
        &self,
        actor: &ActorContext,
        target_clid: u16,
        target_cid: u64,
        cpw_hash: Option<&str>,
    ) -> ServerResult<()> {
        let now = unix_now();
        let from_cid = {
            let mut st = self.state.write().await;
            let target = st
                .clients
                .get(&target_clid)
                .cloned()
                .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
            let ch = st
                .channels
                .get(&target_cid)
                .cloned()
                .ok_or_else(|| ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID))?;

            if target.cid == target_cid {
                return Err(ServerError::from_code(Ts3Error::CHANNEL_ALREADY_IN));
            }
            if actor.clid != target_clid || actor.is_query {
                PermissionEngine::check_move_other(&st.permissions, actor, &target)?;
            } else if !ch.password_hash.is_empty()
                && !PermissionEngine::is_admin(&actor.server_groups)
            {
                let temp_ok = cpw_hash.is_some_and(|h| {
                    st.temp_passwords
                        .iter()
                        .any(|tp| tp.tcid == target_cid && (tp.end == 0 || tp.end > now) && tp.pw_hash == h)
                });
                if !temp_ok && cpw_hash != Some(ch.password_hash.as_str()) {
                    return Err(ServerError::from_code(Ts3Error::CLIENT_INVALID_PASSWORD));
                }
            }
            if ch.max_clients >= 0 && !PermissionEngine::is_admin(&actor.server_groups) {
                let occ = st.clients.values().filter(|c| c.cid == target_cid).count() as i32;
                if occ >= ch.max_clients {
                    return Err(ServerError::from_code(Ts3Error::CHANNEL_MAXCLIENTS_REACHED));
                }
            }

            let from_cid = target.cid;
            st.temp_empty_since.remove(&target_cid);

            let default_cgid = st.server_info.default_channel_group;
            let new_cgid = st
                .channel_group_assignments
                .get(&(target.cldbid, target_cid))
                .copied()
                .unwrap_or(default_cgid);
            let powers = PermissionEngine::effective_powers(
                &st.permissions,
                target.cldbid,
                &target.server_groups,
                target_cid,
                new_cgid,
            );

            let tx_opt = st.voice_txs.get(&target_clid).cloned();
            let snapshot_client = {
                let target_mut = st.clients.get_mut(&target_clid).unwrap();
                target_mut.cid = target_cid;
                target_mut.channel_group = new_cgid;
                target_mut.talk_power = powers.talk_power;
                target_mut.subscribed_channels.insert(target_cid);
                target_mut.clone()
            };

            if let Some(tx) = tx_opt {
                self.voice
                    .upsert_peer(to_voice_snapshot(&snapshot_client, &st.permissions, tx));
            }
            Self::mark_channel_empty_if_temp(&mut st, from_cid, now);
            from_cid
        };

        if from_cid != target_cid {
            let stopped = self
                .rtmp
                .handle_client_left_channel(target_clid, from_cid, "publisher left channel");
            self.emit_rtmp_stopped(stopped).await;
        }

        self.emit(DomainEvent::ClientMoved {
            clid: target_clid,
            from_cid,
            to_cid: target_cid,
            reason_id: ReasonId::Moved.as_u8(),
            reason_msg: String::new(),
            invoker: Some(InvokerInfo {
                clid: actor.clid,
                nickname: actor.nickname.clone(),
                uid: actor.uid.clone(),
            }),
        })
        .await;

        self.cleanup_expired_temp_channels().await;
        Ok(())
    }

    pub async fn client_kick(
        &self,
        actor: &ActorContext,
        target_clid: u16,
        reason_id: u8,
        reason_msg: &str,
    ) -> ServerResult<()> {
        let from_server = reason_id == ReasonId::ServerKick.as_u8();
        if !from_server && reason_id != ReasonId::ChannelKick.as_u8() {
            return Err(ServerError::invalid_param("reasonid must be 4 or 5"));
        }

        let (target, default_cid) = {
            let st = self.state.read().await;
            let target = st
                .clients
                .get(&target_clid)
                .cloned()
                .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
            PermissionEngine::check_kick(&st.permissions, actor, &target, from_server)?;
            let default_cid = st
                .channels
                .values()
                .find(|c| c.is_default)
                .map(|c| c.cid)
                .unwrap_or(1);
            (target, default_cid)
        };

        let inv_info = InvokerInfo {
            clid: actor.clid,
            nickname: actor.nickname.clone(),
            uid: actor.uid.clone(),
        };

        if from_server {
            self.remove_client_with_reason(
                target_clid,
                ReasonId::ServerKick.as_u8(),
                reason_msg,
                Some(inv_info),
            )
            .await;
        } else {
            {
                let mut st = self.state.write().await;
                let tx_opt = st.voice_txs.get(&target_clid).cloned();
                let default_cgid = st.server_info.default_channel_group;
                let new_cgid = st
                    .channel_group_assignments
                    .get(&(target.cldbid, default_cid))
                    .copied()
                    .unwrap_or(default_cgid);
                let powers = PermissionEngine::effective_powers(
                    &st.permissions,
                    target.cldbid,
                    &target.server_groups,
                    default_cid,
                    new_cgid,
                );
                let snap = st.clients.get_mut(&target_clid).map(|t| {
                    t.cid = default_cid;
                    t.channel_group = new_cgid;
                    t.talk_power = powers.talk_power;
                    t.subscribed_channels.insert(default_cid);
                    t.clone()
                });
                if let (Some(tx), Some(s)) = (tx_opt, snap) {
                    self.voice
                        .upsert_peer(to_voice_snapshot(&s, &st.permissions, tx));
                }
                Self::mark_channel_empty_if_temp(&mut st, target.cid, unix_now());
            }
            if target.cid != default_cid {
                let stopped = self.rtmp.handle_client_left_channel(
                    target_clid,
                    target.cid,
                    "kicked from channel",
                );
                self.emit_rtmp_stopped(stopped).await;
            }
            self.emit(DomainEvent::ClientMoved {
                clid: target_clid,
                from_cid: target.cid,
                to_cid: default_cid,
                reason_id: ReasonId::ChannelKick.as_u8(),
                reason_msg: reason_msg.to_string(),
                invoker: Some(inv_info),
            })
            .await;
            self.cleanup_expired_temp_channels().await;
        }
        Ok(())
    }

    async fn remove_client_with_reason(
        &self,
        target_clid: u16,
        reason_id: u8,
        reason_msg: &str,
        invoker: Option<InvokerInfo>,
    ) {
        let removed = {
            let mut st = self.state.write().await;
            st.voice_txs.remove(&target_clid);
            self.voice.remove_peer(target_clid);
            let target = st.clients.remove(&target_clid);
            if let Some(ref t) = target {
                Self::mark_channel_empty_if_temp(&mut st, t.cid, unix_now());
            }
            target
        };
        if let Some(t) = removed {
            let stopped = self
                .rtmp
                .handle_client_disconnected(target_clid, "kicked from server");
            self.emit_rtmp_stopped_all(stopped).await;
            self.emit(DomainEvent::ClientLeft {
                clid: target_clid,
                cldbid: t.cldbid,
                cid: t.cid,
                reason_id,
                reason_msg: reason_msg.to_string(),
                invoker,
            })
            .await;
            self.cleanup_expired_temp_channels().await;
        }
    }

    pub async fn channel_create(
        &self,
        actor: &ActorContext,
        params: ChannelCreateParams,
    ) -> ServerResult<u64> {
        if params.name.trim().is_empty() {
            return Err(ServerError::invalid_param("channel_name cannot be empty"));
        }

        let (channel, inv_info, actor_prev_cid) = {
            let mut st = self.state.write().await;
            PermissionEngine::check_channel_create(&st.permissions, actor, params.permanence)?;

            if params.pid != 0 {
                let parent = st
                    .channels
                    .get(&params.pid)
                    .ok_or_else(|| ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID))?;
                if params.permanence == Permanence::Permanent
                    && parent.permanence != Permanence::Permanent
                {
                    return Err(ServerError::from_code(
                        Ts3Error::CHANNEL_PARENT_NOT_PERMANENT,
                    ));
                }
            }
            if st
                .channels
                .values()
                .any(|c| c.pid == params.pid && c.name == params.name)
            {
                return Err(ServerError::from_code(Ts3Error::CHANNEL_NAME_INUSE));
            }
            if params.is_default && params.permanence != Permanence::Permanent {
                return Err(ServerError::from_code(
                    Ts3Error::CHANNEL_DEFAULT_REQUIRE_PERMANENT,
                ));
            }

            let cid = st.next_cid;
            st.next_cid += 1;

            let password_hash = params
                .password_plain
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(hash_password)
                .unwrap_or_default();

            let ch = Channel {
                cid,
                pid: params.pid,
                order: params.order,
                name: params.name,
                topic: params.topic,
                description: params.description,
                password_hash,
                permanence: params.permanence,
                is_default: params.is_default,
                codec: params.codec.unwrap_or(4),
                codec_quality: params.codec_quality.unwrap_or(6),
                max_clients: params.max_clients.unwrap_or(-1),
                max_family_clients: params.max_family_clients.unwrap_or(-1),
                needed_talk_power: params.needed_talk_power.unwrap_or(0),
                delete_delay: params.delete_delay.unwrap_or(0),
                phonetic_name: params.phonetic_name,
                icon_id: 0,
                ext: Default::default(),
            };

            if ch.is_default {
                for existing in st.channels.values_mut() {
                    existing.is_default = false;
                }
            }
            st.channels.insert(cid, ch.clone());
            if !actor.is_query && actor.cldbid > 0 {
                st.channel_group_assignments
                    .insert((actor.cldbid, cid), CGID_CHANNEL_ADMIN);
            }
            self.voice.upsert_channel(ChannelVoiceMeta {
                cid: ch.cid,
                pid: ch.pid,
                needed_talk_power: ch.needed_talk_power,
            });

            let prev_cid = if !actor.is_query {
                let prev = st.clients.get(&actor.clid).map(|c| c.cid);
                let powers = PermissionEngine::effective_powers(
                    &st.permissions,
                    actor.cldbid,
                    &actor.server_groups,
                    cid,
                    CGID_CHANNEL_ADMIN,
                );
                let tx_opt = st.voice_txs.get(&actor.clid).cloned();
                let snap = st.clients.get_mut(&actor.clid).map(|a_mut| {
                    a_mut.cid = cid;
                    a_mut.channel_group = CGID_CHANNEL_ADMIN;
                    a_mut.talk_power = powers.talk_power;
                    a_mut.subscribed_channels.insert(cid);
                    a_mut.clone()
                });
                if let (Some(tx), Some(s)) = (tx_opt, snap) {
                    self.voice
                        .upsert_peer(to_voice_snapshot(&s, &st.permissions, tx));
                }
                if let Some(p) = prev {
                    Self::mark_channel_empty_if_temp(&mut st, p, unix_now());
                }
                prev
            } else {
                None
            };

            (
                ch,
                InvokerInfo {
                    clid: actor.clid,
                    nickname: actor.nickname.clone(),
                    uid: actor.uid.clone(),
                },
                prev_cid,
            )
        };

        if channel.permanence != Permanence::Temporary {
            self.storage.upsert_channel(&channel).await?;
        }
        if !actor.is_query && actor.cldbid > 0 {
            let default_cgid = self.state.read().await.server_info.default_channel_group;
            self.storage
                .set_client_channel_group(actor.cldbid, channel.cid, CGID_CHANNEL_ADMIN, default_cgid)
                .await?;
        }

        self.emit(DomainEvent::ChannelCreated {
            channel: channel.clone(),
            invoker: Some(inv_info.clone()),
        })
        .await;

        if let Some(prev) = actor_prev_cid {
            self.emit(DomainEvent::ClientMoved {
                clid: actor.clid,
                from_cid: prev,
                to_cid: channel.cid,
                reason_id: ReasonId::Moved.as_u8(),
                reason_msg: String::new(),
                invoker: Some(inv_info),
            })
            .await;
        }

        self.cleanup_expired_temp_channels().await;
        Ok(channel.cid)
    }

    pub async fn channel_edit(
        &self,
        actor: &ActorContext,
        cid: u64,
        params: ChannelEditParams,
    ) -> ServerResult<()> {
        let (updated, changed_keys, inv_info) = {
            let mut st = self.state.write().await;
            let existing = st
                .channels
                .get(&cid)
                .cloned()
                .ok_or_else(|| ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID))?;

            PermissionEngine::check_channel_edit(&st.permissions, actor, &existing)?;

            if let Some(ref name) = params.name {
                if st
                    .channels
                    .values()
                    .any(|c| c.cid != cid && c.pid == existing.pid && c.name == *name)
                {
                    return Err(ServerError::from_code(Ts3Error::CHANNEL_NAME_INUSE));
                }
            }

            let mut ch = existing;
            let mut changed = Vec::new();
            if let Some(v) = params.name {
                ch.name = v;
                changed.push("channel_name".into());
            }
            if let Some(v) = params.order {
                ch.order = v;
                changed.push("channel_order".into());
            }
            if let Some(v) = params.topic {
                ch.topic = v;
                changed.push("channel_topic".into());
            }
            if let Some(v) = params.description {
                ch.description = v;
                changed.push("channel_description".into());
            }
            if let Some(pw) = params.password_plain {
                ch.password_hash = if pw.is_empty() {
                    String::new()
                } else {
                    hash_password(&pw)
                };
                changed.push("channel_flag_password".into());
            }
            if let Some(v) = params.permanence {
                ch.permanence = v;
                changed.push("channel_flag_permanent".into());
            }
            if let Some(v) = params.is_default {
                ch.is_default = v;
                changed.push("channel_flag_default".into());
            }
            if let Some(v) = params.codec {
                ch.codec = v;
                changed.push("channel_codec".into());
            }
            if let Some(v) = params.codec_quality {
                ch.codec_quality = v;
                changed.push("channel_codec_quality".into());
            }
            if let Some(v) = params.max_clients {
                ch.max_clients = v;
                changed.push("channel_maxclients".into());
            }
            if let Some(v) = params.max_family_clients {
                ch.max_family_clients = v;
                changed.push("channel_maxfamilyclients".into());
            }
            if let Some(v) = params.needed_talk_power {
                ch.needed_talk_power = v;
                changed.push("channel_needed_talk_power".into());
            }
            if let Some(v) = params.delete_delay {
                ch.delete_delay = v;
                changed.push("channel_delete_delay".into());
            }
            if let Some(v) = params.phonetic_name {
                ch.phonetic_name = v;
                changed.push("channel_name_phonetic".into());
            }
            if let Some(v) = params.icon_id {
                ch.icon_id = v;
                changed.push("channel_icon_id".into());
            }

            st.channels.insert(cid, ch.clone());
            self.voice.upsert_channel(ChannelVoiceMeta {
                cid: ch.cid,
                pid: ch.pid,
                needed_talk_power: ch.needed_talk_power,
            });

            (
                ch,
                changed,
                InvokerInfo {
                    clid: actor.clid,
                    nickname: actor.nickname.clone(),
                    uid: actor.uid.clone(),
                },
            )
        };

        if updated.permanence != Permanence::Temporary {
            self.storage.upsert_channel(&updated).await?;
        } else {
            self.storage.delete_channel(updated.cid).await?;
        }

        if !changed_keys.is_empty() {
            self.emit(DomainEvent::ChannelEdited {
                channel: updated,
                changed_keys,
                invoker: Some(inv_info),
            })
            .await;
        }
        Ok(())
    }

    pub async fn channel_move(
        &self,
        actor: &ActorContext,
        cid: u64,
        new_pid: u64,
        new_order: u64,
    ) -> ServerResult<()> {
        let (updated, inv_info) = {
            let mut st = self.state.write().await;
            PermissionEngine::check_channel_move(&st.permissions, actor)?;

            let ch = st
                .channels
                .get(&cid)
                .cloned()
                .ok_or_else(|| ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID))?;

            if ch.pid == new_pid {
                return Err(ServerError::from_code(Ts3Error::CHANNEL_ALREADY_IN));
            }
            if new_pid != 0 {
                if !st.channels.contains_key(&new_pid) {
                    return Err(ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID));
                }
                if new_pid == cid || is_descendant(&st.channels, new_pid, cid) {
                    return Err(ServerError::invalid_param("cannot move channel into itself"));
                }
            }

            let ch_mut = st.channels.get_mut(&cid).unwrap();
            ch_mut.pid = new_pid;
            ch_mut.order = new_order;
            let updated = ch_mut.clone();
            self.voice.upsert_channel(ChannelVoiceMeta {
                cid: updated.cid,
                pid: updated.pid,
                needed_talk_power: updated.needed_talk_power,
            });
            (
                updated,
                InvokerInfo {
                    clid: actor.clid,
                    nickname: actor.nickname.clone(),
                    uid: actor.uid.clone(),
                },
            )
        };

        if updated.permanence != Permanence::Temporary {
            self.storage.upsert_channel(&updated).await?;
        }

        self.emit(DomainEvent::ChannelMoved {
            cid,
            new_pid,
            new_order,
            invoker: Some(inv_info),
        })
        .await;
        Ok(())
    }

    pub async fn channel_delete(
        &self,
        actor: &ActorContext,
        cid: u64,
        force: bool,
    ) -> ServerResult<()> {
        let (to_delete, evicted, default_cid, inv_info) = {
            let mut st = self.state.write().await;
            let ch = st
                .channels
                .get(&cid)
                .cloned()
                .ok_or_else(|| ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID))?;
            PermissionEngine::check_channel_delete(&st.permissions, actor, &ch)?;
            if ch.is_default {
                return Err(ServerError::from_code(Ts3Error::CHANNEL_CANNOT_DELETE_DEFAULT));
            }

            let subtree = collect_channel_subtree(&st.channels, cid);
            for &sub_id in &subtree {
                if st.channels.get(&sub_id).is_some_and(|c| c.is_default) {
                    return Err(ServerError::from_code(Ts3Error::CHANNEL_CANNOT_DELETE_DEFAULT));
                }
            }

            let occupied_clients: Vec<(u16, u64)> = st
                .clients
                .values()
                .filter(|c| subtree.contains(&c.cid))
                .map(|c| (c.clid, c.cid))
                .collect();
            if !occupied_clients.is_empty() && !force {
                return Err(ServerError::from_code(Ts3Error::CHANNEL_NOT_EMPTY));
            }

            let default_cid = st
                .channels
                .values()
                .find(|c| c.is_default)
                .map(|c| c.cid)
                .unwrap_or(1);

            let default_cgid = st.server_info.default_channel_group;
            for (clid, _) in &occupied_clients {
                let tx_opt = st.voice_txs.get(clid).cloned();
                let snap = st.clients.get_mut(clid).map(|c| {
                    c.cid = default_cid;
                    c.channel_group = default_cgid;
                    c.subscribed_channels.insert(default_cid);
                    c.clone()
                });
                if let (Some(tx), Some(s)) = (tx_opt, snap) {
                    self.voice
                        .upsert_peer(to_voice_snapshot(&s, &st.permissions, tx));
                }
            }

            for &del_cid in &subtree {
                st.channels.remove(&del_cid);
                st.temp_empty_since.remove(&del_cid);
                st.permissions.channel.remove(&del_cid);
                self.voice.remove_channel(del_cid);
            }

            (
                subtree,
                occupied_clients,
                default_cid,
                InvokerInfo {
                    clid: actor.clid,
                    nickname: actor.nickname.clone(),
                    uid: actor.uid.clone(),
                },
            )
        };

        for (clid, old_cid) in evicted {
            let stopped = self
                .rtmp
                .handle_client_left_channel(clid, old_cid, "channel deleted");
            self.emit_rtmp_stopped(stopped).await;
            self.emit(DomainEvent::ClientMoved {
                clid,
                from_cid: old_cid,
                to_cid: default_cid,
                reason_id: ReasonId::Moved.as_u8(),
                reason_msg: String::new(),
                invoker: Some(inv_info.clone()),
            })
            .await;
        }

        for del_cid in to_delete.into_iter().rev() {
            let stopped = self.rtmp.stop_channel_stream(
                del_cid,
                "channel deleted",
                Some(inv_info.clone()),
            );
            self.emit_rtmp_stopped(stopped).await;
            self.storage.delete_channel(del_cid).await?;
            self.emit(DomainEvent::ChannelDeleted {
                cid: del_cid,
                invoker: Some(inv_info.clone()),
            })
            .await;
        }
        Ok(())
    }

    pub async fn channel_subscribe(&self, clid: u16, cids: &[u64]) -> ServerResult<Vec<OnlineClient>> {
        let mut st = self.state.write().await;
        let mut newly_visible = Vec::new();
        let existing_cids: HashSet<u64> = st.channels.keys().copied().collect();
        let client = st
            .clients
            .get_mut(&clid)
            .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
        let mut added_cids = HashSet::new();
        for &cid in cids {
            if !existing_cids.contains(&cid) {
                return Err(ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID));
            }
            if client.subscribed_channels.insert(cid) {
                added_cids.insert(cid);
            }
        }
        for other in st.clients.values() {
            if other.clid != clid && added_cids.contains(&other.cid) {
                newly_visible.push(other.clone());
            }
        }
        Ok(newly_visible)
    }

    pub async fn channel_subscribe_all(&self, clid: u16) -> ServerResult<Vec<OnlineClient>> {
        let all_cids: Vec<u64> = self.state.read().await.channels.keys().copied().collect();
        self.channel_subscribe(clid, &all_cids).await
    }

    pub async fn channel_unsubscribe(&self, clid: u16, cids: &[u64]) -> ServerResult<Vec<(u16, u64)>> {
        let mut st = self.state.write().await;
        let client = st
            .clients
            .get_mut(&clid)
            .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
        let own_cid = client.cid;
        let mut removed_cids = HashSet::new();
        for &cid in cids {
            if cid != own_cid && client.subscribed_channels.remove(&cid) {
                removed_cids.insert(cid);
            }
        }
        let hidden = st
            .clients
            .values()
            .filter(|o| o.clid != clid && removed_cids.contains(&o.cid))
            .map(|o| (o.clid, o.cid))
            .collect();
        Ok(hidden)
    }

    pub async fn channel_unsubscribe_all(&self, clid: u16) -> ServerResult<Vec<(u16, u64)>> {
        let all_cids: Vec<u64> = self.state.read().await.channels.keys().copied().collect();
        self.channel_unsubscribe(clid, &all_cids).await
    }

    pub async fn send_text_message(
        &self,
        actor: &ActorContext,
        target_mode: u8,
        target_id: u64,
        msg: &str,
    ) -> ServerResult<()> {
        let mode = match target_mode {
            1 => TextTargetMode::Client,
            2 => TextTargetMode::Channel,
            3 => TextTargetMode::Server,
            _ => return Err(ServerError::invalid_param("invalid targetmode")),
        };

        let resolved_target = {
            let st = self.state.read().await;
            PermissionEngine::check_text_message(&st.permissions, actor, target_mode)?;
            match mode {
                TextTargetMode::Client => {
                    let t_clid = u16::try_from(target_id)
                        .map_err(|_| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
                    if !st.clients.contains_key(&t_clid) {
                        return Err(ServerError::from_code(Ts3Error::CLIENT_INVALID_ID));
                    }
                    target_id
                }
                TextTargetMode::Channel => actor.cid,
                TextTargetMode::Server => 0,
            }
        };

        self.emit(DomainEvent::TextMessage {
            target_mode: mode,
            target_id: resolved_target,
            invoker: InvokerInfo {
                clid: actor.clid,
                nickname: actor.nickname.clone(),
                uid: actor.uid.clone(),
            },
            msg: msg.to_string(),
        })
        .await;
        Ok(())
    }

    pub async fn client_poke(
        &self,
        actor: &ActorContext,
        target_clid: u16,
        msg: &str,
    ) -> ServerResult<()> {
        {
            let st = self.state.read().await;
            let target = st
                .clients
                .get(&target_clid)
                .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
            PermissionEngine::check_poke(&st.permissions, actor, target)?;
        }

        self.emit(DomainEvent::ClientPoked {
            target_clid,
            invoker: InvokerInfo {
                clid: actor.clid,
                nickname: actor.nickname.clone(),
                uid: actor.uid.clone(),
            },
            msg: msg.to_string(),
        })
        .await;
        Ok(())
    }

    pub async fn server_edit(&self, actor: &ActorContext, params: ServerEditParams) -> ServerResult<()> {
        let (server, changed_keys, inv_info) = {
            let mut st = self.state.write().await;
            PermissionEngine::check_server_edit(&st.permissions, actor)?;

            let mut changed = Vec::new();
            let s = &mut st.server_info;
            if let Some(v) = params.name {
                s.name = v;
                changed.push("virtualserver_name".into());
            }
            if let Some(v) = params.welcome_message {
                s.welcome_message = v;
                changed.push("virtualserver_welcomemessage".into());
            }
            if let Some(v) = params.max_clients {
                s.max_clients = v;
                changed.push("virtualserver_maxclients".into());
            }
            if let Some(pw) = params.password_plain {
                s.password_hash = if pw.is_empty() {
                    String::new()
                } else {
                    hash_password(&pw)
                };
                changed.push("virtualserver_flag_password".into());
            }
            if let Some(v) = params.needed_identity_security_level {
                s.needed_identity_security_level = v;
                changed.push("virtualserver_needed_identity_security_level".into());
            }
            if let Some(v) = params.codec_encryption_mode {
                s.codec_encryption_mode = v;
                changed.push("virtualserver_codec_encryption_mode".into());
            }
            if let Some(v) = params.hostmessage {
                s.hostmessage = v;
                changed.push("virtualserver_hostmessage".into());
            }
            if let Some(v) = params.hostmessage_mode {
                s.hostmessage_mode = v;
                changed.push("virtualserver_hostmessage_mode".into());
            }
            if let Some(v) = params.hostbanner_url {
                s.hostbanner_url = v;
                changed.push("virtualserver_hostbanner_url".into());
            }
            if let Some(v) = params.hostbanner_gfx_url {
                s.hostbanner_gfx_url = v;
                changed.push("virtualserver_hostbanner_gfx_url".into());
            }
            if let Some(v) = params.hostbanner_gfx_interval {
                s.hostbanner_gfx_interval = v;
                changed.push("virtualserver_hostbanner_gfx_interval".into());
            }
            if let Some(v) = params.hostbanner_mode {
                s.hostbanner_mode = v;
                changed.push("virtualserver_hostbanner_mode".into());
            }
            if let Some(v) = params.icon_id {
                s.icon_id = v;
                changed.push("virtualserver_icon_id".into());
            }

            (
                s.clone(),
                changed,
                InvokerInfo {
                    clid: actor.clid,
                    nickname: actor.nickname.clone(),
                    uid: actor.uid.clone(),
                },
            )
        };

        self.storage.save_server_info(&server).await?;
        if !changed_keys.is_empty() {
            self.emit(DomainEvent::ServerEdited {
                server,
                changed_keys,
                invoker: Some(inv_info),
            })
            .await;
        }
        Ok(())
    }

    // ---- Groups, Permissions & Privilege Keys (P2) ----

    pub async fn privilege_key_use(&self, clid: u16, token: &str) -> ServerResult<()> {
        let Some(key) = self.storage.consume_privilege_key(token).await? else {
            return Err(ServerError::invalid_param("invalid privilege key"));
        };

        let (updated_client, new_groups, cldbid, default_cgid) = {
            let mut st = self.state.write().await;
            let default_cgid = st.server_info.default_channel_group;
            let st = &mut *st;
            let tx_opt = st.voice_txs.get(&clid).cloned();
            let (snapshot, groups, cldbid) = {
                let client = st
                    .clients
                    .get_mut(&clid)
                    .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
                if key.token_type == 0 {
                    if !client.server_groups.contains(&key.id1) {
                        client.server_groups.push(key.id1);
                    }
                } else if key.token_type == 1 && client.cid == key.id2 {
                    client.channel_group = key.id1;
                }
                let powers = PermissionEngine::effective_powers(
                    &st.permissions,
                    client.cldbid,
                    &client.server_groups,
                    client.cid,
                    client.channel_group,
                );
                client.talk_power = powers.talk_power;
                (client.clone(), client.server_groups.clone(), client.cldbid)
            };

            if key.token_type == 1 {
                st.channel_group_assignments
                    .insert((cldbid, key.id2), key.id1);
            }
            if let Some(tx) = tx_opt {
                self.voice
                    .upsert_peer(to_voice_snapshot(&snapshot, &st.permissions, tx));
            }
            (snapshot, groups, cldbid, default_cgid)
        };

        if key.token_type == 0 {
            self.storage
                .set_client_server_groups(cldbid, &new_groups)
                .await?;
        } else if key.token_type == 1 {
            self.storage
                .set_client_channel_group(cldbid, key.id2, key.id1, default_cgid)
                .await?;
        }

        self.emit(DomainEvent::ClientUpdated {
            client: updated_client,
            changed_keys: vec![
                "client_servergroups".into(),
                "client_channel_group_id".into(),
                "client_talk_power".into(),
            ],
        })
        .await;
        Ok(())
    }

    pub async fn privilege_key_add(
        &self,
        actor: &ActorContext,
        token_type: u8,
        id1: u64,
        id2: u64,
        description: &str,
    ) -> ServerResult<PrivilegeKey> {
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(&st.permissions, actor, permid::B_VIRTUALSERVER_TOKEN_ADD)?;
            if token_type == 0 && !st.server_groups.contains_key(&id1) {
                return Err(ServerError::invalid_param("unknown server group"));
            }
            if token_type == 1 && (!st.channel_groups.contains_key(&id1) || !st.channels.contains_key(&id2)) {
                return Err(ServerError::invalid_param("unknown channel or channel group"));
            }
        }
        let key = PrivilegeKey {
            token: format!("univox-{}", random_token(24)),
            token_type,
            id1,
            id2,
            description: description.to_string(),
            created_at: unix_now(),
        };
        self.storage.insert_privilege_key(&key).await?;
        Ok(key)
    }

    pub async fn privilege_key_list(&self, actor: &ActorContext) -> ServerResult<Vec<PrivilegeKey>> {
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(&st.permissions, actor, permid::B_VIRTUALSERVER_TOKEN_LIST)?;
        }
        self.storage.list_privilege_keys().await
    }

    pub async fn privilege_key_del(&self, actor: &ActorContext, token: &str) -> ServerResult<()> {
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(&st.permissions, actor, permid::B_VIRTUALSERVER_TOKEN_DELETE)?;
        }
        if !self.storage.delete_privilege_key(token).await? {
            return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
        }
        Ok(())
    }

    pub async fn server_group_add(&self, actor: &ActorContext, name: &str, kind: u8) -> ServerResult<ServerGroup> {
        if name.trim().is_empty() {
            return Err(ServerError::invalid_param("empty group name"));
        }
        let group = {
            let mut st = self.state.write().await;
            PermissionEngine::require_bool(&st.permissions, actor, permid::B_VIRTUALSERVER_SERVERGROUP_CREATE)?;
            let sgid = st.next_sgid;
            st.next_sgid += 1;
            let g = ServerGroup {
                sgid,
                name: name.to_string(),
                kind,
                sort_id: sgid as u32,
                ext: Default::default(),
            };
            st.server_groups.insert(sgid, g.clone());
            g
        };
        self.storage.upsert_server_group(&group).await?;
        Ok(group)
    }

    pub async fn server_group_del(&self, actor: &ActorContext, sgid: u64) -> ServerResult<()> {
        {
            let mut st = self.state.write().await;
            PermissionEngine::require_bool(&st.permissions, actor, permid::B_VIRTUALSERVER_SERVERGROUP_DELETE)?;
            if sgid <= 8 {
                return Err(ServerError::invalid_param("cannot delete default group"));
            }
            st.server_groups.remove(&sgid);
            st.permissions.server_group.remove(&sgid);
            let default_sgid = st.server_info.default_server_group;
            for c in st.clients.values_mut() {
                c.server_groups.retain(|&g| g != sgid);
                if c.server_groups.is_empty() {
                    c.server_groups.push(default_sgid);
                }
            }
            let st = &mut *st;
            Self::refresh_online_powers(st, &self.voice, None);
        }
        self.storage.delete_server_group(sgid).await
    }

    pub async fn server_group_add_client(
        &self,
        actor: &ActorContext,
        sgid: u64,
        cldbid: u64,
    ) -> ServerResult<()> {
        let mut rec = self
            .storage
            .get_client_by_dbid(cldbid)
            .await?
            .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
        {
            let st = self.state.read().await;
            if !st.server_groups.contains_key(&sgid) {
                return Err(ServerError::invalid_param("invalid sgid"));
            }
            let add_power = st.permissions.resolve_or_zero(
                actor.cldbid,
                &actor.server_groups,
                actor.cid,
                actor.channel_group,
                permid::I_GROUP_MEMBER_ADD_POWER,
            );
            let needed = st
                .permissions
                .server_group
                .get(&sgid)
                .and_then(|m| m.get(&permid::I_GROUP_NEEDED_MEMBER_ADD_POWER))
                .map(|e| e.value)
                .unwrap_or(0);
            if add_power < needed || add_power <= 0 {
                return Err(ServerError::permission(permid::I_GROUP_MEMBER_ADD_POWER));
            }
        }
        if !rec.server_groups.contains(&sgid) {
            rec.server_groups.push(sgid);
            self.storage
                .set_client_server_groups(cldbid, &rec.server_groups)
                .await?;
        }
        let updated_online = {
            let mut st = self.state.write().await;
            let st = &mut *st;
            for c in st.clients.values_mut() {
                if c.cldbid == cldbid {
                    c.server_groups = rec.server_groups.clone();
                }
            }
            Self::refresh_online_powers(st, &self.voice, Some(cldbid));
            st.clients
                .values()
                .filter(|c| c.cldbid == cldbid)
                .cloned()
                .collect::<Vec<_>>()
        };
        for c in updated_online {
            self.emit(DomainEvent::ClientUpdated {
                client: c,
                changed_keys: vec!["client_servergroups".into(), "client_talk_power".into()],
            })
            .await;
        }
        Ok(())
    }

    pub async fn server_group_del_client(
        &self,
        actor: &ActorContext,
        sgid: u64,
        cldbid: u64,
    ) -> ServerResult<()> {
        let mut rec = self
            .storage
            .get_client_by_dbid(cldbid)
            .await?
            .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
        let default_sgid = {
            let st = self.state.read().await;
            let rem_power = st.permissions.resolve_or_zero(
                actor.cldbid,
                &actor.server_groups,
                actor.cid,
                actor.channel_group,
                permid::I_GROUP_MEMBER_REMOVE_POWER,
            );
            let needed = st
                .permissions
                .server_group
                .get(&sgid)
                .and_then(|m| m.get(&permid::I_GROUP_NEEDED_MEMBER_REMOVE_POWER))
                .map(|e| e.value)
                .unwrap_or(0);
            if rem_power < needed || rem_power <= 0 {
                return Err(ServerError::permission(permid::I_GROUP_MEMBER_REMOVE_POWER));
            }
            st.server_info.default_server_group
        };
        rec.server_groups.retain(|&g| g != sgid);
        if rec.server_groups.is_empty() {
            rec.server_groups.push(default_sgid);
        }
        self.storage
            .set_client_server_groups(cldbid, &rec.server_groups)
            .await?;

        let updated_online = {
            let mut st = self.state.write().await;
            let st = &mut *st;
            for c in st.clients.values_mut() {
                if c.cldbid == cldbid {
                    c.server_groups = rec.server_groups.clone();
                }
            }
            Self::refresh_online_powers(st, &self.voice, Some(cldbid));
            st.clients
                .values()
                .filter(|c| c.cldbid == cldbid)
                .cloned()
                .collect::<Vec<_>>()
        };
        for c in updated_online {
            self.emit(DomainEvent::ClientUpdated {
                client: c,
                changed_keys: vec!["client_servergroups".into(), "client_talk_power".into()],
            })
            .await;
        }
        Ok(())
    }

    pub async fn server_groups_by_client_id(&self, cldbid: u64) -> ServerResult<Vec<ServerGroup>> {
        let rec = self
            .storage
            .get_client_by_dbid(cldbid)
            .await?
            .ok_or_else(|| ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))?;
        let st = self.state.read().await;
        Ok(rec
            .server_groups
            .iter()
            .filter_map(|sgid| st.server_groups.get(sgid).cloned())
            .collect())
    }

    pub async fn set_client_channel_group(
        &self,
        actor: &ActorContext,
        cgid: u64,
        cid: u64,
        cldbid: u64,
    ) -> ServerResult<()> {
        let default_cgid = {
            let mut st = self.state.write().await;
            if !st.channel_groups.contains_key(&cgid) || !st.channels.contains_key(&cid) {
                return Err(ServerError::invalid_param("invalid cgid or cid"));
            }
            let add_power = st.permissions.resolve_or_zero(
                actor.cldbid,
                &actor.server_groups,
                cid,
                actor.channel_group,
                permid::I_GROUP_MEMBER_ADD_POWER,
            );
            let needed = st
                .permissions
                .channel_group
                .get(&cgid)
                .and_then(|m| m.get(&permid::I_GROUP_NEEDED_MEMBER_ADD_POWER))
                .map(|e| e.value)
                .unwrap_or(0);
            if add_power < needed || add_power <= 0 {
                return Err(ServerError::permission(permid::I_GROUP_MEMBER_ADD_POWER));
            }
            let default_cgid = st.server_info.default_channel_group;
            if cgid == default_cgid {
                st.channel_group_assignments.remove(&(cldbid, cid));
            } else {
                st.channel_group_assignments.insert((cldbid, cid), cgid);
            }
            for c in st.clients.values_mut() {
                if c.cldbid == cldbid && c.cid == cid {
                    c.channel_group = cgid;
                }
            }
            let st = &mut *st;
            Self::refresh_online_powers(st, &self.voice, Some(cldbid));
            default_cgid
        };
        self.storage
            .set_client_channel_group(cldbid, cid, cgid, default_cgid)
            .await?;
        let online: Vec<OnlineClient> = self
            .state
            .read()
            .await
            .clients
            .values()
            .filter(|c| c.cldbid == cldbid && c.cid == cid)
            .cloned()
            .collect();
        for c in online {
            self.emit(DomainEvent::ClientUpdated {
                client: c,
                changed_keys: vec!["client_channel_group_id".into(), "client_talk_power".into()],
            })
            .await;
        }
        Ok(())
    }

    pub async fn channel_group_client_list(
        &self,
        cid: Option<u64>,
        cldbid: Option<u64>,
        cgid: Option<u64>,
    ) -> Vec<ChannelGroupAssignment> {
        let st = self.state.read().await;
        st.channel_group_assignments
            .iter()
            .filter(|((db, ch), grp)| {
                cid.map_or(true, |c| c == *ch)
                    && cldbid.map_or(true, |d| d == *db)
                    && cgid.map_or(true, |g| g == **grp)
            })
            .map(|((db, ch), grp)| ChannelGroupAssignment {
                cid: *ch,
                cldbid: *db,
                cgid: *grp,
            })
            .collect()
    }

    pub async fn list_perms(&self, scope: PermScope) -> Vec<PermEntry> {
        let st = self.state.read().await;
        let map = match scope {
            PermScope::ServerGroup(id) => st.permissions.server_group.get(&id),
            PermScope::Client(id) => st.permissions.client.get(&id),
            PermScope::Channel(id) => st.permissions.channel.get(&id),
            PermScope::ChannelGroup(id) => st.permissions.channel_group.get(&id),
            PermScope::ChannelClient { cid, cldbid } => {
                st.permissions.channel_client.get(&(cid, cldbid))
            }
        };
        let mut out: Vec<PermEntry> = map.map(|m| m.values().copied().collect()).unwrap_or_default();
        out.sort_by_key(|e| e.permid);
        out
    }

    pub async fn add_perm(
        &self,
        actor: &ActorContext,
        scope: PermScope,
        permid: u16,
        value: i32,
        negated: bool,
        skip: bool,
    ) -> ServerResult<()> {
        let mut channel_icon_event: Option<(Channel, InvokerInfo)> = None;
        let mut client_icon_updates: Vec<OnlineClient> = Vec::new();
        {
            let mut st = self.state.write().await;
            let mod_power = st.permissions.resolve_or_zero(
                actor.cldbid,
                &actor.server_groups,
                actor.cid,
                actor.channel_group,
                permid::I_PERMISSION_MODIFY_POWER,
            );
            if mod_power <= 0 {
                return Err(ServerError::permission(permid::I_PERMISSION_MODIFY_POWER));
            }
            let entry = PermEntry {
                permid,
                value,
                negated,
                skip,
            };
            let map = match scope {
                PermScope::ServerGroup(id) => st.permissions.server_group.entry(id).or_default(),
                PermScope::Client(id) => st.permissions.client.entry(id).or_default(),
                PermScope::Channel(id) => st.permissions.channel.entry(id).or_default(),
                PermScope::ChannelGroup(id) => st.permissions.channel_group.entry(id).or_default(),
                PermScope::ChannelClient { cid, cldbid } => {
                    st.permissions.channel_client.entry((cid, cldbid)).or_default()
                }
            };
            map.insert(permid, entry);

            if permid == permid::I_ICON_ID {
                match scope {
                    PermScope::Channel(cid) => {
                        if let Some(ch) = st.channels.get_mut(&cid) {
                            ch.icon_id = value as u32;
                            channel_icon_event = Some((
                                ch.clone(),
                                InvokerInfo {
                                    clid: actor.clid,
                                    nickname: actor.nickname.clone(),
                                    uid: actor.uid.clone(),
                                },
                            ));
                        }
                    }
                    PermScope::Client(cldbid) => {
                        for c in st.clients.values_mut() {
                            if c.cldbid == cldbid {
                                c.icon_id = value as u32;
                                client_icon_updates.push(c.clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
            let st = &mut *st;
            Self::refresh_online_powers(st, &self.voice, None);
        }

        self.storage
            .set_perm(
                scope,
                PermEntry {
                    permid,
                    value,
                    negated,
                    skip,
                },
            )
            .await?;

        if let Some((ch, inv)) = channel_icon_event {
            if ch.permanence != Permanence::Temporary {
                self.storage.upsert_channel(&ch).await?;
            }
            self.emit(DomainEvent::ChannelEdited {
                channel: ch,
                changed_keys: vec!["channel_icon_id".into()],
                invoker: Some(inv),
            })
            .await;
        }
        for c in client_icon_updates {
            self.emit(DomainEvent::ClientUpdated {
                client: c,
                changed_keys: vec!["client_icon_id".into()],
            })
            .await;
        }
        Ok(())
    }

    pub async fn del_perm(
        &self,
        actor: &ActorContext,
        scope: PermScope,
        permid: u16,
    ) -> ServerResult<()> {
        let mut channel_icon_event: Option<(Channel, InvokerInfo)> = None;
        let mut client_icon_updates: Vec<OnlineClient> = Vec::new();
        {
            let mut st = self.state.write().await;
            let mod_power = st.permissions.resolve_or_zero(
                actor.cldbid,
                &actor.server_groups,
                actor.cid,
                actor.channel_group,
                permid::I_PERMISSION_MODIFY_POWER,
            );
            if mod_power <= 0 {
                return Err(ServerError::permission(permid::I_PERMISSION_MODIFY_POWER));
            }
            let map = match scope {
                PermScope::ServerGroup(id) => st.permissions.server_group.get_mut(&id),
                PermScope::Client(id) => st.permissions.client.get_mut(&id),
                PermScope::Channel(id) => st.permissions.channel.get_mut(&id),
                PermScope::ChannelGroup(id) => st.permissions.channel_group.get_mut(&id),
                PermScope::ChannelClient { cid, cldbid } => {
                    st.permissions.channel_client.get_mut(&(cid, cldbid))
                }
            };
            if let Some(m) = map {
                m.remove(&permid);
            }
            if permid == permid::I_ICON_ID {
                match scope {
                    PermScope::Channel(cid) => {
                        if let Some(ch) = st.channels.get_mut(&cid) {
                            ch.icon_id = 0;
                            channel_icon_event = Some((
                                ch.clone(),
                                InvokerInfo {
                                    clid: actor.clid,
                                    nickname: actor.nickname.clone(),
                                    uid: actor.uid.clone(),
                                },
                            ));
                        }
                    }
                    PermScope::Client(cldbid) => {
                        for c in st.clients.values_mut() {
                            if c.cldbid == cldbid {
                                c.icon_id = 0;
                                client_icon_updates.push(c.clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
            let st = &mut *st;
            Self::refresh_online_powers(st, &self.voice, None);
        }
        self.storage.del_perm(scope, permid).await?;
        if let Some((ch, inv)) = channel_icon_event {
            if ch.permanence != Permanence::Temporary {
                self.storage.upsert_channel(&ch).await?;
            }
            self.emit(DomainEvent::ChannelEdited {
                channel: ch,
                changed_keys: vec!["channel_icon_id".into()],
                invoker: Some(inv),
            })
            .await;
        }
        for c in client_icon_updates {
            self.emit(DomainEvent::ClientUpdated {
                client: c,
                changed_keys: vec!["client_icon_id".into()],
            })
            .await;
        }
        Ok(())
    }

    pub async fn check_ft_permission(
        &self,
        actor: &ActorContext,
        cid: u64,
        power_perm: u16,
        needed_perm: u16,
    ) -> ServerResult<()> {
        let st = self.state.read().await;
        PermissionEngine::check_ft(&st.permissions, actor, cid, power_perm, needed_perm)
    }

    // ---- Bans, Complaints, Offline Messages (P3) ----

    pub async fn ban_add(
        &self,
        actor: &ActorContext,
        ip: Option<&str>,
        name: Option<&str>,
        uid: Option<&str>,
        duration_secs: u64,
        reason: &str,
    ) -> ServerResult<BanRule> {
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(&st.permissions, actor, permid::B_CLIENT_BAN_CREATE)?;
        }
        let mut ban = BanRule {
            banid: 0,
            ip: ip.unwrap_or("").to_string(),
            name: name.unwrap_or("").to_string(),
            uid: uid.unwrap_or("").to_string(),
            created_at: unix_now(),
            duration_secs,
            invoker_name: actor.nickname.clone(),
            invoker_cldbid: actor.cldbid,
            invoker_uid: actor.uid.clone(),
            reason: reason.to_string(),
            enforcements: 0,
        };
        if ban.ip.is_empty() && ban.name.is_empty() && ban.uid.is_empty() {
            return Err(ServerError::invalid_param("ban needs ip, name, or uid"));
        }
        self.storage.insert_ban(&mut ban).await?;
        self.state.write().await.bans.push(ban.clone());
        Ok(ban)
    }

    pub async fn ban_client(
        &self,
        actor: &ActorContext,
        target_clid: u16,
        duration_secs: u64,
        reason: &str,
    ) -> ServerResult<BanRule> {
        let target = {
            let st = self.state.read().await;
            let target = st
                .clients
                .get(&target_clid)
                .cloned()
                .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
            let a_pow = st.permissions.resolve_or_zero(
                actor.cldbid,
                &actor.server_groups,
                actor.cid,
                actor.channel_group,
                permid::I_CLIENT_BAN_POWER,
            );
            let t_need = st.permissions.resolve_or_zero(
                target.cldbid,
                &target.server_groups,
                target.cid,
                target.channel_group,
                permid::I_CLIENT_NEEDED_BAN_POWER,
            );
            if a_pow < t_need || a_pow <= 0 {
                return Err(ServerError::permission(permid::I_CLIENT_BAN_POWER));
            }
            target
        };

        let ban = self
            .ban_add(actor, None, None, Some(&target.uid), duration_secs, reason)
            .await?;

        self.remove_client_with_reason(
            target_clid,
            ReasonId::Banned.as_u8(),
            reason,
            Some(InvokerInfo {
                clid: actor.clid,
                nickname: actor.nickname.clone(),
                uid: actor.uid.clone(),
            }),
        )
        .await;
        Ok(ban)
    }

    pub async fn ban_list(&self, actor: &ActorContext) -> ServerResult<Vec<BanRule>> {
        let now = unix_now();
        let mut st = self.state.write().await;
        PermissionEngine::require_bool(&st.permissions, actor, permid::B_CLIENT_BAN_LIST)?;
        st.bans
            .retain(|b| b.duration_secs == 0 || b.created_at + b.duration_secs > now);
        Ok(st.bans.clone())
    }

    pub async fn ban_del(&self, actor: &ActorContext, banid: u64) -> ServerResult<()> {
        {
            let mut st = self.state.write().await;
            PermissionEngine::require_bool(&st.permissions, actor, permid::B_CLIENT_BAN_DELETE)?;
            st.bans.retain(|b| b.banid != banid);
        }
        if !self.storage.delete_ban(banid).await? {
            return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
        }
        Ok(())
    }

    pub async fn ban_del_all(&self, actor: &ActorContext) -> ServerResult<()> {
        {
            let mut st = self.state.write().await;
            PermissionEngine::require_bool(&st.permissions, actor, permid::B_CLIENT_BAN_DELETE)?;
            st.bans.clear();
        }
        self.storage.delete_all_bans().await
    }

    pub async fn complain_add(
        &self,
        actor: &ActorContext,
        tcldbid: u64,
        message: &str,
    ) -> ServerResult<()> {
        let target_rec = self
            .storage
            .get_client_by_dbid(tcldbid)
            .await?
            .ok_or_else(|| ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))?;
        {
            let st = self.state.read().await;
            let p = st.permissions.resolve_or_zero(
                actor.cldbid,
                &actor.server_groups,
                actor.cid,
                actor.channel_group,
                permid::I_CLIENT_COMPLAIN_POWER,
            );
            if p <= 0 {
                return Err(ServerError::permission(permid::I_CLIENT_COMPLAIN_POWER));
            }
        }
        let entry = ComplainEntry {
            tcldbid,
            tname: target_rec.nickname,
            fcldbid: actor.cldbid,
            fname: actor.nickname.clone(),
            message: message.to_string(),
            timestamp: unix_now(),
        };
        self.storage.insert_complaint(&entry).await?;
        let mut st = self.state.write().await;
        st.complaints
            .retain(|c| !(c.tcldbid == entry.tcldbid && c.fcldbid == entry.fcldbid));
        st.complaints.push(entry);
        Ok(())
    }

    pub async fn complain_list(
        &self,
        actor: &ActorContext,
        tcldbid: Option<u64>,
    ) -> ServerResult<Vec<ComplainEntry>> {
        let st = self.state.read().await;
        PermissionEngine::require_bool(&st.permissions, actor, permid::B_CLIENT_COMPLAIN_LIST)?;
        Ok(st
            .complaints
            .iter()
            .filter(|c| tcldbid.map_or(true, |id| c.tcldbid == id))
            .cloned()
            .collect())
    }

    pub async fn complain_del(
        &self,
        actor: &ActorContext,
        tcldbid: u64,
        fcldbid: u64,
    ) -> ServerResult<()> {
        {
            let mut st = self.state.write().await;
            let can_any = st.permissions.has_bool(
                actor.cldbid,
                &actor.server_groups,
                actor.cid,
                actor.channel_group,
                permid::B_CLIENT_COMPLAIN_DELETE,
            );
            let can_own = fcldbid == actor.cldbid
                && st.permissions.has_bool(
                    actor.cldbid,
                    &actor.server_groups,
                    actor.cid,
                    actor.channel_group,
                    permid::B_CLIENT_COMPLAIN_DELETE_OWN,
                );
            if !can_any && !can_own {
                return Err(ServerError::permission(permid::B_CLIENT_COMPLAIN_DELETE));
            }
            st.complaints
                .retain(|c| !(c.tcldbid == tcldbid && c.fcldbid == fcldbid));
        }
        if !self.storage.delete_complaint(tcldbid, fcldbid).await? {
            return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
        }
        Ok(())
    }

    pub async fn message_add(
        &self,
        actor: &ActorContext,
        receiver_uid: &str,
        subject: &str,
        message: &str,
    ) -> ServerResult<OfflineMessage> {
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(
                &st.permissions,
                actor,
                permid::B_CLIENT_OFFLINE_TEXTMESSAGE_SEND,
            )?;
        }
        if self.storage.get_client_by_uid(receiver_uid).await?.is_none() {
            return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
        }
        let mut msg = OfflineMessage {
            msgid: 0,
            sender_uid: actor.uid.clone(),
            receiver_uid: receiver_uid.to_string(),
            subject: subject.to_string(),
            message: message.to_string(),
            timestamp: unix_now(),
            flag_read: false,
        };
        self.storage.insert_offline_message(&mut msg).await?;
        self.state.write().await.offline_messages.push(msg.clone());
        Ok(msg)
    }

    pub async fn message_list(&self, actor: &ActorContext) -> Vec<OfflineMessage> {
        self.state
            .read()
            .await
            .offline_messages
            .iter()
            .filter(|m| m.receiver_uid == actor.uid)
            .cloned()
            .collect()
    }

    pub async fn message_get(&self, actor: &ActorContext, msgid: u64) -> ServerResult<OfflineMessage> {
        let found = self
            .state
            .read()
            .await
            .offline_messages
            .iter()
            .find(|m| m.msgid == msgid && m.receiver_uid == actor.uid)
            .cloned();
        found.ok_or_else(|| ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))
    }

    pub async fn message_del(&self, actor: &ActorContext, msgid: u64) -> ServerResult<()> {
        {
            let mut st = self.state.write().await;
            let before = st.offline_messages.len();
            st.offline_messages
                .retain(|m| !(m.msgid == msgid && m.receiver_uid == actor.uid));
            if st.offline_messages.len() == before {
                return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
            }
        }
        self.storage.delete_offline_message(msgid).await?;
        Ok(())
    }

    pub async fn message_update_flag(
        &self,
        actor: &ActorContext,
        msgid: u64,
        flag_read: bool,
    ) -> ServerResult<()> {
        {
            let mut st = self.state.write().await;
            let m = st
                .offline_messages
                .iter_mut()
                .find(|m| m.msgid == msgid && m.receiver_uid == actor.uid)
                .ok_or_else(|| ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))?;
            m.flag_read = flag_read;
        }
        self.storage.set_offline_message_read(msgid, flag_read).await?;
        Ok(())
    }

    // ---- Temp Passwords (P3) ----

    pub async fn temp_password_add(
        &self,
        actor: &ActorContext,
        pw_clear: &str,
        desc: &str,
        duration_secs: u64,
        tcid: u64,
        tcpw_hash: &str,
    ) -> ServerResult<TempPassword> {
        let now = unix_now();
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(
                &st.permissions,
                actor,
                permid::B_VIRTUALSERVER_SERVERTEMPPASSWORD_ADD,
            )?;
            if !st.channels.contains_key(&tcid) {
                return Err(ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID));
            }
        }
        let tp = TempPassword {
            pw_clear: pw_clear.to_string(),
            pw_hash: hash_password(pw_clear),
            desc: desc.to_string(),
            start: now,
            end: if duration_secs == 0 { 0 } else { now + duration_secs },
            tcid,
            tcpw_hash: tcpw_hash.to_string(),
            creator_cldbid: actor.cldbid,
        };
        self.storage.insert_temp_password(&tp).await?;
        let mut st = self.state.write().await;
        st.temp_passwords.retain(|p| p.pw_clear != tp.pw_clear);
        st.temp_passwords.push(tp.clone());
        Ok(tp)
    }

    pub async fn temp_password_list(&self, actor: &ActorContext) -> ServerResult<Vec<TempPassword>> {
        let now = unix_now();
        let mut st = self.state.write().await;
        PermissionEngine::require_bool(
            &st.permissions,
            actor,
            permid::B_VIRTUALSERVER_SERVERTEMPPASSWORD_LIST,
        )?;
        st.temp_passwords.retain(|p| p.end == 0 || p.end > now);
        Ok(st.temp_passwords.clone())
    }

    pub async fn temp_password_del(&self, actor: &ActorContext, pw_clear: &str) -> ServerResult<()> {
        {
            let mut st = self.state.write().await;
            PermissionEngine::require_bool(
                &st.permissions,
                actor,
                permid::B_VIRTUALSERVER_SERVERTEMPPASSWORD_DEL,
            )?;
            st.temp_passwords.retain(|p| p.pw_clear != pw_clear);
        }
        if !self.storage.delete_temp_password(pw_clear).await? {
            return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
        }
        Ok(())
    }

    // ---- ClientDB, ID Mapping, Stats, Snapshots, Query Logins (P3) ----

    pub async fn client_db_list(
        &self,
        actor: &ActorContext,
        start: u64,
        limit: u64,
    ) -> ServerResult<Vec<ClientDbRecord>> {
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(
                &st.permissions,
                actor,
                permid::B_VIRTUALSERVER_CLIENT_DBLIST,
            )?;
        }
        self.storage.list_clients(start, limit).await
    }

    pub async fn client_db_info(
        &self,
        actor: &ActorContext,
        cldbid: u64,
    ) -> ServerResult<ClientDbRecord> {
        {
            let st = self.state.read().await;
            if actor.cldbid != cldbid {
                PermissionEngine::require_bool(
                    &st.permissions,
                    actor,
                    permid::B_VIRTUALSERVER_CLIENT_DBINFO,
                )?;
            }
        }
        self.storage
            .get_client_by_dbid(cldbid)
            .await?
            .ok_or_else(|| ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))
    }

    pub async fn client_db_edit(
        &self,
        actor: &ActorContext,
        cldbid: u64,
        description: &str,
    ) -> ServerResult<()> {
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(
                &st.permissions,
                actor,
                permid::B_VIRTUALSERVER_CLIENT_DBMODIFY,
            )?;
        }
        if !self
            .storage
            .update_client_description(cldbid, description)
            .await?
        {
            return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
        }
        let mut st = self.state.write().await;
        for c in st.clients.values_mut() {
            if c.cldbid == cldbid {
                c.description = description.to_string();
            }
        }
        Ok(())
    }

    pub async fn client_db_delete(&self, actor: &ActorContext, cldbid: u64) -> ServerResult<()> {
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(
                &st.permissions,
                actor,
                permid::B_VIRTUALSERVER_CLIENT_DBDELETE,
            )?;
        }
        if !self.storage.delete_client_db(cldbid).await? {
            return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
        }
        Ok(())
    }

    pub async fn client_find(&self, pattern: &str) -> Vec<OnlineClient> {
        let pat = pattern.to_lowercase();
        self.state
            .read()
            .await
            .clients
            .values()
            .filter(|c| c.nickname.to_lowercase().contains(&pat))
            .cloned()
            .collect()
    }

    pub async fn channel_find(&self, pattern: &str) -> Vec<Channel> {
        let pat = pattern.to_lowercase();
        self.state
            .read()
            .await
            .channels
            .values()
            .filter(|c| c.name.to_lowercase().contains(&pat))
            .cloned()
            .collect()
    }

    pub async fn client_get_db_by_uid(&self, uid: &str) -> ServerResult<ClientDbRecord> {
        self.storage
            .get_client_by_uid(uid)
            .await?
            .ok_or_else(|| ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))
    }

    pub async fn client_get_db_by_id(&self, cldbid: u64) -> ServerResult<ClientDbRecord> {
        self.storage
            .get_client_by_dbid(cldbid)
            .await?
            .ok_or_else(|| ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))
    }

    pub async fn custom_info(&self, cldbid: u64) -> ServerResult<BTreeMap<String, String>> {
        let rec = self
            .storage
            .get_client_by_dbid(cldbid)
            .await?
            .ok_or_else(|| ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))?;
        Ok(rec.custom_fields)
    }

    pub async fn custom_search(
        &self,
        ident: &str,
        pattern: &str,
    ) -> ServerResult<Vec<(u64, String, String)>> {
        self.storage.search_custom_fields(ident, pattern).await
    }

    pub async fn set_custom_field(
        &self,
        cldbid: u64,
        ident: &str,
        value: &str,
    ) -> ServerResult<()> {
        self.storage.set_custom_field(cldbid, ident, value).await
    }

    pub async fn set_connection_info(&self, clid: u16, stats: ClientConnectionStats) {
        if let Some(c) = self.state.write().await.clients.get_mut(&clid) {
            c.connection_stats = stats;
        }
    }

    pub async fn get_connection_info(
        &self,
        clid: u16,
    ) -> ServerResult<(OnlineClient, ClientConnectionStats)> {
        let st = self.state.read().await;
        let c = st
            .clients
            .get(&clid)
            .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
        Ok((c.clone(), c.connection_stats.clone()))
    }

    pub async fn server_snapshot_create(&self, actor: &ActorContext) -> ServerResult<String> {
        let st = self.state.read().await;
        PermissionEngine::require_bool(
            &st.permissions,
            actor,
            permid::B_VIRTUALSERVER_SNAPSHOT_CREATE,
        )?;
        let payload = ServerSnapshotPayload {
            server_info: st.server_info.clone(),
            channels: st.channels.values().cloned().collect(),
            server_groups: st.server_groups.values().cloned().collect(),
            channel_groups: st.channel_groups.values().cloned().collect(),
            server_group_perms: st
                .permissions
                .server_group
                .iter()
                .map(|(k, m)| (*k, m.values().copied().collect()))
                .collect(),
            channel_perms: st
                .permissions
                .channel
                .iter()
                .map(|(k, m)| (*k, m.values().copied().collect()))
                .collect(),
            channel_group_perms: st
                .permissions
                .channel_group
                .iter()
                .map(|(k, m)| (*k, m.values().copied().collect()))
                .collect(),
        };
        let json = serde_json::to_vec(&payload)
            .map_err(|e| ServerError::internal(format!("snapshot serialize: {e}")))?;
        Ok(base64::engine::general_purpose::STANDARD.encode(json))
    }

    pub async fn server_snapshot_deploy(&self, actor: &ActorContext, data_b64: &str) -> ServerResult<()> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(data_b64.trim())
            .map_err(|_| ServerError::invalid_param("invalid snapshot base64"))?;
        let payload: ServerSnapshotPayload = serde_json::from_slice(&raw)
            .map_err(|_| ServerError::invalid_param("invalid snapshot payload"))?;

        let (info, channels, server_groups, channel_groups, perms) = {
            let mut st = self.state.write().await;
            PermissionEngine::require_bool(
                &st.permissions,
                actor,
                permid::B_VIRTUALSERVER_SNAPSHOT_DEPLOY,
            )?;

            st.server_info = payload.server_info.clone();
            st.channels.clear();
            let mut max_cid = 0u64;
            for ch in &payload.channels {
                max_cid = max_cid.max(ch.cid);
                st.channels.insert(ch.cid, ch.clone());
            }
            st.next_cid = max_cid + 1;

            st.server_groups.clear();
            let mut max_sgid = 8u64;
            for g in &payload.server_groups {
                max_sgid = max_sgid.max(g.sgid);
                st.server_groups.insert(g.sgid, g.clone());
            }
            st.next_sgid = max_sgid + 1;

            st.channel_groups.clear();
            for g in &payload.channel_groups {
                st.channel_groups.insert(g.cgid, g.clone());
            }

            st.permissions.server_group.clear();
            for (id, list) in payload.server_group_perms {
                let m = st.permissions.server_group.entry(id).or_default();
                for e in list {
                    m.insert(e.permid, e);
                }
            }
            st.permissions.channel.clear();
            for (id, list) in payload.channel_perms {
                let m = st.permissions.channel.entry(id).or_default();
                for e in list {
                    m.insert(e.permid, e);
                }
            }
            st.permissions.channel_group.clear();
            for (id, list) in payload.channel_group_perms {
                let m = st.permissions.channel_group.entry(id).or_default();
                for e in list {
                    m.insert(e.permid, e);
                }
            }

            self.voice
                .replace_channels(st.channels.values().map(|c| ChannelVoiceMeta {
                    cid: c.cid,
                    pid: c.pid,
                    needed_talk_power: c.needed_talk_power,
                }));

            (
                st.server_info.clone(),
                payload.channels,
                payload.server_groups,
                payload.channel_groups,
                st.permissions.clone(),
            )
        };

        self.storage
            .replace_all_from_snapshot(&info, &channels, &server_groups, &channel_groups, &perms)
            .await?;
        Ok(())
    }

    pub async fn verify_query_login(&self, username: &str, password_plain: &str) -> ServerResult<ActorContext> {
        let pw_hash = hash_password(password_plain);
        let st = self.state.read().await;
        let login = st
            .query_logins
            .iter()
            .find(|q| q.login_name == username && q.password_hash == pw_hash)
            .cloned()
            .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_PASSWORD))?;
        drop(st);

        if login.cldbid == 0 {
            return Ok(ActorContext {
                clid: 0,
                cldbid: 0,
                uid: "serveradmin".into(),
                nickname: "serveradmin".into(),
                cid: 1,
                server_groups: vec![crate::permissions::SGID_QUERY_ADMIN],
                channel_group: crate::permissions::CGID_GUEST,
                is_query: true,
            });
        }

        let rec = self
            .storage
            .get_client_by_dbid(login.cldbid)
            .await?
            .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_PASSWORD))?;
        Ok(ActorContext {
            clid: 0,
            cldbid: rec.cldbid,
            uid: rec.uid,
            nickname: login.login_name,
            cid: 1,
            server_groups: rec.server_groups,
            channel_group: crate::permissions::CGID_GUEST,
            is_query: true,
        })
    }

    pub async fn query_login_add(
        &self,
        actor: &ActorContext,
        login_name: &str,
        cldbid: Option<u64>,
    ) -> ServerResult<(String, String, u64)> {
        {
            let st = self.state.read().await;
            PermissionEngine::require_bool(
                &st.permissions,
                actor,
                permid::B_CLIENT_CREATE_MODIFY_SERVERQUERY_LOGIN,
            )?;
        }
        let target_db = cldbid.unwrap_or(actor.cldbid);
        let uid = if target_db == 0 {
            "serveradmin".to_string()
        } else {
            self.storage
                .get_client_by_dbid(target_db)
                .await?
                .map(|r| r.uid)
                .ok_or_else(|| ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))?
        };
        let password = random_token(14);
        let login = QueryLogin {
            login_name: login_name.to_string(),
            password_hash: hash_password(&password),
            cldbid: target_db,
            uid,
        };
        self.storage.upsert_query_login(&login).await?;
        let mut st = self.state.write().await;
        st.query_logins
            .retain(|q| q.login_name != login.login_name && (target_db == 0 || q.cldbid != target_db));
        st.query_logins.push(login);
        Ok((login_name.to_string(), password, target_db))
    }

    pub async fn query_login_list(&self, actor: &ActorContext) -> ServerResult<Vec<QueryLogin>> {
        let st = self.state.read().await;
        PermissionEngine::require_bool(
            &st.permissions,
            actor,
            permid::B_CLIENT_CREATE_MODIFY_SERVERQUERY_LOGIN,
        )?;
        Ok(st.query_logins.clone())
    }

    pub async fn query_login_del(&self, actor: &ActorContext, cldbid: u64) -> ServerResult<()> {
        {
            let mut st = self.state.write().await;
            PermissionEngine::require_bool(
                &st.permissions,
                actor,
                permid::B_CLIENT_CREATE_MODIFY_SERVERQUERY_LOGIN,
            )?;
            st.query_logins.retain(|q| q.cldbid != cldbid);
        }
        if !self.storage.delete_query_login(cldbid).await? {
            return Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET));
        }
        Ok(())
    }

    pub async fn set_local_mute(&self, clid: u16, target_clids: &[u16], muted: bool) -> ServerResult<()> {
        let mut st = self.state.write().await;
        let st = &mut *st;
        let tx_opt = st.voice_txs.get(&clid).cloned();
        let snap = {
            let client = st
                .clients
                .get_mut(&clid)
                .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
            for &t in target_clids {
                if muted {
                    client.local_muted.insert(t);
                } else {
                    client.local_muted.remove(&t);
                }
            }
            client.clone()
        };
        if let Some(tx) = tx_opt {
            self.voice
                .upsert_peer(to_voice_snapshot(&snap, &st.permissions, tx));
        }
        Ok(())
    }

    pub async fn send_plugin_command(
        &self,
        invoker_clid: u16,
        target_mode: u8,
        target_clids: Vec<u16>,
        name: &str,
        data: &str,
    ) -> ServerResult<()> {
        let (inv_info, cid) = {
            let st = self.state.read().await;
            let invoker = st
                .clients
                .get(&invoker_clid)
                .ok_or_else(|| ServerError::from_code(Ts3Error::CLIENT_INVALID_ID))?;
            (
                InvokerInfo {
                    clid: invoker.clid,
                    nickname: invoker.nickname.clone(),
                    uid: invoker.uid.clone(),
                },
                invoker.cid,
            )
        };

        self.emit(DomainEvent::PluginCommand {
            target_mode,
            target_clids,
            target_cid: (target_mode == 1).then_some(cid),
            invoker: inv_info,
            name: name.to_string(),
            data: data.to_string(),
        })
        .await;
        Ok(())
    }

    pub async fn invoke_custom_command(
        &self,
        clid: u16,
        name: &str,
        params: &BTreeMap<String, String>,
    ) -> Option<ServerResult<Vec<Vec<(String, String)>>>> {
        let client = self.client(clid).await?;
        let hooks = self.hooks.read().await.clone();
        for h in hooks {
            if let Some(res) = h.on_custom_command(&client, name, params).await {
                return Some(res);
            }
        }
        None
    }

    pub async fn shutdown(&self, reason: &str) {
        let stopped = self.rtmp.stop_all(reason);
        self.emit_rtmp_stopped_all(stopped).await;
        self.emit(DomainEvent::ServerShutdown {
            reason: reason.to_string(),
        })
        .await;
    }

    fn mark_channel_empty_if_temp(st: &mut LiveState, cid: u64, now: u64) {
        if let Some(ch) = st.channels.get(&cid) {
            if ch.permanence == Permanence::Temporary && !ch.is_default {
                let occupied = st.clients.values().any(|c| c.cid == cid);
                if !occupied {
                    st.temp_empty_since.entry(cid).or_insert(now);
                }
            }
        }
    }

    pub async fn cleanup_expired_temp_channels(&self) {
        self.rtmp.cleanup_expired_pending();
        let now = unix_now();
        let expired: Vec<u64> = {
            let mut st = self.state.write().await;
            let mut due = Vec::new();
            for (&cid, &empty_at) in &st.temp_empty_since {
                if let Some(ch) = st.channels.get(&cid) {
                    if ch.permanence == Permanence::Temporary
                        && !ch.is_default
                        && !st.clients.values().any(|c| c.cid == cid)
                        && !st.channels.values().any(|sub| sub.pid == cid)
                        && now.saturating_sub(empty_at) >= ch.delete_delay as u64
                    {
                        due.push(cid);
                    }
                }
            }
            for &cid in &due {
                st.temp_empty_since.remove(&cid);
                st.channels.remove(&cid);
                st.permissions.channel.remove(&cid);
                self.voice.remove_channel(cid);
            }
            due
        };

        for cid in expired {
            self.emit(DomainEvent::ChannelDeleted { cid, invoker: None })
                .await;
        }
    }

    pub fn resolve_permid_arg(permid: Option<u16>, permsid: Option<&str>) -> ServerResult<u16> {
        resolve_permid_arg(permid, permsid)
    }

    pub fn perm_name(id: u16) -> Option<&'static str> {
        permname_by_id(id)
    }
}

fn ban_name_matches(nickname: &str, pattern: &str) -> bool {
    let cleaned = pattern.trim_matches('*').replace(".*", "").to_lowercase();
    if cleaned.is_empty() {
        return false;
    }
    nickname.to_lowercase().contains(&cleaned)
}

fn to_voice_snapshot(
    client: &OnlineClient,
    perms: &PermissionStore,
    tx: mpsc::Sender<OutboundVoiceFrame>,
) -> VoicePeerSnapshot {
    let powers = PermissionEngine::effective_powers(
        perms,
        client.cldbid,
        &client.server_groups,
        client.cid,
        client.channel_group,
    );
    VoicePeerSnapshot {
        clid: client.clid,
        cid: client.cid,
        input_hardware: client.input_hardware,
        output_hardware: client.output_hardware,
        input_muted: client.input_muted,
        output_muted: client.output_muted,
        talk_power: client.talk_power,
        whisper_power: powers.whisper_power,
        needed_whisper_power: powers.needed_whisper_power,
        is_channel_commander: client.is_channel_commander,
        server_groups: client.server_groups.clone(),
        channel_group: client.channel_group,
        local_muted: client.local_muted.clone(),
        tx,
    }
}

fn alloc_clid(next: &mut u16, active: &HashMap<u16, OnlineClient>) -> ServerResult<u16> {
    for _ in 0..u16::MAX {
        let cand = (*next).max(1);
        *next = cand.wrapping_add(1).max(1);
        if !active.contains_key(&cand) {
            return Ok(cand);
        }
    }
    Err(ServerError::from_code(
        Ts3Error::CLIENT_PROTOCOL_LIMIT_REACHED,
    ))
}

fn deduplicate_nickname(base: &str, active: &HashMap<u16, OnlineClient>) -> String {
    if !active.values().any(|c| c.nickname == base) {
        return base.to_string();
    }
    for i in 1..1000 {
        let cand = format!("{base}{i}");
        if !active.values().any(|c| c.nickname == cand) {
            return cand;
        }
    }
    format!("{base}_{}", unix_now())
}

fn resolve_channel_spec(channels: &BTreeMap<u64, Channel>, spec: &str) -> Option<u64> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    if let Some(rest) = spec.strip_prefix('/') {
        if let Ok(cid) = rest.parse::<u64>() {
            if channels.contains_key(&cid) {
                return Some(cid);
            }
        }
        let mut parent = 0u64;
        for part in rest.split('/').filter(|s| !s.is_empty()) {
            let found = channels
                .values()
                .find(|c| c.pid == parent && c.name == part)?;
            parent = found.cid;
        }
        return (parent != 0).then_some(parent);
    }
    channels.values().find(|c| c.name == spec).map(|c| c.cid)
}

fn is_descendant(channels: &BTreeMap<u64, Channel>, node: u64, ancestor: u64) -> bool {
    let mut cur = node;
    let mut guard = 0;
    while let Some(ch) = channels.get(&cur) {
        if ch.pid == 0 || guard > 128 {
            return false;
        }
        if ch.pid == ancestor {
            return true;
        }
        cur = ch.pid;
        guard += 1;
    }
    false
}

fn collect_channel_subtree(channels: &BTreeMap<u64, Channel>, root: u64) -> Vec<u64> {
    let mut out = vec![root];
    let mut i = 0;
    while i < out.len() {
        let cur = out[i];
        for ch in channels.values() {
            if ch.pid == cur && !out.contains(&ch.cid) {
                out.push(ch.cid);
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::SGID_SERVER_ADMIN;
    use crate::storage::memory::MemoryStore;
    #[cfg(feature = "sqlite")]
    use crate::storage::sqlite::SqliteStore;
    use univox_ts3_proto::Identity;

    fn connect_params(nick: &str, token: &str) -> ClientConnectParams {
        let ident = Identity::create();
        ClientConnectParams {
            uid: ident.uid(),
            omega_b64: ident.key().to_pub().to_ts(),
            key_offset: ident.counter(),
            nickname: nick.into(),
            input_hardware: true,
            output_hardware: true,
            default_token: token.into(),
            peer_ip: "127.0.0.1".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn channel_crud_permissions_and_temp_cleanup() {
        let store = Arc::new(MemoryStore::new());
        let engine = ServerEngine::start(store, BootstrapDefaults::default())
            .await
            .unwrap();
        let token = engine.bootstrap_info().await.initial_admin_token.unwrap();

        let (tx1, _rx1) = mpsc::channel(8);
        let admin = engine
            .client_connect(connect_params("Admin", &token), tx1)
            .await
            .unwrap();
        assert!(admin.client.server_groups.contains(&SGID_SERVER_ADMIN));
        let admin_actor = ActorContext::from(&admin.client);

        let (tx2, _rx2) = mpsc::channel(8);
        let guest = engine
            .client_connect(connect_params("GuestUser", ""), tx2)
            .await
            .unwrap();
        let guest_actor = ActorContext::from(&guest.client);

        let err = engine
            .channel_create(
                &guest_actor,
                ChannelCreateParams {
                    name: "Blocked".into(),
                    permanence: Permanence::Permanent,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, Ts3Error::INSUFFICIENT_CLIENT_PERMISSIONS);

        let cid = engine
            .channel_create(
                &admin_actor,
                ChannelCreateParams {
                    name: "Lobby".into(),
                    permanence: Permanence::Permanent,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let err = engine
            .channel_move(&admin_actor, cid, 0, 5)
            .await
            .unwrap_err();
        assert_eq!(err.code, Ts3Error::CHANNEL_ALREADY_IN);

        let temp_cid = engine
            .channel_create(
                &guest_actor,
                ChannelCreateParams {
                    name: "TempRoom".into(),
                    permanence: Permanence::Temporary,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(engine.channels().await.iter().any(|c| c.cid == temp_cid));
        engine
            .client_disconnect(guest.client.clid, ReasonId::Quit.as_u8(), "bye")
            .await;
        assert!(!engine.channels().await.iter().any(|c| c.cid == temp_cid));
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sqlite_persists_across_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "univox-server-core-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db_path = dir.join("univox.db");
        let (token, server_uid);
        {
            let store = Arc::new(SqliteStore::open(&db_path).unwrap());
            let engine = ServerEngine::start(store, BootstrapDefaults::default())
                .await
                .unwrap();
            let boot = engine.bootstrap_info().await;
            token = boot.initial_admin_token.unwrap();
            server_uid = boot.server_uid;

            let (tx, _rx) = mpsc::channel(8);
            let admin = engine
                .client_connect(connect_params("Admin", &token), tx)
                .await
                .unwrap();
            let admin_actor = ActorContext::from(&admin.client);
            engine
                .server_edit(
                    &admin_actor,
                    ServerEditParams {
                        name: Some("Persisted Server".into()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            engine
                .channel_create(
                    &admin_actor,
                    ChannelCreateParams {
                        name: "Persisted Room".into(),
                        permanence: Permanence::Permanent,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }

        {
            let store = Arc::new(SqliteStore::open(&db_path).unwrap());
            let engine = ServerEngine::start(store, BootstrapDefaults::default())
                .await
                .unwrap();
            assert_eq!(engine.bootstrap_info().await.server_uid, server_uid);
            assert_eq!(engine.server_info().await.name, "Persisted Server");
            assert!(engine
                .channels()
                .await
                .iter()
                .any(|c| c.name == "Persisted Room"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
