//! Per-channel RTMP 1.0 stream slot manager (`1 stream per channel`),
//! password protection, same-channel viewer binding, and admin force-stop.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::{broadcast, watch};
use univox_rtmp::{PlayGrant, PublishGrant, RtmpAuthHandler, StreamHub};
use univox_ts3_proto::{hash_password, Ts3Error};

use crate::error::{ServerError, ServerResult};
use crate::event::{DomainEvent, InvokerInfo};
use crate::permissions::ActorContext;
use crate::storage::random_token;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct RtmpStreamInfo {
    pub stream_id: String,
    pub cid: u64,
    pub publisher_clid: u16,
    pub publisher_cldbid: u64,
    pub publisher_uid: String,
    pub publisher_nickname: String,
    pub title: String,
    pub has_password: bool,
    pub viewer_count: u64,
    pub started_at: u64,
}

#[derive(Debug, Clone)]
pub struct RtmpPublishTicket {
    pub stream_id: String,
    pub cid: u64,
    pub app: String,
    pub stream_key: String,
    pub rtmp_host: String,
    pub rtmp_port: u16,
    pub rtmp_url: String,
    pub has_password: bool,
}

#[derive(Debug, Clone)]
pub struct RtmpPlayTicket {
    pub stream_id: String,
    pub cid: u64,
    pub app: String,
    pub stream_key: String,
    pub rtmp_host: String,
    pub rtmp_port: u16,
    pub rtmp_url: String,
    pub publisher_clid: u16,
    pub publisher_nickname: String,
    pub title: String,
    pub has_password: bool,
}

#[derive(Debug, Clone)]
pub struct RtmpStoppedInfo {
    pub cid: u64,
    pub stream_id: String,
    pub publisher_clid: u16,
    pub reason: String,
    pub forced_by: Option<InvokerInfo>,
}

struct ActiveChannelStream {
    stream_id: String,
    cid: u64,
    publisher_clid: u16,
    publisher_cldbid: u64,
    publisher_uid: String,
    publisher_nickname: String,
    title: String,
    password_hash: String,
    has_password: bool,
    publish_token: String,
    is_live: bool,
    reserved_at: u64,
    started_at: u64,
    hub: Arc<StreamHub>,
}

impl ActiveChannelStream {
    fn to_info(&self) -> RtmpStreamInfo {
        RtmpStreamInfo {
            stream_id: self.stream_id.clone(),
            cid: self.cid,
            publisher_clid: self.publisher_clid,
            publisher_cldbid: self.publisher_cldbid,
            publisher_uid: self.publisher_uid.clone(),
            publisher_nickname: self.publisher_nickname.clone(),
            title: self.title.clone(),
            has_password: self.has_password,
            viewer_count: self.hub.viewer_count() as u64,
            started_at: self.started_at,
        }
    }
}

struct PendingPlayTicket {
    cid: u64,
    stream_id: String,
    viewer_clid: u16,
    issued_at: u64,
}

struct ActiveViewerHandle {
    viewer_id: u64,
    cid: u64,
    viewer_clid: u16,
    cancel_tx: watch::Sender<Option<String>>,
}

struct RtmpState {
    enabled: bool,
    advertise_host: String,
    listen_port: u16,
    pending_timeout_secs: u64,
    next_viewer_id: u64,
    /// Strictly at most 1 stream per channel ID (`cid`).
    channels: HashMap<u64, ActiveChannelStream>,
    publish_tokens: HashMap<String, u64>,
    stream_id_to_cid: HashMap<String, u64>,
    play_tokens: HashMap<String, PendingPlayTicket>,
    active_viewers: HashMap<u64, ActiveViewerHandle>,
}

pub struct RtmpManager {
    state: Mutex<RtmpState>,
    events_tx: Option<broadcast::Sender<Arc<DomainEvent>>>,
}

impl RtmpManager {
    pub fn new(events_tx: Option<broadcast::Sender<Arc<DomainEvent>>>) -> Self {
        Self {
            state: Mutex::new(RtmpState {
                enabled: false,
                advertise_host: String::new(),
                listen_port: 1935,
                pending_timeout_secs: 30,
                next_viewer_id: 1,
                channels: HashMap::new(),
                publish_tokens: HashMap::new(),
                stream_id_to_cid: HashMap::new(),
                play_tokens: HashMap::new(),
                active_viewers: HashMap::new(),
            }),
            events_tx,
        }
    }

    pub fn configure(
        &self,
        enabled: bool,
        advertise_host: impl Into<String>,
        listen_port: u16,
        pending_timeout_secs: u64,
    ) {
        let mut st = self.state.write_ok();
        st.enabled = enabled;
        st.advertise_host = advertise_host.into();
        st.listen_port = listen_port;
        st.pending_timeout_secs = pending_timeout_secs.max(5);
    }

    pub fn is_enabled(&self) -> bool {
        self.state.lock().unwrap().enabled
    }

    fn cleanup_locked(st: &mut RtmpState, now: u64) {
        let ttl = st.pending_timeout_secs;
        let expired_cids: Vec<u64> = st
            .channels
            .iter()
            .filter(|(_, s)| !s.is_live && now.saturating_sub(s.reserved_at) > ttl)
            .map(|(cid, _)| *cid)
            .collect();
        for cid in expired_cids {
            if let Some(removed) = st.channels.remove(&cid) {
                st.publish_tokens.remove(&removed.publish_token);
                st.stream_id_to_cid.remove(&removed.stream_id);
                removed.hub.cancel("publish handshake timed out");
            }
        }
        st.play_tokens
            .retain(|_, t| now.saturating_sub(t.issued_at) <= ttl);
    }

    pub fn cleanup_expired_pending(&self) {
        let mut st = self.state.write_ok();
        Self::cleanup_locked(&mut st, unix_now());
    }

    fn format_url(host: &str, port: u16, key: &str) -> String {
        let display_host = if host.is_empty() { "127.0.0.1" } else { host };
        format!("rtmp://{display_host}:{port}/live/{key}")
    }

    pub fn reserve_publish(
        &self,
        actor: &ActorContext,
        cid: u64,
        title: &str,
        password_plain: Option<&str>,
    ) -> ServerResult<RtmpPublishTicket> {
        let now = unix_now();
        let mut st = self.state.write_ok();
        if !st.enabled {
            return Err(ServerError::from_code(Ts3Error::RTMP_NOT_ENABLED));
        }
        if actor.is_query || actor.cid != cid {
            return Err(ServerError::from_code(Ts3Error::RTMP_NOT_IN_CHANNEL));
        }
        Self::cleanup_locked(&mut st, now);
        if st.channels.contains_key(&cid) {
            return Err(ServerError::from_code(
                Ts3Error::RTMP_CHANNEL_STREAM_ALREADY_ACTIVE,
            ));
        }

        let stream_id = random_token(16);
        let publish_token = random_token(24);
        let pw_clean = password_plain.unwrap_or("");
        let has_password = !pw_clean.is_empty();
        let password_hash = if has_password {
            hash_password(pw_clean)
        } else {
            String::new()
        };

        let entry = ActiveChannelStream {
            stream_id: stream_id.clone(),
            cid,
            publisher_clid: actor.clid,
            publisher_cldbid: actor.cldbid,
            publisher_uid: actor.uid.clone(),
            publisher_nickname: actor.nickname.clone(),
            title: title.to_string(),
            password_hash,
            has_password,
            publish_token: publish_token.clone(),
            is_live: false,
            reserved_at: now,
            started_at: now,
            hub: Arc::new(StreamHub::new()),
        };

        st.channels.insert(cid, entry);
        st.publish_tokens.insert(publish_token.clone(), cid);
        st.stream_id_to_cid.insert(stream_id.clone(), cid);

        let host = st.advertise_host.clone();
        let port = st.listen_port;
        let rtmp_url = Self::format_url(&host, port, &publish_token);

        Ok(RtmpPublishTicket {
            stream_id,
            cid,
            app: "live".into(),
            stream_key: publish_token,
            rtmp_host: host,
            rtmp_port: port,
            rtmp_url,
            has_password,
        })
    }

    pub fn issue_play_ticket(
        &self,
        actor: &ActorContext,
        cid: u64,
        password_plain: Option<&str>,
    ) -> ServerResult<RtmpPlayTicket> {
        let now = unix_now();
        let mut st = self.state.write_ok();
        if !st.enabled {
            return Err(ServerError::from_code(Ts3Error::RTMP_NOT_ENABLED));
        }
        if actor.is_query || actor.cid != cid {
            return Err(ServerError::from_code(Ts3Error::RTMP_NOT_IN_CHANNEL));
        }
        Self::cleanup_locked(&mut st, now);

        let stream = st
            .channels
            .get(&cid)
            .ok_or_else(|| ServerError::from_code(Ts3Error::RTMP_STREAM_NOT_FOUND))?;

        if stream.has_password {
            let provided_hash = password_plain
                .filter(|p| !p.is_empty())
                .map(hash_password)
                .unwrap_or_default();
            if provided_hash != stream.password_hash {
                return Err(ServerError::from_code(Ts3Error::RTMP_INVALID_PASSWORD));
            }
        }

        let stream_id = stream.stream_id.clone();
        let publisher_clid = stream.publisher_clid;
        let publisher_nickname = stream.publisher_nickname.clone();
        let title = stream.title.clone();
        let has_password = stream.has_password;

        let play_token = random_token(24);
        st.play_tokens.insert(
            play_token.clone(),
            PendingPlayTicket {
                cid,
                stream_id: stream_id.clone(),
                viewer_clid: actor.clid,
                issued_at: now,
            },
        );

        let host = st.advertise_host.clone();
        let port = st.listen_port;
        let rtmp_url = Self::format_url(&host, port, &play_token);

        Ok(RtmpPlayTicket {
            stream_id,
            cid,
            app: "live".into(),
            stream_key: play_token,
            rtmp_host: host,
            rtmp_port: port,
            rtmp_url,
            publisher_clid,
            publisher_nickname,
            title,
            has_password,
        })
    }

    pub fn publisher_cldbid_for_channel(&self, cid: u64) -> Option<u64> {
        self.state.lock().unwrap().channels.get(&cid).map(|s| s.publisher_cldbid)
    }

    pub fn list_streams(&self, cid_filter: Option<u64>) -> Vec<RtmpStreamInfo> {
        let mut st = self.state.write_ok();
        Self::cleanup_locked(&mut st, unix_now());
        st.channels
            .values()
            .filter(|s| s.is_live && cid_filter.map_or(true, |cid| s.cid == cid))
            .map(ActiveChannelStream::to_info)
            .collect()
    }

    pub fn stop_channel_stream(
        &self,
        cid: u64,
        reason: &str,
        forced_by: Option<InvokerInfo>,
    ) -> Option<RtmpStoppedInfo> {
        let mut st = self.state.write_ok();
        Self::stop_channel_locked(&mut st, cid, reason, forced_by)
    }

    fn stop_channel_locked(
        st: &mut RtmpState,
        cid: u64,
        reason: &str,
        forced_by: Option<InvokerInfo>,
    ) -> Option<RtmpStoppedInfo> {
        let removed = st.channels.remove(&cid)?;
        st.publish_tokens.remove(&removed.publish_token);
        st.stream_id_to_cid.remove(&removed.stream_id);
        st.play_tokens.retain(|_, t| t.cid != cid);
        removed.hub.cancel(reason.to_string());

        let mut to_cancel = Vec::new();
        st.active_viewers.retain(|_, v| {
            if v.cid == cid {
                let _ = v.cancel_tx.send(Some(reason.to_string()));
                false
            } else {
                to_cancel.push(v.viewer_id);
                true
            }
        });

        Some(RtmpStoppedInfo {
            cid,
            stream_id: removed.stream_id,
            publisher_clid: removed.publisher_clid,
            reason: reason.to_string(),
            forced_by,
        })
    }

    pub fn handle_client_left_channel(
        &self,
        clid: u16,
        cid: u64,
        reason: &str,
    ) -> Option<RtmpStoppedInfo> {
        let mut st = self.state.write_ok();
        // 1. Disconnect any RTMP viewers for `(clid, cid)` since viewers must stay in channel.
        st.play_tokens
            .retain(|_, t| !(t.viewer_clid == clid && t.cid == cid));
        st.active_viewers.retain(|_, v| {
            if v.viewer_clid == clid && v.cid == cid {
                let _ = v.cancel_tx.send(Some(reason.to_string()));
                false
            } else {
                true
            }
        });

        // 2. If `clid` is the publisher in `cid`, stop and free the channel stream.
        let is_publisher = st
            .channels
            .get(&cid)
            .is_some_and(|s| s.publisher_clid == clid);
        if is_publisher {
            Self::stop_channel_locked(&mut st, cid, reason, None)
        } else {
            None
        }
    }

    pub fn handle_client_disconnected(&self, clid: u16, reason: &str) -> Vec<RtmpStoppedInfo> {
        let mut st = self.state.write_ok();
        st.play_tokens.retain(|_, t| t.viewer_clid != clid);
        st.active_viewers.retain(|_, v| {
            if v.viewer_clid == clid {
                let _ = v.cancel_tx.send(Some(reason.to_string()));
                false
            } else {
                true
            }
        });

        let cids: Vec<u64> = st
            .channels
            .values()
            .filter(|s| s.publisher_clid == clid)
            .map(|s| s.cid)
            .collect();
        let mut stopped = Vec::new();
        for cid in cids {
            if let Some(info) = Self::stop_channel_locked(&mut st, cid, reason, None) {
                stopped.push(info);
            }
        }
        stopped
    }

    pub fn stop_all(&self, reason: &str) -> Vec<RtmpStoppedInfo> {
        let mut st = self.state.write_ok();
        let cids: Vec<u64> = st.channels.keys().copied().collect();
        let mut stopped = Vec::new();
        for cid in cids {
            if let Some(info) = Self::stop_channel_locked(&mut st, cid, reason, None) {
                stopped.push(info);
            }
        }
        stopped
    }
}

trait MutexExt<T> {
    fn write_ok(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> MutexExt<T> for Mutex<T> {
    fn write_ok(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl RtmpAuthHandler for RtmpManager {
    async fn authorize_publish(
        &self,
        app: &str,
        stream_key: &str,
    ) -> std::result::Result<PublishGrant, String> {
        if app != "live" {
            return Err("invalid rtmp application".into());
        }
        let now = unix_now();
        let (grant, started_ev) = {
            let mut st = self.state.write_ok();
            Self::cleanup_locked(&mut st, now);
            let Some(cid) = st.publish_tokens.remove(stream_key) else {
                return Err("invalid or expired publish token".into());
            };
            let Some(stream) = st.channels.get_mut(&cid) else {
                return Err("channel stream no longer exists".into());
            };
            if stream.is_live {
                return Err("publish token already in use".into());
            }
            stream.is_live = true;
            stream.started_at = now;
            let info = stream.to_info();
            let grant = PublishGrant {
                stream_id: stream.stream_id.clone(),
                hub: Arc::clone(&stream.hub),
            };
            (grant, DomainEvent::RtmpStreamStarted { stream: info })
        };

        if let Some(ref tx) = self.events_tx {
            let _ = tx.send(Arc::new(started_ev));
        }
        Ok(grant)
    }

    async fn authorize_play(
        &self,
        app: &str,
        stream_key: &str,
    ) -> std::result::Result<PlayGrant, String> {
        if app != "live" {
            return Err("invalid rtmp application".into());
        }
        let now = unix_now();
        let mut st = self.state.write_ok();
        Self::cleanup_locked(&mut st, now);
        let Some(ticket) = st.play_tokens.remove(stream_key) else {
            return Err("invalid or expired play token".into());
        };
        let (stream_id, hub) = {
            let Some(stream) = st.channels.get(&ticket.cid) else {
                return Err("stream is no longer active".into());
            };
            if stream.stream_id != ticket.stream_id {
                return Err("stream replaced".into());
            }
            (stream.stream_id.clone(), Arc::clone(&stream.hub))
        };

        let viewer_id = st.next_viewer_id;
        st.next_viewer_id += 1;
        let (cancel_tx, cancel_rx) = watch::channel(None);
        st.active_viewers.insert(
            viewer_id,
            ActiveViewerHandle {
                viewer_id,
                cid: ticket.cid,
                viewer_clid: ticket.viewer_clid,
                cancel_tx,
            },
        );

        Ok(PlayGrant {
            stream_id,
            viewer_id,
            hub,
            viewer_cancel_rx: cancel_rx,
        })
    }

    async fn on_publish_ended(&self, stream_id: &str, reason: &str) {
        let stopped_ev = {
            let mut st = self.state.write_ok();
            let Some(cid) = st.stream_id_to_cid.get(stream_id).copied() else {
                // Already stopped by admin / channel leave / server shutdown.
                return;
            };
            let matches_same = st
                .channels
                .get(&cid)
                .is_some_and(|s| s.stream_id == stream_id);
            if !matches_same {
                return;
            }
            Self::stop_channel_locked(&mut st, cid, reason, None)
        };

        if let (Some(info), Some(tx)) = (stopped_ev, &self.events_tx) {
            let _ = tx.send(Arc::new(DomainEvent::RtmpStreamStopped {
                cid: info.cid,
                stream_id: info.stream_id,
                publisher_clid: info.publisher_clid,
                reason: info.reason,
                forced_by: info.forced_by,
            }));
        }
    }

    async fn on_play_ended(&self, _stream_id: &str, viewer_id: u64) {
        let mut st = self.state.write_ok();
        st.active_viewers.remove(&viewer_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::{CGID_VOICE, SGID_NORMAL};

    fn actor(clid: u16, cldbid: u64, cid: u64) -> ActorContext {
        ActorContext {
            clid,
            cldbid,
            uid: format!("uid-{cldbid}"),
            nickname: format!("User{cldbid}"),
            cid,
            server_groups: vec![SGID_NORMAL],
            channel_group: CGID_VOICE,
            is_query: false,
        }
    }

    #[tokio::test]
    async fn single_stream_per_channel_password_and_same_channel() {
        let mgr = RtmpManager::new(None);
        mgr.configure(true, "127.0.0.1", 1935, 30);

        let p1 = actor(1, 10, 2);
        let p2 = actor(2, 11, 2);
        let outsider = actor(3, 12, 1);

        // Must be in target channel.
        let err = mgr.reserve_publish(&outsider, 2, "t", None).unwrap_err();
        assert_eq!(err.code, Ts3Error::RTMP_NOT_IN_CHANNEL);

        // First stream succeeds.
        let ticket = mgr.reserve_publish(&p1, 2, "Show", Some("pass123")).unwrap();
        assert!(ticket.has_password);

        // Second stream in same channel is rejected.
        let dup_err = mgr.reserve_publish(&p2, 2, "Dup", None).unwrap_err();
        assert_eq!(dup_err.code, Ts3Error::RTMP_CHANNEL_STREAM_ALREADY_ACTIVE);

        // Authenticate publish TCP token -> goes live.
        let _grant = mgr.authorize_publish("live", &ticket.stream_key).await.unwrap();
        assert_eq!(mgr.list_streams(Some(2)).len(), 1);

        // Outsider cannot play.
        let out_play = mgr.issue_play_ticket(&outsider, 2, Some("pass123")).unwrap_err();
        assert_eq!(out_play.code, Ts3Error::RTMP_NOT_IN_CHANNEL);

        // Wrong password rejected.
        let bad_pw = mgr.issue_play_ticket(&p2, 2, Some("wrong")).unwrap_err();
        assert_eq!(bad_pw.code, Ts3Error::RTMP_INVALID_PASSWORD);

        // Right password gets play ticket and authorizes subscriber.
        let play_ticket = mgr.issue_play_ticket(&p2, 2, Some("pass123")).unwrap();
        let play_grant = mgr
            .authorize_play("live", &play_ticket.stream_key)
            .await
            .unwrap();
        assert!(!play_grant.hub.is_cancelled());

        // Publisher leaving channel stops stream and cancels subscriber.
        let stopped = mgr.handle_client_left_channel(1, 2, "left channel");
        assert!(stopped.is_some());
        assert!(play_grant.hub.is_cancelled());
        assert!(mgr.list_streams(Some(2)).is_empty());

        // Slot is immediately reusable by p2.
        assert!(mgr.reserve_publish(&p2, 2, "Next", None).is_ok());
    }
}
