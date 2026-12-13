//! Per-channel RTMP 1.0 stream slot manager (`1 stream per channel`),
//! password protection, same-channel viewer binding, auto-stop, and admin force-stop.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::{broadcast, watch};
use voxcore_proto::{
    hash_password, random_token, ErrorCode, WireRtmpStreamInfo, WireRtmpTicket,
};
use voxcore_rtmp::{PlayGrant, PublishGrant, RtmpAuthHandler, StreamHub};

use crate::error::{ServerError, ServerResult};
use crate::event::DomainEvent;
use crate::model::OnlineMember;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub type RtmpStreamInfo = WireRtmpStreamInfo;
pub type RtmpPublishTicket = WireRtmpTicket;
pub type RtmpPlayTicket = WireRtmpTicket;

#[derive(Debug, Clone)]
pub struct RtmpStoppedInfo {
    pub cid: u64,
    pub stream_id: String,
    pub publisher_id: u64,
    pub reason: String,
    pub forced_by: Option<u64>,
}

struct ActiveChannelStream {
    stream_id: String,
    cid: u64,
    publisher_id: u64,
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
    fn to_wire(&self) -> WireRtmpStreamInfo {
        WireRtmpStreamInfo {
            stream_id: self.stream_id.clone(),
            cid: self.cid,
            publisher_id: self.publisher_id,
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
    viewer_id: u64,
    issued_at: u64,
}

struct ActiveViewerHandle {
    cid: u64,
    viewer_member_id: u64,
    cancel_tx: watch::Sender<Option<String>>,
}

struct RtmpState {
    enabled: bool,
    advertise_host: String,
    listen_port: u16,
    pending_timeout_secs: u64,
    next_conn_id: u64,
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
                pending_timeout_secs: 300,
                next_conn_id: 1,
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

    fn format_url(host: &str, port: u16, stream_key: &str) -> String {
        let h = if host.trim().is_empty() {
            "0.0.0.0"
        } else {
            host.trim()
        };
        if h.contains(':') && !h.starts_with('[') {
            format!("rtmp://[{h}]:{port}/live/{stream_key}")
        } else {
            format!("rtmp://{h}:{port}/live/{stream_key}")
        }
    }

    fn cleanup_locked(st: &mut RtmpState, now: u64) {
        let timeout = st.pending_timeout_secs;
        st.play_tokens
            .retain(|_, t| now.saturating_sub(t.issued_at) < timeout);

        let expired_cids: Vec<u64> = st
            .channels
            .iter()
            .filter(|(_, s)| !s.is_live && now.saturating_sub(s.reserved_at) >= timeout)
            .map(|(&cid, _)| cid)
            .collect();
        for cid in expired_cids {
            if let Some(removed) = st.channels.remove(&cid) {
                st.publish_tokens.remove(&removed.publish_token);
                st.stream_id_to_cid.remove(&removed.stream_id);
            }
        }
    }

    pub fn reserve_publish(
        &self,
        actor: &OnlineMember,
        cid: u64,
        title: &str,
        password_plain: Option<&str>,
    ) -> ServerResult<WireRtmpTicket> {
        let now = unix_now();
        let mut st = self.state.write_ok();
        if !st.enabled || st.listen_port == 0 {
            return Err(ServerError::from_code(ErrorCode::RtmpDisabled));
        }
        if actor.cid != cid {
            return Err(ServerError::from_code(ErrorCode::RtmpNotInChannel));
        }
        Self::cleanup_locked(&mut st, now);

        if st.channels.contains_key(&cid) {
            return Err(ServerError::from_code(ErrorCode::RtmpAlreadyActive));
        }

        let pw_opt = password_plain.filter(|p| !p.is_empty());
        let (has_password, password_hash) = match pw_opt {
            Some(p) => (true, hash_password(p)),
            None => (false, String::new()),
        };

        let stream_id = random_token(12);
        let publish_token = random_token(24);
        let title_str = title.to_string();

        let entry = ActiveChannelStream {
            stream_id: stream_id.clone(),
            cid,
            publisher_id: actor.member_id,
            publisher_uid: actor.uid.clone(),
            publisher_nickname: actor.nickname.clone(),
            title: title_str.clone(),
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
        let expires_in_secs = st.pending_timeout_secs;

        Ok(WireRtmpTicket {
            stream_id,
            cid,
            app: "live".into(),
            stream_key: publish_token,
            rtmp_host: host,
            rtmp_port: port,
            rtmp_url,
            has_password,
            publisher_id: Some(actor.member_id),
            publisher_nickname: Some(actor.nickname.clone()),
            title: Some(title_str),
            expires_in_secs,
        })
    }

    pub fn issue_play_ticket(
        &self,
        actor: &OnlineMember,
        cid: u64,
        password_plain: Option<&str>,
    ) -> ServerResult<WireRtmpTicket> {
        let now = unix_now();
        let mut st = self.state.write_ok();
        if !st.enabled || st.listen_port == 0 {
            return Err(ServerError::from_code(ErrorCode::RtmpDisabled));
        }
        if actor.cid != cid {
            return Err(ServerError::from_code(ErrorCode::RtmpNotInChannel));
        }
        Self::cleanup_locked(&mut st, now);

        let stream = st
            .channels
            .get(&cid)
            .ok_or_else(|| ServerError::from_code(ErrorCode::RtmpNotFound))?;

        if stream.has_password {
            let provided_hash = password_plain
                .filter(|p| !p.is_empty())
                .map(hash_password)
                .unwrap_or_default();
            if provided_hash != stream.password_hash {
                return Err(ServerError::from_code(ErrorCode::RtmpInvalidPassword));
            }
        }

        let stream_id = stream.stream_id.clone();
        let publisher_id = stream.publisher_id;
        let publisher_nickname = stream.publisher_nickname.clone();
        let title = stream.title.clone();
        let has_password = stream.has_password;

        let play_token = random_token(24);
        st.play_tokens.insert(
            play_token.clone(),
            PendingPlayTicket {
                cid,
                stream_id: stream_id.clone(),
                viewer_id: actor.member_id,
                issued_at: now,
            },
        );

        let host = st.advertise_host.clone();
        let port = st.listen_port;
        let rtmp_url = Self::format_url(&host, port, &play_token);
        let expires_in_secs = st.pending_timeout_secs;

        Ok(WireRtmpTicket {
            stream_id,
            cid,
            app: "live".into(),
            stream_key: play_token,
            rtmp_host: host,
            rtmp_port: port,
            rtmp_url,
            has_password,
            publisher_id: Some(publisher_id),
            publisher_nickname: Some(publisher_nickname),
            title: Some(title),
            expires_in_secs,
        })
    }

    pub fn publisher_id_for_channel(&self, cid: u64) -> Option<u64> {
        self.state.write_ok().channels.get(&cid).map(|s| s.publisher_id)
    }

    pub fn list_streams(&self, cid_filter: Option<u64>) -> Vec<WireRtmpStreamInfo> {
        let mut st = self.state.write_ok();
        Self::cleanup_locked(&mut st, unix_now());
        st.channels
            .values()
            .filter(|s| s.is_live && cid_filter.map_or(true, |cid| s.cid == cid))
            .map(ActiveChannelStream::to_wire)
            .collect()
    }

    pub fn stop_channel_stream(
        &self,
        cid: u64,
        reason: &str,
        forced_by: Option<u64>,
    ) -> Option<RtmpStoppedInfo> {
        let mut st = self.state.write_ok();
        Self::stop_channel_locked(&mut st, cid, reason, forced_by)
    }

    fn stop_channel_locked(
        st: &mut RtmpState,
        cid: u64,
        reason: &str,
        forced_by: Option<u64>,
    ) -> Option<RtmpStoppedInfo> {
        let removed = st.channels.remove(&cid)?;
        st.publish_tokens.remove(&removed.publish_token);
        st.stream_id_to_cid.remove(&removed.stream_id);
        st.play_tokens.retain(|_, t| t.cid != cid);
        removed.hub.cancel(reason.to_string());

        st.active_viewers.retain(|_, v| {
            if v.cid == cid {
                let _ = v.cancel_tx.send_replace(Some(reason.to_string()));
                false
            } else {
                true
            }
        });

        Some(RtmpStoppedInfo {
            cid,
            stream_id: removed.stream_id,
            publisher_id: removed.publisher_id,
            reason: reason.to_string(),
            forced_by,
        })
    }

    pub fn handle_member_left_channel(
        &self,
        member_id: u64,
        cid: u64,
        reason: &str,
    ) -> Option<RtmpStoppedInfo> {
        let mut st = self.state.write_ok();
        st.play_tokens
            .retain(|_, t| !(t.viewer_id == member_id && t.cid == cid));
        st.active_viewers.retain(|_, v| {
            if v.viewer_member_id == member_id && v.cid == cid {
                let _ = v.cancel_tx.send_replace(Some(reason.to_string()));
                false
            } else {
                true
            }
        });

        let is_publisher = st
            .channels
            .get(&cid)
            .is_some_and(|s| s.publisher_id == member_id);
        if is_publisher {
            Self::stop_channel_locked(&mut st, cid, reason, None)
        } else {
            None
        }
    }

    pub fn handle_member_disconnected(&self, member_id: u64, reason: &str) -> Vec<RtmpStoppedInfo> {
        let mut st = self.state.write_ok();
        st.play_tokens.retain(|_, t| t.viewer_id != member_id);
        st.active_viewers.retain(|_, v| {
            if v.viewer_member_id == member_id {
                let _ = v.cancel_tx.send_replace(Some(reason.to_string()));
                false
            } else {
                true
            }
        });

        let cids: Vec<u64> = st
            .channels
            .values()
            .filter(|s| s.publisher_id == member_id)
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
            let info = stream.to_wire();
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

        let conn_id = st.next_conn_id;
        st.next_conn_id += 1;
        let (cancel_tx, cancel_rx) = watch::channel(None);
        st.active_viewers.insert(
            conn_id,
            ActiveViewerHandle {
                cid: ticket.cid,
                viewer_member_id: ticket.viewer_id,
                cancel_tx,
            },
        );

        Ok(PlayGrant {
            stream_id,
            viewer_id: conn_id,
            hub,
            viewer_cancel_rx: cancel_rx,
        })
    }

    async fn on_publish_ended(&self, stream_id: &str, reason: &str) {
        let stopped_ev = {
            let mut st = self.state.write_ok();
            let Some(cid) = st.stream_id_to_cid.get(stream_id).copied() else {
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
                publisher_id: info.publisher_id,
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
    use std::net::{IpAddr, Ipv4Addr};
    use voxcore_proto::MemberRole;

    use super::*;

    fn member(id: u64, cid: u64) -> OnlineMember {
        OnlineMember {
            member_id: id,
            session_id: id as u32,
            uid: format!("uid-{id}"),
            nickname: format!("User{id}"),
            cid,
            role: MemberRole::Member,
            input_muted: false,
            output_muted: false,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            joined_at: 0,
        }
    }

    #[tokio::test]
    async fn single_stream_password_same_channel_and_auto_stop() {
        let mgr = RtmpManager::new(None);
        mgr.configure(true, "127.0.0.1", 1935, 30);

        let p1 = member(1, 2);
        let p2 = member(2, 2);
        let outsider = member(3, 1);

        assert_eq!(
            mgr.reserve_publish(&outsider, 2, "t", None).unwrap_err().code,
            ErrorCode::RtmpNotInChannel
        );

        let t = mgr.reserve_publish(&p1, 2, "Live", Some("pw")).unwrap();
        assert_eq!(t.expires_in_secs, 30);
        assert_eq!(
            mgr.reserve_publish(&p2, 2, "Dup", None).unwrap_err().code,
            ErrorCode::RtmpAlreadyActive
        );

        let _pub = mgr.authorize_publish("live", &t.stream_key).await.unwrap();
        assert_eq!(mgr.list_streams(Some(2)).len(), 1);

        assert_eq!(
            mgr.issue_play_ticket(&outsider, 2, Some("pw")).unwrap_err().code,
            ErrorCode::RtmpNotInChannel
        );
        assert_eq!(
            mgr.issue_play_ticket(&p2, 2, Some("bad")).unwrap_err().code,
            ErrorCode::RtmpInvalidPassword
        );

        let pt = mgr.issue_play_ticket(&p2, 2, Some("pw")).unwrap();
        assert_eq!(pt.expires_in_secs, 30);
        let pg = mgr.authorize_play("live", &pt.stream_key).await.unwrap();

        let stopped = mgr.handle_member_left_channel(1, 2, "left channel");
        assert!(stopped.is_some());
        assert!(pg.hub.is_cancelled());
        assert!(mgr.list_streams(Some(2)).is_empty());

        let t2 = mgr.reserve_publish(&p2, 2, "Next", None).unwrap();
        assert!(!t2.has_password);
    }
}
