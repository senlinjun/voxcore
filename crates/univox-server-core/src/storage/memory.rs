//! Pure in-memory storage backend (for unit and ephemeral integration tests).

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::error::ServerResult;
use crate::model::{
    BanRule, Channel, ChannelGroup, ChannelGroupAssignment, ClientDbRecord, ComplainEntry,
    OfflineMessage, PrivilegeKey, QueryLogin, ServerGroup, ServerInfo, TempPassword,
};
use crate::permissions::{PermEntry, PermissionStore};
use crate::storage::{
    initial_bootstrap_state, BootstrapDefaults, PermScope, PersistedState, Storage,
};

struct Inner {
    state: Option<PersistedState>,
    clients_by_uid: HashMap<String, ClientDbRecord>,
    next_cldbid: u64,
    next_banid: u64,
    next_msgid: u64,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            state: None,
            clients_by_uid: HashMap::new(),
            next_cldbid: 1,
            next_banid: 1,
            next_msgid: 1,
        }
    }
}

pub struct MemoryStore {
    inner: Mutex<Inner>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
        }
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Storage for MemoryStore {
    async fn load_or_init(
        &self,
        defaults: &BootstrapDefaults,
        now: u64,
    ) -> ServerResult<PersistedState> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &guard.state {
            return Ok(st.clone());
        }
        let st = initial_bootstrap_state(
            &defaults.name,
            &defaults.welcome_message,
            defaults.max_clients,
            defaults.security_level,
            &defaults.password_hash,
            now,
        );
        guard.state = Some(st.clone());
        Ok(st)
    }

    async fn save_server_info(&self, info: &ServerInfo) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.server_info = info.clone();
        }
        Ok(())
    }

    async fn upsert_channel(&self, channel: &Channel) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            if let Some(existing) = st.channels.iter_mut().find(|c| c.cid == channel.cid) {
                *existing = channel.clone();
            } else {
                st.channels.push(channel.clone());
            }
        }
        Ok(())
    }

    async fn delete_channel(&self, cid: u64) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.channels.retain(|c| c.cid != cid);
        }
        Ok(())
    }

    async fn get_or_create_client(
        &self,
        uid: &str,
        nickname: &str,
        ip: &str,
        now: u64,
        default_group: u64,
    ) -> ServerResult<ClientDbRecord> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(rec) = guard.clients_by_uid.get_mut(uid) {
            rec.nickname = nickname.to_string();
            rec.last_connected = now;
            rec.total_connections += 1;
            rec.last_ip = ip.to_string();
            return Ok(rec.clone());
        }
        let cldbid = guard.next_cldbid;
        guard.next_cldbid += 1;
        let rec = ClientDbRecord {
            cldbid,
            uid: uid.to_string(),
            nickname: nickname.to_string(),
            description: String::new(),
            created_at: now,
            last_connected: now,
            total_connections: 1,
            last_ip: ip.to_string(),
            avatar_md5: String::new(),
            server_groups: vec![default_group],
            custom_fields: Default::default(),
            ext: Default::default(),
        };
        guard.clients_by_uid.insert(uid.to_string(), rec.clone());
        Ok(rec)
    }

    async fn list_clients(&self, start: u64, limit: u64) -> ServerResult<Vec<ClientDbRecord>> {
        let guard = self.inner.lock().unwrap();
        let mut all: Vec<ClientDbRecord> = guard.clients_by_uid.values().cloned().collect();
        all.sort_by_key(|c| c.cldbid);
        Ok(all
            .into_iter()
            .skip(start as usize)
            .take(limit as usize)
            .collect())
    }

    async fn get_client_by_dbid(&self, cldbid: u64) -> ServerResult<Option<ClientDbRecord>> {
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .clients_by_uid
            .values()
            .find(|c| c.cldbid == cldbid)
            .cloned())
    }

    async fn get_client_by_uid(&self, uid: &str) -> ServerResult<Option<ClientDbRecord>> {
        let guard = self.inner.lock().unwrap();
        Ok(guard.clients_by_uid.get(uid).cloned())
    }

    async fn update_client_description(&self, cldbid: u64, description: &str) -> ServerResult<bool> {
        let mut guard = self.inner.lock().unwrap();
        for rec in guard.clients_by_uid.values_mut() {
            if rec.cldbid == cldbid {
                rec.description = description.to_string();
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn update_client_avatar(&self, cldbid: u64, avatar_md5: &str) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        for rec in guard.clients_by_uid.values_mut() {
            if rec.cldbid == cldbid {
                rec.avatar_md5 = avatar_md5.to_string();
                break;
            }
        }
        Ok(())
    }

    async fn delete_client_db(&self, cldbid: u64) -> ServerResult<bool> {
        let mut guard = self.inner.lock().unwrap();
        let uid = guard
            .clients_by_uid
            .values()
            .find(|c| c.cldbid == cldbid)
            .map(|c| c.uid.clone());
        if let Some(u) = uid {
            guard.clients_by_uid.remove(&u);
            return Ok(true);
        }
        Ok(false)
    }

    async fn set_custom_field(&self, cldbid: u64, ident: &str, value: &str) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        for rec in guard.clients_by_uid.values_mut() {
            if rec.cldbid == cldbid {
                if value.is_empty() {
                    rec.custom_fields.remove(ident);
                } else {
                    rec.custom_fields.insert(ident.to_string(), value.to_string());
                }
                break;
            }
        }
        Ok(())
    }

    async fn search_custom_fields(
        &self,
        ident: &str,
        pattern: &str,
    ) -> ServerResult<Vec<(u64, String, String)>> {
        let guard = self.inner.lock().unwrap();
        let mut out = Vec::new();
        for rec in guard.clients_by_uid.values() {
            if let Some(v) = rec.custom_fields.get(ident) {
                if pattern.is_empty() || v.contains(pattern) {
                    out.push((rec.cldbid, ident.to_string(), v.clone()));
                }
            }
        }
        Ok(out)
    }

    async fn set_client_server_groups(&self, cldbid: u64, groups: &[u64]) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        for rec in guard.clients_by_uid.values_mut() {
            if rec.cldbid == cldbid {
                rec.server_groups = groups.to_vec();
                break;
            }
        }
        Ok(())
    }

    async fn upsert_server_group(&self, group: &ServerGroup) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            if let Some(g) = st.server_groups.iter_mut().find(|g| g.sgid == group.sgid) {
                *g = group.clone();
            } else {
                st.server_groups.push(group.clone());
            }
        }
        Ok(())
    }

    async fn delete_server_group(&self, sgid: u64) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.server_groups.retain(|g| g.sgid != sgid);
            st.permissions.server_group.remove(&sgid);
        }
        for rec in guard.clients_by_uid.values_mut() {
            rec.server_groups.retain(|&g| g != sgid);
        }
        Ok(())
    }

    async fn set_client_channel_group(
        &self,
        cldbid: u64,
        cid: u64,
        cgid: u64,
        default_cgid: u64,
    ) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.channel_group_assignments
                .retain(|a| !(a.cldbid == cldbid && a.cid == cid));
            if cgid != default_cgid {
                st.channel_group_assignments.push(ChannelGroupAssignment {
                    cid,
                    cldbid,
                    cgid,
                });
            }
        }
        Ok(())
    }

    async fn set_perm(&self, scope: PermScope, entry: PermEntry) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            let map = match scope {
                PermScope::ServerGroup(id) => st.permissions.server_group.entry(id).or_default(),
                PermScope::Client(id) => st.permissions.client.entry(id).or_default(),
                PermScope::Channel(id) => st.permissions.channel.entry(id).or_default(),
                PermScope::ChannelGroup(id) => st.permissions.channel_group.entry(id).or_default(),
                PermScope::ChannelClient { cid, cldbid } => {
                    st.permissions.channel_client.entry((cid, cldbid)).or_default()
                }
            };
            map.insert(entry.permid, entry);
        }
        Ok(())
    }

    async fn del_perm(&self, scope: PermScope, permid: u16) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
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
        }
        Ok(())
    }

    async fn replace_all_from_snapshot(
        &self,
        info: &ServerInfo,
        channels: &[Channel],
        server_groups: &[ServerGroup],
        channel_groups: &[ChannelGroup],
        perms: &PermissionStore,
    ) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.server_info = info.clone();
            st.channels = channels.to_vec();
            st.server_groups = server_groups.to_vec();
            st.channel_groups = channel_groups.to_vec();
            st.permissions = perms.clone();
        }
        Ok(())
    }

    async fn consume_privilege_key(&self, token: &str) -> ServerResult<Option<PrivilegeKey>> {
        let mut guard = self.inner.lock().unwrap();
        let Some(st) = &mut guard.state else {
            return Ok(None);
        };
        if let Some(pos) = st.privilege_keys.iter().position(|k| k.token == token) {
            let key = st.privilege_keys.remove(pos);
            if st.bootstrap.initial_admin_token.as_deref() == Some(token) {
                st.bootstrap.initial_admin_token = None;
            }
            return Ok(Some(key));
        }
        Ok(None)
    }

    async fn insert_privilege_key(&self, key: &PrivilegeKey) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.privilege_keys.push(key.clone());
        }
        Ok(())
    }

    async fn list_privilege_keys(&self) -> ServerResult<Vec<PrivilegeKey>> {
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .state
            .as_ref()
            .map(|s| s.privilege_keys.clone())
            .unwrap_or_default())
    }

    async fn delete_privilege_key(&self, token: &str) -> ServerResult<bool> {
        let mut guard = self.inner.lock().unwrap();
        let Some(st) = &mut guard.state else {
            return Ok(false);
        };
        let before = st.privilege_keys.len();
        st.privilege_keys.retain(|k| k.token != token);
        Ok(st.privilege_keys.len() != before)
    }

    async fn insert_ban(&self, ban: &mut BanRule) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        let id = guard.next_banid;
        guard.next_banid += 1;
        ban.banid = id;
        if let Some(st) = &mut guard.state {
            st.bans.push(ban.clone());
        }
        Ok(())
    }

    async fn delete_ban(&self, banid: u64) -> ServerResult<bool> {
        let mut guard = self.inner.lock().unwrap();
        let Some(st) = &mut guard.state else {
            return Ok(false);
        };
        let before = st.bans.len();
        st.bans.retain(|b| b.banid != banid);
        Ok(st.bans.len() != before)
    }

    async fn delete_all_bans(&self) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.bans.clear();
        }
        Ok(())
    }

    async fn insert_complaint(&self, c: &ComplainEntry) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.complaints
                .retain(|x| !(x.tcldbid == c.tcldbid && x.fcldbid == c.fcldbid));
            st.complaints.push(c.clone());
        }
        Ok(())
    }

    async fn delete_complaint(&self, tcldbid: u64, fcldbid: u64) -> ServerResult<bool> {
        let mut guard = self.inner.lock().unwrap();
        let Some(st) = &mut guard.state else {
            return Ok(false);
        };
        let before = st.complaints.len();
        st.complaints
            .retain(|c| !(c.tcldbid == tcldbid && c.fcldbid == fcldbid));
        Ok(st.complaints.len() != before)
    }

    async fn insert_offline_message(&self, msg: &mut OfflineMessage) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        let id = guard.next_msgid;
        guard.next_msgid += 1;
        msg.msgid = id;
        if let Some(st) = &mut guard.state {
            st.offline_messages.push(msg.clone());
        }
        Ok(())
    }

    async fn delete_offline_message(&self, msgid: u64) -> ServerResult<bool> {
        let mut guard = self.inner.lock().unwrap();
        let Some(st) = &mut guard.state else {
            return Ok(false);
        };
        let before = st.offline_messages.len();
        st.offline_messages.retain(|m| m.msgid != msgid);
        Ok(st.offline_messages.len() != before)
    }

    async fn set_offline_message_read(&self, msgid: u64, flag_read: bool) -> ServerResult<bool> {
        let mut guard = self.inner.lock().unwrap();
        let Some(st) = &mut guard.state else {
            return Ok(false);
        };
        if let Some(m) = st.offline_messages.iter_mut().find(|m| m.msgid == msgid) {
            m.flag_read = flag_read;
            return Ok(true);
        }
        Ok(false)
    }

    async fn insert_temp_password(&self, pw: &TempPassword) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.temp_passwords.retain(|p| p.pw_clear != pw.pw_clear);
            st.temp_passwords.push(pw.clone());
        }
        Ok(())
    }

    async fn delete_temp_password(&self, pw_clear: &str) -> ServerResult<bool> {
        let mut guard = self.inner.lock().unwrap();
        let Some(st) = &mut guard.state else {
            return Ok(false);
        };
        let before = st.temp_passwords.len();
        st.temp_passwords.retain(|p| p.pw_clear != pw_clear);
        Ok(st.temp_passwords.len() != before)
    }

    async fn upsert_query_login(&self, login: &QueryLogin) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = &mut guard.state {
            st.query_logins
                .retain(|q| q.login_name != login.login_name && (login.cldbid == 0 || q.cldbid != login.cldbid));
            st.query_logins.push(login.clone());
        }
        Ok(())
    }

    async fn delete_query_login(&self, cldbid: u64) -> ServerResult<bool> {
        let mut guard = self.inner.lock().unwrap();
        let Some(st) = &mut guard.state else {
            return Ok(false);
        };
        let before = st.query_logins.len();
        st.query_logins.retain(|q| q.cldbid != cldbid);
        Ok(st.query_logins.len() != before)
    }
}
