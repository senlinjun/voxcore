//! Embedded SQLite persistence backend (WAL mode, async offloaded via
//! `tokio::task::spawn_blocking`).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension};
use univox_ts3_proto::EccKeyPrivP256;

use crate::error::{ServerError, ServerResult};
use crate::model::{
    BanRule, BootstrapInfo, Channel, ChannelGroup, ChannelGroupAssignment, ClientDbRecord,
    ComplainEntry, OfflineMessage, Permanence, PrivilegeKey, QueryLogin, ServerGroup, ServerInfo,
    TempPassword,
};
use crate::permissions::{PermEntry, PermissionStore};
use crate::storage::{
    initial_bootstrap_state, BootstrapDefaults, PermScope, PersistedState, Storage,
};

pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

fn db_err(e: rusqlite::Error) -> ServerError {
    ServerError::internal(format!("sqlite error: {e}"))
}

fn join_err(e: tokio::task::JoinError) -> ServerError {
    ServerError::internal(format!("sqlite task join error: {e}"))
}

impl SqliteStore {
    /// Open (or create) a SQLite database file and apply schema migrations.
    pub fn open(path: impl AsRef<Path>) -> ServerResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| ServerError::internal(format!("create db dir: {e}")))?;
            }
        }
        let conn = Connection::open(path).map_err(db_err)?;
        Self::init_conn(conn)
    }

    /// Open an in-memory SQLite database.
    pub fn open_in_memory() -> ServerResult<Self> {
        let conn = Connection::open_in_memory().map_err(db_err)?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> ServerResult<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS server_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                info_json TEXT NOT NULL,
                identity_key_b64 TEXT NOT NULL,
                license_root_priv_b64 TEXT NOT NULL,
                license_root_pub_b64 TEXT NOT NULL,
                serveradmin_password TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS channels (
                cid INTEGER PRIMARY KEY,
                pid INTEGER NOT NULL,
                channel_order INTEGER NOT NULL,
                name TEXT NOT NULL,
                topic TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL DEFAULT '',
                permanence INTEGER NOT NULL,
                is_default INTEGER NOT NULL DEFAULT 0,
                codec INTEGER NOT NULL DEFAULT 4,
                codec_quality INTEGER NOT NULL DEFAULT 6,
                max_clients INTEGER NOT NULL DEFAULT -1,
                max_family_clients INTEGER NOT NULL DEFAULT -1,
                needed_talk_power INTEGER NOT NULL DEFAULT 0,
                delete_delay INTEGER NOT NULL DEFAULT 0,
                phonetic_name TEXT NOT NULL DEFAULT '',
                icon_id INTEGER NOT NULL DEFAULT 0,
                ext_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS clients (
                cldbid INTEGER PRIMARY KEY AUTOINCREMENT,
                uid TEXT UNIQUE NOT NULL,
                nickname TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                last_connected INTEGER NOT NULL,
                total_connections INTEGER NOT NULL DEFAULT 1,
                last_ip TEXT NOT NULL DEFAULT '',
                avatar_md5 TEXT NOT NULL DEFAULT '',
                ext_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS client_custom_fields (
                cldbid INTEGER NOT NULL,
                ident TEXT NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY (cldbid, ident)
            );

            CREATE TABLE IF NOT EXISTS server_groups (
                sgid INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                kind INTEGER NOT NULL,
                sort_id INTEGER NOT NULL DEFAULT 0,
                ext_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS server_group_members (
                sgid INTEGER NOT NULL,
                cldbid INTEGER NOT NULL,
                PRIMARY KEY (sgid, cldbid)
            );

            CREATE TABLE IF NOT EXISTS channel_groups (
                cgid INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                kind INTEGER NOT NULL,
                sort_id INTEGER NOT NULL DEFAULT 0,
                ext_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS channel_group_members (
                cid INTEGER NOT NULL,
                cldbid INTEGER NOT NULL,
                cgid INTEGER NOT NULL,
                PRIMARY KEY (cid, cldbid)
            );

            CREATE TABLE IF NOT EXISTS permissions (
                scope_kind INTEGER NOT NULL,
                id1 INTEGER NOT NULL,
                id2 INTEGER NOT NULL,
                permid INTEGER NOT NULL,
                permvalue INTEGER NOT NULL,
                permnegated INTEGER NOT NULL DEFAULT 0,
                permskip INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (scope_kind, id1, id2, permid)
            );

            CREATE TABLE IF NOT EXISTS privilege_keys (
                token TEXT PRIMARY KEY,
                token_type INTEGER NOT NULL,
                id1 INTEGER NOT NULL,
                id2 INTEGER NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS bans (
                banid INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL DEFAULT '',
                uid TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                duration_secs INTEGER NOT NULL DEFAULT 0,
                invoker_name TEXT NOT NULL DEFAULT '',
                invoker_cldbid INTEGER NOT NULL DEFAULT 0,
                invoker_uid TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                enforcements INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS complaints (
                tcldbid INTEGER NOT NULL,
                tname TEXT NOT NULL DEFAULT '',
                fcldbid INTEGER NOT NULL,
                fname TEXT NOT NULL DEFAULT '',
                message TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                PRIMARY KEY (tcldbid, fcldbid)
            );

            CREATE TABLE IF NOT EXISTS offline_messages (
                msgid INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_uid TEXT NOT NULL,
                receiver_uid TEXT NOT NULL,
                subject TEXT NOT NULL,
                message TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                flag_read INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS temp_passwords (
                pw_clear TEXT PRIMARY KEY,
                pw_hash TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                start_ts INTEGER NOT NULL,
                end_ts INTEGER NOT NULL,
                tcid INTEGER NOT NULL,
                tcpw_hash TEXT NOT NULL DEFAULT '',
                creator_cldbid INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS query_logins (
                login_name TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                cldbid INTEGER NOT NULL DEFAULT 0,
                uid TEXT NOT NULL DEFAULT ''
            );
            ",
        )
        .map_err(db_err)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn run<F, R>(&self, f: F) -> ServerResult<R>
    where
        F: FnOnce(&mut Connection) -> ServerResult<R> + Send + 'static,
        R: Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap();
            f(&mut guard)
        })
        .await
        .map_err(join_err)?
    }
}

fn permanence_to_i64(p: Permanence) -> i64 {
    match p {
        Permanence::Permanent => 0,
        Permanence::SemiPermanent => 1,
        Permanence::Temporary => 2,
    }
}

fn permanence_from_i64(v: i64) -> Permanence {
    match v {
        0 => Permanence::Permanent,
        1 => Permanence::SemiPermanent,
        _ => Permanence::Temporary,
    }
}

fn scope_ids(scope: PermScope) -> (i64, i64, i64) {
    match scope {
        PermScope::ServerGroup(id) => (0, id as i64, 0),
        PermScope::Client(id) => (1, id as i64, 0),
        PermScope::Channel(id) => (2, id as i64, 0),
        PermScope::ChannelGroup(id) => (3, id as i64, 0),
        PermScope::ChannelClient { cid, cldbid } => (4, cid as i64, cldbid as i64),
    }
}

fn insert_perm_sync(conn: &Connection, scope: PermScope, entry: PermEntry) -> ServerResult<()> {
    let (sk, id1, id2) = scope_ids(scope);
    conn.execute(
        "INSERT INTO permissions (scope_kind, id1, id2, permid, permvalue, permnegated, permskip)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(scope_kind, id1, id2, permid) DO UPDATE SET
            permvalue = excluded.permvalue,
            permnegated = excluded.permnegated,
            permskip = excluded.permskip",
        params![
            sk,
            id1,
            id2,
            entry.permid as i64,
            entry.value as i64,
            i64::from(entry.negated),
            i64::from(entry.skip),
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn write_all_perms_sync(conn: &Connection, perms: &PermissionStore) -> ServerResult<()> {
    for (&sgid, map) in &perms.server_group {
        for &e in map.values() {
            insert_perm_sync(conn, PermScope::ServerGroup(sgid), e)?;
        }
    }
    for (&cldbid, map) in &perms.client {
        for &e in map.values() {
            insert_perm_sync(conn, PermScope::Client(cldbid), e)?;
        }
    }
    for (&cid, map) in &perms.channel {
        for &e in map.values() {
            insert_perm_sync(conn, PermScope::Channel(cid), e)?;
        }
    }
    for (&cgid, map) in &perms.channel_group {
        for &e in map.values() {
            insert_perm_sync(conn, PermScope::ChannelGroup(cgid), e)?;
        }
    }
    for (&(cid, cldbid), map) in &perms.channel_client {
        for &e in map.values() {
            insert_perm_sync(conn, PermScope::ChannelClient { cid, cldbid }, e)?;
        }
    }
    Ok(())
}

fn upsert_channel_sync(conn: &Connection, ch: &Channel) -> ServerResult<()> {
    let ext_json = serde_json::to_string(&ch.ext).unwrap_or_else(|_| "{}".into());
    conn.execute(
        "INSERT INTO channels (
            cid, pid, channel_order, name, topic, description, password_hash,
            permanence, is_default, codec, codec_quality, max_clients,
            max_family_clients, needed_talk_power, delete_delay, phonetic_name,
            icon_id, ext_json
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
        ON CONFLICT(cid) DO UPDATE SET
            pid = excluded.pid,
            channel_order = excluded.channel_order,
            name = excluded.name,
            topic = excluded.topic,
            description = excluded.description,
            password_hash = excluded.password_hash,
            permanence = excluded.permanence,
            is_default = excluded.is_default,
            codec = excluded.codec,
            codec_quality = excluded.codec_quality,
            max_clients = excluded.max_clients,
            max_family_clients = excluded.max_family_clients,
            needed_talk_power = excluded.needed_talk_power,
            delete_delay = excluded.delete_delay,
            phonetic_name = excluded.phonetic_name,
            icon_id = excluded.icon_id,
            ext_json = excluded.ext_json",
        params![
            ch.cid as i64,
            ch.pid as i64,
            ch.order as i64,
            ch.name,
            ch.topic,
            ch.description,
            ch.password_hash,
            permanence_to_i64(ch.permanence),
            i64::from(ch.is_default),
            ch.codec as i64,
            ch.codec_quality as i64,
            ch.max_clients as i64,
            ch.max_family_clients as i64,
            ch.needed_talk_power as i64,
            ch.delete_delay as i64,
            ch.phonetic_name,
            ch.icon_id as i64,
            ext_json,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn hydrate_client_record(
    conn: &Connection,
    row: (i64, String, String, String, i64, i64, i64, String, String, String),
) -> ServerResult<ClientDbRecord> {
    let (cldbid, uid, nickname, description, created_at, last_connected, total, last_ip, avatar_md5, ext_str) = row;
    let mut g_stmt = conn
        .prepare("SELECT sgid FROM server_group_members WHERE cldbid = ?1 ORDER BY sgid ASC")
        .map_err(db_err)?;
    let server_groups = g_stmt
        .query_map(params![cldbid], |r| Ok(r.get::<_, i64>(0)? as u64))
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    let mut cf_stmt = conn
        .prepare("SELECT ident, value FROM client_custom_fields WHERE cldbid = ?1")
        .map_err(db_err)?;
    let mut custom_fields = BTreeMap::new();
    for pair in cf_stmt
        .query_map(params![cldbid], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(db_err)?
    {
        let (k, v) = pair.map_err(db_err)?;
        custom_fields.insert(k, v);
    }
    Ok(ClientDbRecord {
        cldbid: cldbid as u64,
        uid,
        nickname,
        description,
        created_at: created_at as u64,
        last_connected: last_connected as u64,
        total_connections: total as u64,
        last_ip,
        avatar_md5,
        server_groups,
        custom_fields,
        ext: serde_json::from_str(&ext_str).unwrap_or_default(),
    })
}

#[async_trait]
impl Storage for SqliteStore {
    async fn load_or_init(
        &self,
        defaults: &BootstrapDefaults,
        now: u64,
    ) -> ServerResult<PersistedState> {
        let defaults = defaults.clone();
        self.run(move |conn| {
            let existing: Option<(String, String, String, String, String)> = conn
                .query_row(
                    "SELECT info_json, identity_key_b64, license_root_priv_b64, license_root_pub_b64, serveradmin_password
                     FROM server_config WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
                )
                .optional()
                .map_err(db_err)?;

            let Some((info_json, id_b64, root_priv_b64, root_pub_b64, admin_pw)) = existing else {
                let st = initial_bootstrap_state(
                    &defaults.name,
                    &defaults.welcome_message,
                    defaults.max_clients,
                    defaults.security_level,
                    &defaults.password_hash,
                    now,
                );
                let tx = conn.transaction().map_err(db_err)?;
                let info_json = serde_json::to_string(&st.server_info)
                    .map_err(|e| ServerError::internal(e.to_string()))?;
                tx.execute(
                    "INSERT INTO server_config (id, info_json, identity_key_b64, license_root_priv_b64, license_root_pub_b64, serveradmin_password)
                     VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                    params![
                        info_json,
                        st.bootstrap.server_identity_der_b64,
                        st.bootstrap.license_root_priv_b64,
                        st.bootstrap.license_root_pub_b64,
                        st.bootstrap.serveradmin_password,
                    ],
                )
                .map_err(db_err)?;
                for ch in &st.channels {
                    upsert_channel_sync(&tx, ch)?;
                }
                for g in &st.server_groups {
                    let ext = serde_json::to_string(&g.ext).unwrap_or_else(|_| "{}".into());
                    tx.execute(
                        "INSERT INTO server_groups (sgid, name, kind, sort_id, ext_json) VALUES (?1,?2,?3,?4,?5)",
                        params![g.sgid as i64, g.name, g.kind as i64, g.sort_id as i64, ext],
                    )
                    .map_err(db_err)?;
                }
                for g in &st.channel_groups {
                    let ext = serde_json::to_string(&g.ext).unwrap_or_else(|_| "{}".into());
                    tx.execute(
                        "INSERT INTO channel_groups (cgid, name, kind, sort_id, ext_json) VALUES (?1,?2,?3,?4,?5)",
                        params![g.cgid as i64, g.name, g.kind as i64, g.sort_id as i64, ext],
                    )
                    .map_err(db_err)?;
                }
                write_all_perms_sync(&tx, &st.permissions)?;
                for k in &st.privilege_keys {
                    tx.execute(
                        "INSERT INTO privilege_keys (token, token_type, id1, id2, description, created_at) VALUES (?1,?2,?3,?4,?5,?6)",
                        params![k.token, k.token_type as i64, k.id1 as i64, k.id2 as i64, k.description, k.created_at as i64],
                    )
                    .map_err(db_err)?;
                }
                for q in &st.query_logins {
                    tx.execute(
                        "INSERT INTO query_logins (login_name, password_hash, cldbid, uid) VALUES (?1,?2,?3,?4)",
                        params![q.login_name, q.password_hash, q.cldbid as i64, q.uid],
                    )
                    .map_err(db_err)?;
                }
                tx.commit().map_err(db_err)?;
                return Ok(st);
            };

            let server_info: ServerInfo = serde_json::from_str(&info_json)
                .map_err(|e| ServerError::internal(format!("bad server_info json: {e}")))?;
            let id_key = EccKeyPrivP256::from_ts(&id_b64)
                .map_err(|e| ServerError::internal(format!("bad server identity key: {e}")))?;
            let server_uid = id_key.to_pub().get_uid();

            let mut stmt = conn
                .prepare(
                    "SELECT cid, pid, channel_order, name, topic, description, password_hash,
                            permanence, is_default, codec, codec_quality, max_clients,
                            max_family_clients, needed_talk_power, delete_delay, phonetic_name,
                            icon_id, ext_json
                     FROM channels ORDER BY cid ASC",
                )
                .map_err(db_err)?;
            let channels = stmt
                .query_map([], |row| {
                    let ext_str: String = row.get(17)?;
                    Ok(Channel {
                        cid: row.get::<_, i64>(0)? as u64,
                        pid: row.get::<_, i64>(1)? as u64,
                        order: row.get::<_, i64>(2)? as u64,
                        name: row.get(3)?,
                        topic: row.get(4)?,
                        description: row.get(5)?,
                        password_hash: row.get(6)?,
                        permanence: permanence_from_i64(row.get(7)?),
                        is_default: row.get::<_, i64>(8)? != 0,
                        codec: row.get::<_, i64>(9)? as u8,
                        codec_quality: row.get::<_, i64>(10)? as u8,
                        max_clients: row.get::<_, i64>(11)? as i32,
                        max_family_clients: row.get::<_, i64>(12)? as i32,
                        needed_talk_power: row.get::<_, i64>(13)? as i32,
                        delete_delay: row.get::<_, i64>(14)? as u32,
                        phonetic_name: row.get(15)?,
                        icon_id: row.get::<_, i64>(16)? as u32,
                        ext: serde_json::from_str(&ext_str).unwrap_or_default(),
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let mut sg_stmt = conn
                .prepare("SELECT sgid, name, kind, sort_id, ext_json FROM server_groups ORDER BY sort_id ASC")
                .map_err(db_err)?;
            let server_groups = sg_stmt
                .query_map([], |row| {
                    let ext_str: String = row.get(4)?;
                    Ok(ServerGroup {
                        sgid: row.get::<_, i64>(0)? as u64,
                        name: row.get(1)?,
                        kind: row.get::<_, i64>(2)? as u8,
                        sort_id: row.get::<_, i64>(3)? as u32,
                        ext: serde_json::from_str(&ext_str).unwrap_or_default(),
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let mut cg_stmt = conn
                .prepare("SELECT cgid, name, kind, sort_id, ext_json FROM channel_groups ORDER BY sort_id ASC")
                .map_err(db_err)?;
            let channel_groups = cg_stmt
                .query_map([], |row| {
                    let ext_str: String = row.get(4)?;
                    Ok(ChannelGroup {
                        cgid: row.get::<_, i64>(0)? as u64,
                        name: row.get(1)?,
                        kind: row.get::<_, i64>(2)? as u8,
                        sort_id: row.get::<_, i64>(3)? as u32,
                        ext: serde_json::from_str(&ext_str).unwrap_or_default(),
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let mut cga_stmt = conn
                .prepare("SELECT cid, cldbid, cgid FROM channel_group_members")
                .map_err(db_err)?;
            let channel_group_assignments = cga_stmt
                .query_map([], |row| {
                    Ok(ChannelGroupAssignment {
                        cid: row.get::<_, i64>(0)? as u64,
                        cldbid: row.get::<_, i64>(1)? as u64,
                        cgid: row.get::<_, i64>(2)? as u64,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let mut permissions = PermissionStore::default();
            let mut perm_stmt = conn
                .prepare("SELECT scope_kind, id1, id2, permid, permvalue, permnegated, permskip FROM permissions")
                .map_err(db_err)?;
            for row in perm_stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                        PermEntry {
                            permid: r.get::<_, i64>(3)? as u16,
                            value: r.get::<_, i64>(4)? as i32,
                            negated: r.get::<_, i64>(5)? != 0,
                            skip: r.get::<_, i64>(6)? != 0,
                        },
                    ))
                })
                .map_err(db_err)?
            {
                let (sk, id1, id2, entry) = row.map_err(db_err)?;
                let map: &mut HashMap<u16, PermEntry> = match sk {
                    0 => permissions.server_group.entry(id1).or_default(),
                    1 => permissions.client.entry(id1).or_default(),
                    2 => permissions.channel.entry(id1).or_default(),
                    3 => permissions.channel_group.entry(id1).or_default(),
                    _ => permissions.channel_client.entry((id1, id2)).or_default(),
                };
                map.insert(entry.permid, entry);
            }

            let mut pk_stmt = conn
                .prepare("SELECT token, token_type, id1, id2, description, created_at FROM privilege_keys")
                .map_err(db_err)?;
            let privilege_keys = pk_stmt
                .query_map([], |row| {
                    Ok(PrivilegeKey {
                        token: row.get(0)?,
                        token_type: row.get::<_, i64>(1)? as u8,
                        id1: row.get::<_, i64>(2)? as u64,
                        id2: row.get::<_, i64>(3)? as u64,
                        description: row.get(4)?,
                        created_at: row.get::<_, i64>(5)? as u64,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let mut ban_stmt = conn
                .prepare("SELECT banid, ip, name, uid, created_at, duration_secs, invoker_name, invoker_cldbid, invoker_uid, reason, enforcements FROM bans ORDER BY banid ASC")
                .map_err(db_err)?;
            let bans = ban_stmt
                .query_map([], |r| {
                    Ok(BanRule {
                        banid: r.get::<_, i64>(0)? as u64,
                        ip: r.get(1)?,
                        name: r.get(2)?,
                        uid: r.get(3)?,
                        created_at: r.get::<_, i64>(4)? as u64,
                        duration_secs: r.get::<_, i64>(5)? as u64,
                        invoker_name: r.get(6)?,
                        invoker_cldbid: r.get::<_, i64>(7)? as u64,
                        invoker_uid: r.get(8)?,
                        reason: r.get(9)?,
                        enforcements: r.get::<_, i64>(10)? as u64,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let mut cmp_stmt = conn
                .prepare("SELECT tcldbid, tname, fcldbid, fname, message, timestamp FROM complaints ORDER BY timestamp ASC")
                .map_err(db_err)?;
            let complaints = cmp_stmt
                .query_map([], |r| {
                    Ok(ComplainEntry {
                        tcldbid: r.get::<_, i64>(0)? as u64,
                        tname: r.get(1)?,
                        fcldbid: r.get::<_, i64>(2)? as u64,
                        fname: r.get(3)?,
                        message: r.get(4)?,
                        timestamp: r.get::<_, i64>(5)? as u64,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let mut msg_stmt = conn
                .prepare("SELECT msgid, sender_uid, receiver_uid, subject, message, timestamp, flag_read FROM offline_messages ORDER BY msgid ASC")
                .map_err(db_err)?;
            let offline_messages = msg_stmt
                .query_map([], |r| {
                    Ok(OfflineMessage {
                        msgid: r.get::<_, i64>(0)? as u64,
                        sender_uid: r.get(1)?,
                        receiver_uid: r.get(2)?,
                        subject: r.get(3)?,
                        message: r.get(4)?,
                        timestamp: r.get::<_, i64>(5)? as u64,
                        flag_read: r.get::<_, i64>(6)? != 0,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let mut tp_stmt = conn
                .prepare("SELECT pw_clear, pw_hash, description, start_ts, end_ts, tcid, tcpw_hash, creator_cldbid FROM temp_passwords")
                .map_err(db_err)?;
            let temp_passwords = tp_stmt
                .query_map([], |r| {
                    Ok(TempPassword {
                        pw_clear: r.get(0)?,
                        pw_hash: r.get(1)?,
                        desc: r.get(2)?,
                        start: r.get::<_, i64>(3)? as u64,
                        end: r.get::<_, i64>(4)? as u64,
                        tcid: r.get::<_, i64>(5)? as u64,
                        tcpw_hash: r.get(6)?,
                        creator_cldbid: r.get::<_, i64>(7)? as u64,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let mut ql_stmt = conn
                .prepare("SELECT login_name, password_hash, cldbid, uid FROM query_logins")
                .map_err(db_err)?;
            let query_logins = ql_stmt
                .query_map([], |r| {
                    Ok(QueryLogin {
                        login_name: r.get(0)?,
                        password_hash: r.get(1)?,
                        cldbid: r.get::<_, i64>(2)? as u64,
                        uid: r.get(3)?,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;

            let initial_admin_token = privilege_keys.first().map(|k| k.token.clone());

            Ok(PersistedState {
                server_info,
                bootstrap: BootstrapInfo {
                    server_uid,
                    serveradmin_password: admin_pw,
                    initial_admin_token,
                    server_identity_der_b64: id_b64,
                    license_root_priv_b64: root_priv_b64,
                    license_root_pub_b64: root_pub_b64,
                },
                channels,
                server_groups,
                channel_groups,
                channel_group_assignments,
                permissions,
                privilege_keys,
                bans,
                complaints,
                offline_messages,
                temp_passwords,
                query_logins,
            })
        })
        .await
    }

    async fn save_server_info(&self, info: &ServerInfo) -> ServerResult<()> {
        let info = info.clone();
        self.run(move |conn| {
            let json = serde_json::to_string(&info)
                .map_err(|e| ServerError::internal(e.to_string()))?;
            conn.execute(
                "UPDATE server_config SET info_json = ?1 WHERE id = 1",
                params![json],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn upsert_channel(&self, channel: &Channel) -> ServerResult<()> {
        let ch = channel.clone();
        self.run(move |conn| upsert_channel_sync(conn, &ch)).await
    }

    async fn delete_channel(&self, cid: u64) -> ServerResult<()> {
        self.run(move |conn| {
            conn.execute("DELETE FROM channels WHERE cid = ?1", params![cid as i64])
                .map_err(db_err)?;
            conn.execute(
                "DELETE FROM channel_group_members WHERE cid = ?1",
                params![cid as i64],
            )
            .map_err(db_err)?;
            conn.execute(
                "DELETE FROM permissions WHERE (scope_kind = 2 OR scope_kind = 4) AND id1 = ?1",
                params![cid as i64],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn get_or_create_client(
        &self,
        uid: &str,
        nickname: &str,
        ip: &str,
        now: u64,
        default_group: u64,
    ) -> ServerResult<ClientDbRecord> {
        let uid = uid.to_string();
        let nickname = nickname.to_string();
        let ip = ip.to_string();
        self.run(move |conn| {
            let existing: Option<(i64, String, i64, i64, String, String)> = conn
                .query_row(
                    "SELECT cldbid, description, created_at, total_connections, avatar_md5, ext_json
                     FROM clients WHERE uid = ?1",
                    params![uid],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_err)?;

            if let Some((cldbid, description, created_at, total, avatar_md5, ext_str)) = existing {
                let new_total = total + 1;
                conn.execute(
                    "UPDATE clients SET nickname = ?1, last_connected = ?2, total_connections = ?3, last_ip = ?4 WHERE cldbid = ?5",
                    params![nickname, now as i64, new_total, ip, cldbid],
                )
                .map_err(db_err)?;
                let mut rec = hydrate_client_record(
                    conn,
                    (
                        cldbid,
                        uid,
                        nickname,
                        description,
                        created_at,
                        now as i64,
                        new_total,
                        ip,
                        avatar_md5,
                        ext_str,
                    ),
                )?;
                if rec.server_groups.is_empty() {
                    rec.server_groups.push(default_group);
                }
                return Ok(rec);
            }

            let tx = conn.transaction().map_err(db_err)?;
            tx.execute(
                "INSERT INTO clients (uid, nickname, created_at, last_connected, total_connections, last_ip)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                params![uid, nickname, now as i64, now as i64, ip],
            )
            .map_err(db_err)?;
            let cldbid = tx.last_insert_rowid() as u64;
            tx.execute(
                "INSERT OR IGNORE INTO server_group_members (sgid, cldbid) VALUES (?1, ?2)",
                params![default_group as i64, cldbid as i64],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;

            Ok(ClientDbRecord {
                cldbid,
                uid,
                nickname,
                description: String::new(),
                created_at: now,
                last_connected: now,
                total_connections: 1,
                last_ip: ip,
                avatar_md5: String::new(),
                server_groups: vec![default_group],
                custom_fields: Default::default(),
                ext: Default::default(),
            })
        })
        .await
    }

    async fn list_clients(&self, start: u64, limit: u64) -> ServerResult<Vec<ClientDbRecord>> {
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT cldbid, uid, nickname, description, created_at, last_connected, total_connections, last_ip, avatar_md5, ext_json
                     FROM clients ORDER BY cldbid ASC LIMIT ?1 OFFSET ?2",
                )
                .map_err(db_err)?;
            let raw_rows = stmt
                .query_map(params![limit as i64, start as i64], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);
            let mut out = Vec::with_capacity(raw_rows.len());
            for row in raw_rows {
                out.push(hydrate_client_record(conn, row)?);
            }
            Ok(out)
        })
        .await
    }

    async fn get_client_by_dbid(&self, cldbid: u64) -> ServerResult<Option<ClientDbRecord>> {
        self.run(move |conn| {
            let row = conn
                .query_row(
                    "SELECT cldbid, uid, nickname, description, created_at, last_connected, total_connections, last_ip, avatar_md5, ext_json
                     FROM clients WHERE cldbid = ?1",
                    params![cldbid as i64],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, String>(7)?,
                            r.get::<_, String>(8)?,
                            r.get::<_, String>(9)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_err)?;
            match row {
                Some(r) => Ok(Some(hydrate_client_record(conn, r)?)),
                None => Ok(None),
            }
        })
        .await
    }

    async fn get_client_by_uid(&self, uid: &str) -> ServerResult<Option<ClientDbRecord>> {
        let uid = uid.to_string();
        self.run(move |conn| {
            let row = conn
                .query_row(
                    "SELECT cldbid, uid, nickname, description, created_at, last_connected, total_connections, last_ip, avatar_md5, ext_json
                     FROM clients WHERE uid = ?1",
                    params![uid],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, String>(7)?,
                            r.get::<_, String>(8)?,
                            r.get::<_, String>(9)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_err)?;
            match row {
                Some(r) => Ok(Some(hydrate_client_record(conn, r)?)),
                None => Ok(None),
            }
        })
        .await
    }

    async fn update_client_description(&self, cldbid: u64, description: &str) -> ServerResult<bool> {
        let description = description.to_string();
        self.run(move |conn| {
            let n = conn
                .execute(
                    "UPDATE clients SET description = ?1 WHERE cldbid = ?2",
                    params![description, cldbid as i64],
                )
                .map_err(db_err)?;
            Ok(n > 0)
        })
        .await
    }

    async fn update_client_avatar(&self, cldbid: u64, avatar_md5: &str) -> ServerResult<()> {
        let md5 = avatar_md5.to_string();
        self.run(move |conn| {
            conn.execute(
                "UPDATE clients SET avatar_md5 = ?1 WHERE cldbid = ?2",
                params![md5, cldbid as i64],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_client_db(&self, cldbid: u64) -> ServerResult<bool> {
        self.run(move |conn| {
            let tx = conn.transaction().map_err(db_err)?;
            let n = tx
                .execute("DELETE FROM clients WHERE cldbid = ?1", params![cldbid as i64])
                .map_err(db_err)?;
            tx.execute(
                "DELETE FROM server_group_members WHERE cldbid = ?1",
                params![cldbid as i64],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM channel_group_members WHERE cldbid = ?1",
                params![cldbid as i64],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM client_custom_fields WHERE cldbid = ?1",
                params![cldbid as i64],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM permissions WHERE (scope_kind = 1 AND id1 = ?1) OR (scope_kind = 4 AND id2 = ?1)",
                params![cldbid as i64],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(n > 0)
        })
        .await
    }

    async fn set_custom_field(&self, cldbid: u64, ident: &str, value: &str) -> ServerResult<()> {
        let ident = ident.to_string();
        let value = value.to_string();
        self.run(move |conn| {
            if value.is_empty() {
                conn.execute(
                    "DELETE FROM client_custom_fields WHERE cldbid = ?1 AND ident = ?2",
                    params![cldbid as i64, ident],
                )
                .map_err(db_err)?;
            } else {
                conn.execute(
                    "INSERT INTO client_custom_fields (cldbid, ident, value) VALUES (?1, ?2, ?3)
                     ON CONFLICT(cldbid, ident) DO UPDATE SET value = excluded.value",
                    params![cldbid as i64, ident, value],
                )
                .map_err(db_err)?;
            }
            Ok(())
        })
        .await
    }

    async fn search_custom_fields(
        &self,
        ident: &str,
        pattern: &str,
    ) -> ServerResult<Vec<(u64, String, String)>> {
        let ident = ident.to_string();
        let pattern = pattern.to_string();
        self.run(move |conn| {
            let mut stmt = conn
                .prepare("SELECT cldbid, ident, value FROM client_custom_fields WHERE ident = ?1")
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![ident], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(rows
                .into_iter()
                .filter(|(_, _, v)| pattern.is_empty() || v.contains(&pattern))
                .collect())
        })
        .await
    }

    async fn set_client_server_groups(&self, cldbid: u64, groups: &[u64]) -> ServerResult<()> {
        let groups = groups.to_vec();
        self.run(move |conn| {
            let tx = conn.transaction().map_err(db_err)?;
            tx.execute(
                "DELETE FROM server_group_members WHERE cldbid = ?1",
                params![cldbid as i64],
            )
            .map_err(db_err)?;
            for sgid in groups {
                tx.execute(
                    "INSERT OR IGNORE INTO server_group_members (sgid, cldbid) VALUES (?1, ?2)",
                    params![sgid as i64, cldbid as i64],
                )
                .map_err(db_err)?;
            }
            tx.commit().map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn upsert_server_group(&self, group: &ServerGroup) -> ServerResult<()> {
        let g = group.clone();
        self.run(move |conn| {
            let ext = serde_json::to_string(&g.ext).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO server_groups (sgid, name, kind, sort_id, ext_json) VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(sgid) DO UPDATE SET name = excluded.name, kind = excluded.kind, sort_id = excluded.sort_id, ext_json = excluded.ext_json",
                params![g.sgid as i64, g.name, g.kind as i64, g.sort_id as i64, ext],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_server_group(&self, sgid: u64) -> ServerResult<()> {
        self.run(move |conn| {
            let tx = conn.transaction().map_err(db_err)?;
            tx.execute("DELETE FROM server_groups WHERE sgid = ?1", params![sgid as i64])
                .map_err(db_err)?;
            tx.execute("DELETE FROM server_group_members WHERE sgid = ?1", params![sgid as i64])
                .map_err(db_err)?;
            tx.execute(
                "DELETE FROM permissions WHERE scope_kind = 0 AND id1 = ?1",
                params![sgid as i64],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn set_client_channel_group(
        &self,
        cldbid: u64,
        cid: u64,
        cgid: u64,
        default_cgid: u64,
    ) -> ServerResult<()> {
        self.run(move |conn| {
            if cgid == default_cgid {
                conn.execute(
                    "DELETE FROM channel_group_members WHERE cid = ?1 AND cldbid = ?2",
                    params![cid as i64, cldbid as i64],
                )
                .map_err(db_err)?;
            } else {
                conn.execute(
                    "INSERT INTO channel_group_members (cid, cldbid, cgid) VALUES (?1, ?2, ?3)
                     ON CONFLICT(cid, cldbid) DO UPDATE SET cgid = excluded.cgid",
                    params![cid as i64, cldbid as i64, cgid as i64],
                )
                .map_err(db_err)?;
            }
            Ok(())
        })
        .await
    }

    async fn set_perm(&self, scope: PermScope, entry: PermEntry) -> ServerResult<()> {
        self.run(move |conn| insert_perm_sync(conn, scope, entry)).await
    }

    async fn del_perm(&self, scope: PermScope, permid: u16) -> ServerResult<()> {
        let (sk, id1, id2) = scope_ids(scope);
        self.run(move |conn| {
            conn.execute(
                "DELETE FROM permissions WHERE scope_kind = ?1 AND id1 = ?2 AND id2 = ?3 AND permid = ?4",
                params![sk, id1, id2, permid as i64],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn replace_all_from_snapshot(
        &self,
        info: &ServerInfo,
        channels: &[Channel],
        server_groups: &[ServerGroup],
        channel_groups: &[ChannelGroup],
        perms: &PermissionStore,
    ) -> ServerResult<()> {
        let info = info.clone();
        let channels = channels.to_vec();
        let server_groups = server_groups.to_vec();
        let channel_groups = channel_groups.to_vec();
        let perms = perms.clone();
        self.run(move |conn| {
            let tx = conn.transaction().map_err(db_err)?;
            let info_json = serde_json::to_string(&info)
                .map_err(|e| ServerError::internal(e.to_string()))?;
            tx.execute(
                "UPDATE server_config SET info_json = ?1 WHERE id = 1",
                params![info_json],
            )
            .map_err(db_err)?;
            tx.execute("DELETE FROM channels", []).map_err(db_err)?;
            for ch in &channels {
                upsert_channel_sync(&tx, ch)?;
            }
            tx.execute("DELETE FROM server_groups", []).map_err(db_err)?;
            for g in &server_groups {
                let ext = serde_json::to_string(&g.ext).unwrap_or_else(|_| "{}".into());
                tx.execute(
                    "INSERT INTO server_groups (sgid, name, kind, sort_id, ext_json) VALUES (?1,?2,?3,?4,?5)",
                    params![g.sgid as i64, g.name, g.kind as i64, g.sort_id as i64, ext],
                )
                .map_err(db_err)?;
            }
            tx.execute("DELETE FROM channel_groups", []).map_err(db_err)?;
            for g in &channel_groups {
                let ext = serde_json::to_string(&g.ext).unwrap_or_else(|_| "{}".into());
                tx.execute(
                    "INSERT INTO channel_groups (cgid, name, kind, sort_id, ext_json) VALUES (?1,?2,?3,?4,?5)",
                    params![g.cgid as i64, g.name, g.kind as i64, g.sort_id as i64, ext],
                )
                .map_err(db_err)?;
            }
            tx.execute("DELETE FROM permissions", []).map_err(db_err)?;
            write_all_perms_sync(&tx, &perms)?;
            tx.commit().map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn consume_privilege_key(&self, token: &str) -> ServerResult<Option<PrivilegeKey>> {
        let token = token.to_string();
        self.run(move |conn| {
            let tx = conn.transaction().map_err(db_err)?;
            let found: Option<PrivilegeKey> = tx
                .query_row(
                    "SELECT token, token_type, id1, id2, description, created_at FROM privilege_keys WHERE token = ?1",
                    params![token],
                    |row| {
                        Ok(PrivilegeKey {
                            token: row.get(0)?,
                            token_type: row.get::<_, i64>(1)? as u8,
                            id1: row.get::<_, i64>(2)? as u64,
                            id2: row.get::<_, i64>(3)? as u64,
                            description: row.get(4)?,
                            created_at: row.get::<_, i64>(5)? as u64,
                        })
                    },
                )
                .optional()
                .map_err(db_err)?;
            if found.is_some() {
                tx.execute("DELETE FROM privilege_keys WHERE token = ?1", params![token])
                    .map_err(db_err)?;
            }
            tx.commit().map_err(db_err)?;
            Ok(found)
        })
        .await
    }

    async fn insert_privilege_key(&self, key: &PrivilegeKey) -> ServerResult<()> {
        let key = key.clone();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO privilege_keys (token, token_type, id1, id2, description, created_at) VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    key.token,
                    key.token_type as i64,
                    key.id1 as i64,
                    key.id2 as i64,
                    key.description,
                    key.created_at as i64
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn list_privilege_keys(&self) -> ServerResult<Vec<PrivilegeKey>> {
        self.run(|conn| {
            let mut stmt = conn
                .prepare("SELECT token, token_type, id1, id2, description, created_at FROM privilege_keys ORDER BY created_at ASC")
                .map_err(db_err)?;
            let out = stmt
                .query_map([], |row| {
                    Ok(PrivilegeKey {
                        token: row.get(0)?,
                        token_type: row.get::<_, i64>(1)? as u8,
                        id1: row.get::<_, i64>(2)? as u64,
                        id2: row.get::<_, i64>(3)? as u64,
                        description: row.get(4)?,
                        created_at: row.get::<_, i64>(5)? as u64,
                    })
                })
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            Ok(out)
        })
        .await
    }

    async fn delete_privilege_key(&self, token: &str) -> ServerResult<bool> {
        let token = token.to_string();
        self.run(move |conn| {
            let n = conn
                .execute("DELETE FROM privilege_keys WHERE token = ?1", params![token])
                .map_err(db_err)?;
            Ok(n > 0)
        })
        .await
    }

    async fn insert_ban(&self, ban: &mut BanRule) -> ServerResult<()> {
        let b = ban.clone();
        let id = self
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO bans (ip, name, uid, created_at, duration_secs, invoker_name, invoker_cldbid, invoker_uid, reason, enforcements)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![
                        b.ip,
                        b.name,
                        b.uid,
                        b.created_at as i64,
                        b.duration_secs as i64,
                        b.invoker_name,
                        b.invoker_cldbid as i64,
                        b.invoker_uid,
                        b.reason,
                        b.enforcements as i64,
                    ],
                )
                .map_err(db_err)?;
                Ok(conn.last_insert_rowid() as u64)
            })
            .await?;
        ban.banid = id;
        Ok(())
    }

    async fn delete_ban(&self, banid: u64) -> ServerResult<bool> {
        self.run(move |conn| {
            let n = conn
                .execute("DELETE FROM bans WHERE banid = ?1", params![banid as i64])
                .map_err(db_err)?;
            Ok(n > 0)
        })
        .await
    }

    async fn delete_all_bans(&self) -> ServerResult<()> {
        self.run(|conn| {
            conn.execute("DELETE FROM bans", []).map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn insert_complaint(&self, c: &ComplainEntry) -> ServerResult<()> {
        let c = c.clone();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO complaints (tcldbid, tname, fcldbid, fname, message, timestamp) VALUES (?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(tcldbid, fcldbid) DO UPDATE SET message = excluded.message, timestamp = excluded.timestamp",
                params![
                    c.tcldbid as i64,
                    c.tname,
                    c.fcldbid as i64,
                    c.fname,
                    c.message,
                    c.timestamp as i64,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_complaint(&self, tcldbid: u64, fcldbid: u64) -> ServerResult<bool> {
        self.run(move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM complaints WHERE tcldbid = ?1 AND fcldbid = ?2",
                    params![tcldbid as i64, fcldbid as i64],
                )
                .map_err(db_err)?;
            Ok(n > 0)
        })
        .await
    }

    async fn insert_offline_message(&self, msg: &mut OfflineMessage) -> ServerResult<()> {
        let m = msg.clone();
        let id = self
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO offline_messages (sender_uid, receiver_uid, subject, message, timestamp, flag_read)
                     VALUES (?1,?2,?3,?4,?5,?6)",
                    params![
                        m.sender_uid,
                        m.receiver_uid,
                        m.subject,
                        m.message,
                        m.timestamp as i64,
                        i64::from(m.flag_read),
                    ],
                )
                .map_err(db_err)?;
                Ok(conn.last_insert_rowid() as u64)
            })
            .await?;
        msg.msgid = id;
        Ok(())
    }

    async fn delete_offline_message(&self, msgid: u64) -> ServerResult<bool> {
        self.run(move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM offline_messages WHERE msgid = ?1",
                    params![msgid as i64],
                )
                .map_err(db_err)?;
            Ok(n > 0)
        })
        .await
    }

    async fn set_offline_message_read(&self, msgid: u64, flag_read: bool) -> ServerResult<bool> {
        self.run(move |conn| {
            let n = conn
                .execute(
                    "UPDATE offline_messages SET flag_read = ?1 WHERE msgid = ?2",
                    params![i64::from(flag_read), msgid as i64],
                )
                .map_err(db_err)?;
            Ok(n > 0)
        })
        .await
    }

    async fn insert_temp_password(&self, pw: &TempPassword) -> ServerResult<()> {
        let pw = pw.clone();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO temp_passwords (pw_clear, pw_hash, description, start_ts, end_ts, tcid, tcpw_hash, creator_cldbid)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(pw_clear) DO UPDATE SET pw_hash=excluded.pw_hash, description=excluded.description, start_ts=excluded.start_ts, end_ts=excluded.end_ts, tcid=excluded.tcid, tcpw_hash=excluded.tcpw_hash",
                params![
                    pw.pw_clear,
                    pw.pw_hash,
                    pw.desc,
                    pw.start as i64,
                    pw.end as i64,
                    pw.tcid as i64,
                    pw.tcpw_hash,
                    pw.creator_cldbid as i64,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_temp_password(&self, pw_clear: &str) -> ServerResult<bool> {
        let pw = pw_clear.to_string();
        self.run(move |conn| {
            let n = conn
                .execute("DELETE FROM temp_passwords WHERE pw_clear = ?1", params![pw])
                .map_err(db_err)?;
            Ok(n > 0)
        })
        .await
    }

    async fn upsert_query_login(&self, login: &QueryLogin) -> ServerResult<()> {
        let l = login.clone();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO query_logins (login_name, password_hash, cldbid, uid) VALUES (?1,?2,?3,?4)
                 ON CONFLICT(login_name) DO UPDATE SET password_hash=excluded.password_hash, cldbid=excluded.cldbid, uid=excluded.uid",
                params![l.login_name, l.password_hash, l.cldbid as i64, l.uid],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_query_login(&self, cldbid: u64) -> ServerResult<bool> {
        self.run(move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM query_logins WHERE cldbid = ?1",
                    params![cldbid as i64],
                )
                .map_err(db_err)?;
            Ok(n > 0)
        })
        .await
    }
}
