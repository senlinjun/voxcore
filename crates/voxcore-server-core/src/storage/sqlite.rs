//! SQLite WAL persistence backend (`rusqlite` bundled, async via `spawn_blocking`).

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use rusqlite::{params, Connection};
use tokio::sync::Mutex;

use crate::error::{ServerError, ServerResult};
use crate::model::{Channel, ServerInfo};
use crate::storage::{default_seed_state, BootstrapDefaults, PersistedState, Storage};

pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> ServerResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| ServerError::internal(format!("create db dir failed: {e}")))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| ServerError::internal(format!("open sqlite failed: {e}")))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| ServerError::internal(format!("sqlite pragma failed: {e}")))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| ServerError::internal(format!("sqlite pragma failed: {e}")))?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS server_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                uid TEXT NOT NULL,
                name TEXT NOT NULL,
                welcome_message TEXT NOT NULL,
                max_clients INTEGER NOT NULL,
                password_hash TEXT NOT NULL,
                admin_token_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS channels (
                cid INTEGER PRIMARY KEY,
                parent_id INTEGER,
                name TEXT NOT NULL,
                topic TEXT NOT NULL,
                description TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                is_default INTEGER NOT NULL,
                permanent INTEGER NOT NULL,
                user_limit INTEGER NOT NULL,
                sort_order INTEGER NOT NULL
            );
            "#,
        )
        .map_err(|e| ServerError::internal(format!("sqlite schema failed: {e}")))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn run_blocking<F, T>(&self, f: F) -> ServerResult<T>
    where
        F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.blocking_lock();
            f(&mut guard)
        })
        .await
        .map_err(|e| ServerError::internal(format!("sqlite task join error: {e}")))?
        .map_err(|e| ServerError::internal(format!("sqlite error: {e}")))
    }
}

#[async_trait]
impl Storage for SqliteStore {
    async fn bootstrap(&self, defaults: &BootstrapDefaults) -> ServerResult<PersistedState> {
        let defaults = defaults.clone();
        self.run_blocking(move |conn| {
            let existing: Option<ServerInfo> = {
                let mut stmt = conn.prepare(
                    "SELECT uid, name, welcome_message, max_clients, password_hash, admin_token_hash, created_at FROM server_meta WHERE id = 1",
                )?;
                let mut rows = stmt.query([])?;
                if let Some(row) = rows.next()? {
                    Some(ServerInfo {
                        uid: row.get(0)?,
                        name: row.get(1)?,
                        welcome_message: row.get(2)?,
                        max_clients: row.get(3)?,
                        password_hash: row.get(4)?,
                        admin_token_hash: row.get(5)?,
                        created_at: row.get::<_, i64>(6)? as u64,
                    })
                } else {
                    None
                }
            };

            if let Some(server) = existing {
                let mut stmt = conn.prepare(
                    "SELECT cid, parent_id, name, topic, description, password_hash, is_default, permanent, user_limit, sort_order FROM channels ORDER BY sort_order, cid",
                )?;
                let channels = stmt
                    .query_map([], |row| {
                        Ok(Channel {
                            cid: row.get::<_, i64>(0)? as u64,
                            parent_id: row.get::<_, Option<i64>>(1)?.map(|v| v as u64),
                            name: row.get(2)?,
                            topic: row.get(3)?,
                            description: row.get(4)?,
                            password_hash: row.get(5)?,
                            is_default: row.get::<_, i64>(6)? != 0,
                            permanent: row.get::<_, i64>(7)? != 0,
                            user_limit: row.get::<_, i64>(8)? as u64,
                            order: row.get::<_, i64>(9)? as u64,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                return Ok(PersistedState {
                    server,
                    channels,
                    bootstrap_admin_token: None,
                });
            }

            let (seeded, _) = default_seed_state(&defaults);
            conn.execute(
                "INSERT INTO server_meta (id, uid, name, welcome_message, max_clients, password_hash, admin_token_hash, created_at) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    seeded.server.uid,
                    seeded.server.name,
                    seeded.server.welcome_message,
                    seeded.server.max_clients,
                    seeded.server.password_hash,
                    seeded.server.admin_token_hash,
                    seeded.server.created_at as i64,
                ],
            )?;
            for ch in &seeded.channels {
                conn.execute(
                    "INSERT INTO channels (cid, parent_id, name, topic, description, password_hash, is_default, permanent, user_limit, sort_order) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        ch.cid as i64,
                        ch.parent_id.map(|v| v as i64),
                        ch.name,
                        ch.topic,
                        ch.description,
                        ch.password_hash,
                        i64::from(ch.is_default),
                        i64::from(ch.permanent),
                        ch.user_limit as i64,
                        ch.order as i64,
                    ],
                )?;
            }
            Ok(seeded)
        })
        .await
    }

    async fn save_server(&self, info: &ServerInfo) -> ServerResult<()> {
        let info = info.clone();
        self.run_blocking(move |conn| {
            conn.execute(
                "UPDATE server_meta SET uid = ?1, name = ?2, welcome_message = ?3, max_clients = ?4, password_hash = ?5, admin_token_hash = ?6 WHERE id = 1",
                params![
                    info.uid,
                    info.name,
                    info.welcome_message,
                    info.max_clients,
                    info.password_hash,
                    info.admin_token_hash,
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn upsert_channel(&self, channel: &Channel) -> ServerResult<()> {
        let ch = channel.clone();
        self.run_blocking(move |conn| {
            conn.execute(
                r#"
                INSERT INTO channels (cid, parent_id, name, topic, description, password_hash, is_default, permanent, user_limit, sort_order)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                ON CONFLICT(cid) DO UPDATE SET
                    parent_id = excluded.parent_id,
                    name = excluded.name,
                    topic = excluded.topic,
                    description = excluded.description,
                    password_hash = excluded.password_hash,
                    is_default = excluded.is_default,
                    permanent = excluded.permanent,
                    user_limit = excluded.user_limit,
                    sort_order = excluded.sort_order
                "#,
                params![
                    ch.cid as i64,
                    ch.parent_id.map(|v| v as i64),
                    ch.name,
                    ch.topic,
                    ch.description,
                    ch.password_hash,
                    i64::from(ch.is_default),
                    i64::from(ch.permanent),
                    ch.user_limit as i64,
                    ch.order as i64,
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn delete_channel(&self, cid: u64) -> ServerResult<()> {
        self.run_blocking(move |conn| {
            conn.execute("DELETE FROM channels WHERE cid = ?1", params![cid as i64])?;
            Ok(())
        })
        .await
    }
}
