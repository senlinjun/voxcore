//! Ephemeral in-memory storage implementation for tests and `--memory` mode.

use std::sync::Mutex;

use async_trait::async_trait;

use crate::error::ServerResult;
use crate::model::{Channel, ServerInfo};
use crate::storage::{default_seed_state, BootstrapDefaults, PersistedState, Storage};

#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Option<PersistedState>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Storage for MemoryStore {
    async fn bootstrap(&self, defaults: &BootstrapDefaults) -> ServerResult<PersistedState> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        let (seeded, _) = default_seed_state(defaults);
        *guard = Some(seeded.clone());
        Ok(seeded)
    }

    async fn save_server(&self, info: &ServerInfo) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = guard.as_mut() {
            st.server = info.clone();
        }
        Ok(())
    }

    async fn upsert_channel(&self, channel: &Channel) -> ServerResult<()> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = guard.as_mut() {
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
        if let Some(st) = guard.as_mut() {
            st.channels.retain(|c| c.cid != cid);
        }
        Ok(())
    }
}
