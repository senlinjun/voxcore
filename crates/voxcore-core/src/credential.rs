//! Credentials (FEATURES.md §3): a provider abstraction feeding drivers,
//! plus an optional encrypted-at-rest store trait.

use std::collections::HashMap;
use std::sync::RwLock;

use crate::error::Result;

/// Authentication credential for connecting to a VoxCore server.
#[derive(Debug, Clone)]
pub enum Credential {
    /// Anonymous guest/member access (optional server password lives on `ConnectOptions` extension or empty).
    Anonymous,
    /// Access token or admin privilege token.
    Token { token: String },
}

impl Credential {
    pub fn platform(&self) -> crate::platform::Platform {
        crate::platform::Platform::VoxCore
    }
}

/// Provides (and can refresh) the credential for a session.
#[async_trait::async_trait]
pub trait CredentialProvider: Send + Sync {
    async fn credential(&self) -> Result<Credential>;
    /// Called after a refresh (e.g. renewed tokens) to persist.
    async fn refresh(&self, _credential: Credential) -> Result<()> {
        Ok(())
    }
}

/// In-memory credential store keyed by a string handle (server uid, bot id).
#[derive(Default)]
pub struct InMemoryCredentialStore {
    map: RwLock<HashMap<String, Credential>>,
}

impl InMemoryCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&self, key: impl Into<String>, credential: Credential) {
        self.map.write().unwrap().insert(key.into(), credential);
    }

    pub fn get(&self, key: &str) -> Option<Credential> {
        self.map.read().unwrap().get(key).cloned()
    }

    pub fn remove(&self, key: &str) -> Option<Credential> {
        self.map.write().unwrap().remove(key)
    }
}

/// Persistent store trait (FEATURES.md §3: encrypted on-disk storage is the
/// recommended implementation; callers must persist identities and tokens).
#[async_trait::async_trait]
pub trait CredentialStore: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<Credential>>;
    async fn put(&self, key: &str, credential: Credential) -> Result<()>;
    async fn remove(&self, key: &str) -> Result<()>;
}

#[async_trait::async_trait]
impl CredentialStore for InMemoryCredentialStore {
    async fn get(&self, key: &str) -> Result<Option<Credential>> {
        Ok(InMemoryCredentialStore::get(self, key))
    }
    async fn put(&self, key: &str, credential: Credential) -> Result<()> {
        InMemoryCredentialStore::put(self, key, credential);
        Ok(())
    }
    async fn remove(&self, key: &str) -> Result<()> {
        InMemoryCredentialStore::remove(self, key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn store_roundtrip() {
        let store = InMemoryCredentialStore::new();
        store.put(
            "my-server",
            Credential::Token {
                token: "adm_secret".into(),
            },
        );
        match store.get("my-server") {
            Some(Credential::Token { token }) => assert_eq!(token, "adm_secret"),
            other => panic!("unexpected: {other:?}"),
        }
        assert!(store.remove("my-server").is_some());
        assert!(store.get("my-server").is_none());
    }
}
