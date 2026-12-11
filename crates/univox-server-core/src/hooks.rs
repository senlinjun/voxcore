//! Extensibility hooks for future Univox-native features (bots, OAuth,
//! webhooks, message persistence, RTMP/WebRTC stream orchestration).

use std::collections::BTreeMap;

use async_trait::async_trait;

use crate::error::ServerResult;
use crate::event::DomainEvent;
use crate::model::{ClientConnectParams, OnlineClient};

/// Intercepts lifecycle & custom command points in [`crate::engine::ServerEngine`].
#[async_trait]
pub trait ServerHook: Send + Sync {
    /// Called during `client_connect` after identity verification. Returning `Err`
    /// rejects the connection with the given TS3 error code/message.
    async fn on_client_connect(&self, _params: &ClientConnectParams) -> ServerResult<()> {
        Ok(())
    }

    /// Observe committed domain events asynchronously.
    async fn on_event(&self, _event: &DomainEvent) {}

    /// Handle an unrecognized or `univox_*` extension command.
    /// Return `Some(Ok(rows))` or `Some(Err(e))` if handled, `None` to fall through.
    async fn on_custom_command(
        &self,
        _client: &OnlineClient,
        _name: &str,
        _params: &BTreeMap<String, String>,
    ) -> Option<ServerResult<Vec<Vec<(String, String)>>>> {
        None
    }
}
