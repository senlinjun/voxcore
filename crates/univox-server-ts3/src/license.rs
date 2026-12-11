//! Server license chain providers for `initivexpand2`.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use curve25519_dalek::scalar::Scalar;
use univox_ts3_proto::{LicenseChainBuilder, SignedLicenseChain};

pub trait LicenseProvider: Send + Sync {
    fn issue_chain(&self, max_clients: u32) -> Result<SignedLicenseChain, String>;
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Default self-signed Curve25519 root license provider (`initivexpand2` carries `root=`).
pub struct SelfSignedLicenseProvider {
    root_priv: Scalar,
    root_pub: [u8; 32],
    issuer: String,
}

impl SelfSignedLicenseProvider {
    pub fn from_base64(
        root_priv_b64: &str,
        root_pub_b64: &str,
        issuer: impl Into<String>,
    ) -> Result<Self, String> {
        let engine = base64::engine::general_purpose::STANDARD;
        let priv_bytes = engine
            .decode(root_priv_b64.trim())
            .map_err(|e| format!("bad license root_priv base64: {e}"))?;
        let pub_bytes = engine
            .decode(root_pub_b64.trim())
            .map_err(|e| format!("bad license root_pub base64: {e}"))?;
        let priv_arr: [u8; 32] = priv_bytes
            .try_into()
            .map_err(|_| "license root_priv must be 32 bytes".to_string())?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| "license root_pub must be 32 bytes".to_string())?;
        Ok(Self {
            root_priv: Scalar::from_bytes_mod_order(priv_arr),
            root_pub: pub_arr,
            issuer: issuer.into(),
        })
    }
}

impl LicenseProvider for SelfSignedLicenseProvider {
    fn issue_chain(&self, max_clients: u32) -> Result<SignedLicenseChain, String> {
        Ok(LicenseChainBuilder::issue_self_signed(
            &self.root_priv,
            self.root_pub,
            &self.issuer,
            max_clients,
            unix_now(),
        ))
    }
}

/// Extension seam for externally-signed TS3 license chains rooted at official `ROOT_KEY`.
pub struct ExternalLicenseProvider {
    prefix_bytes: Vec<u8>,
    parent_priv: Scalar,
}

impl ExternalLicenseProvider {
    pub fn new(prefix_bytes: Vec<u8>, parent_priv: Scalar) -> Self {
        Self {
            prefix_bytes,
            parent_priv,
        }
    }

    pub fn from_base64(prefix_b64: &str, parent_priv_b64: &str) -> Result<Self, String> {
        let engine = base64::engine::general_purpose::STANDARD;
        let prefix_bytes = engine
            .decode(prefix_b64.trim())
            .map_err(|e| format!("bad external license_chain_b64: {e}"))?;
        let priv_bytes = engine
            .decode(parent_priv_b64.trim())
            .map_err(|e| format!("bad external license_priv_b64: {e}"))?;
        let priv_arr: [u8; 32] = priv_bytes
            .try_into()
            .map_err(|_| "external license_priv_b64 must decode to 32 bytes".to_string())?;
        Ok(Self {
            prefix_bytes,
            parent_priv: Scalar::from_bytes_mod_order(priv_arr),
        })
    }
}

impl LicenseProvider for ExternalLicenseProvider {
    fn issue_chain(&self, _max_clients: u32) -> Result<SignedLicenseChain, String> {
        LicenseChainBuilder::append_ephemeral(&self.prefix_bytes, &self.parent_priv, unix_now())
            .map_err(|e| e.to_string())
    }
}
