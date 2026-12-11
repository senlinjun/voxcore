//! TeamSpeak license chain parsing and public key derivation (new protocol).
//!
//! The `lic` argument of `initivexpand2` carries a chain of license blocks;
//! each block contributes an Edwards-point operation that derives the
//! server's ephemeral Curve25519 public key from a fixed root point.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

use crate::crypto::ROOT_KEY;
use crate::error::{Error, Result};

const BLOCK_MIN_LEN: usize = 42;
const BLOCK_TYPE_OFFSET: usize = 33;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    Intermediate,
    Website,
    Server,
    Code,
    Ts5Server,
    Ephemeral,
}

impl BlockKind {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => BlockKind::Intermediate,
            1 => BlockKind::Website,
            2 => BlockKind::Server,
            3 => BlockKind::Code,
            8 => BlockKind::Ts5Server,
            32 => BlockKind::Ephemeral,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Block {
    len: usize,
}

/// A parsed license chain (`l` argument, base64-decoded).
#[derive(Debug, Clone)]
pub struct Licenses {
    pub data: Vec<u8>,
    blocks: Vec<Block>,
}

impl Licenses {
    /// Parse without validity checks (we do not verify block timestamps —
    /// the outer signature over `l` is checked instead).
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        if data.is_empty() {
            return Err(Error::Crypto("empty license data".into()));
        }
        let version = data[0];
        if version != 0 && version != 1 {
            return Err(Error::Crypto(format!("unsupported license version {version}")));
        }
        let mut blocks = Vec::new();
        let mut offset = 1;
        while data.len() > offset {
            if blocks.len() >= 8 {
                return Err(Error::Crypto("too many license blocks".into()));
            }
            let len = Self::block_len(&data[offset..])?;
            blocks.push(Block { len });
            offset += len;
        }
        Ok(Licenses { data, blocks })
    }

    fn block_len(data: &[u8]) -> Result<usize> {
        if data.len() < BLOCK_MIN_LEN {
            return Err(Error::Crypto("license block too short".into()));
        }
        if data[0] != 0 {
            return Err(Error::Crypto(format!("wrong license key kind {}", data[0])));
        }
        let kind = BlockKind::from_u8(data[BLOCK_TYPE_OFFSET])
            .ok_or_else(|| Error::Crypto("unknown license block type".into()))?;
        let rest = &data[BLOCK_MIN_LEN..];
        let extra = match kind {
            BlockKind::Intermediate => {
                if rest.len() < 5 {
                    return Err(Error::Crypto("intermediate block too short".into()));
                }
                let len = rest[4..]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or_else(|| Error::Crypto("non-terminated issuer".into()))?;
                5 + len
            }
            BlockKind::Server => {
                if rest.len() < 6 {
                    return Err(Error::Crypto("server block too short".into()));
                }
                let len = rest[5..]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or_else(|| Error::Crypto("non-terminated issuer".into()))?;
                6 + len
            }
            // Website/Code blocks carry a single length byte.
            BlockKind::Website | BlockKind::Code => {
                if rest.is_empty() {
                    return Err(Error::Crypto("block too short".into()));
                }
                1 + rest[0] as usize
            }
            BlockKind::Ts5Server => {
                return Err(Error::Crypto("ts5 license blocks unsupported".into()));
            }
            // Ephemeral key blocks have no extra data.
            BlockKind::Ephemeral => 0,
        };
        Ok(BLOCK_MIN_LEN + extra)
    }

    /// Derive the final public key from the TS3 root point.
    pub fn derive_public_key(&self) -> Result<EdwardsPoint> {
        let root = CompressedEdwardsY(ROOT_KEY)
            .decompress()
            .ok_or_else(|| Error::Crypto("invalid root key".into()))?;
        self.derive_public_key_from(root)
    }

    /// Derive the final public key from an explicit root point.
    pub fn derive_public_key_from(&self, root: EdwardsPoint) -> Result<EdwardsPoint> {
        let mut last = root;
        let mut offset = 1;
        for block in &self.blocks {
            let data = &self.data[offset..offset + block.len];
            // Public key of this block.
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&data[1..33]);
            let pub_key = CompressedEdwardsY(pk)
                .decompress()
                .ok_or_else(|| Error::Crypto("invalid block public key".into()))?;
            // clamped scalar from sha512 of everything after the kind byte.
            let mut hash_key = Sha512::digest(&data[1..]);
            hash_key[0] &= 248;
            hash_key[31] &= 63;
            hash_key[31] |= 64;
            let scalar = Scalar::from_bytes_mod_order(hash_key[..32].try_into().unwrap());
            last = pub_key * scalar + last;
            offset += block.len;
        }
        Ok(last)
    }
}

/// Offset applied to TS3 license block timestamps (`0x50e22700` = 2013-01-01).
pub const LICENSE_TIMESTAMP_OFFSET: u64 = 0x50e2_2700;

/// Result of issuing a TS3 server license chain + ephemeral leaf scalar.
#[derive(Debug, Clone)]
pub struct SignedLicenseChain {
    pub license_bytes: Vec<u8>,
    /// Present for self-signed chains (sent as `root=` in `initivexpand2`);
    /// `None` for chains rooted at the official TeamSpeak `ROOT_KEY`.
    pub root_pub: Option<[u8; 32]>,
    pub ephemeral_priv: Scalar,
}

fn clamp_hash_scalar(block_without_kind: &[u8]) -> Scalar {
    let mut hash_key = Sha512::digest(block_without_kind);
    hash_key[0] &= 248;
    hash_key[31] &= 63;
    hash_key[31] |= 64;
    Scalar::from_bytes_mod_order(hash_key[..32].try_into().unwrap())
}

fn to_license_ts(unix_secs: u64) -> u32 {
    unix_secs
        .saturating_sub(LICENSE_TIMESTAMP_OFFSET)
        .min(u32::MAX as u64) as u32
}

fn random_scalar() -> Scalar {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes[0] &= 248;
    bytes[31] &= 63;
    bytes[31] |= 64;
    Scalar::from_bytes_mod_order(bytes)
}

/// Builder for TS3 server license chains (self-signed or external prefix).
pub struct LicenseChainBuilder;

impl LicenseChainBuilder {
    /// Generate a Curve25519 Edwards root keypair `(priv_scalar, compressed_pub)`.
    pub fn generate_root_keypair() -> (Scalar, [u8; 32]) {
        let priv_scalar = random_scalar();
        let pub_bytes = (curve25519_dalek::constants::ED25519_BASEPOINT_POINT * priv_scalar)
            .compress()
            .to_bytes();
        (priv_scalar, pub_bytes)
    }

    /// Encode a `Server` (type 2) license block.
    pub fn build_server_block(
        pub_bytes: [u8; 32],
        not_valid_before: u32,
        not_valid_after: u32,
        license_type: u8,
        max_clients: u32,
        issuer: &str,
    ) -> Vec<u8> {
        let mut block = Vec::with_capacity(48 + issuer.len() + 1);
        block.push(0x00);
        block.extend_from_slice(&pub_bytes);
        block.push(0x02);
        block.extend_from_slice(&not_valid_before.to_be_bytes());
        block.extend_from_slice(&not_valid_after.to_be_bytes());
        block.push(license_type);
        block.extend_from_slice(&max_clients.to_be_bytes());
        block.extend_from_slice(issuer.as_bytes());
        block.push(0x00);
        block
    }

    /// Encode an `Ephemeral` (type 32) license block.
    pub fn build_ephemeral_block(
        pub_bytes: [u8; 32],
        not_valid_before: u32,
        not_valid_after: u32,
    ) -> Vec<u8> {
        let mut block = Vec::with_capacity(BLOCK_MIN_LEN);
        block.push(0x00);
        block.extend_from_slice(&pub_bytes);
        block.push(0x20);
        block.extend_from_slice(&not_valid_before.to_be_bytes());
        block.extend_from_slice(&not_valid_after.to_be_bytes());
        block
    }

    /// Issue a 2-block self-signed license chain (`Server` + `Ephemeral`) rooted
    /// at `(root_priv, root_pub)`.
    pub fn issue_self_signed(
        root_priv: &Scalar,
        root_pub: [u8; 32],
        issuer: &str,
        max_clients: u32,
        now_unix: u64,
    ) -> SignedLicenseChain {
        let base = curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
        let nvb = to_license_ts(now_unix.saturating_sub(3600));
        let nva = to_license_ts(now_unix.saturating_add(365 * 24 * 3600));
        let nvb_eph = to_license_ts(now_unix.saturating_sub(3600));
        let nva_eph = to_license_ts(now_unix.saturating_add(12 * 3600));

        let k1 = random_scalar();
        let p1 = (base * k1).compress().to_bytes();
        let block1 = Self::build_server_block(p1, nvb, nva, 7, max_clients, issuer);
        let h1 = clamp_hash_scalar(&block1[1..]);
        let s1 = k1 * h1 + root_priv;

        let k2 = random_scalar();
        let p2 = (base * k2).compress().to_bytes();
        let block2 = Self::build_ephemeral_block(p2, nvb_eph, nva_eph);
        let h2 = clamp_hash_scalar(&block2[1..]);
        let s2 = k2 * h2 + s1;

        let mut license_bytes = Vec::with_capacity(1 + block1.len() + block2.len());
        license_bytes.push(1u8);
        license_bytes.extend_from_slice(&block1);
        license_bytes.extend_from_slice(&block2);

        SignedLicenseChain {
            license_bytes,
            root_pub: Some(root_pub),
            ephemeral_priv: s2,
        }
    }

    /// Append a fresh `Ephemeral` block to an existing external license chain
    /// (whose leaf private key is `parent_priv`).
    pub fn append_ephemeral(
        prefix_bytes: &[u8],
        parent_priv: &Scalar,
        now_unix: u64,
    ) -> Result<SignedLicenseChain> {
        let parsed = Licenses::parse(prefix_bytes.to_vec())?;
        if parsed.blocks.is_empty() || parsed.blocks.len() >= 8 {
            return Err(Error::Crypto("invalid external license block count".into()));
        }
        let nvb = to_license_ts(now_unix.saturating_sub(60));
        let nva = to_license_ts(now_unix.saturating_add(24 * 3600));
        let k2 = random_scalar();
        let p2 = (curve25519_dalek::constants::ED25519_BASEPOINT_POINT * k2)
            .compress()
            .to_bytes();
        let block2 = Self::build_ephemeral_block(p2, nvb, nva);
        let h2 = clamp_hash_scalar(&block2[1..]);
        let s2 = k2 * h2 + parent_priv;

        let mut license_bytes = Vec::with_capacity(prefix_bytes.len() + block2.len());
        license_bytes.extend_from_slice(prefix_bytes);
        license_bytes.extend_from_slice(&block2);

        Ok(SignedLicenseChain {
            license_bytes,
            root_pub: None,
            ephemeral_priv: s2,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// Test license from tsproto (`shared_iv31` test) — must parse and
    /// derive a key that produces the known shared IV.
    #[test]
    fn parse_and_derive_reference_license() {
        let data = base64::engine::general_purpose::STANDARD
            .decode("AQA1hUFJiiSs0wFXkYuPUJVcDa6XCrZTcsvkB0Ffzz4CmwIITRXgCqeTYAcAAAAgQW5vbnltb3VzAAC4R+5mos+UQ/KCbkpQLMI5WRp4wkQu8e5PZY4zU+/FlyAJwaE8CcJJ/A==")
            .unwrap();
        let licenses = Licenses::parse(data).unwrap();
        let key = licenses.derive_public_key().unwrap();

        // From the reference test: deriving with client ek
        // b04ea1d95c7264df0de8b36baa7ca15f7571f51fa054b55127088edd963d6e79
        // yields shared iv sha512 ⊕ alpha ⊕ beta = expected_xored iv.
        let ek = Scalar::from_bytes_mod_order([
            0xb0, 0x4e, 0xa1, 0xd9, 0x5c, 0x72, 0x64, 0xdf, 0x0d, 0xe8, 0xb3, 0x6b, 0xaa, 0x7c,
            0xa1, 0x5f, 0x75, 0x71, 0xf5, 0x1f, 0xa0, 0x54, 0xb5, 0x51, 0x27, 0x08, 0x8e, 0xdd,
            0x96, 0x3d, 0x6e, 0x79,
        ]);
        let shared = (key * ek).compress().to_bytes();
        let digest = Sha512::digest(shared);

        let alpha_b64 = "Jkxq1wIvvhzaCA==";
        let beta_b64 = "wU5T/MM6toW6Wge9th7VlTlzVZ9JDWypw2P9migfc25pjGP2Tj7Hm6rJpmKeHRr08Ch7BEAR";
        let alpha = base64::engine::general_purpose::STANDARD.decode(alpha_b64).unwrap();
        let beta = base64::engine::general_purpose::STANDARD.decode(beta_b64).unwrap();

        let mut iv = [0u8; 64];
        iv.copy_from_slice(&digest);
        for i in 0..10 {
            iv[i] ^= alpha[i];
        }
        for i in 0..54 {
            iv[i + 10] ^= beta[i];
        }
        let expected: [u8; 64] = [
            0x7e, 0x34, 0xc4, 0xdf, 0x0a, 0x5d, 0xbb, 0xac, 0xc9, 0x2f, 0xd1, 0xa7, 0xd2, 0x48,
            0x6c, 0x2e, 0xa2, 0xf4, 0x17, 0x97, 0x85, 0x25, 0x45, 0xcf, 0xc8, 0x92, 0x19, 0x01,
            0x2b, 0x2d, 0x52, 0x84, 0x2b, 0x2b, 0xdd, 0x98, 0xff, 0xc9, 0x72, 0x95, 0x21, 0x23,
            0xf3, 0xf6, 0x6a, 0xda, 0x55, 0xd9, 0xd8, 0x4a, 0x37, 0xe3, 0x3b, 0x2d, 0x23, 0xfe,
            0x38, 0xfd, 0x14, 0xae, 0x06, 0x67, 0x09, 0x16,
        ];
        assert_eq!(iv, expected);
    }

    #[test]
    fn self_signed_chain_roundtrip_and_ecdh() {
        let (root_priv, root_pub) = LicenseChainBuilder::generate_root_keypair();
        let chain = LicenseChainBuilder::issue_self_signed(&root_priv, root_pub, "Univox", 32, 1_750_000_000);
        let parsed = Licenses::parse(chain.license_bytes.clone()).unwrap();
        let root_point = CompressedEdwardsY(chain.root_pub.unwrap()).decompress().unwrap();
        let derived_pub = parsed.derive_public_key_from(root_point).unwrap();
        let expected_pub = curve25519_dalek::constants::ED25519_BASEPOINT_POINT * chain.ephemeral_priv;
        assert_eq!(derived_pub.compress().to_bytes(), expected_pub.compress().to_bytes());

        // Verify symmetric ECDH produces identical SharedIV & SharedMac.
        let alpha = [1u8; 10];
        let beta = [2u8; 54];
        let client_priv = Scalar::from_bytes_mod_order([7u8; 32]);
        let client_pub = curve25519_dalek::constants::ED25519_BASEPOINT_POINT * client_priv;
        let (c_iv, c_mac) = crate::crypto::compute_iv_mac(&alpha, &beta, &client_priv, &derived_pub);
        let (s_iv, s_mac) =
            crate::crypto::compute_iv_mac(&alpha, &beta, &chain.ephemeral_priv, &client_pub);
        assert_eq!(c_iv, s_iv);
        assert_eq!(c_mac, s_mac);
    }
}
