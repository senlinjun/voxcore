//! Pure VoxCore cryptography: X25519 key exchange, HKDF-SHA256 session key
//! schedule, AES-128-EAX frame cipher, and password/token helpers.

use aes::Aes128;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use curve25519_dalek::constants::X25519_BASEPOINT;
use curve25519_dalek::montgomery::MontgomeryPoint;
use eax::aead::{Aead, KeyInit, Payload};
use eax::Eax;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ProtoError, Result};

pub const HELLO_MAGIC: [u8; 4] = *b"UVX1";
pub const HELLO_LEN: usize = 36;
pub const MAX_CONTROL_FRAME_LEN: usize = 1024 * 1024;
pub const EAX_TAG_LEN: usize = 16;

/// Salt/direction domain tags separating control & voice nonces.
pub const DOMAIN_C2S_CTRL: u8 = 0x01;
pub const DOMAIN_S2C_CTRL: u8 = 0x02;
pub const DOMAIN_C2S_VOICE: u8 = 0x03;
pub const DOMAIN_S2C_VOICE: u8 = 0x04;

/// Derive a deterministic salted SHA-256 hash for stored server/channel/stream passwords.
pub fn hash_password(plain: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"voxcore-pw:");
    hasher.update(plain.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// Generate a URL-safe random token backed by [`OsRng`].
pub fn random_token(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Ephemeral X25519 keypair.
pub struct EphemeralKeypair {
    secret: [u8; 32],
    public: [u8; 32],
}

impl EphemeralKeypair {
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        let public = X25519_BASEPOINT.mul_clamped(secret).to_bytes();
        Self { secret, public }
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    pub fn diffie_hellman(&self, peer_public: &[u8; 32]) -> Result<[u8; 32]> {
        let shared = MontgomeryPoint(*peer_public)
            .mul_clamped(self.secret)
            .to_bytes();
        if shared == [0u8; 32] {
            return Err(ProtoError::Handshake("all-zero X25519 shared secret".into()));
        }
        Ok(shared)
    }
}

/// Directional AES-128 keys derived from an X25519 handshake.
#[derive(Debug, Clone)]
pub struct SessionKeys {
    pub c2s_ctrl: [u8; 16],
    pub s2c_ctrl: [u8; 16],
    pub c2s_voice: [u8; 16],
    pub s2c_voice: [u8; 16],
}

impl SessionKeys {
    pub fn derive(shared: &[u8; 32], client_pub: &[u8; 32], server_pub: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"voxcore-v1"), shared);
        let mut info = [0u8; 64];
        info[..32].copy_from_slice(client_pub);
        info[32..].copy_from_slice(server_pub);
        let mut okm = [0u8; 64];
        hk.expand(&info, &mut okm)
            .expect("64-byte HKDF output length is valid for SHA-256");
        let mut keys = Self {
            c2s_ctrl: [0u8; 16],
            s2c_ctrl: [0u8; 16],
            c2s_voice: [0u8; 16],
            s2c_voice: [0u8; 16],
        };
        keys.c2s_ctrl.copy_from_slice(&okm[0..16]);
        keys.s2c_ctrl.copy_from_slice(&okm[16..32]);
        keys.c2s_voice.copy_from_slice(&okm[32..48]);
        keys.s2c_voice.copy_from_slice(&okm[48..64]);
        keys
    }
}

/// Symmetric AES-128-EAX cipher keyed for a single direction and domain.
#[derive(Clone)]
pub struct FrameCipher {
    cipher: Eax<Aes128>,
    domain: u8,
    seq: u64,
}

impl FrameCipher {
    pub fn new(key: &[u8; 16], domain: u8) -> Self {
        Self {
            cipher: Eax::<Aes128>::new_from_slice(key).expect("16-byte AES-128 key"),
            domain,
            seq: 1,
        }
    }

    fn make_nonce(&self, seq: u64) -> [u8; 16] {
        let mut nonce = [0u8; 16];
        nonce[0] = self.domain;
        nonce[8..16].copy_from_slice(&seq.to_be_bytes());
        nonce
    }

    /// Encrypt `plaintext` with sequential counter nonce and optional `aad`.
    pub fn seal_next(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| ProtoError::Crypto("nonce sequence overflow".into()))?;
        self.seal_at(seq, plaintext, aad)
    }

    /// Encrypt `plaintext` at an explicit `seq` with `aad` (for UDP voice datagrams).
    pub fn seal_at(&self, seq: u64, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.make_nonce(seq);
        self.cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| ProtoError::Crypto("AEAD encrypt failed".into()))
    }

    /// Decrypt `ciphertext` using sequential counter nonce and optional `aad`.
    pub fn open_next(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| ProtoError::Crypto("nonce sequence overflow".into()))?;
        self.open_at(seq, ciphertext, aad)
    }

    /// Decrypt `ciphertext` at an explicit `seq` with `aad` (for UDP voice datagrams).
    pub fn open_at(&self, seq: u64, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.make_nonce(seq);
        self.cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| ProtoError::Crypto("AEAD tag verification failed".into()))
    }
}

/// Client-side TCP X25519 handshake returning `(send_cipher, recv_cipher, session_keys)`.
pub async fn client_handshake<S>(stream: &mut S) -> Result<(FrameCipher, FrameCipher, SessionKeys)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let kp = EphemeralKeypair::generate();
    let client_pub = kp.public_bytes();
    let mut hello = [0u8; HELLO_LEN];
    hello[..4].copy_from_slice(&HELLO_MAGIC);
    hello[4..].copy_from_slice(&client_pub);
    stream.write_all(&hello).await?;
    stream.flush().await?;

    let mut srv_hello = [0u8; HELLO_LEN];
    stream.read_exact(&mut srv_hello).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            ProtoError::Closed
        } else {
            ProtoError::Io(e)
        }
    })?;
    if srv_hello[..4] != HELLO_MAGIC {
        return Err(ProtoError::Handshake("invalid server hello magic".into()));
    }
    let mut server_pub = [0u8; 32];
    server_pub.copy_from_slice(&srv_hello[4..]);
    let shared = kp.diffie_hellman(&server_pub)?;
    let keys = SessionKeys::derive(&shared, &client_pub, &server_pub);
    let send = FrameCipher::new(&keys.c2s_ctrl, DOMAIN_C2S_CTRL);
    let recv = FrameCipher::new(&keys.s2c_ctrl, DOMAIN_S2C_CTRL);
    Ok((send, recv, keys))
}

/// Server-side TCP X25519 handshake returning `(send_cipher, recv_cipher, session_keys)`.
pub async fn server_handshake<S>(stream: &mut S) -> Result<(FrameCipher, FrameCipher, SessionKeys)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut cli_hello = [0u8; HELLO_LEN];
    stream.read_exact(&mut cli_hello).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            ProtoError::Closed
        } else {
            ProtoError::Io(e)
        }
    })?;
    if cli_hello[..4] != HELLO_MAGIC {
        return Err(ProtoError::Handshake("invalid client hello magic".into()));
    }
    let mut client_pub = [0u8; 32];
    client_pub.copy_from_slice(&cli_hello[4..]);

    let kp = EphemeralKeypair::generate();
    let server_pub = kp.public_bytes();
    let mut srv_hello = [0u8; HELLO_LEN];
    srv_hello[..4].copy_from_slice(&HELLO_MAGIC);
    srv_hello[4..].copy_from_slice(&server_pub);
    stream.write_all(&srv_hello).await?;
    stream.flush().await?;

    let shared = kp.diffie_hellman(&client_pub)?;
    let keys = SessionKeys::derive(&shared, &client_pub, &server_pub);
    let send = FrameCipher::new(&keys.s2c_ctrl, DOMAIN_S2C_CTRL);
    let recv = FrameCipher::new(&keys.c2s_ctrl, DOMAIN_C2S_CTRL);
    Ok((send, recv, keys))
}

/// Write a length-prefixed AES-128-EAX encrypted frame.
pub async fn write_encrypted_frame<W>(
    writer: &mut W,
    cipher: &mut FrameCipher,
    plaintext: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if plaintext.len() > MAX_CONTROL_FRAME_LEN {
        return Err(ProtoError::InvalidFrame("control frame too large".into()));
    }
    let encrypted = cipher.seal_next(plaintext, &[])?;
    let len = encrypted.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&encrypted).await?;
    Ok(())
}

/// Read and decrypt a length-prefixed AES-128-EAX encrypted frame.
pub async fn read_encrypted_frame<R>(reader: &mut R, cipher: &mut FrameCipher) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(ProtoError::Closed),
        Err(e) => return Err(ProtoError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len < EAX_TAG_LEN || len > MAX_CONTROL_FRAME_LEN + EAX_TAG_LEN {
        return Err(ProtoError::InvalidFrame(format!(
            "invalid encrypted frame length: {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            ProtoError::Closed
        } else {
            ProtoError::Io(e)
        }
    })?;
    cipher.open_next(&buf, &[])
}
