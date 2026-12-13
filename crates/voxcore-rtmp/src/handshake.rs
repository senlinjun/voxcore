//! RTMP 1.0 Simple Handshake (`C0/C1/C2` <-> `S0/S1/S2`).

use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{Result, RtmpError};

const RTMP_VERSION: u8 = 0x03;
const SIG_LEN: usize = 1536;

pub async fn server_handshake<S>(stream: &mut S) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let c0 = stream.read_u8().await.map_err(|_| RtmpError::Closed)?;
    if c0 != RTMP_VERSION {
        return Err(RtmpError::Handshake(format!("unsupported rtmp version {c0}")));
    }

    let mut c1 = vec![0u8; SIG_LEN];
    stream.read_exact(&mut c1).await?;

    let mut s1 = vec![0u8; SIG_LEN];
    rand::thread_rng().fill_bytes(&mut s1[8..]);

    let mut reply = Vec::with_capacity(1 + SIG_LEN * 2);
    reply.push(RTMP_VERSION);
    reply.extend_from_slice(&s1);
    reply.extend_from_slice(&c1); // S2 echoes C1
    stream.write_all(&reply).await?;
    stream.flush().await?;

    let mut c2 = vec![0u8; SIG_LEN];
    stream.read_exact(&mut c2).await?;
    Ok(())
}

pub async fn client_handshake<S>(stream: &mut S) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut c0_c1 = Vec::with_capacity(1 + SIG_LEN);
    c0_c1.push(RTMP_VERSION);
    let mut c1 = vec![0u8; SIG_LEN];
    rand::thread_rng().fill_bytes(&mut c1[8..]);
    c0_c1.extend_from_slice(&c1);
    stream.write_all(&c0_c1).await?;
    stream.flush().await?;

    let s0 = stream.read_u8().await.map_err(|_| RtmpError::Closed)?;
    if s0 != RTMP_VERSION {
        return Err(RtmpError::Handshake(format!("unsupported server rtmp version {s0}")));
    }

    let mut s1 = vec![0u8; SIG_LEN];
    let mut s2 = vec![0u8; SIG_LEN];
    stream.read_exact(&mut s1).await?;
    stream.read_exact(&mut s2).await?;

    stream.write_all(&s1).await?;
    stream.flush().await?;
    Ok(())
}
