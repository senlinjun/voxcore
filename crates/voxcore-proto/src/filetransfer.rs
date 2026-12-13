//! Lightweight TCP binary framing for VoxCore file transfers.
//!
//! Handshake: `[magic: 4B = "UVFT"][token_len: 2B BE][token utf8]`
//! Server response: `[status: 1B (0 = ok, 1 = err)][u64 BE size_or_msg_len][optional err utf8]`

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ProtoError, Result};

pub const FT_MAGIC: [u8; 4] = *b"UVFT";
pub const FT_MAX_TOKEN_LEN: usize = 256;

pub async fn write_ft_handshake<W>(writer: &mut W, token: &str) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let bytes = token.as_bytes();
    if bytes.is_empty() || bytes.len() > FT_MAX_TOKEN_LEN {
        return Err(ProtoError::InvalidFrame("invalid transfer token length".into()));
    }
    writer.write_all(&FT_MAGIC).await?;
    writer.write_all(&(bytes.len() as u16).to_be_bytes()).await?;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_ft_handshake<R>(reader: &mut R) -> Result<String>
where
    R: AsyncRead + Unpin,
{
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            ProtoError::Closed
        } else {
            ProtoError::Io(e)
        }
    })?;
    if magic != FT_MAGIC {
        return Err(ProtoError::InvalidFrame("invalid file transfer magic".into()));
    }
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > FT_MAX_TOKEN_LEN {
        return Err(ProtoError::InvalidFrame("invalid transfer token length".into()));
    }
    let mut tok = vec![0u8; len];
    reader.read_exact(&mut tok).await?;
    String::from_utf8(tok).map_err(|_| ProtoError::InvalidFrame("non-utf8 transfer token".into()))
}

pub async fn write_ft_status<W>(
    writer: &mut W,
    ok: bool,
    size_or_msg: std::result::Result<u64, &str>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    match (ok, size_or_msg) {
        (true, Ok(size)) => {
            writer.write_u8(0).await?;
            writer.write_all(&size.to_be_bytes()).await?;
        }
        (_, Err(msg)) => {
            let b = msg.as_bytes();
            let clamped = b.len().min(4096);
            writer.write_u8(1).await?;
            writer.write_all(&(clamped as u64).to_be_bytes()).await?;
            writer.write_all(&b[..clamped]).await?;
        }
        _ => {
            writer.write_u8(1).await?;
            writer.write_all(&0u64.to_be_bytes()).await?;
        }
    }
    writer.flush().await?;
    Ok(())
}

pub async fn read_ft_status<R>(reader: &mut R) -> Result<std::result::Result<u64, String>>
where
    R: AsyncRead + Unpin,
{
    let status = reader.read_u8().await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            ProtoError::Closed
        } else {
            ProtoError::Io(e)
        }
    })?;
    let mut val_buf = [0u8; 8];
    reader.read_exact(&mut val_buf).await?;
    let val = u64::from_be_bytes(val_buf);
    if status == 0 {
        Ok(Ok(val))
    } else {
        let len = (val as usize).min(4096);
        let mut msg = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut msg).await?;
        }
        Ok(Err(String::from_utf8_lossy(&msg).into_owned()))
    }
}
