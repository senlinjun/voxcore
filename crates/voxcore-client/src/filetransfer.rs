//! TCP binary file transfer client helpers for `voxcore-client`.

use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use voxcore_core::error::{Error, Result};
use voxcore_proto::{
    read_ft_status, write_ft_handshake, WireFileTicket,
};

pub fn resolve_transfer_addr(host: &str, port: u16, control_peer: SocketAddr) -> String {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed == "0.0.0.0" || trimmed == "::" {
        SocketAddr::new(control_peer.ip(), port).to_string()
    } else if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

pub async fn upload_bytes(
    ticket: &WireFileTicket,
    control_peer: SocketAddr,
    data: &[u8],
) -> Result<()> {
    let mut cursor = std::io::Cursor::new(data);
    upload_reader(ticket, control_peer, data.len() as u64, &mut cursor).await
}

pub async fn upload_reader<R>(
    ticket: &WireFileTicket,
    control_peer: SocketAddr,
    size: u64,
    reader: &mut R,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let addr = resolve_transfer_addr(&ticket.host, ticket.port, control_peer);
    let mut stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| Error::FileTransfer(format!("connect {addr} failed: {e}")))?;
    write_ft_handshake(&mut stream, &ticket.token)
        .await
        .map_err(|e| Error::FileTransfer(e.to_string()))?;

    let mut remaining = size;
    let mut buf = [0u8; 16384];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..want])
            .await
            .map_err(|e| Error::FileTransfer(format!("read upload source failed: {e}")))?;
        if n == 0 {
            return Err(Error::FileTransfer("unexpected EOF on upload source".into()));
        }
        stream
            .write_all(&buf[..n])
            .await
            .map_err(|e| Error::FileTransfer(format!("write upload socket failed: {e}")))?;
        remaining -= n as u64;
    }
    stream
        .flush()
        .await
        .map_err(|e| Error::FileTransfer(format!("flush upload socket failed: {e}")))?;

    match read_ft_status(&mut stream)
        .await
        .map_err(|e| Error::FileTransfer(e.to_string()))?
    {
        Ok(_) => Ok(()),
        Err(msg) => Err(Error::FileTransfer(msg)),
    }
}

pub async fn download_bytes(
    ticket: &WireFileTicket,
    control_peer: SocketAddr,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(ticket.size as usize);
    download_writer(ticket, control_peer, &mut out).await?;
    Ok(out)
}

pub async fn download_writer<W>(
    ticket: &WireFileTicket,
    control_peer: SocketAddr,
    writer: &mut W,
) -> Result<u64>
where
    W: AsyncWrite + Unpin,
{
    let addr = resolve_transfer_addr(&ticket.host, ticket.port, control_peer);
    let mut stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| Error::FileTransfer(format!("connect {addr} failed: {e}")))?;
    write_ft_handshake(&mut stream, &ticket.token)
        .await
        .map_err(|e| Error::FileTransfer(e.to_string()))?;

    let size = match read_ft_status(&mut stream)
        .await
        .map_err(|e| Error::FileTransfer(e.to_string()))?
    {
        Ok(sz) => sz,
        Err(msg) => return Err(Error::FileTransfer(msg)),
    };

    let mut remaining = size;
    let mut buf = [0u8; 16384];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = stream
            .read(&mut buf[..want])
            .await
            .map_err(|e| Error::FileTransfer(format!("read download stream failed: {e}")))?;
        if n == 0 {
            return Err(Error::FileTransfer("unexpected EOF on download stream".into()));
        }
        writer
            .write_all(&buf[..n])
            .await
            .map_err(|e| Error::FileTransfer(format!("write download target failed: {e}")))?;
        remaining -= n as u64;
    }
    writer
        .flush()
        .await
        .map_err(|e| Error::FileTransfer(format!("flush download target failed: {e}")))?;
    Ok(size)
}
