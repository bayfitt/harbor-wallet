use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

pub const MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
pub const FRAME_HEADER_LEN: usize = 5;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const MAX_INFO_LEN: usize = 1 << 20;
pub const MAX_FRAME_LEN: usize = MAX_INFO_LEN + NONCE_LEN + KEY_LEN;

pub const SERVER_KEY: u8 = 0x01;
pub const CLIENT_INFO: u8 = 0x02;
pub const SERVER_INFO: u8 = 0x03;
pub const SEND_PACKET: u8 = 0x04;
pub const RECV_PACKET: u8 = 0x05;
pub const KEEP_ALIVE: u8 = 0x06;
pub const NOTE_PREFERRED: u8 = 0x07;
pub const PEER_GONE: u8 = 0x08;
pub const PING: u8 = 0x12;
pub const PONG: u8 = 0x13;
pub const HEALTH: u8 = 0x14;

#[derive(Debug)]
pub struct Frame {
    pub typ: u8,
    pub payload: Vec<u8>,
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R, max_len: usize) -> io::Result<Frame> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    read_frame_body(reader, header, max_len).await
}

/// Reads the first frame byte while idle, then applies an absolute body
/// deadline. This bounds slowloris frames without disconnecting idle peers.
pub async fn read_frame_cancellable_deadline<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
    cancel: &mut watch::Receiver<bool>,
    body_deadline: Duration,
) -> io::Result<Frame> {
    let mut typ = [0u8; 1];
    read_exact_cancel(reader, &mut typ, cancel).await?;
    tokio::time::timeout(body_deadline, async {
        let mut length = [0u8; 4];
        read_exact_cancel(reader, &mut length, cancel).await?;
        let len = u32::from_be_bytes(length) as usize;
        if len > max_len {
            return Err(invalid_data(format!(
                "DERP frame length {len} exceeds {max_len}"
            )));
        }
        let mut payload = vec![0u8; len];
        read_exact_cancel(reader, &mut payload, cancel).await?;
        Ok(Frame {
            typ: typ[0],
            payload,
        })
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP frame body timed out"))?
}

async fn read_frame_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    header: [u8; FRAME_HEADER_LEN],
    max_len: usize,
) -> io::Result<Frame> {
    let typ = header[0];
    let len = u32::from_be_bytes(header[1..5].try_into().expect("fixed frame header")) as usize;
    if len > max_len {
        return Err(invalid_data(format!(
            "DERP frame length {len} exceeds {max_len}"
        )));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Frame { typ, payload })
}

async fn read_exact_cancel<R: AsyncRead + Unpin>(
    reader: &mut R,
    bytes: &mut [u8],
    cancel: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        if *cancel.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "DERP session cancelled",
            ));
        }
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "DERP session cancelled"));
                }
            }
            result = reader.read(&mut bytes[offset..]) => {
                match result? {
                    0 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "DERP stream ended")),
                    count => offset += count,
                }
            }
        }
    }
    Ok(())
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    typ: u8,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_FRAME_LEN || payload.len() > u32::MAX as usize {
        return Err(invalid_data("DERP frame exceeds the configured limit"));
    }
    writer.write_all(&[typ]).await?;
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

pub fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn exact_wire_header_and_boundaries() {
        let (mut tx, mut rx) = duplex(128);
        write_frame(&mut tx, SEND_PACKET, b"abc").await.unwrap();
        let frame = read_frame(&mut rx, 3).await.unwrap();
        assert_eq!(frame.typ, SEND_PACKET);
        assert_eq!(frame.payload, b"abc");
    }

    #[tokio::test]
    async fn rejects_oversized_before_allocating_body() {
        let (mut tx, mut rx) = duplex(16);
        tx.write_all(&[SEND_PACKET, 0, 0, 1, 0]).await.unwrap();
        assert_eq!(
            read_frame(&mut rx, 128).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test(start_paused = true)]
    async fn partial_frame_body_has_absolute_deadline() {
        let (mut tx, mut rx) = duplex(16);
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        tx.write_all(&[SEND_PACKET]).await.unwrap();
        let read = tokio::spawn(async move {
            read_frame_cancellable_deadline(&mut rx, 1024, &mut cancel_rx, Duration::from_secs(20))
                .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(20) + Duration::from_millis(1)).await;
        assert_eq!(
            read.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn magic_matches_tailscale_protocol_v2() {
        assert_eq!(MAGIC, b"DERP\xf0\x9f\x94\x91");
        assert_eq!(MAGIC.len(), 8);
    }
}
