//! Shared length-prefixed framing over any tokio `AsyncRead`/`AsyncWrite`.
//!
//! `u32` big-endian length prefix, bounded by `talkrypt_wire::MAX_FRAME`.
//! Used by both the TCP transport and the Arti (`DataStream`) transport, since
//! Arti's `DataStream` implements tokio's async IO traits.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use talkrypt_wire::MAX_FRAME;

use crate::{Result, TransportError};

pub(crate) async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, frame: &[u8]) -> Result<()> {
    if frame.len() > MAX_FRAME {
        return Err(TransportError::Io("frame exceeds MAX_FRAME".into()));
    }
    w.write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .map_err(|e| TransportError::Io(e.to_string()))?;
    w.write_all(frame)
        .await
        .map_err(|e| TransportError::Io(e.to_string()))?;
    w.flush()
        .await
        .map_err(|e| TransportError::Io(e.to_string()))?;
    Ok(())
}

pub(crate) async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(TransportError::Closed)
        }
        Err(e) => return Err(TransportError::Io(e.to_string())),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(TransportError::Io("frame exceeds MAX_FRAME".into()));
    }
    // Onyx L-6: read the body INCREMENTALLY rather than `vec![0u8; len]` up front — a
    // pre-authentication peer could claim `len` up to MAX_FRAME (16 MiB) and send nothing,
    // forcing a 16 MiB allocation per idle connection. Reading into a bounded chunk and
    // appending makes peak memory track the bytes ACTUALLY received; a silent peer costs
    // one chunk, not the whole frame. `read_exact` still enforces exactly `len` bytes
    // (early EOF => Closed), so no behavior change for a well-formed frame.
    const CHUNK: usize = 16 * 1024;
    let mut buf = Vec::with_capacity(len.min(CHUNK));
    let mut remaining = len;
    let mut chunk = [0u8; CHUNK];
    while remaining > 0 {
        let n = remaining.min(CHUNK);
        r.read_exact(&mut chunk[..n])
            .await
            .map_err(|_| TransportError::Closed)?;
        buf.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    Ok(buf)
}
