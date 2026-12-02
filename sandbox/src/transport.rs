//! Length framing over the worker's Unix socket; callers bound each operation with a deadline.

// Only the Linux worker drives the connection; elsewhere it is built for its tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::{
    io,
    time::{Duration, Instant},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Rejects frame limits that are zero or cannot fit the wire length.
pub(crate) fn valid_limit(max_bytes: usize) -> bool {
    max_bytes > 0 && u32::try_from(max_bytes).is_ok()
}

/// Rejects zero or overflowing deadlines.
pub(crate) fn valid_timeout(timeout: Duration) -> bool {
    !timeout.is_zero() && Instant::now().checked_add(timeout).is_some()
}

/// Writes a four-byte big-endian length followed by the payload.
pub(crate) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    payload: &[u8],
) -> io::Result<()> {
    let length = u32::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "worker frame exceeds u32 length",
        )
    })?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(payload).await
}

/// Reads one frame, validating the untrusted length before allocating its body.
pub(crate) async fn read_frame(
    stream: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).await?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "worker frame length violates byte limit",
        ));
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    Ok(body)
}
