//! Length-prefixed framing for `mesh.iroh` streams.
//!
//! Wire format, on a QUIC bidirectional stream:
//!
//! ```text
//! +--------+--------+--------+--------+============ ... ============+
//! |            u32 length (big endian)  |        payload bytes       |
//! +--------+--------+--------+--------+============ ... ============+
//! ```
//!
//! One frame per direction per stream: the requester writes a frame and
//! finishes its send side, the responder writes a frame and finishes its send
//! side. Multiple concurrent requests use multiple streams, which QUIC gives
//! us for free without head-of-line blocking.
//!
//! # Threat model
//!
//! The length prefix arrives from a remote peer that has completed a QUIC
//! handshake but is otherwise untrusted (it may be paired-but-hostile, or a
//! peer we are still deciding whether to trust). It is therefore validated
//! *before* any allocation:
//!
//! * a declared length above the cap is rejected outright — no allocation, no
//!   body read;
//! * an in-cap length is still not trusted as an allocation hint: the body is
//!   read in [`READ_CHUNK_BYTES`] steps, so a peer that declares the maximum
//!   and then sends nothing costs one 64 KiB buffer and an error, not a
//!   maximum-sized `Vec`.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::error::MeshIrohError;

/// Number of bytes in a frame header.
pub(crate) const HEADER_BYTES: usize = 4;

/// Granularity of body reads.
///
/// Bounds the memory a peer can make us commit before it has actually
/// delivered the bytes it promised.
pub(crate) const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Write one length-prefixed frame.
///
/// Returns [`MeshIrohError::FrameTooLarge`] without touching the stream if the
/// payload is over `max`, so an oversize *local* payload is a clean local
/// error rather than a half-written frame the peer has to recover from.
pub(crate) async fn write_frame<W>(
    writer: &mut W,
    payload: &[u8],
    max: usize,
) -> Result<(), MeshIrohError>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > max {
        return Err(MeshIrohError::FrameTooLarge {
            declared: payload.len() as u64,
            max,
        });
    }
    // Cast is safe: `max` is clamped to `MAX_FRAME_BYTES` (well under u32::MAX)
    // by `MeshIrohConfig::normalized`, and the check above bounds `payload`.
    let len = u32::try_from(payload.len()).map_err(|_| MeshIrohError::FrameTooLarge {
        declared: payload.len() as u64,
        max,
    })?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| MeshIrohError::Stream(format!("writing frame header: {e}")))?;
    writer
        .write_all(payload)
        .await
        .map_err(|e| MeshIrohError::Stream(format!("writing frame body: {e}")))?;
    Ok(())
}

/// Read one length-prefixed frame, rejecting anything over `max`.
pub(crate) async fn read_frame<R>(reader: &mut R, max: usize) -> Result<Vec<u8>, MeshIrohError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; HEADER_BYTES];
    reader.read_exact(&mut header).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            MeshIrohError::Protocol("stream ended before a complete frame header".into())
        } else {
            MeshIrohError::Stream(format!("reading frame header: {e}"))
        }
    })?;
    read_body(reader, header, max).await
}

/// The slowest a request body may arrive at, in bytes per second, before
/// [`read_frame_within`] gives up. 64 KiB/s delivers the largest legal frame
/// (16 MiB) in about four and a half minutes.
pub(crate) const MIN_BODY_RATE: usize = 64 * 1024;

/// [`read_frame`] with a deadline: the header must arrive within `grace`,
/// and the body within another `grace` plus the time its declared length
/// takes at [`MIN_BODY_RATE`]. The peer cannot hold the reader by sending
/// slowly or not at all.
pub(crate) async fn read_frame_within<R>(
    reader: &mut R,
    max: usize,
    grace: Duration,
) -> Result<Vec<u8>, MeshIrohError>
where
    R: AsyncRead + Unpin,
{
    let late = |what: &str, limit: Duration| {
        MeshIrohError::Protocol(format!(
            "the {what} of a frame did not arrive within {}ms",
            limit.as_millis()
        ))
    };
    let header = match timeout(grace, read_header_or_eof(reader)).await {
        Ok(header) => header?.ok_or_else(|| {
            MeshIrohError::Protocol("stream ended before a complete frame header".into())
        })?,
        Err(_) => return Err(late("header", grace)),
    };
    let declared = check_header(header, max)?;
    let limit = grace + Duration::from_secs_f64(declared as f64 / MIN_BODY_RATE as f64);
    timeout(limit, read_body(reader, header, max))
        .await
        .unwrap_or_else(|_| Err(late("body", limit)))
}

/// Read one length-prefixed frame, or `None` if the stream ended cleanly
/// **before** the frame began.
///
/// Used on multi-frame streams (`entangle/stream/1`), where the peer
/// finishing its send side between two frames is the normal end of the
/// stream rather than a protocol violation. A stream that ends part-way
/// through a header or a body is still [`MeshIrohError::Protocol`].
pub(crate) async fn read_frame_or_eof<R>(
    reader: &mut R,
    max: usize,
) -> Result<Option<Vec<u8>>, MeshIrohError>
where
    R: AsyncRead + Unpin,
{
    let Some(header) = read_header_or_eof(reader).await? else {
        return Ok(None);
    };
    read_body(reader, header, max).await.map(Some)
}

/// Like [`read_frame_or_eof`], with a cap that depends on what the frame
/// *is*: after the header passes `max`, the first `peek` body bytes (fewer
/// if the frame is shorter) are read and `cap_for` decides the frame's
/// actual cap from them. A frame over that cap is refused with
/// [`MeshIrohError::FrameTooLarge`] (`max` = the cap `cap_for` chose)
/// before the rest of its body is read or allocated.
///
/// For protocols whose small control frames and budgeted data frames share
/// one stream: a data frame can be held to a budget smaller than the
/// largest control frame.
pub(crate) async fn read_frame_or_eof_classified<R, F>(
    reader: &mut R,
    max: usize,
    peek: usize,
    cap_for: F,
) -> Result<Option<Vec<u8>>, MeshIrohError>
where
    R: AsyncRead + Unpin,
    F: FnOnce(&[u8]) -> usize,
{
    let Some(header) = read_header_or_eof(reader).await? else {
        return Ok(None);
    };
    let declared = check_header(header, max)?;
    let mut body = Vec::new();
    // Only the first `peek` bytes before `cap_for` has had its say.
    read_until(reader, &mut body, peek.min(declared), declared).await?;
    let cap = cap_for(&body).min(max);
    if declared > cap {
        return Err(MeshIrohError::FrameTooLarge {
            declared: declared as u64,
            max: cap,
        });
    }
    read_until(reader, &mut body, declared, declared).await?;
    Ok(Some(body))
}

/// Read a frame header, or `None` if the stream ended cleanly before it
/// began. A stream that ends inside the header is [`MeshIrohError::Protocol`].
async fn read_header_or_eof<R>(reader: &mut R) -> Result<Option<[u8; HEADER_BYTES]>, MeshIrohError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; HEADER_BYTES];
    let mut filled = 0;
    while filled < HEADER_BYTES {
        let n = reader
            .read(&mut header[filled..])
            .await
            .map_err(|e| MeshIrohError::Stream(format!("reading frame header: {e}")))?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(MeshIrohError::Protocol(
                "stream ended before a complete frame header".into(),
            ));
        }
        filled += n;
    }
    Ok(Some(header))
}

/// The body length a frame header declares, if it is within `max`.
fn check_header(header: [u8; HEADER_BYTES], max: usize) -> Result<usize, MeshIrohError> {
    // Untrusted. Compare in u64 so the check is identical on 32- and 64-bit
    // targets, and reject *before* allocating anything.
    let declared = u64::from(u32::from_be_bytes(header));
    if declared > max as u64 {
        return Err(MeshIrohError::FrameTooLarge { declared, max });
    }
    // In bounds of `max`, which is a usize.
    Ok(declared as usize)
}

/// Validate a frame header against `max`, then read its body in bounded steps.
async fn read_body<R>(
    reader: &mut R,
    header: [u8; HEADER_BYTES],
    max: usize,
) -> Result<Vec<u8>, MeshIrohError>
where
    R: AsyncRead + Unpin,
{
    let declared = check_header(header, max)?;
    let mut out = Vec::new();
    read_until(reader, &mut out, declared, declared).await?;
    Ok(out)
}

/// Read body bytes of a `declared`-byte frame into `out` until it holds
/// `until` of them, in [`READ_CHUNK_BYTES`] steps: `out` grows only as the
/// bytes actually arrive, never by what the peer merely promised.
async fn read_until<R>(
    reader: &mut R,
    out: &mut Vec<u8>,
    until: usize,
    declared: usize,
) -> Result<(), MeshIrohError>
where
    R: AsyncRead + Unpin,
{
    if out.len() >= until {
        return Ok(());
    }
    let mut scratch = vec![0u8; (until - out.len()).min(READ_CHUNK_BYTES)];
    out.reserve(scratch.len());
    while out.len() < until {
        let got = out.len();
        let want = (until - got).min(READ_CHUNK_BYTES);
        reader.read_exact(&mut scratch[..want]).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                MeshIrohError::Protocol(format!(
                    "frame truncated: declared {declared} bytes, got {got}"
                ))
            } else {
                MeshIrohError::Stream(format!("reading frame body: {e}"))
            }
        })?;
        out.extend_from_slice(&scratch[..want]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::ReadBuf;

    use super::*;

    /// A sender that stalls, in the header or in the body, is given up on
    /// after the grace; one that keeps the minimum rate is not.
    #[tokio::test(start_paused = true)]
    async fn a_timed_read_gives_up_on_a_stalled_sender_only() {
        let grace = Duration::from_secs(1);
        for sent in [&[0u8, 0][..], &[0, 0, 0, 9, 1, 2][..]] {
            let (mut near, mut far) = tokio::io::duplex(64);
            near.write_all(sent).await.unwrap();
            let started = tokio::time::Instant::now();
            let err = read_frame_within(&mut far, 1024, grace).await.unwrap_err();
            assert!(matches!(err, MeshIrohError::Protocol(_)), "{err}");
            assert!(started.elapsed() < grace * 3, "{:?}", started.elapsed());
        }

        let size = 4 * MIN_BODY_RATE;
        let (mut near, mut far) = tokio::io::duplex(size + HEADER_BYTES);
        let sender = tokio::spawn(async move {
            near.write_all(&(size as u32).to_be_bytes()).await.unwrap();
            for _ in 0..4 {
                near.write_all(&vec![7; MIN_BODY_RATE]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(990)).await;
            }
        });
        let body = read_frame_within(&mut far, size, grace).await.unwrap();
        assert_eq!(body.len(), size);
        sender.await.unwrap();
    }

    /// A reader that yields `header` and then panics if the body is read.
    ///
    /// This is how the "no huge allocation" property is proved mechanically:
    /// if `read_frame` ever got as far as reading (and therefore sizing) the
    /// body of an oversize frame, this reader would blow up.
    struct HeaderOnlyReader {
        header: [u8; HEADER_BYTES],
        pos: usize,
    }

    impl AsyncRead for HeaderOnlyReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            assert!(
                self.pos < HEADER_BYTES,
                "read_frame must not read past the header of an oversize frame"
            );
            let n = buf.remaining().min(HEADER_BYTES - self.pos);
            let start = self.pos;
            buf.put_slice(&self.header[start..start + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn round_trips_payload() {
        let payload = b"entangle round trip".to_vec();
        let mut buf = Vec::new();
        write_frame(&mut buf, &payload, 1024).await.unwrap();
        assert_eq!(buf.len(), HEADER_BYTES + payload.len());
        let mut cursor = std::io::Cursor::new(buf);
        let got = read_frame(&mut cursor, 1024).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn round_trips_empty_payload() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &[], 1024).await.unwrap();
        assert_eq!(buf, vec![0, 0, 0, 0]);
        let mut cursor = std::io::Cursor::new(buf);
        assert!(read_frame(&mut cursor, 1024).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn round_trips_payload_larger_than_one_read_chunk() {
        let payload = vec![0xa5u8; READ_CHUNK_BYTES * 2 + 7];
        let mut buf = Vec::new();
        write_frame(&mut buf, &payload, payload.len())
            .await
            .unwrap();
        let mut cursor = std::io::Cursor::new(buf);
        let got = read_frame(&mut cursor, payload.len()).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn rejects_oversize_header_without_reading_the_body() {
        // Claim 4 GiB - 1 against a 1 KiB cap.
        let mut reader = HeaderOnlyReader {
            header: u32::MAX.to_be_bytes(),
            pos: 0,
        };
        let err = read_frame(&mut reader, 1024)
            .await
            .expect_err("must reject");
        match err {
            MeshIrohError::FrameTooLarge { declared, max } => {
                assert_eq!(declared, u64::from(u32::MAX));
                assert_eq!(max, 1024);
            }
            other => panic!("expected FrameTooLarge, got {other}"),
        }
    }

    #[tokio::test]
    async fn rejects_oversize_payload_on_write_without_emitting_bytes() {
        let mut buf = Vec::new();
        let err = write_frame(&mut buf, &[0u8; 64], 16)
            .await
            .expect_err("must reject");
        assert!(matches!(err, MeshIrohError::FrameTooLarge { .. }));
        assert!(buf.is_empty(), "no bytes may reach the wire");
    }

    #[tokio::test]
    async fn truncated_body_is_a_protocol_error_not_a_hang() {
        // Header says 32 bytes, body has 4.
        let mut wire = 32u32.to_be_bytes().to_vec();
        wire.extend_from_slice(&[1, 2, 3, 4]);
        let mut cursor = std::io::Cursor::new(wire);
        let err = read_frame(&mut cursor, 1024).await.expect_err("must error");
        assert!(matches!(err, MeshIrohError::Protocol(_)), "got {err}");
        assert!(err.to_string().contains("ENTANGLE-E0637"));
    }

    #[tokio::test]
    async fn read_frame_or_eof_distinguishes_clean_end_from_truncation() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"one", 64).await.unwrap();
        write_frame(&mut wire, b"two", 64).await.unwrap();
        let mut cursor = std::io::Cursor::new(wire);
        assert_eq!(
            read_frame_or_eof(&mut cursor, 64).await.unwrap().as_deref(),
            Some(&b"one"[..])
        );
        assert_eq!(
            read_frame_or_eof(&mut cursor, 64).await.unwrap().as_deref(),
            Some(&b"two"[..])
        );
        assert!(read_frame_or_eof(&mut cursor, 64).await.unwrap().is_none());

        // Two header bytes, then EOF: truncated, not a clean end.
        let mut partial = std::io::Cursor::new(vec![0u8, 0]);
        assert!(matches!(
            read_frame_or_eof(&mut partial, 64).await,
            Err(MeshIrohError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn read_frame_or_eof_checks_the_cap_before_reading_the_body() {
        let mut reader = HeaderOnlyReader {
            header: 4096u32.to_be_bytes(),
            pos: 0,
        };
        assert!(matches!(
            read_frame_or_eof(&mut reader, 1024).await,
            Err(MeshIrohError::FrameTooLarge {
                declared: 4096,
                max: 1024
            })
        ));
    }

    #[tokio::test]
    async fn empty_stream_is_a_protocol_error() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        let err = read_frame(&mut cursor, 1024).await.expect_err("must error");
        assert!(matches!(err, MeshIrohError::Protocol(_)), "got {err}");
    }

    /// An in-cap but undelivered length must fail, not hang or succeed. The
    /// buffer growth here is bounded by `READ_CHUNK_BYTES` regardless of the
    /// 8 MiB the peer claimed, which is the point of the chunked read loop.
    #[tokio::test]
    async fn in_cap_declaration_with_truncated_body_errors() {
        let big = 8 * 1024 * 1024usize;
        let mut wire = (big as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(&[7u8; 16]);
        let mut cursor = std::io::Cursor::new(wire);
        let err = read_frame(&mut cursor, big).await.expect_err("must error");
        assert!(matches!(err, MeshIrohError::Protocol(_)), "got {err}");
    }

    /// A reader that serves `bytes` and panics if asked for anything more.
    struct ExactReader {
        bytes: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for ExactReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            assert!(
                self.pos < self.bytes.len(),
                "read past the bytes the frame's cap allows"
            );
            let n = buf.remaining().min(self.bytes.len() - self.pos);
            let pos = self.pos;
            buf.put_slice(&self.bytes[pos..pos + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    /// Frames whose body starts with `dd` are held to 10 bytes; others to
    /// the reader's `max`.
    fn data_cap(prefix: &[u8]) -> usize {
        if prefix == b"dd" {
            10
        } else {
            usize::MAX
        }
    }

    #[tokio::test]
    async fn a_classified_cap_refuses_a_frame_after_its_prefix_alone() {
        // 100 bytes declared, only the 2-byte prefix on the wire: anything
        // past it would panic the reader.
        let mut wire = 100u32.to_be_bytes().to_vec();
        wire.extend_from_slice(b"dd");
        let mut reader = ExactReader {
            bytes: wire,
            pos: 0,
        };
        let err = read_frame_or_eof_classified(&mut reader, 1024, 2, data_cap)
            .await
            .expect_err("must reject");
        match err {
            MeshIrohError::FrameTooLarge { declared, max } => {
                assert_eq!((declared, max), (100, 10));
            }
            other => panic!("expected FrameTooLarge, got {other}"),
        }
    }

    #[tokio::test]
    async fn a_classified_read_returns_whole_frames_under_their_caps() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"control frame, long", 1024)
            .await
            .unwrap();
        write_frame(&mut wire, b"dd-8-byte", 1024).await.unwrap();
        // Shorter than the prefix: classified from what there is.
        write_frame(&mut wire, b"d", 1024).await.unwrap();
        let mut cursor = std::io::Cursor::new(wire);
        for want in [&b"control frame, long"[..], b"dd-8-byte", b"d"] {
            let got = read_frame_or_eof_classified(&mut cursor, 1024, 2, data_cap)
                .await
                .unwrap()
                .expect("a frame");
            assert_eq!(got, want);
        }
        assert!(
            read_frame_or_eof_classified(&mut cursor, 1024, 2, data_cap)
                .await
                .unwrap()
                .is_none(),
            "a clean end between frames"
        );
    }

    #[tokio::test]
    async fn a_classified_read_checks_the_header_cap_first() {
        let mut reader = HeaderOnlyReader {
            header: 2048u32.to_be_bytes(),
            pos: 0,
        };
        let err = read_frame_or_eof_classified(&mut reader, 1024, 2, |_| {
            panic!("the kind of an over-cap frame is never looked at")
        })
        .await
        .expect_err("must reject");
        assert!(
            matches!(
                err,
                MeshIrohError::FrameTooLarge {
                    declared: 2048,
                    max: 1024
                }
            ),
            "{err}"
        );
    }
}
