//! The `entangle/stream/1` frames.
//!
//! Every frame on a stream is one [`StreamFrame`]: the wire version `v`
//! first, then a [`Frame`] body, postcard-encoded, one per transport frame
//! (the transport adds the `u32` length prefix and enforces the per-frame
//! cap before allocation).
//!
//! ```text
//! submitter                                   executor
//!   Open { task envelope, policy, hash } ──▶
//!                                       ◀── Accepted { observed hash, effective limits }
//!                                       ◀── Ping / Pong ──▶            (both ways, every heartbeat)
//!                                       ◀── Chunk { seq, bytes, signature }   (needs output credit)
//!   Credit { n } ──▶                                                   (output credit)
//!   Input { seq, bytes } ──▶                                           (needs input credit)
//!                                       ◀── Credit { n }                (input credit)
//!   InputEnd { chunks, bytes } ──▶
//!                                       ◀── End { chunks, bytes, transcript, signature }
//!   Cancel { reason } ──▶            or ◀── Error { reason, message } ──▶
//! ```
//!
//! Decoding follows the one-shot envelope's rules (`crate::wire`): version
//! first — so a future layout is *reported*, not misparsed — then structure,
//! then **no trailing bytes** — with one exception: an `Open` frame may be
//! followed by the capability-token block ([`CAPABILITY_EXTENSION_TAG`] and
//! the postcard-encoded token bytes, see [`crate::capability`]). An `Open`
//! without it is byte-for-byte the frame older nodes send.

use serde::{Deserialize, Serialize};

use super::error::{Reason, Side, StreamError};
use crate::wire_resources::WireResources;
use crate::work_unit::{PolicyHash, MAX_POLICY_BYTES};

/// Current stream wire version. Bump on any change to the layout of
/// [`StreamFrame`]. Version 2 added the component and the resources to `Open`
/// and the component to `Accepted`.
pub const STREAM_WIRE_VERSION: u16 = 2;

/// Longest `message` an `Error` frame may carry; longer text is truncated by
/// the sender and refused by the receiver.
pub const MAX_ERROR_MESSAGE_BYTES: usize = 1024;

/// Upper bound on what a `Chunk` / `Input` frame carries besides the chunk
/// bytes: version, tag, sequence number, length prefix, signature.
pub const CHUNK_FRAME_OVERHEAD: usize = 128;

/// Upper bound on the encoded size of every frame other than `Open`,
/// `Chunk` and `Input`.
pub const CONTROL_FRAME_MAX: usize = 2 * 1024;

/// Upper bound on what an `Open` frame carries besides the task input: the
/// policy, the envelope fields (the resources among them), and the
/// capability-token block.
pub const OPEN_FRAME_OVERHEAD: usize =
    MAX_POLICY_BYTES + 6 * 1024 + crate::capability::MAX_TOKEN_BYTES + 8;

/// First byte of the capability-token block after an `Open` frame (the same
/// tag as the task frame's block, `crate::wire::CAPABILITY_EXTENSION_TAG`).
pub const CAPABILITY_EXTENSION_TAG: u8 = crate::wire::CAPABILITY_EXTENSION_TAG;

/// How many leading bytes of an encoded frame [`is_data_frame_prefix`]
/// needs: the version and the frame kind.
pub const FRAME_KIND_PREFIX: usize = 2;

/// Variant index of [`Frame::Chunk`] in the encoding.
const CHUNK_KIND: u8 = 2;
/// Variant index of [`Frame::Input`] in the encoding.
const INPUT_KIND: u8 = 3;

/// `true` when an encoded frame starting with `prefix` (its first
/// [`FRAME_KIND_PREFIX`] bytes) is a `Chunk` or `Input` frame of the
/// current wire version: a frame a stream's byte budget bounds, which a
/// receiver can therefore refuse before reading its body even when it is
/// smaller than [`CONTROL_FRAME_MAX`].
///
/// Postcard writes the version (`u16`) and then the [`Frame`] variant index
/// as varints, each one byte while below 128 (checked by the tests against
/// the real encoder). Anything else — another version, a truncated prefix —
/// is not a data frame here, and decoding reports it.
pub fn is_data_frame_prefix(prefix: &[u8]) -> bool {
    matches!(
        prefix,
        [version, CHUNK_KIND | INPUT_KIND] if u16::from(*version) == STREAM_WIRE_VERSION
    )
}

/// One frame on an `entangle/stream/1` stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamFrame {
    /// Wire version. Always the first field on the wire.
    pub v: u16,
    /// The frame itself.
    pub body: Frame,
}

/// An Ed25519 signature, `R || S`, as two fixed 32-byte halves (serde has no
/// impl for `[u8; 64]`; two halves keep the encoding fixed-size).
#[derive(Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature64 {
    /// `R`, the first 32 bytes.
    pub r: [u8; 32],
    /// `S`, the last 32 bytes.
    pub s: [u8; 32],
}

impl Signature64 {
    /// Split a raw 64-byte signature.
    pub fn from_bytes(raw: [u8; 64]) -> Self {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&raw[..32]);
        s.copy_from_slice(&raw[32..]);
        Self { r, s }
    }

    /// The raw 64-byte signature.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&self.r);
        raw[32..].copy_from_slice(&self.s);
        raw
    }
}

impl std::fmt::Debug for Signature64 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signature64({}…)", hex::encode(&self.r[..8]))
    }
}

/// Channel limits as they travel on the wire (deliberately not
/// `entangle_types::task::ChannelSpec` itself, so a new field on the type
/// cannot silently change the wire layout).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireChannel {
    /// Largest chunk, in bytes.
    pub max_chunk_bytes: u64,
    /// Largest cumulative byte count of the chunks, both directions together.
    pub max_total_bytes: u64,
    /// Output credit window, in chunks.
    pub credit_window: u32,
    /// Heartbeat interval, in milliseconds.
    pub heartbeat_ms: u32,
    /// Credit-exhaustion (stall) timeout, in milliseconds.
    pub credit_exhaustion_timeout_ms: u64,
}

impl From<&entangle_types::task::ChannelSpec> for WireChannel {
    fn from(c: &entangle_types::task::ChannelSpec) -> Self {
        Self {
            max_chunk_bytes: c.max_chunk_bytes,
            max_total_bytes: c.max_total_bytes,
            credit_window: c.credit_window,
            heartbeat_ms: c.heartbeat_ms,
            credit_exhaustion_timeout_ms: c.credit_exhaustion_timeout_ms,
        }
    }
}

/// The partial-result policy on the wire (see
/// `entangle_types::task::PartialResultPolicy`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WirePartial {
    /// Discard.
    Discard,
    /// Keep.
    Keep,
    /// Keep, signed.
    KeepSigned,
}

impl From<entangle_types::task::PartialResultPolicy> for WirePartial {
    fn from(p: entangle_types::task::PartialResultPolicy) -> Self {
        use entangle_types::task::PartialResultPolicy as P;
        match p {
            P::Discard => Self::Discard,
            P::Keep => Self::Keep,
            P::KeepSigned => Self::KeepSigned,
        }
    }
}

/// The task envelope: the first frame of every stream, submitter → executor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFrame {
    /// The task's UUID as raw bytes.
    pub task_id: [u8; 16],
    /// Fully-qualified plugin id.
    pub plugin: String,
    /// Initial input for `start-stream`.
    pub input: Vec<u8>,
    /// The submitter's ceiling on `input`.
    pub max_input_bytes: u64,
    /// Requested wall-clock timeout for the whole stream; the executor
    /// clamps it.
    pub timeout_ms: u64,
    /// Requested channel limits; the executor may lower them.
    pub channel: WireChannel,
    /// The submitter's partial-result policy (informational for the
    /// executor; applied by the submitter).
    pub partial_result: WirePartial,
    /// Canonical bytes of the task's integrity policy
    /// ([`crate::work_unit::canonical_policy_bytes`]).
    pub policy: Vec<u8>,
    /// `SHA-256(policy)` as sealed by the submitter (INV-INT-1).
    pub policy_hash: PolicyHash,
    /// BLAKE3 of the artifact that must run; `None`: any with this id.
    pub component: Option<[u8; 32]>,
    /// What the executor must have.
    pub resources: WireResources,
    /// The per-request capability token, bound to this `Open`
    /// ([`crate::capability::stream_binding`]).
    ///
    /// **Not part of the postcard body** (`serde(skip)`): it travels as the
    /// [`CAPABILITY_EXTENSION_TAG`] block after the frame, so an `Open`
    /// without it is unchanged on the wire. Not covered by
    /// [`super::signing::request_digest`] either: the digest is what the
    /// token is bound to.
    #[serde(skip)]
    pub capability: Option<Vec<u8>>,
}

/// The executor's acceptance: what it will actually enforce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedFrame {
    /// The policy hash the executor verified and runs the task under.
    pub observed_policy_hash: PolicyHash,
    /// Effective channel limits — each at most what the submitter asked
    /// for, except the heartbeat interval, which the executor keeps within
    /// its own bounds.
    pub channel: WireChannel,
    /// Input credit window: how many `Input` chunks the submitter may have
    /// unacknowledged.
    pub input_window: u32,
    /// Effective wall-clock timeout, in milliseconds.
    pub timeout_ms: u64,
    /// BLAKE3 of what runs. It is a claim of the executor.
    pub component: [u8; 32],
}

/// One signed output chunk, executor → submitter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkFrame {
    /// Sequence number: 0, 1, 2, … with no gaps.
    pub seq: u64,
    /// The chunk bytes.
    pub bytes: Vec<u8>,
    /// Executor signature over the chunk's signing message (see
    /// [`super::signing`]).
    pub signature: Signature64,
}

/// One input chunk, submitter → executor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputFrame {
    /// Sequence number: 0, 1, 2, … with no gaps.
    pub seq: u64,
    /// The chunk bytes.
    pub bytes: Vec<u8>,
}

/// The executor's signed end of the output stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndFrame {
    /// Number of chunks sent.
    pub chunks: u64,
    /// Number of chunk bytes sent.
    pub bytes: u64,
    /// The running transcript hash over every chunk (see
    /// [`super::signing::transcript_next`]).
    pub transcript: [u8; 32],
    /// Executor signature over the end message.
    pub signature: Signature64,
}

/// The frame bodies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
// Only the first frame of a task is large; the frames after it are chunks, whose
// size is on the heap.
#[allow(clippy::large_enum_variant)]
pub enum Frame {
    /// Submitter → executor, first frame: the task.
    Open(OpenFrame),
    /// Executor → submitter: the task is accepted under these limits.
    Accepted(AcceptedFrame),
    /// Executor → submitter: one signed output chunk (consumes one output
    /// credit).
    Chunk(ChunkFrame),
    /// Submitter → executor: one input chunk (consumes one input credit).
    Input(InputFrame),
    /// Submitter → executor: no more input.
    InputEnd {
        /// Number of input chunks sent.
        chunks: u64,
        /// Number of input bytes sent.
        bytes: u64,
    },
    /// Either way: grant the other end `n` more data credits.
    Credit {
        /// Credits granted.
        n: u32,
    },
    /// Either way: heartbeat probe.
    Ping {
        /// Probe sequence number.
        seq: u64,
        /// Sender's clock, milliseconds since its stream start.
        ts_ms: u64,
    },
    /// Either way: heartbeat answer, echoing the ping.
    Pong {
        /// The ping's sequence number.
        seq: u64,
        /// The ping's timestamp, echoed.
        ts_ms: u64,
    },
    /// Executor → submitter: normal end of the output stream.
    End(EndFrame),
    /// Either way: the sender closed the stream.
    Error {
        /// Machine-readable reason.
        reason: Reason,
        /// Human-readable detail (untrusted on receipt).
        message: String,
    },
    /// Submitter → executor: stop.
    Cancel {
        /// Why.
        reason: Reason,
    },
    /// Submitter → executor: the scheduler extends a stalled stream's
    /// stall timeout by `ms` (spec §7.1: "extend the timeout via a control
    /// frame"). The executor pushes its `Stalled → Cancelled` deadline out
    /// by at most 30 minutes per frame, and honours a bounded number of
    /// them; the stream's wall-clock deadline still applies. An executor that predates the frame refuses it as a
    /// protocol violation.
    Extend {
        /// Milliseconds asked for.
        ms: u64,
    },
}

impl Frame {
    /// A short name for logs and protocol-violation messages.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Open(_) => "Open",
            Self::Accepted(_) => "Accepted",
            Self::Chunk(_) => "Chunk",
            Self::Input(_) => "Input",
            Self::InputEnd { .. } => "InputEnd",
            Self::Credit { .. } => "Credit",
            Self::Ping { .. } => "Ping",
            Self::Pong { .. } => "Pong",
            Self::End(_) => "End",
            Self::Error { .. } => "Error",
            Self::Cancel { .. } => "Cancel",
            Self::Extend { .. } => "Extend",
        }
    }

    /// `true` for the frames a sender may put ahead of data frames it has
    /// already queued: the heartbeat (`Ping`, `Pong`) and `Credit`, none of
    /// which carries data or needs to stay in order with it, plus the
    /// stream-opening `Open` / `Accepted`, which precede everything anyway.
    ///
    /// Everything else stays in order: `End` must follow the last chunk,
    /// `InputEnd` the last input chunk, and `Error` / `Cancel` must not cut
    /// off chunks the peer may keep as a partial result.
    pub const fn is_urgent(&self) -> bool {
        matches!(
            self,
            Self::Open(_)
                | Self::Accepted(_)
                | Self::Ping { .. }
                | Self::Pong { .. }
                | Self::Credit { .. }
                | Self::Extend { .. }
        )
    }

    /// An `Error` frame, its message truncated to [`MAX_ERROR_MESSAGE_BYTES`].
    pub fn error(reason: Reason, message: impl Into<String>) -> Self {
        let mut message = message.into();
        if message.len() > MAX_ERROR_MESSAGE_BYTES {
            let mut cut = MAX_ERROR_MESSAGE_BYTES;
            while !message.is_char_boundary(cut) {
                cut -= 1;
            }
            message.truncate(cut);
        }
        Self::Error { reason, message }
    }
}

/// Encode `frame` at the current [`STREAM_WIRE_VERSION`].
pub fn encode_frame(frame: &Frame) -> Result<Vec<u8>, StreamError> {
    encode_frame_owned(frame.clone())
}

/// Encode `frame` without cloning it (for the large `Chunk` / `Open`).
pub fn encode_frame_owned(frame: Frame) -> Result<Vec<u8>, StreamError> {
    let name = frame.name();
    let encoding =
        |e: postcard::Error| StreamError::Transport(format!("encoding {name} frame: {e}"));
    let capability = match &frame {
        Frame::Open(open) => open.capability.clone(),
        _ => None,
    };
    let mut bytes = postcard::to_allocvec(&StreamFrame {
        v: STREAM_WIRE_VERSION,
        body: frame,
    })
    .map_err(encoding)?;
    if let Some(token) = capability {
        if token.len() > crate::capability::MAX_TOKEN_BYTES {
            return Err(StreamError::Transport(format!(
                "capability token of {} bytes exceeds the {}-byte cap",
                token.len(),
                crate::capability::MAX_TOKEN_BYTES
            )));
        }
        bytes.push(CAPABILITY_EXTENSION_TAG);
        bytes.extend(postcard::to_allocvec(&token).map_err(encoding)?);
    }
    Ok(bytes)
}

/// Decode one frame from untrusted bytes sent by `from`.
///
/// Version first (an unknown version is
/// [`StreamError::UnsupportedVersion`]), then structure, then no trailing
/// bytes, then the `Error` message length.
pub fn decode_frame(bytes: &[u8], from: Side) -> Result<Frame, StreamError> {
    let malformed = |detail: String| StreamError::Protocol { by: from, detail };
    let (version, _) = postcard::take_from_bytes::<u16>(bytes)
        .map_err(|e| malformed(format!("reading frame version: {e}")))?;
    if version != STREAM_WIRE_VERSION {
        return Err(StreamError::UnsupportedVersion {
            got: version,
            expected: STREAM_WIRE_VERSION,
        });
    }
    let (mut frame, mut rest) = postcard::take_from_bytes::<StreamFrame>(bytes)
        .map_err(|e| malformed(format!("decoding frame: {e}")))?;
    if let (Frame::Open(open), [CAPABILITY_EXTENSION_TAG, ext @ ..]) = (&mut frame.body, rest) {
        // Refuse an oversized token from its length prefix.
        let (len, _) = postcard::take_from_bytes::<u32>(ext)
            .map_err(|e| malformed(format!("capability block: {e}")))?;
        if len as usize > crate::capability::MAX_TOKEN_BYTES {
            return Err(malformed(format!(
                "capability token of {len} bytes exceeds the {}-byte cap",
                crate::capability::MAX_TOKEN_BYTES
            )));
        }
        let (token, after) = postcard::take_from_bytes::<Vec<u8>>(ext)
            .map_err(|e| malformed(format!("capability block: {e}")))?;
        open.capability = Some(token);
        rest = after;
    }
    if !rest.is_empty() {
        return Err(malformed(format!(
            "{} trailing bytes after the frame",
            rest.len()
        )));
    }
    if let Frame::Error { message, .. } = &frame.body {
        if message.len() > MAX_ERROR_MESSAGE_BYTES {
            return Err(malformed(format!(
                "Error message of {} bytes exceeds {MAX_ERROR_MESSAGE_BYTES}",
                message.len()
            )));
        }
    }
    Ok(frame.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel() -> WireChannel {
        WireChannel::from(&entangle_types::task::ChannelSpec::default())
    }

    /// The resource specification with the longest encoding.
    fn largest_resources() -> WireResources {
        use entangle_types::resource::{GpuBackend, GpuRequirement, NpuRequirement, ResourceSpec};
        WireResources::from(&ResourceSpec {
            cpu_cores: f32::MAX,
            memory_bytes: u64::MAX,
            network_bandwidth_bps: u64::MAX,
            gpu: Some(GpuRequirement {
                vram_min_bytes: u64::MAX,
                backend: GpuBackend::Rocm,
            }),
            npu: Some(NpuRequirement {
                vendor: "v".repeat(64),
            }),
            custom: (0..16).map(|i| (format!("{i:064}"), f32::MAX)).collect(),
        })
    }

    /// The bytes of the two frames that open a stream. A change here needs a
    /// new `STREAM_WIRE_VERSION`.
    #[test]
    fn the_opening_frames_keep_their_bytes() {
        let channel = WireChannel {
            max_chunk_bytes: 1,
            max_total_bytes: 2,
            credit_window: 3,
            heartbeat_ms: 4,
            credit_exhaustion_timeout_ms: 5,
        };
        let open = Frame::Open(OpenFrame {
            task_id: [0x11; 16],
            plugin: "x".into(),
            input: vec![0xAA],
            max_input_bytes: 6,
            timeout_ms: 7,
            channel,
            partial_result: WirePartial::Keep,
            policy: vec![0xBB],
            policy_hash: PolicyHash([0x22; 32]),
            component: Some([0x33; 32]),
            resources: WireResources::default(),
            capability: None,
        });
        let accepted = Frame::Accepted(AcceptedFrame {
            observed_policy_hash: PolicyHash([0x22; 32]),
            channel,
            input_window: 8,
            timeout_ms: 9,
            component: [0x33; 32],
        });
        let of = |byte: &str, n| byte.repeat(n);
        for (frame, expected) in [
            (
                open,
                format!(
                    "0200{}017801aa060701020304050101bb{}01{}000000000000",
                    of("11", 16),
                    of("22", 32),
                    of("33", 32)
                ),
            ),
            (
                accepted,
                format!("0201{}01020304050809{}", of("22", 32), of("33", 32)),
            ),
        ] {
            let bytes = encode_frame(&frame).unwrap();
            assert_eq!(hex::encode(&bytes), expected);
            assert_eq!(decode_frame(&bytes, Side::Executor).unwrap(), frame);
        }
    }

    fn samples() -> Vec<Frame> {
        vec![
            Frame::Open(OpenFrame {
                task_id: [1; 16],
                plugin: "0123456789abcdef0123456789abcdef/s@0.1.0".into(),
                input: b"hi".to_vec(),
                max_input_bytes: 16,
                timeout_ms: 1000,
                channel: channel(),
                partial_result: WirePartial::KeepSigned,
                policy: vec![1, 2, 3],
                policy_hash: PolicyHash([9; 32]),
                component: Some([8; 32]),
                resources: largest_resources(),
                capability: Some(vec![0xcd; crate::capability::MAX_TOKEN_BYTES]),
            }),
            Frame::Accepted(AcceptedFrame {
                observed_policy_hash: PolicyHash([9; 32]),
                channel: channel(),
                input_window: 4,
                timeout_ms: 5,
                component: [8; 32],
            }),
            Frame::Chunk(ChunkFrame {
                seq: u64::MAX,
                bytes: vec![0xab; 1000],
                signature: Signature64::from_bytes([0xff; 64]),
            }),
            Frame::Input(InputFrame {
                seq: 3,
                bytes: b"more".to_vec(),
            }),
            Frame::InputEnd {
                chunks: u64::MAX,
                bytes: u64::MAX,
            },
            Frame::Credit { n: u32::MAX },
            Frame::Ping {
                seq: u64::MAX,
                ts_ms: u64::MAX,
            },
            Frame::Pong { seq: 1, ts_ms: 2 },
            Frame::End(EndFrame {
                chunks: u64::MAX,
                bytes: u64::MAX,
                transcript: [7; 32],
                signature: Signature64::from_bytes([0xff; 64]),
            }),
            Frame::error(Reason::Busy, "x".repeat(MAX_ERROR_MESSAGE_BYTES)),
            Frame::Cancel {
                reason: Reason::Cancelled,
            },
        ]
    }

    #[test]
    fn every_frame_round_trips() {
        for f in samples() {
            let bytes = encode_frame(&f).unwrap();
            assert_eq!(decode_frame(&bytes, Side::Executor).unwrap(), f);
        }
    }

    /// The documented size bounds really bound the encodings, at the
    /// extreme values of every field.
    #[test]
    fn size_bounds_hold_at_the_extremes() {
        for f in samples() {
            let len = encode_frame(&f).unwrap().len();
            match &f {
                Frame::Chunk(c) => assert!(len <= c.bytes.len() + CHUNK_FRAME_OVERHEAD, "{len}"),
                Frame::Input(c) => assert!(len <= c.bytes.len() + CHUNK_FRAME_OVERHEAD, "{len}"),
                Frame::Open(o) => assert!(len <= o.input.len() + OPEN_FRAME_OVERHEAD),
                other => assert!(len <= CONTROL_FRAME_MAX, "{} is {len}", other.name()),
            }
        }
    }

    #[test]
    fn the_kind_prefix_identifies_data_frames_exactly() {
        for f in samples() {
            let bytes = encode_frame(&f).unwrap();
            assert_eq!(
                is_data_frame_prefix(&bytes[..FRAME_KIND_PREFIX]),
                matches!(f, Frame::Chunk(_) | Frame::Input(_)),
                "{}",
                f.name()
            );
        }
        assert!(!is_data_frame_prefix(&[1]), "a truncated prefix");
        assert!(!is_data_frame_prefix(&[1, CHUNK_KIND]), "another version");
    }

    #[test]
    fn the_capability_block_follows_only_an_open_frame() {
        let Frame::Open(mut open) = samples().remove(0) else {
            panic!("the first sample is an Open frame");
        };
        open.capability = None;
        let plain = encode_frame(&Frame::Open(open.clone())).unwrap();
        open.capability = Some(vec![1, 2, 3]);
        let with = encode_frame(&Frame::Open(open.clone())).unwrap();
        assert_eq!(&with[..plain.len()], &plain[..], "the body is unchanged");
        assert_eq!(
            decode_frame(&with, Side::Submitter).unwrap(),
            Frame::Open(open)
        );

        let mut credit = encode_frame(&Frame::Credit { n: 1 }).unwrap();
        credit.push(CAPABILITY_EXTENSION_TAG);
        credit.extend(postcard::to_allocvec(&vec![1u8]).unwrap());
        assert!(decode_frame(&credit, Side::Submitter).is_err());

        let mut twice = with.clone();
        twice.push(CAPABILITY_EXTENSION_TAG);
        twice.extend(postcard::to_allocvec(&vec![1u8]).unwrap());
        assert!(decode_frame(&twice, Side::Submitter).is_err());

        let mut huge = plain.clone();
        huge.push(CAPABILITY_EXTENSION_TAG);
        huge.extend(
            postcard::to_allocvec(&vec![0u8; crate::capability::MAX_TOKEN_BYTES + 1]).unwrap(),
        );
        assert!(decode_frame(&huge, Side::Submitter).is_err());
    }

    #[test]
    fn signature_halves_round_trip() {
        let mut raw = [0u8; 64];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(Signature64::from_bytes(raw).to_bytes(), raw);
    }

    #[test]
    fn future_version_is_reported_not_misparsed() {
        let bytes = postcard::to_allocvec(&StreamFrame {
            v: STREAM_WIRE_VERSION + 1,
            body: Frame::Credit { n: 1 },
        })
        .unwrap();
        assert_eq!(
            decode_frame(&bytes, Side::Submitter),
            Err(StreamError::UnsupportedVersion {
                got: STREAM_WIRE_VERSION + 1,
                expected: STREAM_WIRE_VERSION
            })
        );
    }

    #[test]
    fn trailing_bytes_and_garbage_are_protocol_errors() {
        let mut bytes = encode_frame(&Frame::Credit { n: 1 }).unwrap();
        bytes.push(0);
        assert!(matches!(
            decode_frame(&bytes, Side::Executor),
            Err(StreamError::Protocol { by: Side::Executor, detail }) if detail.contains("trailing")
        ));
        for seed in 0u8..=255 {
            let junk: Vec<u8> = (0..48u8).map(|i| i.wrapping_mul(seed) ^ 0x5a).collect();
            let _ = decode_frame(&junk, Side::Executor);
        }
        assert!(decode_frame(&[], Side::Executor).is_err());
    }

    #[test]
    fn oversized_error_message_is_truncated_on_send_and_refused_on_receipt() {
        let long = "é".repeat(MAX_ERROR_MESSAGE_BYTES);
        let Frame::Error { message, .. } = Frame::error(Reason::Internal, long.clone()) else {
            panic!("not an error frame");
        };
        assert!(message.len() <= MAX_ERROR_MESSAGE_BYTES);
        let raw = postcard::to_allocvec(&StreamFrame {
            v: STREAM_WIRE_VERSION,
            body: Frame::Error {
                reason: Reason::Internal,
                message: long,
            },
        })
        .unwrap();
        assert!(decode_frame(&raw, Side::Executor).is_err());
    }
}
