//! State-machine edge cases for both ends of a stream, driven by explicit
//! time and wired together through the real frame codec.
//!
//! The §16 propositions themselves (ATC-INT-4/-6, ATC-STR-1/-2/-3) live in
//! `tests/stream_atc.rs`; these are the edges around them.

use std::time::{Duration, Instant};

use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use entangle_types::task::{ChannelSpec, IntegrityPolicy, PartialResultPolicy, StreamingTask};

use super::frame::{
    decode_frame, encode_frame, AcceptedFrame, ChunkFrame, EndFrame, Frame, InputFrame,
    Signature64, CHUNK_FRAME_OVERHEAD, CONTROL_FRAME_MAX,
};
use super::signing::{request_digest, transcript_next, transcript_start};
use super::*;
use crate::work_unit::PolicyEnvelope;

const SEC: Duration = Duration::from_secs(1);

fn exec_key() -> IdentityKeyPair {
    IdentityKeyPair::from_seed(&[7; 32])
}

fn channel() -> ChannelSpec {
    ChannelSpec {
        max_chunk_bytes: 64,
        max_total_bytes: 1024,
        credit_window: 4,
        heartbeat_ms: 5_000,
        credit_exhaustion_timeout_ms: 5_000,
        idle_timeout_ms: None,
    }
}

fn task_with(channel: ChannelSpec) -> StreamingTask {
    let mut t = StreamingTask::with_defaults(
        "0123456789abcdef0123456789abcdef/stream-lines@0.1.0"
            .parse()
            .unwrap(),
        b"hello".to_vec(),
    );
    t.channel = channel;
    t.timeout_ms = 600_000;
    t
}

/// Both ends of one stream plus a simulated clock.
struct Pair {
    exec: ExecutorMachine,
    sub: SubmitterMachine,
    now: Instant,
    t0: Instant,
}

fn pair_with(task: &StreamingTask, ceilings: StreamCeilings) -> Pair {
    let t0 = Instant::now();
    let key = exec_key();
    let mut sub = SubmitterMachine::new(
        task,
        *key.public().as_bytes(),
        SubmitterOptions::default(),
        t0,
    )
    .unwrap();
    let Some(Frame::Open(open)) = sub.poll_transmit() else {
        panic!("the submitter's first frame must be Open");
    };
    let env = PolicyEnvelope::open(open.policy.clone(), open.policy_hash).unwrap();
    let limits = ceilings.accept(&open.channel, open.timeout_ms).unwrap();
    let exec = ExecutorMachine::new(
        ExecutorConfig {
            task_id: task.id,
            policy_hash: env.hash(),
            request: request_digest(&open),
            limits,
            local_peer: PeerId::from_public_key_bytes(key.public().as_bytes()),
            component: [0xCD; 32],
        },
        ChunkSigner::new(key, open.task_id, env.hash(), request_digest(&open)),
        t0,
    );
    let mut p = Pair {
        exec,
        sub,
        now: t0,
        t0,
    };
    p.pump();
    assert_eq!(p.sub.state(), SubmitterState::Active);
    p
}

fn pair() -> Pair {
    pair_with(&task_with(channel()), StreamCeilings::default())
}

/// Every frame through the real codec, as the wire would carry it.
fn wire(frame: Frame, from: Side) -> Frame {
    decode_frame(&encode_frame(&frame).unwrap(), from).unwrap()
}

impl Pair {
    /// Deliver queued frames both ways until both ends are quiet.
    fn pump(&mut self) {
        self.pump_filtered(|_| false, |_| false);
    }

    fn pump_filtered(
        &mut self,
        lose_to_sub: impl Fn(&Frame) -> bool,
        lose_to_exec: impl Fn(&Frame) -> bool,
    ) {
        loop {
            let mut moved = false;
            while let Some(f) = self.exec.poll_transmit() {
                moved = true;
                if !lose_to_sub(&f) {
                    let _ = self.sub.on_frame(wire(f, Side::Executor), self.now);
                }
            }
            while let Some(f) = self.sub.poll_transmit() {
                moved = true;
                if !lose_to_exec(&f) {
                    let _ = self.exec.on_frame(wire(f, Side::Submitter), self.now);
                }
            }
            if !moved {
                return;
            }
        }
    }

    /// Run both ends' timers up to `until`, delivering frames in between.
    fn advance(&mut self, until: Instant) {
        loop {
            let next = [self.exec.poll_timeout(), self.sub.poll_timeout()]
                .into_iter()
                .flatten()
                .min();
            match next {
                Some(at) if at <= until => {
                    self.now = self.now.max(at);
                    self.exec.on_timeout(self.now);
                    self.sub.on_timeout(self.now);
                    self.pump();
                }
                _ => {
                    self.now = until;
                    return;
                }
            }
        }
    }

    fn send(&mut self, bytes: &[u8]) -> SendOutcome {
        self.exec.try_send_chunk(bytes.to_vec(), self.now).unwrap()
    }

    fn consume(&mut self) -> ChunkPoll {
        self.sub.next_chunk(self.now)
    }

    fn task_bytes(&self) -> [u8; 16] {
        *self.exec.task_id().as_bytes()
    }

    /// A chunk frame signed by `key` for this stream.
    fn chunk_signed_by(&self, key: &IdentityKeyPair, seq: u64, bytes: &[u8]) -> Frame {
        let signer = ChunkSigner::new(
            key.clone(),
            self.task_bytes(),
            self.exec.policy_hash(),
            self.sub.request_digest(),
        );
        Frame::Chunk(ChunkFrame {
            seq,
            bytes: bytes.to_vec(),
            signature: signer.sign_chunk(seq, blake3::hash(bytes).as_bytes()),
        })
    }
}

fn last_error_reason(frames: &[Frame]) -> Option<Reason> {
    frames.iter().rev().find_map(|f| match f {
        Frame::Error { reason, .. } => Some(*reason),
        _ => None,
    })
}

fn drain_sub(m: &mut SubmitterMachine) -> Vec<Frame> {
    std::iter::from_fn(|| m.poll_transmit()).collect()
}

fn drain_exec(m: &mut ExecutorMachine) -> Vec<Frame> {
    std::iter::from_fn(|| m.poll_transmit()).collect()
}

// ── credit ──────────────────────────────────────────────────────────────────

#[test]
fn credit_exactly_at_window_is_allowed_one_more_is_a_violation() {
    let mut p = pair();
    for i in 0..4u8 {
        assert!(matches!(p.send(&[i]), SendOutcome::Sent { .. }));
    }
    assert_eq!(p.exec.credit(), 0);
    p.pump();
    // Granting back up to exactly the window is fine…
    p.exec.on_frame(Frame::Credit { n: 4 }, p.now).unwrap();
    assert_eq!(p.exec.credit(), 4);
    // …one credit beyond the window is a violation.
    let err = p.exec.on_frame(Frame::Credit { n: 1 }, p.now).unwrap_err();
    assert!(
        matches!(
            err,
            StreamError::CreditViolation {
                by: Side::Submitter,
                ..
            }
        ),
        "{err}"
    );
    assert_eq!(
        p.exec.state(),
        ExecutorState::Closed(Reason::CreditViolation)
    );
    let frames = drain_exec(&mut p.exec);
    assert_eq!(last_error_reason(&frames), Some(Reason::CreditViolation));
}

#[test]
fn executor_blocks_at_zero_credit_and_resumes_when_the_submitter_consumes() {
    let mut p = pair();
    for i in 0..4u8 {
        p.send(&[i]);
    }
    assert_eq!(p.send(b"x"), SendOutcome::Blocked(b"x".to_vec()));
    p.pump();
    // Consuming half the window grants half of it back (batched credit).
    assert!(matches!(p.consume(), ChunkPoll::Chunk(c) if c.seq == 0));
    p.pump();
    assert_eq!(
        p.exec.credit(),
        0,
        "one consumed chunk is below the grant threshold"
    );
    assert!(matches!(p.consume(), ChunkPoll::Chunk(c) if c.seq == 1));
    p.pump();
    assert_eq!(p.exec.credit(), 2);
    assert_eq!(p.send(b"x"), SendOutcome::Sent { seq: 4 });
}

#[test]
fn the_submitter_refuses_a_chunk_the_executor_had_no_credit_for() {
    let mut p = pair();
    for i in 0..4u8 {
        p.send(&[i]);
    }
    p.pump();
    // A fifth, validly signed chunk without any credit granted.
    let extra = p.chunk_signed_by(&exec_key(), 4, b"x");
    let err = p.sub.on_frame(extra, p.now).unwrap_err();
    assert!(
        matches!(
            err,
            StreamError::CreditViolation {
                by: Side::Executor,
                ..
            }
        ),
        "{err}"
    );
    let frames = drain_sub(&mut p.sub);
    assert_eq!(last_error_reason(&frames), Some(Reason::CreditViolation));
}

#[test]
fn pings_flow_while_data_credit_is_zero() {
    // A stall timeout longer than the observation window, so only a missed
    // heartbeat (not the credit timer) could close the stream.
    let mut ch = channel();
    ch.credit_exhaustion_timeout_ms = 60_000;
    let mut p = pair_with(&task_with(ch), StreamCeilings::default());
    for i in 0..4u8 {
        p.send(&[i]);
    }
    p.pump();
    // Nobody consumes and no credit flows, yet well past three heartbeat
    // intervals (the PeerLost threshold at the default 5 s) neither side has
    // lost the other: only answered Pings can explain that.
    p.advance(p.t0 + Duration::from_secs(20));
    assert!(matches!(
        p.exec.state(),
        ExecutorState::Active | ExecutorState::Stalled { .. }
    ));
    assert_eq!(p.sub.state(), SubmitterState::Active);
    p.exec
        .on_frame(Frame::Ping { seq: 99, ts_ms: 1 }, p.now)
        .unwrap();
    assert!(drain_exec(&mut p.exec).contains(&Frame::Pong { seq: 99, ts_ms: 1 }));
}

// ── sequence and signatures ────────────────────────────────────────────────

#[test]
fn a_duplicate_chunk_is_rejected_and_aborts_the_stream() {
    let mut p = pair();
    p.send(b"a");
    let first = p.exec.poll_transmit().unwrap();
    p.sub.on_frame(first.clone(), p.now).unwrap();
    let err = p.sub.on_frame(first, p.now).unwrap_err();
    match &err {
        StreamError::BadChunkSignature { seq: 0, detail, .. } => {
            assert!(detail.contains("replayed"), "{detail}")
        }
        other => panic!("expected BadChunkSignature, got {other}"),
    }
    assert_eq!(
        p.sub.state(),
        SubmitterState::Closed(Reason::BadChunkSignature)
    );
    let frames = drain_sub(&mut p.sub);
    assert_eq!(last_error_reason(&frames), Some(Reason::BadChunkSignature));
    // The good chunk is still delivered; then the abort.
    assert!(matches!(p.consume(), ChunkPoll::Chunk(c) if c.bytes == b"a"));
    assert!(matches!(
        p.consume(),
        ChunkPoll::Closed(StreamError::BadChunkSignature { .. })
    ));
}

#[test]
fn an_out_of_order_chunk_is_rejected() {
    let mut p = pair();
    p.send(b"a");
    p.send(b"b");
    let first = p.exec.poll_transmit().unwrap();
    let second = p.exec.poll_transmit().unwrap();
    let err = p.sub.on_frame(second, p.now).unwrap_err();
    match &err {
        StreamError::BadChunkSignature { seq: 1, detail, .. } => {
            assert!(detail.contains("out-of-order"), "{detail}")
        }
        other => panic!("expected BadChunkSignature, got {other}"),
    }
    // Later frames are ignored once closed.
    p.sub.on_frame(first, p.now).unwrap();
    assert_eq!(p.sub.chunks_received(), 0);
}

#[test]
fn a_chunk_with_altered_bytes_fails_its_signature() {
    let mut p = pair();
    p.send(b"genuine");
    let Some(Frame::Chunk(mut c)) = p.exec.poll_transmit() else {
        panic!("expected a chunk");
    };
    c.bytes = b"forged!".to_vec();
    let err = p.sub.on_frame(Frame::Chunk(c), p.now).unwrap_err();
    assert!(
        matches!(err, StreamError::BadChunkSignature { seq: 0, .. }),
        "{err}"
    );
}

// ── End ─────────────────────────────────────────────────────────────────────

fn end_frame(
    p: &Pair,
    chunks: u64,
    bytes: u64,
    transcript: [u8; 32],
    key: &IdentityKeyPair,
) -> Frame {
    let signer = ChunkSigner::new(
        key.clone(),
        p.task_bytes(),
        p.exec.policy_hash(),
        p.sub.request_digest(),
    );
    Frame::End(EndFrame {
        chunks,
        bytes,
        transcript,
        signature: signer.sign_end(chunks, bytes, &transcript),
    })
}

fn two_chunk_pair() -> (Pair, [u8; 32]) {
    let mut p = pair();
    p.send(b"ab");
    p.send(b"cde");
    p.pump();
    let t = p.sub.transcript();
    (p, t)
}

#[test]
fn end_with_wrong_totals_is_rejected() {
    for (chunks, bytes) in [(3, 5), (2, 4), (1, 2)] {
        let (mut p, t) = two_chunk_pair();
        let end = end_frame(&p, chunks, bytes, t, &exec_key());
        let err = p.sub.on_frame(end, p.now).unwrap_err();
        assert!(
            matches!(&err, StreamError::BadEnd(m) if m.contains("claims")),
            "{err}"
        );
        assert_eq!(
            p.sub.state(),
            SubmitterState::Closed(Reason::BadChunkSignature)
        );
    }
}

#[test]
fn end_with_a_wrong_transcript_or_signature_is_rejected() {
    let (mut p, _) = two_chunk_pair();
    let end = end_frame(&p, 2, 5, [0; 32], &exec_key());
    assert!(matches!(
        p.sub.on_frame(end, p.now),
        Err(StreamError::BadEnd(m)) if m.contains("transcript")
    ));

    let (mut p, t) = two_chunk_pair();
    let end = end_frame(&p, 2, 5, t, &IdentityKeyPair::from_seed(&[9; 32]));
    assert!(matches!(
        p.sub.on_frame(end, p.now),
        Err(StreamError::BadEnd(m)) if m.contains("signature")
    ));

    // The genuine End completes the stream.
    let (mut p, t) = two_chunk_pair();
    p.exec.finish(p.now).unwrap();
    p.pump();
    assert_eq!(p.sub.state(), SubmitterState::Ended);
    assert!(matches!(p.consume(), ChunkPoll::Chunk(_)));
    assert!(matches!(p.consume(), ChunkPoll::Chunk(_)));
    match p.consume() {
        ChunkPoll::Ended(end) => {
            assert_eq!((end.chunks, end.bytes, end.transcript), (2, 5, t));
        }
        other => panic!("expected Ended, got {other:?}"),
    }
}

/// A signed chunk (and End) commits to the request that produced it — the
/// plugin, its input, the requested limits — not only to the task id the
/// submitter picked: output of one request cannot be passed off as another
/// request's under a reused task id and policy.
#[test]
fn signatures_are_bound_to_the_request_not_just_the_task_id() {
    let request_a = task_with(channel());
    let mut request_b = request_a.clone();
    request_b.input = b"an innocuous prompt".to_vec();
    assert_eq!(request_a.id, request_b.id);

    let mut a = pair_with(&request_a, StreamCeilings::default());
    let mut b = pair_with(&request_b, StreamCeilings::default());
    a.send(b"output of request A");
    let chunk = a.exec.poll_transmit().unwrap();
    assert!(
        matches!(
            b.sub.on_frame(chunk, b.now),
            Err(StreamError::BadChunkSignature { seq: 0, .. })
        ),
        "a chunk produced for request A verified as request B's output"
    );

    // The same holds for the End of an empty stream.
    let mut a = pair_with(&request_a, StreamCeilings::default());
    let mut b = pair_with(&request_b, StreamCeilings::default());
    a.exec.finish(a.now).unwrap();
    let end = drain_exec(&mut a.exec)
        .into_iter()
        .find(|f| matches!(f, Frame::End(_)))
        .unwrap();
    assert!(
        matches!(b.sub.on_frame(end, b.now), Err(StreamError::BadEnd(_))),
        "request A's End verified for request B"
    );
}

#[test]
fn transcript_matches_an_independent_recomputation() {
    let (p, t) = two_chunk_pair();
    let h = transcript_start(
        &p.task_bytes(),
        &p.exec.policy_hash(),
        &p.sub.request_digest(),
    );
    let h = transcript_next(&h, 0, blake3::hash(b"ab").as_bytes());
    let h = transcript_next(&h, 1, blake3::hash(b"cde").as_bytes());
    assert_eq!(h, t);
}

// ── cancel ──────────────────────────────────────────────────────────────────

#[test]
fn cancel_mid_stream_closes_both_ends() {
    let mut p = pair();
    p.send(b"a");
    p.pump();
    p.sub.cancel();
    p.pump();
    assert_eq!(p.exec.state(), ExecutorState::Closed(Reason::Cancelled));
    assert!(matches!(
        p.exec.error(),
        Some(StreamError::Cancelled {
            by: Side::Submitter
        })
    ));
    assert_eq!(
        p.exec.try_send_chunk(b"b".to_vec(), p.now),
        Err(StreamError::Closed(Reason::Cancelled))
    );
    assert!(
        p.exec.poll_timeout().is_none(),
        "a closed stream has no timers"
    );
    // The chunk received before the cancel is still handed out.
    assert!(matches!(p.consume(), ChunkPoll::Chunk(c) if c.bytes == b"a"));
    assert!(matches!(
        p.consume(),
        ChunkPoll::Closed(StreamError::Cancelled {
            by: Side::Submitter
        })
    ));
}

#[test]
fn an_executor_error_frame_closes_the_submitter_with_its_reason() {
    let mut p = pair();
    p.exec.fail(StreamError::Plugin("trap".into()));
    p.pump();
    match p.sub.error() {
        Some(StreamError::PeerAborted {
            by: Side::Executor,
            reason,
            message,
        }) => {
            assert_eq!(*reason, Reason::PluginFailed);
            assert!(message.contains("trap"));
        }
        other => panic!("{other:?}"),
    }
}

// ── stall ───────────────────────────────────────────────────────────────────

#[test]
fn a_stall_recovers_on_credit() {
    let mut p = pair();
    for i in 0..4u8 {
        p.send(&[i]);
    }
    p.pump();
    let zero_at = p.now;
    p.advance(zero_at + 5 * SEC);
    assert!(matches!(p.exec.state(), ExecutorState::Stalled { .. }));
    // The submitter consumes; credit flows; the executor is Active again.
    p.consume();
    p.consume();
    p.pump();
    assert_eq!(p.exec.state(), ExecutorState::Active);
    let events: Vec<StreamEvent> = std::iter::from_fn(|| p.exec.poll_event()).collect();
    assert!(matches!(events[0], StreamEvent::Stalled(_)), "{events:?}");
    assert!(
        matches!(events[1], StreamEvent::Resumed { .. }),
        "{events:?}"
    );
}

#[test]
fn a_stall_that_lasts_twice_the_timeout_cancels_the_stream() {
    let mut p = pair();
    for i in 0..4u8 {
        p.send(&[i]);
    }
    p.pump();
    let zero_at = p.now;
    p.advance(zero_at + 10 * SEC - Duration::from_millis(1));
    assert!(matches!(p.exec.state(), ExecutorState::Stalled { .. }));
    p.advance(zero_at + 10 * SEC);
    assert_eq!(
        p.exec.state(),
        ExecutorState::Closed(Reason::SubmitterUnresponsive)
    );
    assert!(matches!(
        p.exec.error(),
        Some(StreamError::SubmitterUnresponsive { waited_ms: 10_000 })
    ));
    assert!(matches!(
        p.sub.error(),
        Some(StreamError::PeerAborted {
            reason: Reason::SubmitterUnresponsive,
            ..
        })
    ));
}

#[test]
fn a_finishing_plugin_ends_a_stalled_stream_normally() {
    let mut p = pair();
    for i in 0..4u8 {
        p.send(&[i]);
    }
    p.pump();
    p.advance(p.now + 6 * SEC);
    assert!(matches!(p.exec.state(), ExecutorState::Stalled { .. }));
    p.exec.finish(p.now).unwrap();
    p.pump();
    assert_eq!(p.sub.state(), SubmitterState::Ended, "End needs no credit");
}

// ── input stream ────────────────────────────────────────────────────────────

#[test]
fn input_flows_under_input_credit_and_ends_with_input_end() {
    let ceilings = StreamCeilings {
        input_window: 2,
        ..StreamCeilings::default()
    };
    let mut p = pair_with(&task_with(channel()), ceilings);
    assert_eq!(p.sub.input_credit(), 2);
    assert_eq!(
        p.sub.send_input(b"1".to_vec(), p.now).unwrap(),
        InputSend::Sent { seq: 0 }
    );
    assert_eq!(
        p.sub.send_input(b"2".to_vec(), p.now).unwrap(),
        InputSend::Sent { seq: 1 }
    );
    assert_eq!(
        p.sub.send_input(b"3".to_vec(), p.now).unwrap(),
        InputSend::Blocked(b"3".to_vec())
    );
    p.pump();
    assert_eq!(p.exec.next_input(), InputPoll::Chunk(b"1".to_vec()));
    p.pump();
    assert_eq!(
        p.sub.input_credit(),
        1,
        "consumption grants input credit back"
    );
    assert_eq!(
        p.sub.send_input(b"3".to_vec(), p.now).unwrap(),
        InputSend::Sent { seq: 2 }
    );
    assert!(p.sub.finish_input(Instant::now()).unwrap());
    p.pump();
    assert_eq!(p.exec.next_input(), InputPoll::Chunk(b"2".to_vec()));
    assert_eq!(p.exec.next_input(), InputPoll::Chunk(b"3".to_vec()));
    assert_eq!(p.exec.next_input(), InputPoll::End);
    // Local misuse is refused without closing the stream.
    assert!(p.sub.send_input(b"4".to_vec(), p.now).is_err());
    assert_eq!(p.sub.state(), SubmitterState::Active);
}

#[test]
fn the_executor_refuses_input_without_credit_out_of_sequence_or_oversized() {
    let task = task_with(channel());
    let input = |seq, bytes: &[u8]| {
        Frame::Input(InputFrame {
            seq,
            bytes: bytes.to_vec(),
        })
    };

    let ceilings = StreamCeilings {
        input_window: 1,
        ..StreamCeilings::default()
    };
    let mut p = pair_with(&task, ceilings);
    p.exec.on_frame(input(0, b"a"), p.now).unwrap();
    let err = p.exec.on_frame(input(1, b"b"), p.now).unwrap_err();
    assert!(
        matches!(
            err,
            StreamError::CreditViolation {
                by: Side::Submitter,
                ..
            }
        ),
        "{err}"
    );

    let mut p = pair_with(&task, StreamCeilings::default());
    let err = p.exec.on_frame(input(3, b"a"), p.now).unwrap_err();
    assert!(
        matches!(
            err,
            StreamError::Protocol {
                by: Side::Submitter,
                ..
            }
        ),
        "{err}"
    );

    let mut p = pair_with(&task, StreamCeilings::default());
    let err = p.exec.on_frame(input(0, &[0; 65]), p.now).unwrap_err();
    assert_eq!(
        err,
        StreamError::ChunkSizeExceeded {
            limit: 64,
            actual: 65
        }
    );

    let mut p = pair_with(&task, StreamCeilings::default());
    let err = p
        .exec
        .on_frame(
            Frame::InputEnd {
                chunks: 2,
                bytes: 0,
            },
            p.now,
        )
        .unwrap_err();
    assert!(
        matches!(err, StreamError::Protocol { .. }),
        "InputEnd totals must match"
    );
}

// ── sizes ───────────────────────────────────────────────────────────────────

#[test]
fn an_oversized_plugin_chunk_is_never_sent_and_closes_the_stream() {
    let mut p = pair();
    let err = p.exec.try_send_chunk(vec![0; 65], p.now).unwrap_err();
    assert_eq!(
        err,
        StreamError::ChunkSizeExceeded {
            limit: 64,
            actual: 65
        }
    );
    p.pump();
    assert!(matches!(
        p.sub.error(),
        Some(StreamError::PeerAborted {
            reason: Reason::ChunkSizeExceeded,
            ..
        })
    ));
    assert_eq!(p.sub.chunks_received(), 0, "the oversized chunk never left");
}

#[test]
fn frame_caps_tighten_with_the_remaining_budget() {
    let mut p = pair_with(
        &task_with(ChannelSpec {
            max_chunk_bytes: 4096,
            max_total_bytes: 5000,
            ..channel()
        }),
        StreamCeilings::default(),
    );
    assert_eq!(p.sub.frame_cap(), 4096 + CHUNK_FRAME_OVERHEAD);
    p.send(&[1; 4096]);
    p.pump();
    assert_eq!(
        p.sub.frame_cap(),
        CONTROL_FRAME_MAX.max(904 + CHUNK_FRAME_OVERHEAD)
    );
    p.send(&[1; 904]);
    p.pump();
    // Nothing left in the budget: only control frames fit.
    assert_eq!(p.sub.frame_cap(), CONTROL_FRAME_MAX);
}

#[test]
fn an_oversized_frame_header_maps_to_the_cap_it_broke() {
    let mut p = pair();
    let over_chunk = (64 + CHUNK_FRAME_OVERHEAD + 1) as u64;
    assert!(matches!(
        p.sub.on_oversized_frame(over_chunk),
        StreamError::ChunkSizeExceeded { limit: 64, .. }
    ));
    let mut p = pair_with(
        &task_with(ChannelSpec {
            max_chunk_bytes: 64,
            max_total_bytes: 100,
            ..channel()
        }),
        StreamCeilings::default(),
    );
    p.send(&[0; 60]);
    p.pump();
    let in_chunk_cap = (50 + CHUNK_FRAME_OVERHEAD) as u64;
    assert!(matches!(
        p.sub.on_oversized_frame(in_chunk_cap),
        StreamError::StreamBytesExceeded {
            limit: 100,
            attempted: 110
        }
    ));
}

/// A chunk costs the submitter bookkeeping whatever its size, so the number
/// of chunks is capped too: `max_total_bytes` alone would let an executor
/// stream millions of empty (or one-byte) chunks into a consumer that keeps
/// them. An honest executor stops at the allowance; one that does not is
/// torn down by the submitter.
#[test]
fn the_chunk_count_is_capped_on_both_ends() {
    // 1 KiB of total budget allows the minimum allowance of chunks.
    let allowance = 1024;

    // Executor: empty chunks pass every byte check, but not the count.
    let mut p = pair();
    for _ in 0..allowance {
        assert!(matches!(p.send(b""), SendOutcome::Sent { .. }));
        p.pump();
        assert!(matches!(p.consume(), ChunkPoll::Chunk(_)));
        p.pump();
    }
    let err = p.exec.try_send_chunk(Vec::new(), p.now).unwrap_err();
    assert_eq!(err.reason(), Reason::TotalBytesExceeded, "{err}");
    p.pump();
    assert!(matches!(
        p.sub.error(),
        Some(StreamError::PeerAborted {
            reason: Reason::TotalBytesExceeded,
            ..
        })
    ));

    // Submitter: an executor that keeps going is refused at the allowance.
    let mut p = pair();
    let key = exec_key();
    for seq in 0..allowance {
        let chunk = p.chunk_signed_by(&key, seq, b"");
        p.sub.on_frame(chunk, p.now).unwrap();
        assert!(matches!(p.consume(), ChunkPoll::Chunk(_)));
    }
    let extra = p.chunk_signed_by(&key, allowance, b"");
    let err = p.sub.on_frame(extra, p.now).unwrap_err();
    assert_eq!(err.reason(), Reason::TotalBytesExceeded, "{err}");
    assert_eq!(p.sub.chunks_received(), allowance);
    assert_eq!(
        last_error_reason(&drain_sub(&mut p.sub)),
        Some(Reason::TotalBytesExceeded)
    );
}

// ── accepted / limits ───────────────────────────────────────────────────────

fn fresh_submitter(task: &StreamingTask) -> (SubmitterMachine, super::frame::OpenFrame) {
    let mut sub = SubmitterMachine::new(
        task,
        *exec_key().public().as_bytes(),
        SubmitterOptions::default(),
        Instant::now(),
    )
    .unwrap();
    let Some(Frame::Open(open)) = sub.poll_transmit() else {
        panic!("expected Open");
    };
    (sub, open)
}

#[test]
fn accepted_under_another_policy_hash_is_refused() {
    let task = task_with(channel());
    let (mut sub, _) = fresh_submitter(&task);
    let other = PolicyEnvelope::seal(&IntegrityPolicy::TrustedExecutor {
        allowlist: vec![PeerId::from_public_key_bytes(&[1; 32])],
    })
    .unwrap();
    let err = sub
        .on_frame(
            Frame::Accepted(AcceptedFrame {
                observed_policy_hash: other.hash(),
                channel: (&task.channel).into(),
                input_window: 4,
                timeout_ms: 1,
                component: [0xCD; 32],
            }),
            Instant::now(),
        )
        .unwrap_err();
    assert!(
        matches!(err, StreamError::PolicyHashMismatch { .. }),
        "{err}"
    );
}

#[test]
fn an_executor_that_raises_a_limit_gains_nothing() {
    let task = task_with(channel());
    let (mut sub, open) = fresh_submitter(&task);
    let mut greedy: super::frame::WireChannel = (&task.channel).into();
    greedy.max_chunk_bytes = 1 << 20;
    greedy.credit_window = 1000;
    sub.on_frame(
        Frame::Accepted(AcceptedFrame {
            observed_policy_hash: open.policy_hash,
            channel: greedy,
            input_window: 4,
            timeout_ms: 1,
            component: [0xCD; 32],
        }),
        Instant::now(),
    )
    .unwrap();
    // The submitter's own 64-byte cap still applies.
    assert_eq!(sub.frame_cap(), CONTROL_FRAME_MAX);
    let signer = ChunkSigner::new(
        exec_key(),
        open.task_id,
        open.policy_hash,
        request_digest(&open),
    );
    let big = vec![0u8; 65];
    let err = sub
        .on_frame(
            Frame::Chunk(ChunkFrame {
                seq: 0,
                signature: signer.sign_chunk(0, blake3::hash(&big).as_bytes()),
                bytes: big,
            }),
            Instant::now(),
        )
        .unwrap_err();
    assert_eq!(
        err,
        StreamError::ChunkSizeExceeded {
            limit: 64,
            actual: 65
        }
    );
}

#[test]
fn unexpected_frames_are_protocol_violations() {
    let mut p = pair();
    let err = p
        .sub
        .on_frame(
            Frame::Input(InputFrame {
                seq: 0,
                bytes: vec![],
            }),
            p.now,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        StreamError::Protocol {
            by: Side::Executor,
            ..
        }
    ));
    let mut p = pair();
    let err = p
        .exec
        .on_frame(
            Frame::Chunk(ChunkFrame {
                seq: 0,
                bytes: vec![],
                signature: Signature64::from_bytes([0; 64]),
            }),
            p.now,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        StreamError::Protocol {
            by: Side::Submitter,
            ..
        }
    ));
}

#[test]
fn the_wall_clock_deadline_closes_the_executor() {
    let mut task = task_with(channel());
    task.timeout_ms = 20_000;
    let mut p = pair_with(&task, StreamCeilings::default());
    p.advance(p.t0 + Duration::from_secs(20));
    assert!(matches!(
        p.exec.error(),
        Some(StreamError::Timeout { after_ms: 20_000 })
    ));
    assert!(matches!(
        p.sub.error(),
        Some(StreamError::PeerAborted {
            reason: Reason::Timeout,
            ..
        })
    ));
}

#[test]
fn an_executor_that_never_accepts_times_out() {
    let task = task_with(channel());
    let t0 = Instant::now();
    let mut sub = SubmitterMachine::new(
        &task,
        *exec_key().public().as_bytes(),
        SubmitterOptions::default(),
        t0,
    )
    .unwrap();
    assert_eq!(
        sub.poll_timeout(),
        Some(t0 + submitter::DEFAULT_OPEN_TIMEOUT)
    );
    sub.on_timeout(t0 + submitter::DEFAULT_OPEN_TIMEOUT);
    assert!(matches!(sub.error(), Some(StreamError::Timeout { .. })));
}

/// A stall that is still there at the wall-clock deadline is the submitter's:
/// at the default limits the two come at the same time.
#[test]
fn a_stall_that_reaches_the_deadline_is_blamed_on_the_submitter() {
    let mut task = task_with(channel());
    task.timeout_ms = 9_000;
    let mut p = pair_with(&task, StreamCeilings::default());
    for i in 0..4u8 {
        p.send(&[i]);
    }
    p.pump();
    p.advance(p.t0 + 9 * SEC);
    assert_eq!(
        p.exec.error(),
        Some(&StreamError::SubmitterUnresponsive { waited_ms: 9_000 })
    );
}

// ── the idle timeout ────────────────────────────────────────────────────────

fn idle_after(ms: u64) -> StreamingTask {
    task_with(ChannelSpec {
        idle_timeout_ms: Some(ms),
        ..channel()
    })
}

#[test]
fn an_idle_stream_is_cancelled() {
    let mut p = pair_with(&idle_after(7_000), StreamCeilings::default());
    p.advance(p.t0 + 3 * SEC);
    p.send(b"x");
    p.pump();
    // Seven seconds from the chunk, not from the start; heartbeats go on.
    p.advance(p.t0 + 10 * SEC - Duration::from_millis(1));
    assert_eq!(p.sub.state(), SubmitterState::Active);
    p.advance(p.t0 + 10 * SEC);
    assert_eq!(
        p.sub.error(),
        Some(&StreamError::IdleTimeout { after_ms: 7_000 })
    );
    assert_eq!(p.exec.state(), ExecutorState::Closed(Reason::Cancelled));
    assert!(matches!(p.consume(), ChunkPoll::Chunk(_)), "it is kept");

    // Without the field the same stream goes on.
    let mut p = pair();
    p.advance(p.t0 + 60 * SEC);
    assert_eq!(p.sub.state(), SubmitterState::Active);
}

#[test]
fn input_keeps_a_stream_from_being_idle() {
    let mut p = pair_with(&idle_after(7_000), StreamCeilings::default());
    for i in 1..=5u8 {
        p.advance(p.t0 + u32::from(i) * 5 * SEC);
        assert!(matches!(
            p.sub.send_input(vec![i], p.now).unwrap(),
            InputSend::Sent { .. }
        ));
        p.pump();
    }
    assert_eq!(p.sub.state(), SubmitterState::Active);
    p.advance(p.now + 7 * SEC);
    assert!(matches!(
        p.sub.error(),
        Some(StreamError::IdleTimeout { .. })
    ));
}

/// The executor may not send while it has no credit. That is a stall, with
/// its own timers, and not an idle stream.
#[test]
fn a_consumer_that_stops_reading_is_not_idle() {
    let mut task = idle_after(7_000);
    task.channel.credit_exhaustion_timeout_ms = 60_000;
    let mut p = pair_with(&task, StreamCeilings::default());
    for i in 0..4u8 {
        p.send(&[i]);
    }
    p.pump();
    p.advance(p.t0 + 30 * SEC);
    assert_eq!(p.sub.state(), SubmitterState::Active);
    // Once it reads again the time starts from there.
    p.consume();
    p.consume();
    p.pump();
    p.advance(p.t0 + 37 * SEC - Duration::from_millis(1));
    assert_eq!(p.sub.state(), SubmitterState::Active);
    p.advance(p.t0 + 37 * SEC);
    assert!(matches!(
        p.sub.error(),
        Some(StreamError::IdleTimeout { .. })
    ));
}

#[test]
fn a_zero_idle_timeout_is_refused() {
    assert!(matches!(
        validate_submit(&idle_after(0)),
        Err(StreamError::InvalidTask {
            field: "channel.idle_timeout_ms",
            ..
        })
    ));
}

// ── the total over both directions ──────────────────────────────────────────

/// `max_total_bytes` (1024 here) bounds input chunks and output together.
#[test]
fn input_chunks_and_output_share_the_total() {
    // 8 chunks of input, 7 of output, 64 bytes each: 960 bytes.
    let filled = || {
        let mut p = pair();
        for i in 0..15 {
            if i % 2 == 0 {
                let sent = p.sub.send_input(vec![0; 64], p.now).unwrap();
                assert!(matches!(sent, InputSend::Sent { .. }));
            } else {
                assert!(matches!(p.send(&[0; 64]), SendOutcome::Sent { .. }));
            }
            p.pump();
            assert_eq!(
                matches!(p.exec.next_input(), InputPoll::Chunk(_)),
                i % 2 == 0
            );
            assert_eq!(matches!(p.consume(), ChunkPoll::Chunk(_)), i % 2 == 1);
            p.pump();
        }
        p
    };
    // One more chunk fits, from either side; the next does not.
    let over = StreamError::StreamBytesExceeded {
        limit: 1024,
        attempted: 1025,
    };
    let mut p = filled();
    assert!(matches!(p.send(&[0; 64]), SendOutcome::Sent { .. }));
    assert_eq!(p.exec.try_send_chunk(vec![0], p.now), Err(over.clone()));

    let mut p = filled();
    p.sub.send_input(vec![0; 64], p.now).unwrap();
    assert_eq!(p.sub.send_input(vec![0], p.now), Err(over.clone()));
    assert_eq!(p.sub.state(), SubmitterState::Active, "refused here only");
    p.pump();
    assert_eq!(p.exec.state(), ExecutorState::Active);
    // A submitter that sends it all the same is stopped by the executor.
    let input = Frame::Input(InputFrame {
        seq: 9,
        bytes: vec![0],
    });
    assert_eq!(p.exec.on_frame(input, p.now), Err(over));
}

/// Input that was on its way, or an executor that counts each direction on
/// its own, can take the sum over the cap. The submitter then goes on: only
/// output that exceeds the cap alone is a violation of the executor.
#[test]
fn an_old_executor_is_not_blamed_for_the_shared_total() {
    let mut p = pair();
    let key = exec_key();
    for _ in 0..4 {
        p.sub.send_input(vec![0; 64], p.now).unwrap();
    }
    for seq in 0..16 {
        let chunk = p.chunk_signed_by(&key, seq, &[0; 64]);
        p.sub.on_frame(chunk, p.now).unwrap();
        assert!(matches!(p.consume(), ChunkPoll::Chunk(_)));
    }
    assert_eq!(p.sub.bytes_received(), 1024);
    assert_eq!(p.sub.state(), SubmitterState::Active);
}

// ── partial results ─────────────────────────────────────────────────────────

fn interrupted_chunks() -> (Vec<VerifiedChunk>, StreamContext) {
    let mut p = pair();
    p.send(b"one ");
    p.send(b"two ");
    p.pump();
    let mut chunks = Vec::new();
    for _ in 0..2 {
        match p.consume() {
            ChunkPoll::Chunk(c) => chunks.push(c),
            other => panic!("{other:?}"),
        }
    }
    let ctx = StreamContext {
        task_id: p.exec.task_id(),
        policy_hash: p.exec.policy_hash(),
        request_digest: p.sub.request_digest(),
        executor_key: *exec_key().public().as_bytes(),
        received_chunks: 2,
        received_bytes: 8,
        minimum_useful_bytes: 0,
    };
    (chunks, ctx)
}

fn lost() -> StreamOutcome {
    StreamOutcome::Interrupted(StreamError::PeerLost { missed: 3 })
}

#[test]
fn discard_drops_an_interrupted_stream() {
    let (chunks, ctx) = interrupted_chunks();
    let r = finalize(PartialResultPolicy::Discard, lost(), chunks, ctx);
    assert!(r.chunks.is_empty());
    assert!(!r.is_complete());
    assert_eq!(
        (r.received_chunks, r.received_bytes),
        (2, 8),
        "still accounted"
    );
}

#[test]
fn keep_returns_the_partial_bytes_without_signatures() {
    let (chunks, ctx) = interrupted_chunks();
    let r = finalize(PartialResultPolicy::Keep, lost(), chunks, ctx);
    assert_eq!(r.bytes(), b"one two ");
    assert!(r.chunks.iter().all(|c| c.signature.is_none()));
    assert!(r.signed_chunks().is_none());
}

#[test]
fn keep_signed_returns_an_attributable_partial_transcript() {
    let (chunks, ctx) = interrupted_chunks();
    let r = finalize(PartialResultPolicy::KeepSigned, lost(), chunks, ctx);
    assert_eq!(r.bytes(), b"one two ");
    let signed = r.signed_chunks().expect("every kept chunk is signed");
    verify_transcript(
        ctx.executor_key,
        *ctx.task_id.as_bytes(),
        ctx.policy_hash,
        ctx.request_digest,
        &signed,
    )
    .expect("a third party can re-verify the partial result");
    // A transcript that does not verify against the executor's key is not kept.
    let mut wrong = ctx;
    wrong.executor_key = *IdentityKeyPair::from_seed(&[1; 32]).public().as_bytes();
    let (chunks, _) = interrupted_chunks();
    let r = finalize(PartialResultPolicy::KeepSigned, lost(), chunks, wrong);
    assert!(r.chunks.is_empty());
}

/// Eight bytes were received. A task that needs nine keeps none of them.
#[test]
fn less_than_the_minimum_is_not_kept() {
    for policy in [PartialResultPolicy::Keep, PartialResultPolicy::KeepSigned] {
        for (minimum, kept) in [(8, 2), (9, 0)] {
            let (chunks, mut ctx) = interrupted_chunks();
            ctx.minimum_useful_bytes = minimum;
            let r = finalize(policy, lost(), chunks, ctx);
            assert_eq!(r.chunks.len(), kept, "{policy:?}, minimum {minimum}");
            assert_eq!(r.received_bytes, 8, "still accounted");
        }
    }
}

#[test]
fn a_complete_stream_keeps_everything_signed_under_any_policy() {
    for policy in [
        PartialResultPolicy::Discard,
        PartialResultPolicy::Keep,
        PartialResultPolicy::KeepSigned,
    ] {
        let (chunks, mut ctx) = interrupted_chunks();
        // The minimum is for interrupted streams.
        ctx.minimum_useful_bytes = 100;
        let end = EndSummary {
            chunks: 2,
            bytes: 8,
            transcript: [0; 32],
            signature: Signature64::from_bytes([0; 64]),
        };
        let r = finalize(policy, StreamOutcome::Complete(end), chunks, ctx);
        assert!(r.is_complete());
        assert_eq!(r.bytes(), b"one two ");
        assert!(r.signed_chunks().is_some());
    }
}

#[test]
fn grant_threshold_is_half_the_window_but_at_least_one() {
    assert_eq!(grant_threshold(0), 1);
    assert_eq!(grant_threshold(1), 1);
    assert_eq!(grant_threshold(2), 1);
    assert_eq!(grant_threshold(16), 8);
    assert_eq!(grant_threshold(33), 16);
}

// ── async drivers ───────────────────────────────────────────────────────────

/// A guest that computes for many heartbeat intervals before its first
/// `yield-chunk` (an LLM processing a long prompt) must not get its stream
/// declared lost: the plugin runs on its own task, so the executor's loop
/// keeps answering pings while the guest holds its thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeats_are_answered_while_the_plugin_computes() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};
    use entangle_mesh_iroh::{duplex_pair, DEFAULT_DUPLEX_BUFFER, MAX_FRAME_BYTES};

    let exec = exec_key();
    let sub = IdentityKeyPair::from_seed(&[9; 32]);
    let task = task_with(ChannelSpec {
        heartbeat_ms: 50,
        ..channel()
    });
    let (sub_io, mut exec_io) = duplex_pair(
        *sub.public().as_bytes(),
        *exec.public().as_bytes(),
        MAX_FRAME_BYTES,
        DEFAULT_DUPLEX_BUFFER,
    );

    let handle = StreamHandle::start(sub_io, &task, StreamOptions::default()).unwrap();
    // The executor side, as `StreamServer::handle` sets it up after the gate.
    let open = match exec_io.recv().await.unwrap() {
        Some(bytes) => match decode_frame(&bytes, Side::Submitter).unwrap() {
            Frame::Open(open) => open,
            other => panic!("expected Open, got {}", other.name()),
        },
        None => panic!("no Open frame"),
    };
    let request = request_digest(&open);
    let env = PolicyEnvelope::open(open.policy, open.policy_hash).unwrap();
    let ceilings = StreamCeilings {
        min_heartbeat_ms: 10,
        ..StreamCeilings::default()
    };
    let limits = ceilings.accept(&open.channel, open.timeout_ms).unwrap();
    assert_eq!(limits.heartbeat, Duration::from_millis(50));
    let machine = ExecutorMachine::new(
        ExecutorConfig {
            task_id: task.id,
            policy_hash: env.hash(),
            request,
            limits,
            local_peer: PeerId::from_public_key_bytes(exec.public().as_bytes()),
            component: [0xCD; 32],
        },
        ChunkSigner::new(exec, open.task_id, env.hash(), request),
        Instant::now(),
    );
    let (mut port, driver_port) = stream_port(1);
    let plugin = async move {
        // 8 heartbeat intervals without a host call, holding the thread.
        std::thread::sleep(Duration::from_millis(400));
        port.yield_chunk(OUTPUT_HANDLE, b"done".to_vec()).await
    };
    let executor = tokio::spawn(driver::drive_executor(
        machine,
        exec_io,
        driver_port,
        plugin,
        None,
    ));

    let result = tokio::time::timeout(Duration::from_secs(10), handle.collect())
        .await
        .expect("the stream finishes");
    assert!(result.is_complete(), "{:?}", result.outcome);
    assert_eq!(result.bytes(), b"done");
    let report = tokio::time::timeout(Duration::from_secs(10), executor)
        .await
        .expect("the executor finishes")
        .unwrap();
    assert_eq!(report.outcome, Ok(()));
}

/// A submitter [`StreamHandle`] for `task` over a duplex, and the executor
/// end as `StreamServer::handle` sets it up after the gate: the machine and
/// the executor's half of the stream (its `Open` already read).
async fn driven_pair(
    task: &StreamingTask,
    ceilings: StreamCeilings,
    buffer: usize,
) -> (
    StreamHandle,
    ExecutorMachine,
    entangle_mesh_iroh::FramedStream,
) {
    use entangle_mesh_iroh::{duplex_pair, MAX_FRAME_BYTES};

    let exec = exec_key();
    let sub = IdentityKeyPair::from_seed(&[9; 32]);
    let (sub_io, mut exec_io) = duplex_pair(
        *sub.public().as_bytes(),
        *exec.public().as_bytes(),
        MAX_FRAME_BYTES,
        buffer,
    );
    let handle = StreamHandle::start(sub_io, task, StreamOptions::default()).unwrap();
    let open = match exec_io.recv().await.unwrap() {
        Some(bytes) => match decode_frame(&bytes, Side::Submitter).unwrap() {
            Frame::Open(open) => open,
            other => panic!("expected Open, got {}", other.name()),
        },
        None => panic!("no Open frame"),
    };
    let request = request_digest(&open);
    let env = PolicyEnvelope::open(open.policy, open.policy_hash).unwrap();
    let limits = ceilings.accept(&open.channel, open.timeout_ms).unwrap();
    let machine = ExecutorMachine::new(
        ExecutorConfig {
            task_id: task.id,
            policy_hash: env.hash(),
            request,
            limits,
            local_peer: PeerId::from_public_key_bytes(exec.public().as_bytes()),
            component: [0xCD; 32],
        },
        ChunkSigner::new(exec, open.task_id, env.hash(), request),
        Instant::now(),
    );
    (handle, machine, exec_io)
}

/// A plugin that reads several input chunks before it yields anything must
/// get every buffered chunk (and the input's end) as soon as it asks for
/// it — not one per unrelated wake-up of the executor loop (the next
/// heartbeat, seconds away).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn buffered_input_reaches_a_plugin_that_reads_before_it_yields() {
    use entangle_host::{stream_port, ChunkResult, INPUT_HANDLE, OUTPUT_HANDLE};

    // 5 s heartbeats: nothing but the input itself may wake the loop here.
    let task = task_with(channel());
    let (mut handle, machine, exec_io) = driven_pair(
        &task,
        StreamCeilings::default(),
        entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER,
    )
    .await;
    let (mut port, driver_port) = stream_port(1);
    let plugin = async move {
        // Let the whole input arrive (and queue in the machine) first.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut got = Vec::new();
        loop {
            match port.next_chunk(INPUT_HANDLE).await {
                ChunkResult::Ok(bytes) => got.extend_from_slice(&bytes),
                ChunkResult::End => break,
                ChunkResult::Error(e) => return Err(e),
            }
        }
        port.yield_chunk(OUTPUT_HANDLE, got).await
    };
    let executor = tokio::spawn(driver::drive_executor(
        machine,
        exec_io,
        driver_port,
        plugin,
        None,
    ));
    for part in [&b"a"[..], b"b", b"c", b"d"] {
        handle.send_input(part.to_vec()).await.unwrap();
    }
    handle.finish_input().await.unwrap();

    let result = tokio::time::timeout(Duration::from_secs(3), handle.collect())
        .await
        .expect("the plugin gets its buffered input without waiting for a heartbeat");
    assert!(result.is_complete(), "{:?}", result.outcome);
    assert_eq!(result.bytes(), b"abcd");
    let report = tokio::time::timeout(Duration::from_secs(10), executor)
        .await
        .expect("the executor finishes")
        .unwrap();
    assert_eq!(report.outcome, Ok(()));
}

/// A transport half whose peer never reads: every write stays pending
/// forever. Dropping it drops the sender it holds, which is how a test sees
/// the writer let go of it.
struct StuckWriter(#[allow(dead_code)] tokio::sync::oneshot::Sender<()>);

impl tokio::io::AsyncWrite for StuckWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// A transport half whose peer never sends anything.
struct SilentReader;

impl tokio::io::AsyncRead for SilentReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// An executor machine for a stream with no submitter attached, pinging
/// every `heartbeat`.
fn lone_executor(heartbeat: Duration) -> ExecutorMachine {
    executor_with(StreamLimits {
        max_chunk_bytes: 64,
        max_total_bytes: 1024,
        credit_window: 4,
        input_window: 4,
        heartbeat,
        credit_timeout: 5 * SEC,
        timeout: 60 * SEC,
    })
}

/// An executor machine under `limits`, with no submitter attached.
fn executor_with(limits: StreamLimits) -> ExecutorMachine {
    let env = PolicyEnvelope::seal(&IntegrityPolicy::None).unwrap();
    let task_id = task_with(channel()).id;
    ExecutorMachine::new(
        ExecutorConfig {
            task_id,
            policy_hash: env.hash(),
            request: [0; 32],
            limits,
            local_peer: PeerId::from_public_key_bytes(exec_key().public().as_bytes()),
            component: [0xCD; 32],
        },
        ChunkSigner::new(exec_key(), *task_id.as_bytes(), env.hash(), [0; 32]),
        Instant::now(),
    )
}

/// A submitter that stops reading must not leave the executor's writer
/// task — the stream it owns and the frames queued for it — parked forever
/// once the stream is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_executor_whose_submitter_stops_reading_lets_go_of_its_writer() {
    use entangle_host::stream_port;
    use entangle_mesh_iroh::{FramedStream, MAX_FRAME_BYTES};

    let (writer_alive, writer_dropped) = tokio::sync::oneshot::channel::<()>();
    let io = FramedStream::from_parts(
        StuckWriter(writer_alive),
        SilentReader,
        *IdentityKeyPair::from_seed(&[9; 32]).public().as_bytes(),
        MAX_FRAME_BYTES,
    );
    let (_guest_port, driver_port) = stream_port(1);
    let plugin = std::future::pending::<Result<(), String>>();
    let report = tokio::time::timeout(
        Duration::from_secs(20),
        driver::drive_executor(
            lone_executor(Duration::from_millis(20)),
            io,
            driver_port,
            plugin,
            None,
        ),
    )
    .await
    .expect("the executor gives up on a submitter that never answers");
    assert_eq!(report.outcome, Err(StreamError::PeerLost { missed: 3 }));
    tokio::time::timeout(Duration::from_secs(2), writer_dropped)
        .await
        .expect("the writer let go of the stream when the executor returned")
        .unwrap_err();
}

/// A refusal is one best-effort `Error` frame: a peer that never reads (a
/// QUIC stack advertising a zero stream window, say) must not pin the
/// handler — and the stream it holds — forever. Nothing here needs the peer
/// to be authorized.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_to_a_peer_that_never_reads_is_bounded() {
    use entangle_mesh_iroh::{FramedStream, MAX_FRAME_BYTES};
    use std::sync::Arc;

    let kernel = Arc::new(
        entangle_runtime::Kernel::new(
            entangle_runtime::KernelConfig::default(),
            entangle_signing::Keyring::new(),
        )
        .unwrap(),
    );
    let nobody: crate::StaticAllowlist = std::iter::empty().collect();
    let server = StreamServer::new(kernel, Arc::new(nobody), exec_key());

    let (writer_alive, writer_dropped) = tokio::sync::oneshot::channel::<()>();
    let stranger = IdentityKeyPair::from_seed(&[42; 32]);
    let io = FramedStream::from_parts(
        StuckWriter(writer_alive),
        SilentReader,
        *stranger.public().as_bytes(),
        MAX_FRAME_BYTES,
    );
    let refused = tokio::time::timeout(Duration::from_secs(10), server.handle(io))
        .await
        .expect("refusing a peer that never reads gives up instead of hanging");
    assert!(
        matches!(
            refused,
            Err(StreamError::PeerAborted {
                reason: Reason::NotAuthorized,
                ..
            })
        ),
        "{refused:?}"
    );
    tokio::time::timeout(Duration::from_secs(2), writer_dropped)
        .await
        .expect("the refused stream is released")
        .unwrap_err();
}

/// The metric has every refused stream, also those without a line in the log.
/// A crowd of peers that may not submit does not hide the refusal of one that
/// could when its stream began.
#[tokio::test]
async fn every_refused_stream_is_counted_and_a_crowd_hides_no_paired_peer() {
    use crate::refusals::tests::{Lines, CROWD};
    use entangle_mesh_iroh::{duplex_pair, MAX_FRAME_BYTES};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// Admits `peer` once.
    #[derive(Debug)]
    struct Once(PeerId, AtomicBool);
    impl crate::PeerAllowlist for Once {
        fn is_authorized(&self, peer: &PeerId) -> bool {
            *peer == self.0 && !self.1.swap(true, Ordering::SeqCst)
        }
    }

    let paired = [200; 32];
    let kernel = entangle_runtime::Kernel::new(
        entangle_runtime::KernelConfig::default(),
        entangle_signing::Keyring::new(),
    );
    let allowlist = Once(
        PeerId::from_public_key_bytes(&paired),
        AtomicBool::new(false),
    );
    let gate = crate::CapabilityGate::for_identity(&exec_key()).unwrap();
    let reg = entangle_observability::Registry::new();
    let server = StreamServer::new(Arc::new(kernel.unwrap()), Arc::new(allowlist), exec_key())
        .with_capability_gate(Arc::new(gate.require_tokens(false)))
        .with_metrics(reg.clone());
    let link = |from: [u8; 32]| {
        let us = *exec_key().public().as_bytes();
        duplex_pair(from, us, MAX_FRAME_BYTES, 64 * 1024)
    };

    let (lines, _guard) = Lines::capture();
    for n in 1..=CROWD {
        let mut from = [0; 32];
        from[..2].copy_from_slice(&n.to_le_bytes());
        // The first one asks a second time.
        for _ in 0..if n == 1 { 2 } else { 1 } {
            let (_theirs, ours) = link(from);
            server.handle(ours).await.unwrap_err();
        }
    }
    let mut sub = SubmitterMachine::new(
        &task_with(channel()),
        *exec_key().public().as_bytes(),
        SubmitterOptions::default(),
        Instant::now(),
    )
    .unwrap();
    let (mut theirs, ours) = link(paired);
    let open = encode_frame(&sub.poll_transmit().unwrap()).unwrap();
    theirs.send(&open).await.unwrap();
    let refused = server.handle(ours).await;
    assert!(
        matches!(refused, Err(StreamError::TrustEnded { .. })),
        "{refused:?}"
    );

    let text = lines.text();
    assert_eq!(text.matches("ENTANGLE-E0372").count(), 1, "{text}");
    assert_eq!(text.matches("too many different peers").count(), 1);
    assert_eq!(
        reg.value(
            entangle_observability::catalog::names::REMOTE_STREAM_REFUSALS,
            &[("reason", "not-authorized"), ("transport", "iroh")],
        ),
        Some(f64::from(CROWD) + 2.0)
    );
}

/// Heartbeat frames are not queued behind data: a `Pong` answering a `Ping`
/// that arrives while full chunk frames wait for a slow link overtakes them,
/// so a healthy but bandwidth-bound stream is not declared lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pong_overtakes_chunks_queued_for_a_slow_link() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};
    use entangle_mesh_iroh::{duplex_pair, MAX_FRAME_BYTES};

    // ~1 KiB of "link": the executor's writer blocks after a frame or two.
    let (mut sub_io, exec_io) = duplex_pair(
        *IdentityKeyPair::from_seed(&[9; 32]).public().as_bytes(),
        *exec_key().public().as_bytes(),
        MAX_FRAME_BYTES,
        1024,
    );
    let machine = executor_with(StreamLimits {
        max_chunk_bytes: 512,
        max_total_bytes: 1 << 20,
        credit_window: 32,
        input_window: 4,
        heartbeat: 60 * SEC,
        credit_timeout: 60 * SEC,
        timeout: 60 * SEC,
    });
    let (mut port, driver_port) = stream_port(1);
    let plugin = async move {
        for i in 0..32u8 {
            port.yield_chunk(OUTPUT_HANDLE, vec![i; 500]).await?;
        }
        Ok(())
    };
    let executor = tokio::spawn(driver::drive_executor(
        machine,
        exec_io,
        driver_port,
        plugin,
        None,
    ));
    // Let the executor fill every queue it has while nobody reads.
    tokio::time::sleep(Duration::from_millis(300)).await;
    sub_io
        .send(&encode_frame(&Frame::Ping { seq: 77, ts_ms: 1 }).unwrap())
        .await
        .unwrap();
    // …and let it answer: the Pong is queued while the chunks still wait.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut chunks_before_pong = 0;
    loop {
        let bytes = tokio::time::timeout(Duration::from_secs(10), sub_io.recv())
            .await
            .expect("a frame")
            .unwrap()
            .expect("the stream is open");
        match decode_frame(&bytes, Side::Executor).unwrap() {
            Frame::Pong { seq: 77, .. } => break,
            Frame::Chunk(_) => chunks_before_pong += 1,
            _ => {}
        }
    }
    assert!(
        chunks_before_pong <= 3,
        "the Pong waited behind {chunks_before_pong} queued chunks"
    );
    executor.abort();
}

/// The write side of a stream whose peer went away: it takes the `Open`,
/// then every write fails. The driver's writer task drops it then, which the
/// other end of `gone` sees.
struct BreaksAfterOpen {
    opened: bool,
    #[allow(dead_code)]
    gone: tokio::sync::oneshot::Sender<()>,
}

#[async_trait::async_trait]
impl crate::transport::FrameSend for BreaksAfterOpen {
    async fn send(&mut self, _: &[u8]) -> Result<(), crate::transport::FrameError> {
        if std::mem::replace(&mut self.opened, true) {
            return Err(crate::transport::FrameError::Io("broken pipe".into()));
        }
        Ok(())
    }
    async fn finish(&mut self) -> Result<(), crate::transport::FrameError> {
        Ok(())
    }
}

/// What the reader sees after the last frame that was on its way.
#[derive(Clone, Copy, PartialEq)]
enum Then {
    /// The end of the stream.
    Ends,
    /// Nothing, for ever.
    Silent,
    /// A `Ping` every 100 ms, for ever.
    Pings,
    /// A failed read.
    Fails,
}

/// The read side of the same stream: `Accepted`, and once `go` is given,
/// the frames that were already on their way, one after every `every`.
struct ArrivesLate {
    frames: std::collections::VecDeque<Vec<u8>>,
    go: Option<tokio::sync::oneshot::Receiver<()>>,
    accepted: bool,
    every: Duration,
    then: Then,
}

#[async_trait::async_trait]
impl crate::transport::FrameRecv for ArrivesLate {
    async fn recv_capped(
        &mut self,
        _: usize,
    ) -> Result<Option<Vec<u8>>, crate::transport::FrameError> {
        if std::mem::replace(&mut self.accepted, true) {
            if let Some(go) = self.go.take() {
                let _ = go.await;
            }
            tokio::time::sleep(self.every).await;
        }
        match (self.frames.pop_front(), self.then) {
            (None, Then::Silent) => std::future::pending().await,
            (None, Then::Fails) => Err(crate::transport::FrameError::Io("not allowed".into())),
            (None, Then::Pings) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(Some(
                    encode_frame(&Frame::Ping { seq: 0, ts_ms: 0 }).unwrap(),
                ))
            }
            (next, _) => Ok(next),
        }
    }
    async fn recv_capped_by(
        &mut self,
        cap: usize,
        _: usize,
        _: &mut (dyn for<'p> FnMut(&'p [u8]) -> usize + Send),
    ) -> Result<Option<Vec<u8>>, crate::transport::FrameError> {
        self.recv_capped(cap).await
    }
}

/// Collect a stream with a 500 ms heartbeat whose write side breaks after
/// `Open`, while `chunks` (and, if `end`, the signed `End`) are still to be
/// read.
async fn collect_after_the_writer_broke(
    chunks: &[&[u8]],
    every: Duration,
    end: bool,
    then: Then,
) -> StreamResult {
    let mut task = task_with(ChannelSpec {
        heartbeat_ms: 500,
        credit_window: 16,
        ..channel()
    });
    task.partial_result = PartialResultPolicy::Keep;
    let key = exec_key();
    // The task id fixes the `Open` frame, so its digest can be computed
    // before the driver sends it.
    let (_, open) = fresh_submitter(&task);
    let digest = request_digest(&open);
    let signer = ChunkSigner::new(exec_key(), open.task_id, open.policy_hash, digest);
    let mut frames = vec![Frame::Accepted(AcceptedFrame {
        observed_policy_hash: open.policy_hash,
        channel: open.channel,
        input_window: 4,
        timeout_ms: open.timeout_ms,
        component: [0xCD; 32],
    })];
    let mut transcript = transcript_start(&open.task_id, &open.policy_hash, &digest);
    for (seq, bytes) in chunks.iter().enumerate() {
        let bytes = bytes.to_vec();
        let hash = *blake3::hash(&bytes).as_bytes();
        transcript = transcript_next(&transcript, seq as u64, &hash);
        frames.push(Frame::Chunk(ChunkFrame {
            seq: seq as u64,
            signature: signer.sign_chunk(seq as u64, &hash),
            bytes,
        }));
    }
    if end {
        let count = chunks.len() as u64;
        let bytes = chunks.iter().map(|c| c.len() as u64).sum();
        frames.push(Frame::End(EndFrame {
            chunks: count,
            bytes,
            transcript,
            signature: signer.sign_end(count, bytes, &transcript),
        }));
    }
    let (gone, writer_gone) = tokio::sync::oneshot::channel();
    let (go, wait_for_go) = tokio::sync::oneshot::channel();
    let io = crate::transport::StreamIo::new(
        Box::new(BreaksAfterOpen {
            opened: false,
            gone,
        }),
        Box::new(ArrivesLate {
            frames: frames.iter().map(|f| encode_frame(f).unwrap()).collect(),
            go: Some(wait_for_go),
            accepted: false,
            every,
            then,
        }),
        *key.public().as_bytes(),
        crate::transport::TransportKind::Local,
    );
    let mut handle = StreamHandle::start(io, &task, StreamOptions::default()).unwrap();
    // The first write after `Open` breaks the writer; the next one is how the
    // driver finds out. Only then may the executor's frames arrive.
    handle.send_input(b"x".to_vec()).await.unwrap();
    let _ = writer_gone.await;
    let _ = handle.finish_input().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = go.send(());
    tokio::time::timeout(Duration::from_secs(20), handle.collect())
        .await
        .expect("a stream with a broken write side ends")
}

/// The executor finished its output and went away before this end had read
/// it: the write side breaks first, but the stream is complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finished_stream_is_complete_although_the_writer_broke_first() {
    let r =
        collect_after_the_writer_broke(&[b"one", b"two"], Duration::ZERO, true, Then::Ends).await;
    assert!(r.is_complete(), "{:?}", r.outcome);
    assert_eq!(r.bytes(), b"onetwo");
}

/// The executor crashed: every chunk it had sent is still delivered, then
/// the stream fails as lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunks_sent_before_a_crash_are_delivered_although_the_writer_broke_first() {
    let r =
        collect_after_the_writer_broke(&[b"one", b"two"], Duration::ZERO, false, Then::Ends).await;
    assert_eq!(r.received_chunks, 2);
    assert_eq!(r.bytes(), b"onetwo");
    assert!(
        matches!(
            &r.outcome,
            StreamOutcome::Interrupted(StreamError::Transport(_))
        ),
        "{:?}",
        r.outcome
    );
}

/// An executor that no longer reads and no longer sends does not hold the
/// stream open until its deadline (ten minutes here). The bound is three
/// heartbeats, and at least one linger.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_writer_and_a_silent_reader_end_the_stream_soon() {
    let started = Instant::now();
    let r = collect_after_the_writer_broke(&[b"one", b"two"], Duration::ZERO, false, Then::Silent)
        .await;
    assert_eq!(r.received_chunks, 2);
    assert_eq!(
        r.outcome,
        StreamOutcome::Interrupted(StreamError::Transport("stream writer stopped".into()))
    );
    // Giving up on the reader, then flushing and draining: one linger each.
    assert!(started.elapsed() < 4 * driver::LINGER);
}

/// Chunks that still arrive are read for as long as they arrive, however long
/// ago the write side broke.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_writer_does_not_cut_a_slow_reader() {
    let chunks: Vec<&[u8]> = vec![b"abc"; 6];
    let r =
        collect_after_the_writer_broke(&chunks, Duration::from_millis(500), true, Then::Ends).await;
    assert!(r.is_complete(), "{:?}", r.outcome);
    assert_eq!(r.received_chunks, 6);
}

/// Only chunks prove that waiting is worth it: an executor that sends nothing
/// but pings does not hold a submitter that can no longer write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pings_do_not_hold_a_submitter_with_a_broken_writer() {
    let r = collect_after_the_writer_broke(&[b"one"], Duration::ZERO, false, Then::Pings).await;
    assert_eq!(r.received_chunks, 1);
    assert_eq!(
        r.outcome,
        StreamOutcome::Interrupted(StreamError::Transport("stream writer stopped".into()))
    );
}

// ── the closing phase ───────────────────────────────────────────────────────

/// A link that needs `per_frame` for every frame.
struct SlowSend {
    inner: Box<dyn crate::transport::FrameSend>,
    per_frame: Duration,
}

#[async_trait::async_trait]
impl crate::transport::FrameSend for SlowSend {
    async fn send(&mut self, payload: &[u8]) -> Result<(), crate::transport::FrameError> {
        tokio::time::sleep(self.per_frame).await;
        self.inner.send(payload).await
    }
    async fn finish(&mut self) -> Result<(), crate::transport::FrameError> {
        self.inner.finish().await
    }
}

/// `io` with a slow sending side.
fn slow_link(
    io: entangle_mesh_iroh::FramedStream,
    per_frame: Duration,
) -> crate::transport::StreamIo {
    let key = io.remote_public_key();
    let (inner, recv, _) = crate::transport::StreamIo::from(io).into_parts();
    crate::transport::StreamIo::new(
        Box::new(SlowSend { inner, per_frame }),
        recv,
        key,
        crate::transport::TransportKind::Local,
    )
}

/// The two ends of an in-memory link, submitter first.
fn raw_link(
    buffer: usize,
) -> (
    entangle_mesh_iroh::FramedStream,
    entangle_mesh_iroh::FramedStream,
) {
    entangle_mesh_iroh::duplex_pair(
        *IdentityKeyPair::from_seed(&[9; 32]).public().as_bytes(),
        *exec_key().public().as_bytes(),
        entangle_mesh_iroh::MAX_FRAME_BYTES,
        buffer,
    )
}

/// Limits for an executor whose submitter is scripted by the test.
fn raw_limits() -> StreamLimits {
    StreamLimits {
        max_chunk_bytes: 64 * 1024,
        max_total_bytes: 1 << 20,
        credit_window: 32,
        input_window: 4,
        heartbeat: 60 * SEC,
        credit_timeout: 60 * SEC,
        timeout: 60 * SEC,
    }
}

/// Read executor frames until `wanted` returns something.
async fn read_until<T>(
    io: &mut entangle_mesh_iroh::FramedStream,
    mut wanted: impl FnMut(Frame) -> Option<T>,
) -> T {
    loop {
        let bytes = tokio::time::timeout(Duration::from_secs(20), io.recv())
            .await
            .expect("a frame in time")
            .expect("the stream is readable")
            .expect("the stream is open");
        if let Some(found) = wanted(decode_frame(&bytes, Side::Executor).unwrap()) {
            return found;
        }
    }
}

/// A plugin that is done long before a slow link has carried its output: the
/// submitter still gets every chunk and the signed end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_link_gets_every_chunk_and_the_end() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let task = task_with(ChannelSpec {
        credit_window: 16,
        heartbeat_ms: 1_000,
        ..channel()
    });
    let (mut handle, machine, exec_io) = driven_pair(
        &task,
        StreamCeilings::default(),
        entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER,
    )
    .await;
    let (mut port, driver_port) = stream_port(1);
    let plugin = async move {
        for i in 0..12u8 {
            port.yield_chunk(OUTPUT_HANDLE, vec![i]).await?;
        }
        Ok(())
    };
    let executor = tokio::spawn(driver::drive_executor(
        machine,
        slow_link(exec_io, Duration::from_millis(300)),
        driver_port,
        plugin,
        None,
    ));
    handle.finish_input().await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(40), handle.collect())
        .await
        .expect("the stream ends");
    assert!(result.is_complete(), "{:?}", result.outcome);
    assert_eq!(result.bytes(), (0..12).collect::<Vec<u8>>());
    assert_eq!(executor.await.unwrap().outcome, Ok(()));
}

/// A submitter that stops reading when the output ends holds the executor
/// for three heartbeats, not until the stream's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stuck_reader_after_the_end_is_let_go() {
    use entangle_mesh_iroh::{FramedStream, MAX_FRAME_BYTES};

    let (writer_alive, writer_dropped) = tokio::sync::oneshot::channel::<()>();
    let io = FramedStream::from_parts(
        StuckWriter(writer_alive),
        SilentReader,
        *IdentityKeyPair::from_seed(&[9; 32]).public().as_bytes(),
        MAX_FRAME_BYTES,
    );
    let (_guest_port, driver_port) = entangle_host::stream_port(1);
    let started = Instant::now();
    let report = tokio::time::timeout(
        Duration::from_secs(30),
        driver::drive_executor(
            executor_with(StreamLimits {
                heartbeat: SEC,
                ..raw_limits()
            }),
            io,
            driver_port,
            std::future::ready(Ok(())),
            None,
        ),
    )
    .await
    .expect("the executor gives up");
    assert_eq!(report.outcome, Ok(()), "the plugin itself finished");
    assert!(started.elapsed() >= 3 * SEC, "it waited three heartbeats");
    tokio::time::timeout(Duration::from_secs(2), writer_dropped)
        .await
        .expect("the writer let go of the stream")
        .unwrap_err();
}

/// The submitter may still be sending input when the output ends. That input
/// is read and discarded, so the submitter sees the end, not a reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn input_larger_than_a_control_frame_is_drained() {
    let (mut sub_io, exec_io) = raw_link(1024);
    let (_guest_port, driver_port) = entangle_host::stream_port(1);
    let executor = tokio::spawn(driver::drive_executor(
        executor_with(raw_limits()),
        exec_io,
        driver_port,
        std::future::ready(Ok(())),
        None,
    ));
    read_until(&mut sub_io, |f| matches!(f, Frame::End(_)).then_some(())).await;
    // One credit window of input that was on its way.
    for seq in 0..4 {
        let input = Frame::Input(InputFrame {
            seq,
            bytes: vec![7; 64 * 1024],
        });
        tokio::time::timeout(
            Duration::from_secs(20),
            sub_io.send(&encode_frame(&input).unwrap()),
        )
        .await
        .expect("the executor still reads")
        .expect("the stream was not reset");
    }
    sub_io.finish().await.unwrap();
    assert!(sub_io.recv().await.unwrap().is_none(), "a clean end");
    let report = tokio::time::timeout(Duration::from_secs(20), executor)
        .await
        .expect("the executor finishes when the submitter does")
        .unwrap();
    assert_eq!(report.outcome, Ok(()));
}

/// More input than the submitter has credit for ends the draining: it cannot
/// hold the slot of a finished stream by sending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn input_without_credit_ends_the_drain() {
    let (mut sub_io, exec_io) = raw_link(1024);
    let (_guest_port, driver_port) = entangle_host::stream_port(1);
    let executor = tokio::spawn(driver::drive_executor(
        executor_with(raw_limits()),
        exec_io,
        driver_port,
        std::future::ready(Ok(())),
        None,
    ));
    read_until(&mut sub_io, |f| matches!(f, Frame::End(_)).then_some(())).await;
    let mut sent = 0;
    loop {
        let input = Frame::Input(InputFrame {
            seq: sent,
            bytes: vec![7; 4 * 1024],
        });
        let input = encode_frame(&input).unwrap();
        let send = sub_io.send(&input);
        match tokio::time::timeout(Duration::from_secs(20), send).await {
            Ok(Ok(())) => sent += 1,
            Ok(Err(_)) => break,
            Err(_) => panic!("the executor neither reads nor closes"),
        }
        assert!(sent <= 6, "{sent} chunks were read with a window of 4");
    }
    executor.await.unwrap();
}

/// A submitter that got the end and goes on sending pings holds the slot of
/// the stream until the stream's deadline, not longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pings_after_the_end_do_not_outlast_the_deadline() {
    let (sub_io, exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
    let (mut sub_send, mut sub_recv) = sub_io.split();
    let (_guest_port, driver_port) = entangle_host::stream_port(1);
    let started = Instant::now();
    let executor = tokio::spawn(driver::drive_executor(
        executor_with(StreamLimits {
            heartbeat: SEC,
            timeout: 5 * SEC,
            ..raw_limits()
        }),
        exec_io,
        driver_port,
        std::future::ready(Ok(())),
        None,
    ));
    let pings = tokio::spawn(async move {
        let ping = encode_frame(&Frame::Ping { seq: 1, ts_ms: 1 }).unwrap();
        while sub_send.send(&ping).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let reads = tokio::spawn(async move { while let Ok(Some(_)) = sub_recv.recv().await {} });
    let report = tokio::time::timeout(Duration::from_secs(30), executor)
        .await
        .expect("the deadline ends the drain")
        .unwrap();
    assert_eq!(report.outcome, Ok(()));
    assert!(
        started.elapsed() >= Duration::from_millis(4_900),
        "the pings kept it open"
    );
    pings.abort();
    reads.abort();
}

/// Output that still moves when the deadline of the stream passes is cut off
/// there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flush_does_not_outlast_the_deadline() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let (mut sub_io, exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
    let (mut port, driver_port) = stream_port(1);
    let plugin = async move {
        for i in 0..7u8 {
            port.yield_chunk(OUTPUT_HANDLE, vec![i]).await?;
        }
        Ok(())
    };
    // Eight frames of one second each, and five seconds for all of them.
    let executor = tokio::spawn(driver::drive_executor(
        executor_with(StreamLimits {
            heartbeat: SEC,
            timeout: 5 * SEC,
            ..raw_limits()
        }),
        slow_link(exec_io, SEC),
        driver_port,
        plugin,
        None,
    ));
    let reads = tokio::spawn(async move {
        let mut frames = Vec::new();
        while let Ok(Some(bytes)) = sub_io.recv().await {
            let frame = decode_frame(&bytes, Side::Executor).unwrap();
            if let Frame::Ping { seq, ts_ms } = frame {
                let _ = sub_io
                    .send(&encode_frame(&Frame::Pong { seq, ts_ms }).unwrap())
                    .await;
            }
            frames.push(frame);
        }
        frames
    });
    let report = tokio::time::timeout(Duration::from_secs(30), executor)
        .await
        .expect("the deadline ends the flush")
        .unwrap();
    assert_eq!(report.outcome, Ok(()), "the plugin itself finished");
    let frames = reads.await.unwrap();
    assert!(frames.iter().any(|f| matches!(f, Frame::Chunk(_))));
    assert!(
        !frames.iter().any(|f| matches!(f, Frame::End(_))),
        "the flush ran on after the deadline"
    );
}

/// A read side that delivers pings as fast as they are taken once `go` is
/// given, and counts them.
struct PingFlood {
    go: Option<tokio::sync::oneshot::Receiver<()>>,
    read: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl crate::transport::FrameRecv for PingFlood {
    async fn recv_capped(
        &mut self,
        _: usize,
    ) -> Result<Option<Vec<u8>>, crate::transport::FrameError> {
        if let Some(go) = self.go.take() {
            let _ = go.await;
        }
        let seq = self.read.fetch_add(1, std::sync::atomic::Ordering::SeqCst) as u64;
        Ok(Some(encode_frame(&Frame::Ping { seq, ts_ms: 0 }).unwrap()))
    }
    async fn recv_capped_by(
        &mut self,
        cap: usize,
        _: usize,
        _: &mut (dyn for<'p> FnMut(&'p [u8]) -> usize + Send),
    ) -> Result<Option<Vec<u8>>, crate::transport::FrameError> {
        self.recv_capped(cap).await
    }
}

/// A submitter that sends pings and reads nothing while the rest of the
/// output is flushed cannot make this end queue answers without limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ping_flood_during_the_flush_ends_it() {
    let (writer_alive, _writer_dropped) = tokio::sync::oneshot::channel::<()>();
    let (send, _, _) =
        crate::transport::StreamIo::from(entangle_mesh_iroh::FramedStream::from_parts(
            StuckWriter(writer_alive),
            SilentReader,
            *IdentityKeyPair::from_seed(&[9; 32]).public().as_bytes(),
            entangle_mesh_iroh::MAX_FRAME_BYTES,
        ))
        .into_parts();
    let read = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (go, wait_for_go) = tokio::sync::oneshot::channel();
    let flood = PingFlood {
        go: Some(wait_for_go),
        read: read.clone(),
    };
    let (_guest_port, driver_port) = entangle_host::stream_port(1);
    let (events, mut closed) = tokio::sync::mpsc::unbounded_channel();
    // The heartbeat and the deadline are a minute away.
    let executor = tokio::spawn(driver::drive_executor_with(
        executor_with(raw_limits()),
        send,
        Box::new(flood),
        driver_port,
        std::future::ready(Ok(())),
        ExecutorOptions {
            events: Some(events),
            ..ExecutorOptions::default()
        },
    ));
    let event = tokio::time::timeout(Duration::from_secs(20), closed.recv())
        .await
        .unwrap();
    assert!(
        matches!(event, Some(StreamEvent::Closed { .. })),
        "{event:?}"
    );
    go.send(()).unwrap();
    let report = tokio::time::timeout(Duration::from_secs(20), executor)
        .await
        .expect("the flood ends the flush")
        .unwrap();
    assert_eq!(report.outcome, Ok(()));
    // The answers that wait, those in the writer's queue, and a few frames
    // that were read but not answered.
    let read = read.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        read <= driver::MAX_PENDING_FRAMES + 64,
        "{read} pings were taken"
    );
}

/// The submitter's heartbeat runs until the last chunk has arrived, so its
/// pings are answered until then, also once every frame is in the writer's
/// queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pings_are_answered_while_the_rest_is_flushed() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let (mut sub_io, exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
    let (mut port, driver_port) = stream_port(1);
    let plugin = async move {
        for i in 0..5u8 {
            port.yield_chunk(OUTPUT_HANDLE, vec![i]).await?;
        }
        Ok(())
    };
    let executor = tokio::spawn(driver::drive_executor(
        executor_with(raw_limits()),
        slow_link(exec_io, Duration::from_millis(250)),
        driver_port,
        plugin,
        None,
    ));
    read_until(&mut sub_io, |f| {
        matches!(f, Frame::Chunk(ChunkFrame { seq: 0, .. })).then_some(())
    })
    .await;
    sub_io
        .send(&encode_frame(&Frame::Ping { seq: 77, ts_ms: 1 }).unwrap())
        .await
        .unwrap();
    let pong_first = read_until(&mut sub_io, |f| match f {
        Frame::Pong { seq: 77, .. } => Some(true),
        Frame::End(_) => Some(false),
        _ => None,
    })
    .await;
    assert!(pong_first, "the end arrived before the pong");
    read_until(&mut sub_io, |f| matches!(f, Frame::End(_)).then_some(())).await;
    drop(sub_io);
    assert_eq!(executor.await.unwrap().outcome, Ok(()));
}

/// A guest whose output is refused does not get to compute for as long as a
/// slow submitter needs to read the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_over_the_byte_cap_stops_before_the_flush_ends() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let (mut sub_io, exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
    let (mut port, driver_port) = stream_port(1);
    let (running, stopped) = tokio::sync::oneshot::channel::<()>();
    let plugin = async move {
        let _running = running;
        for _ in 0..8 {
            port.yield_chunk(OUTPUT_HANDLE, vec![1; 128]).await?;
        }
        assert!(port.yield_chunk(OUTPUT_HANDLE, vec![1]).await.is_err());
        // It ignores the refusal.
        std::future::pending().await
    };
    let executor = tokio::spawn(driver::drive_executor(
        executor_with(StreamLimits {
            max_total_bytes: 1024,
            ..raw_limits()
        }),
        slow_link(exec_io, Duration::from_millis(500)),
        driver_port,
        plugin,
        None,
    ));
    tokio::time::timeout(Duration::from_secs(20), stopped)
        .await
        .expect("the guest is stopped")
        .unwrap_err();
    assert!(!executor.is_finished(), "the flush still runs");
    let reason = read_until(&mut sub_io, |f| match f {
        Frame::Error { reason, .. } => Some(reason),
        _ => None,
    })
    .await;
    assert_eq!(reason, Reason::TotalBytesExceeded);
    drop(sub_io);
    let report = executor.await.unwrap();
    assert!(
        matches!(report.outcome, Err(StreamError::StreamBytesExceeded { .. })),
        "{:?}",
        report.outcome
    );
}

// ── signs of life besides pongs ─────────────────────────────────────────────

/// Chunks at the submitter, and input and credit at the executor, prove that
/// the other end is alive although its pongs do not arrive.
#[test]
fn chunks_and_credit_count_as_signs_of_life() {
    let is_pong = |f: &Frame| matches!(f, Frame::Pong { .. });
    let tick = |p: &mut Pair| {
        p.now += Duration::from_secs(5);
        p.exec.on_timeout(p.now);
        p.sub.on_timeout(p.now);
    };
    // Every 5 s one chunk is sent and consumed, so credit flows back too.
    let mut p = pair();
    for i in 0..20u8 {
        p.send(&[i]);
        p.pump_filtered(is_pong, is_pong);
        assert!(matches!(p.consume(), ChunkPoll::Chunk(_)));
        p.pump_filtered(is_pong, is_pong);
        tick(&mut p);
        p.pump_filtered(is_pong, is_pong);
    }
    assert_eq!(p.sub.state(), SubmitterState::Active);
    assert_eq!(p.exec.state(), ExecutorState::Active);

    // Input alone keeps the executor's side.
    let mut p = pair();
    for i in 0..10u8 {
        assert!(matches!(
            p.sub.send_input(vec![i], p.now).unwrap(),
            InputSend::Sent { .. }
        ));
        p.pump_filtered(|_| false, is_pong);
        assert!(matches!(p.exec.next_input(), InputPoll::Chunk(_)));
        tick(&mut p);
        p.pump_filtered(|_| false, is_pong);
    }
    assert_eq!(p.exec.state(), ExecutorState::Active);

    // Nothing but pings (and grants of nothing): lost after three misses.
    let mut p = pair();
    p.pump_filtered(is_pong, is_pong);
    for _ in 0..4 {
        let _ = p.exec.on_frame(Frame::Credit { n: 0 }, p.now);
        tick(&mut p);
        p.pump_filtered(is_pong, is_pong);
    }
    assert_eq!(p.exec.state(), ExecutorState::Closed(Reason::PeerLost));
}

/// Run an executor with 500 ms heartbeats against a submitter that pings it
/// all the time but never answers a ping. `chunks` are written over a link
/// that needs 100 ms for each, so the plugin runs for longer than three
/// heartbeats.
async fn ping_without_pong(chunks: u8) -> Result<(), StreamError> {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let (sub_io, exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
    let (mut sub_send, mut sub_recv) = sub_io.split();
    let (mut port, driver_port) = stream_port(1);
    let plugin = async move {
        for i in 0..chunks {
            port.yield_chunk(OUTPUT_HANDLE, vec![i]).await?;
        }
        if chunks == 0 {
            std::future::pending::<()>().await;
        }
        Ok(())
    };
    let executor = tokio::spawn(driver::drive_executor(
        executor_with(StreamLimits {
            heartbeat: Duration::from_millis(500),
            ..raw_limits()
        }),
        slow_link(exec_io, Duration::from_millis(100)),
        driver_port,
        plugin,
        None,
    ));
    let pings = tokio::spawn(async move {
        let ping = encode_frame(&Frame::Ping { seq: 1, ts_ms: 1 }).unwrap();
        while sub_send.send(&ping).await.is_ok() {
            // Slower than the link: an answer goes out before every chunk
            // that waits.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let reads = tokio::spawn(async move { while let Ok(Some(_)) = sub_recv.recv().await {} });
    let _ = tokio::time::timeout(Duration::from_secs(30), reads).await;
    pings.abort();
    tokio::time::timeout(Duration::from_secs(30), executor)
        .await
        .expect("the executor ends")
        .unwrap()
        .outcome
}

/// While this end's chunks wait for a slow link, its own pings wait too. The
/// pings of the other end then show that it is alive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pings_behind_a_moving_backlog_keep_the_stream() {
    assert_eq!(ping_without_pong(30).await, Ok(()));
}

/// Without such a backlog pings alone are not enough.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pings_alone_do_not_keep_the_stream() {
    assert_eq!(
        ping_without_pong(0).await,
        Err(StreamError::PeerLost { missed: 3 })
    );
}

/// A transport that takes every frame at once and delivers it over a link of
/// `rate` bytes per second.
struct BufferedSend(tokio::sync::mpsc::UnboundedSender<Vec<u8>>);

impl BufferedSend {
    fn new(mut inner: Box<dyn crate::transport::FrameSend>, rate: u64) -> Self {
        let (taken, mut buffer) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(frame) = buffer.recv().await {
                tokio::time::sleep(Duration::from_millis(frame.len() as u64 * 1000 / rate)).await;
                if inner.send(&frame).await.is_err() {
                    return;
                }
            }
            let _ = inner.finish().await;
        });
        Self(taken)
    }
}

#[async_trait::async_trait]
impl crate::transport::FrameSend for BufferedSend {
    async fn send(&mut self, payload: &[u8]) -> Result<(), crate::transport::FrameError> {
        self.0
            .send(payload.to_vec())
            .map_err(|_| crate::transport::FrameError::Io("reset".into()))
    }
    async fn finish(&mut self) -> Result<(), crate::transport::FrameError> {
        Ok(())
    }
}

/// The transport has taken all chunks into its buffer, and the plugin
/// computes. The first credit, and the answer to this end's ping, need longer
/// than three heartbeats, but a chunk arrives every 600 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunks_in_the_buffer_of_the_transport_keep_the_stream() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let task = task_with(ChannelSpec {
        max_chunk_bytes: 64 * 1024,
        max_total_bytes: 1 << 20,
        credit_window: 16,
        heartbeat_ms: 1_000,
        ..channel()
    });
    let (mut handle, machine, exec_io) = driven_pair(
        &task,
        StreamCeilings::default(),
        entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER,
    )
    .await;
    let (mut port, driver_port) = stream_port(1);
    let plugin = async move {
        for i in 0..12u8 {
            port.yield_chunk(OUTPUT_HANDLE, vec![i; 30_000]).await?;
        }
        tokio::time::sleep(Duration::from_secs(9)).await;
        port.yield_chunk(OUTPUT_HANDLE, vec![12]).await
    };
    let (send, recv, _) = crate::transport::StreamIo::from(exec_io).into_parts();
    let executor = tokio::spawn(driver::drive_executor_halves(
        machine,
        Box::new(BufferedSend::new(send, 50_000)),
        recv,
        driver_port,
        plugin,
        None,
    ));
    handle.finish_input().await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(40), handle.collect())
        .await
        .expect("the stream ends");
    assert!(result.is_complete(), "{:?}", result.outcome);
    assert_eq!(result.received_chunks, 13);
    assert_eq!(executor.await.unwrap().outcome, Ok(()));
}

/// A `next` that is dropped while it waits (a timeout, a `select!`) does not
/// lose the chunk that the driver hands out for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_next_loses_no_chunk() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let task = task_with(channel());
    let (mut handle, machine, exec_io) = driven_pair(
        &task,
        StreamCeilings::default(),
        entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER,
    )
    .await;
    let (mut port, driver_port) = stream_port(1);
    let (go, mut wait_for_go) = tokio::sync::mpsc::channel::<()>(1);
    let plugin = async move {
        for i in 0..6u8 {
            wait_for_go.recv().await;
            port.yield_chunk(OUTPUT_HANDLE, vec![i]).await?;
        }
        Ok(())
    };
    let executor = tokio::spawn(driver::drive_executor(
        machine,
        exec_io,
        driver_port,
        plugin,
        None,
    ));
    // Three calls are dropped while the driver holds their request; each
    // time a chunk follows.
    for _ in 0..3 {
        let dropped = tokio::time::timeout(Duration::from_millis(50), handle.next()).await;
        if let Ok(poll) = dropped {
            panic!("no chunk was sent yet, got {poll:?}");
        }
        go.send(()).await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(10), handle.next())
            .await
            .expect("the chunk of the dropped call");
        assert!(matches!(next, ChunkPoll::Chunk(_)), "{next:?}");
    }
    for _ in 0..3 {
        go.send(()).await.unwrap();
    }
    let rest = tokio::time::timeout(Duration::from_secs(10), handle.collect())
        .await
        .expect("the stream ends");
    assert!(rest.is_complete(), "{:?}", rest.outcome);
    assert_eq!(rest.received_chunks, 6);
    assert_eq!(rest.bytes(), [3, 4, 5]);
    executor.await.unwrap();
}

/// The chunk of a dropped `next` still comes first when another call has
/// joined the driver in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_next_keeps_its_chunk_when_the_stream_ends() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let task = task_with(channel());
    let (mut handle, machine, exec_io) = driven_pair(
        &task,
        StreamCeilings::default(),
        entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER,
    )
    .await;
    let (mut port, driver_port) = stream_port(1);
    let (go, wait_for_go) = tokio::sync::oneshot::channel::<()>();
    let plugin = async move {
        let _ = wait_for_go.await;
        for i in 0..3u8 {
            port.yield_chunk(OUTPUT_HANDLE, vec![i]).await?;
        }
        Ok(())
    };
    let executor = tokio::spawn(driver::drive_executor(
        machine,
        exec_io,
        driver_port,
        plugin,
        None,
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), handle.next())
            .await
            .is_err()
    );
    go.send(()).unwrap();
    executor.await.unwrap();
    // The stream is over, so this joins the driver and reports the end.
    let refused = tokio::time::timeout(Duration::from_secs(10), handle.send_input(b"x".to_vec()))
        .await
        .expect("an answer");
    assert_eq!(refused, Err(StreamError::Closed(Reason::EndOfStream)));
    for seq in 0..3 {
        let next = handle.next().await;
        assert!(
            matches!(&next, ChunkPoll::Chunk(c) if c.seq == seq),
            "expected chunk {seq}, got {next:?}"
        );
    }
    assert!(matches!(handle.next().await, ChunkPoll::Ended(_)));
}

// ── trust while a stream runs ───────────────────────────────────────────────

/// An allowlist that admits everybody until it is switched off.
#[derive(Debug, Default)]
struct Switch(std::sync::atomic::AtomicBool);

impl Switch {
    fn off(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl crate::PeerAllowlist for Switch {
    fn is_authorized(&self, _: &PeerId) -> bool {
        !self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Options that check `switch` every `interval`.
fn trusting(switch: &std::sync::Arc<Switch>, interval: Duration) -> ExecutorOptions {
    let peer = PeerId::from_public_key_bytes(&[9; 32]);
    let allowlist: std::sync::Arc<dyn crate::PeerAllowlist> = switch.clone();
    ExecutorOptions {
        trust: Some(StreamTrust::new(peer, allowlist).with_interval(interval)),
        ..ExecutorOptions::default()
    }
}

fn assert_trust_ended(outcome: &Result<(), StreamError>) {
    assert!(
        matches!(outcome, Err(StreamError::TrustEnded { .. })),
        "{outcome:?}"
    );
}

/// Output that was signed but not yet sent when trust ended stays here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_chunks_do_not_leave_after_trust_ended() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let switch = std::sync::Arc::new(Switch::default());
    let (mut sub_io, exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
    let (send, recv, _) = slow_link(exec_io, Duration::from_millis(300)).into_parts();
    let (mut port, driver_port) = stream_port(1);
    let plugin = async move {
        for i in 0..30u8 {
            port.yield_chunk(OUTPUT_HANDLE, vec![i]).await?;
        }
        Ok(())
    };
    let executor = tokio::spawn(driver::drive_executor_with(
        executor_with(raw_limits()),
        send,
        recv,
        driver_port,
        plugin,
        trusting(&switch, Duration::from_millis(20)),
    ));
    read_until(&mut sub_io, |f| matches!(f, Frame::Chunk(_)).then_some(())).await;
    switch.off();
    let mut later = 0;
    let (reason, message) = read_until(&mut sub_io, |f| match f {
        Frame::Chunk(_) => {
            later += 1;
            None
        }
        Frame::Error { reason, message } => Some((reason, message)),
        _ => None,
    })
    .await;
    assert_eq!(reason, Reason::NotAuthorized);
    assert_eq!(message, "no longer authorized");
    // The queue holds eight chunks; at 300 ms a frame the check comes long
    // before the second of them.
    assert!(later <= 3, "{later} chunks were sent after trust ended");
    drop(sub_io);
    assert_trust_ended(&executor.await.unwrap().outcome);
}

/// The plugin is done and its output is still on the way: the rest, and the
/// signed end, are not sent to a peer that has lost its trust.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trust_that_ends_during_the_flush_stops_it() {
    use entangle_host::{stream_port, OUTPUT_HANDLE};

    let switch = std::sync::Arc::new(Switch::default());
    let (mut sub_io, exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
    let (send, recv, _) = slow_link(exec_io, Duration::from_millis(400)).into_parts();
    let (mut port, driver_port) = stream_port(1);
    let (events, mut closed) = tokio::sync::mpsc::unbounded_channel();
    let plugin = async move {
        for i in 0..5u8 {
            port.yield_chunk(OUTPUT_HANDLE, vec![i]).await?;
        }
        Ok(())
    };
    let executor = tokio::spawn(driver::drive_executor_with(
        executor_with(raw_limits()),
        send,
        recv,
        driver_port,
        plugin,
        ExecutorOptions {
            events: Some(events),
            ..trusting(&switch, Duration::from_millis(20))
        },
    ));
    // The machine is done; at 400 ms a frame nearly everything still waits.
    let event = tokio::time::timeout(Duration::from_secs(20), closed.recv())
        .await
        .unwrap();
    assert!(
        matches!(
            event,
            Some(StreamEvent::Closed {
                reason: Reason::EndOfStream,
                ..
            })
        ),
        "{event:?}"
    );
    switch.off();
    let report = tokio::time::timeout(Duration::from_secs(20), executor)
        .await
        .expect("the flush stops")
        .unwrap();
    assert_trust_ended(&report.outcome);
    while let Ok(Some(bytes)) = sub_io.recv().await {
        let frame = decode_frame(&bytes, Side::Executor).unwrap();
        assert!(!matches!(frame, Frame::End(_)), "the end was sent");
    }
}

/// A send half that writes an input chunk only when `permits` has a permit
/// for it, and everything else at once.
struct GatedInput {
    permits: std::sync::Arc<tokio::sync::Semaphore>,
    sent: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl crate::transport::FrameSend for GatedInput {
    async fn send(&mut self, payload: &[u8]) -> Result<(), crate::transport::FrameError> {
        if super::frame::is_data_frame_prefix(&payload[..super::frame::FRAME_KIND_PREFIX]) {
            self.permits.acquire().await.unwrap().forget();
            self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }
    async fn finish(&mut self) -> Result<(), crate::transport::FrameError> {
        Ok(())
    }
}

/// Input that waits when the submitter's trust in the executor ends stays
/// here, whether the timer or a failed read makes the submitter look.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_input_does_not_leave_after_trust_ended() {
    for read_fails in [false, true] {
        let task = task_with(ChannelSpec {
            heartbeat_ms: if read_fails { 60_000 } else { 1_000 },
            ..channel()
        });
        let (_, open) = fresh_submitter(&task);
        let accepted = Frame::Accepted(AcceptedFrame {
            observed_policy_hash: open.policy_hash,
            channel: open.channel,
            input_window: 8,
            timeout_ms: open.timeout_ms,
            component: [0xCD; 32],
        });
        let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (go, wait_for_go) = tokio::sync::oneshot::channel();
        let io = crate::transport::StreamIo::new(
            Box::new(GatedInput {
                permits: permits.clone(),
                sent: sent.clone(),
            }),
            Box::new(ArrivesLate {
                frames: [encode_frame(&accepted).unwrap()].into(),
                go: Some(wait_for_go),
                accepted: false,
                every: Duration::ZERO,
                then: Then::Fails,
            }),
            *exec_key().public().as_bytes(),
            crate::transport::TransportKind::Local,
        );
        let switch = std::sync::Arc::new(Switch::default());
        let options = StreamOptions {
            trust: Some(switch.clone()),
            ..StreamOptions::default()
        };
        let mut handle = StreamHandle::start(io, &task, options).unwrap();
        for i in 0..6 {
            handle.send_input(vec![i]).await.unwrap();
        }
        switch.off();
        // Dropping `go` would let the read fail too.
        let mut go = Some(go);
        if read_fails {
            go.take().unwrap().send(()).unwrap();
        }
        let closed = tokio::time::timeout(Duration::from_secs(20), handle.next())
            .await
            .expect("the submitter looks again");
        assert!(
            matches!(closed, ChunkPoll::Closed(StreamError::TrustEnded { .. })),
            "{closed:?}"
        );
        // The link is free again while the stream closes.
        permits.add_permits(100);
        handle.finish().await;
        let sent = sent.load(std::sync::atomic::Ordering::SeqCst);
        assert!(sent <= 1, "{sent} input chunks left after trust ended");
    }
}

/// The check has its own clock: neither a long heartbeat nor a submitter that
/// keeps the reader busy puts it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_heartbeat_does_not_delay_the_trust_check() {
    let switch = std::sync::Arc::new(Switch::default());
    let (sub_io, exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
    let (send, recv, _) = crate::transport::StreamIo::from(exec_io).into_parts();
    let (mut sub_send, mut sub_recv) = sub_io.split();
    let (_guest_port, driver_port) = entangle_host::stream_port(1);
    let executor = tokio::spawn(driver::drive_executor_with(
        executor_with(raw_limits()),
        send,
        recv,
        driver_port,
        std::future::pending(),
        trusting(&switch, Duration::from_millis(50)),
    ));
    let flood = tokio::spawn(async move {
        let nothing = encode_frame(&Frame::Credit { n: 0 }).unwrap();
        while sub_send.send(&nothing).await.is_ok() {}
    });
    let reads = tokio::spawn(async move { while let Ok(Some(_)) = sub_recv.recv().await {} });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!executor.is_finished());
    switch.off();
    // The heartbeat is 60 s, and so is the stream's timeout.
    let report = tokio::time::timeout(Duration::from_secs(20), executor)
        .await
        .expect("the check runs while frames arrive")
        .unwrap();
    assert_trust_ended(&report.outcome);
    flood.abort();
    reads.abort();
}

/// A read side that fails once `go` is given, as a transport does that no
/// longer admits the peer.
struct FailsWhenTold(Option<tokio::sync::oneshot::Receiver<()>>);

#[async_trait::async_trait]
impl crate::transport::FrameRecv for FailsWhenTold {
    async fn recv_capped(
        &mut self,
        _: usize,
    ) -> Result<Option<Vec<u8>>, crate::transport::FrameError> {
        if let Some(go) = self.0.take() {
            let _ = go.await;
        }
        Err(crate::transport::FrameError::Io("not allowed".into()))
    }
    async fn recv_capped_by(
        &mut self,
        cap: usize,
        _: usize,
        _: &mut (dyn for<'p> FnMut(&'p [u8]) -> usize + Send),
    ) -> Result<Option<Vec<u8>>, crate::transport::FrameError> {
        self.recv_capped(cap).await
    }
}

/// A transport that refuses the frames of a peer without trust is not a lost
/// connection, which would permit a restart. Both ends look first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_that_fails_after_trust_ended_reports_trust() {
    for trusted in [false, true] {
        // The executor.
        let switch = std::sync::Arc::new(Switch::default());
        let (_sub_io, exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
        let (send, _, _) = crate::transport::StreamIo::from(exec_io).into_parts();
        let (go, wait_for_go) = tokio::sync::oneshot::channel();
        let (_guest_port, driver_port) = entangle_host::stream_port(1);
        let executor = tokio::spawn(driver::drive_executor_with(
            executor_with(raw_limits()),
            send,
            Box::new(FailsWhenTold(Some(wait_for_go))),
            driver_port,
            std::future::pending(),
            trusting(&switch, 60 * SEC),
        ));
        if !trusted {
            switch.off();
        }
        go.send(()).unwrap();
        let outcome = executor.await.unwrap().outcome;
        if trusted {
            assert_eq!(outcome, Err(StreamError::Transport("not allowed".into())));
        } else {
            assert_trust_ended(&outcome);
        }

        // The submitter.
        let switch = std::sync::Arc::new(Switch::default());
        let (sub_io, _exec_io) = raw_link(entangle_mesh_iroh::DEFAULT_DUPLEX_BUFFER);
        let (send, _, _) = crate::transport::StreamIo::from(sub_io).into_parts();
        let (go, wait_for_go) = tokio::sync::oneshot::channel();
        let io = crate::transport::StreamIo::new(
            send,
            Box::new(FailsWhenTold(Some(wait_for_go))),
            *exec_key().public().as_bytes(),
            crate::transport::TransportKind::Local,
        );
        let options = StreamOptions {
            trust: Some(switch.clone()),
            ..StreamOptions::default()
        };
        let mut handle = StreamHandle::start(io, &task_with(channel()), options).unwrap();
        if !trusted {
            switch.off();
        }
        go.send(()).unwrap();
        match handle.next().await {
            ChunkPoll::Closed(StreamError::Transport(_)) if trusted => {}
            ChunkPoll::Closed(StreamError::TrustEnded { .. }) if !trusted => {}
            other => panic!("trusted: {trusted}, got {other:?}"),
        }
    }
}
