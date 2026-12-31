//! The submitter's side of a stream, as a pure state machine.
//!
//! Like [`super::executor::ExecutorMachine`], [`SubmitterMachine`] takes the
//! current time as an argument everywhere and does no I/O.
//!
//! # What the submitter checks, per chunk, in this order
//!
//! 1. **size** — the chunk is at most `max_chunk_bytes`, the stream's
//!    cumulative bytes stay within `max_total_bytes` (ATC-INT-6), and its
//!    chunk count within the allowance those bytes buy
//!    ([`chunk_allowance`]: a chunk costs bookkeeping however small). The
//!    submitter tracks the total itself (defense in depth): an executor that
//!    does not self-close at the cap is torn down with
//!    [`StreamError::StreamBytesExceeded`]. The transport has already
//!    refused, from the frame header (and the two bytes after it that give
//!    the frame's kind), any chunk frame larger than
//!    [`SubmitterMachine::data_frame_cap`] and any other frame larger than
//!    the control-frame bound, so no oversized chunk is ever read or
//!    allocated;
//! 2. **credit** — the executor had credit for it;
//! 3. **sequence** — `seq` is exactly the next number (a replayed or
//!    reordered chunk is refused);
//! 4. **signature** — it verifies against the executor's
//!    transport-authenticated key (ATC-STR-3).
//!
//! Any failure closes the stream: an `Error` frame is queued for the
//! executor and every later chunk is ignored.
//!
//! Output credit is granted back as the **application** consumes chunks
//! ([`SubmitterMachine::next_chunk`]), not as they arrive, so a slow
//! consumer slows the executor down end to end.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use entangle_types::peer_id::PeerId;
use entangle_types::task::{PartialResultPolicy, StreamingTask, TaskId};

use super::error::{Reason, Side, StreamError};
use super::executor::MAX_STALL_EXTENSION;
use super::frame::{
    AcceptedFrame, ChunkFrame, EndFrame, Frame, InputFrame, OpenFrame, Signature64, WireChannel,
    CHUNK_FRAME_OVERHEAD, CONTROL_FRAME_MAX,
};
use super::heartbeat::{Beat, Heartbeat};
use super::signing::{
    request_digest, transcript_next, transcript_start, ChunkVerifier, SignedChunk,
};
use super::validate::{check_executor_allowed, chunk_allowance, validate_submit};
use super::{grant_threshold, StallKind, StallReport, StreamEvent};
use crate::wire_resources::WireResources;
use crate::work_unit::PolicyHash;

/// Default time an executor has to answer `Open` with `Accepted`.
pub const DEFAULT_OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// Slack added to the task's own timeout before the submitter gives up on a
/// stream that never ends: connection setup, framing and the return leg.
pub const DEFAULT_DEADLINE_SLACK: Duration = Duration::from_secs(10);

/// Largest input window the submitter accepts from an executor.
const MAX_INPUT_WINDOW: u32 = 4096;

/// Where a submitter stream is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SubmitterState {
    /// `Open` sent; waiting for `Accepted`.
    Opening,
    /// Streaming.
    Active,
    /// A valid, signed `End` arrived: the output is complete.
    Ended,
    /// Closed for `reason` (see [`SubmitterMachine::error`]).
    Closed(Reason),
}

/// One verified output chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedChunk {
    /// Sequence number.
    pub seq: u64,
    /// The chunk bytes.
    pub bytes: Vec<u8>,
    /// The executor's signature, already verified.
    pub signature: Signature64,
}

impl From<VerifiedChunk> for SignedChunk {
    fn from(c: VerifiedChunk) -> Self {
        SignedChunk {
            seq: c.seq,
            bytes: c.bytes,
            signature: c.signature,
        }
    }
}

/// The verified end of a complete stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndSummary {
    /// Chunks in the stream.
    pub chunks: u64,
    /// Bytes in the stream.
    pub bytes: u64,
    /// Final transcript hash.
    pub transcript: [u8; 32],
    /// The executor's signature over the end message.
    pub signature: Signature64,
}

/// What [`SubmitterMachine::next_chunk`] has for the application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkPoll {
    /// The next verified chunk.
    Chunk(VerifiedChunk),
    /// The stream ended normally and every chunk has been delivered.
    Ended(EndSummary),
    /// Nothing yet.
    Pending,
    /// The stream closed abnormally and every chunk received before that has
    /// been delivered.
    Closed(StreamError),
}

/// What [`SubmitterMachine::send_input`] did with an input chunk.
#[derive(Debug, PartialEq, Eq)]
pub enum InputSend {
    /// Queued as input chunk `seq`.
    Sent {
        /// Its sequence number.
        seq: u64,
    },
    /// No input credit yet (or the executor has not accepted the stream):
    /// the bytes are handed back to retry later.
    Blocked(Vec<u8>),
}

/// Knobs for a submitter stream.
#[derive(Copy, Clone, Debug)]
pub struct SubmitterOptions {
    /// Time the executor has to accept.
    pub open_timeout: Duration,
    /// Slack beyond the task timeout before the submitter gives up.
    pub deadline_slack: Duration,
    /// Report a [`StallKind::Producer`] stall when the executor, holding
    /// output credit, has sent nothing (no chunk, no `End`) for this long.
    /// `None` (the default): never — a plugin may legitimately think for a
    /// long time between two chunks.
    pub stall_after: Option<Duration>,
}

impl Default for SubmitterOptions {
    fn default() -> Self {
        Self {
            open_timeout: DEFAULT_OPEN_TIMEOUT,
            deadline_slack: DEFAULT_DEADLINE_SLACK,
            stall_after: None,
        }
    }
}

/// The limits this end enforces.
#[derive(Copy, Clone, Debug)]
pub(super) struct Effective {
    pub(super) max_chunk_bytes: u64,
    max_total_bytes: u64,
    pub(super) credit_window: u32,
    input_window: u32,
}

/// The submitter's stream state machine. See the module docs.
#[derive(Debug)]
pub struct SubmitterMachine {
    task_id: TaskId,
    policy_hash: PolicyHash,
    request: [u8; 32],
    policy_kind: entangle_types::task::PolicyKind,
    /// The component the task names.
    wanted: Option<[u8; 32]>,
    /// The component that the executor says it runs.
    component: Option<[u8; 32]>,
    partial: PartialResultPolicy,
    declared: WireChannel,
    eff: Effective,
    verifier: ChunkVerifier,
    executor_key: [u8; 32],
    state: SubmitterState,
    opened: Instant,
    open_deadline: Instant,
    deadline: Instant,
    timeout_ms: u64,
    heartbeat: Option<Heartbeat>,
    /// This end can send no more pings ([`SubmitterMachine::stop_heartbeat`]).
    heartbeat_stopped: bool,
    // output (executor -> submitter)
    received: u64,
    received_bytes: u64,
    granted: u64,
    ungranted: u32,
    transcript: [u8; 32],
    buffer: VecDeque<VerifiedChunk>,
    end: Option<EndSummary>,
    // input (submitter -> executor)
    in_credit: u32,
    in_seq: u64,
    in_bytes: u64,
    in_finished: bool,
    outbox: VecDeque<Frame>,
    events: VecDeque<StreamEvent>,
    error: Option<StreamError>,
    // stalls (see `StallKind`)
    stall_after: Option<Duration>,
    /// The credit-exhaustion timeout in force (the smaller of the declared
    /// one and the executor's).
    credit_timeout: Duration,
    /// When the stream last moved: `Accepted`, a chunk, an extension, or
    /// the end of this end's input.
    last_progress: Instant,
    /// Since when the executor has had no output credit.
    zero_credit_since: Option<Instant>,
    /// The longest time in which no chunk moves
    /// (`ChannelSpec::idle_timeout_ms`).
    idle_after: Option<Duration>,
    /// When a chunk last moved in either direction, or could move again.
    last_chunk_at: Instant,
    /// When the next credit stall is reported after an `Extend` was sent:
    /// before that extension runs out at the executor (see
    /// [`SubmitterMachine::extend_stall`]). Cleared when credit returns.
    credit_stall_at: Option<Instant>,
    /// The stall being reported, until the stream moves again.
    stalled: Option<StallKind>,
    /// Stalls so far.
    stalls: u32,
    /// Producer stalls so far (credit stalls are this end's doing).
    producer_stalls: u32,
    expected_output_bytes: Option<u64>,
    minimum_useful_bytes: u64,
}

impl SubmitterMachine {
    /// Validate `task` (ATC-INT-4), check that `executor_key` — the
    /// transport-authenticated key of the executor — is allowed by its
    /// policy, and queue the `Open` frame.
    ///
    /// Nothing has been sent when this fails.
    pub fn new(
        task: &StreamingTask,
        executor_key: [u8; 32],
        options: SubmitterOptions,
        now: Instant,
    ) -> Result<Self, StreamError> {
        let envelope = validate_submit(task)?;
        check_executor_allowed(
            &task.integrity,
            &PeerId::from_public_key_bytes(&executor_key),
        )?;
        let task_bytes = *task.id.as_bytes();
        let declared = WireChannel::from(&task.channel);
        let open = OpenFrame {
            task_id: task_bytes,
            plugin: task.plugin.to_string(),
            input: task.input.clone(),
            max_input_bytes: task.max_input_bytes,
            timeout_ms: task.timeout_ms,
            channel: declared,
            partial_result: task.partial_result.into(),
            policy: envelope.canonical().to_vec(),
            policy_hash: envelope.hash(),
            component: task.component,
            resources: WireResources::from(&task.resources),
            capability: None,
        };
        let request = request_digest(&open);
        let mut machine = Self {
            task_id: task.id,
            policy_hash: envelope.hash(),
            request,
            policy_kind: task.integrity.kind(),
            wanted: task.component,
            component: None,
            partial: task.partial_result,
            declared,
            eff: Effective {
                max_chunk_bytes: declared.max_chunk_bytes,
                max_total_bytes: declared.max_total_bytes,
                credit_window: declared.credit_window,
                input_window: 0,
            },
            verifier: ChunkVerifier::new(executor_key, task_bytes, envelope.hash(), request),
            executor_key,
            state: SubmitterState::Opening,
            opened: now,
            open_deadline: now + options.open_timeout,
            deadline: now + Duration::from_millis(task.timeout_ms) + options.deadline_slack,
            timeout_ms: task.timeout_ms,
            heartbeat: None,
            heartbeat_stopped: false,
            received: 0,
            received_bytes: 0,
            granted: 0,
            ungranted: 0,
            transcript: transcript_start(&task_bytes, &envelope.hash(), &request),
            buffer: VecDeque::new(),
            end: None,
            in_credit: 0,
            in_seq: 0,
            in_bytes: 0,
            in_finished: false,
            outbox: VecDeque::new(),
            events: VecDeque::new(),
            error: None,
            stall_after: options.stall_after,
            credit_timeout: Duration::from_millis(declared.credit_exhaustion_timeout_ms),
            last_progress: now,
            zero_credit_since: None,
            idle_after: task.channel.idle_timeout_ms.map(Duration::from_millis),
            last_chunk_at: now,
            credit_stall_at: None,
            stalled: None,
            stalls: 0,
            producer_stalls: 0,
            expected_output_bytes: task.expected_output_bytes,
            minimum_useful_bytes: task.minimum_useful_bytes,
        };
        machine.outbox.push_back(Frame::Open(open));
        Ok(machine)
    }

    /// The output the task expects, if it said (`StreamingTask::
    /// expected_output_bytes`).
    pub const fn expected_output_bytes(&self) -> Option<u64> {
        self.expected_output_bytes
    }

    /// The least output worth keeping from an interrupted stream
    /// (`StreamingTask::minimum_useful_bytes`).
    pub const fn minimum_useful_bytes(&self) -> u64 {
        self.minimum_useful_bytes
    }

    /// Stalls observed so far.
    pub const fn stalls(&self) -> u32 {
        self.stalls
    }

    /// The stall being reported, if the stream has not moved since.
    pub const fn stalled(&self) -> Option<StallKind> {
        self.stalled
    }

    /// Output credits the executor holds, as this end accounts them.
    fn executor_credit(&self) -> u64 {
        (u64::from(self.eff.credit_window) + self.granted).saturating_sub(self.received)
    }

    /// Ask the executor to extend its stall timeout by `by` (an `Extend`
    /// frame), and report the next stall before that extension runs out.
    /// No-op unless the stream is active.
    ///
    /// The executor grants at most [`MAX_STALL_EXTENSION`] per frame, from
    /// when the frame arrives. The next credit stall is therefore reported
    /// a margin (a quarter of the grant, at most 30 s) **before** the
    /// granted time is up — not a whole credit-exhaustion timeout later,
    /// which would be at or after the executor's cancellation — so a
    /// further extension, if the reaction allows one, lands in time.
    pub fn extend_stall(&mut self, by: Duration, now: Instant) {
        if self.state != SubmitterState::Active {
            return;
        }
        self.outbox.push_back(Frame::Extend {
            ms: u64::try_from(by.as_millis()).unwrap_or(u64::MAX),
        });
        self.stalled = None;
        self.last_progress = now;
        if self.zero_credit_since.is_some() {
            self.zero_credit_since = Some(now);
            let granted = by.min(MAX_STALL_EXTENSION);
            let margin = (granted / 4).min(Duration::from_secs(30));
            self.credit_stall_at = Some(now + (granted - margin));
        }
    }

    /// When a credit stall is due, if the executor has no credit.
    fn credit_stall_due(&self) -> Option<Instant> {
        let z = self.zero_credit_since?;
        Some(self.credit_stall_at.unwrap_or(z + self.credit_timeout))
    }

    /// Whether a producer stall can be told apart from the executor
    /// waiting for this end: only once all input has been sent — before
    /// that, an executor holding credit and sending nothing may simply be
    /// waiting for the next input (a multi-turn stream), and blaming it
    /// for the submitter's pace would be wrong.
    fn producer_stall_possible(&self) -> bool {
        self.in_finished && self.executor_credit() > 0
    }

    /// The scheduler preempts the stream (spec §7.1 `Stalled → Cancelled`):
    /// queue `Cancel` and close with [`StreamError::Preempted`].
    pub fn preempt(&mut self, kind: StallKind, waited: Duration, reassign: bool) {
        if !self.is_terminal() {
            self.outbox.push_back(Frame::Cancel {
                reason: Reason::Cancelled,
            });
            self.close(StreamError::Preempted {
                kind,
                waited_ms: u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
                reassign,
            });
        }
    }

    /// When the stream is cancelled as idle, unless a chunk moves before.
    /// Never while the executor has no credit: this end holds it back then,
    /// which the stall timers watch.
    fn idle_deadline(&self) -> Option<Instant> {
        if self.state != SubmitterState::Active || self.executor_credit() == 0 {
            return None;
        }
        Some(self.last_chunk_at + self.idle_after?)
    }

    /// When the current stall timers fire, if any.
    fn stall_deadline(&self) -> Option<Instant> {
        if self.state != SubmitterState::Active || self.stalled.is_some() {
            return None;
        }
        let credit = self.credit_stall_due();
        let producer = self
            .stall_after
            .filter(|_| self.producer_stall_possible())
            .map(|after| self.last_progress + after);
        match (credit, producer) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Report a stall due at `now`, once per episode.
    fn check_stall(&mut self, now: Instant) {
        if self.state != SubmitterState::Active || self.stalled.is_some() {
            return;
        }
        let credit = self
            .zero_credit_since
            .filter(|_| self.credit_stall_due().is_some_and(|at| now >= at))
            .map(|z| (StallKind::Credit, now.saturating_duration_since(z)));
        let producer = self
            .stall_after
            .filter(|after| self.producer_stall_possible() && now >= self.last_progress + *after)
            .map(|_| {
                (
                    StallKind::Producer,
                    now.saturating_duration_since(self.last_progress),
                )
            });
        if let Some((kind, waited)) = credit.or(producer) {
            self.stalled = Some(kind);
            self.stalls += 1;
            if kind == StallKind::Producer {
                self.producer_stalls += 1;
            }
            let report = StallReport {
                task_id: self.task_id,
                executor: PeerId::from_public_key_bytes(&self.executor_key),
                kind,
                chunks: self.received,
                bytes: self.received_bytes,
                waited,
                count: self.stalls,
                producer_count: self.producer_stalls,
            };
            tracing::warn!(
                target: super::STREAM_TRACE_TARGET,
                event = "StalledEvent",
                observed_by = "submitter",
                task = %report.task_id,
                peer_id = %report.executor,
                stall = kind.as_str(),
                chunks = report.chunks,
                bytes = report.bytes,
                waited_ms = waited.as_millis() as u64,
                "stream stalled"
            );
            self.events.push_back(StreamEvent::StallDetected(report));
        }
    }

    /// What a capability token for this stream must be bound to:
    /// [`crate::capability::stream_binding`] of its task id, sealed policy
    /// hash and [`request_digest`].
    pub fn capability_binding(&self) -> [u8; 32] {
        crate::capability::stream_binding(self.task_id.as_bytes(), &self.policy_hash, &self.request)
    }

    /// Put the per-request capability token on the queued `Open` frame.
    /// Does nothing once the `Open` has been sent.
    pub fn attach_capability(&mut self, token: Vec<u8>) {
        if let Some(Frame::Open(open)) = self.outbox.front_mut() {
            open.capability = Some(token);
        }
    }

    /// Current state.
    pub const fn state(&self) -> SubmitterState {
        self.state
    }

    /// `true` once the stream ended or closed.
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self.state,
            SubmitterState::Ended | SubmitterState::Closed(_)
        )
    }

    /// Why the stream closed, if it closed abnormally.
    pub const fn error(&self) -> Option<&StreamError> {
        self.error.as_ref()
    }

    /// The task id.
    pub const fn task_id(&self) -> TaskId {
        self.task_id
    }

    /// The sealed policy hash.
    pub const fn policy_hash(&self) -> PolicyHash {
        self.policy_hash
    }

    /// [`request_digest`] of the `Open` frame this stream sent: what every
    /// chunk and `End` signature commits to.
    pub const fn request_digest(&self) -> [u8; 32] {
        self.request
    }

    /// The task's integrity policy variant (for reputation bookkeeping).
    pub const fn policy_kind(&self) -> entangle_types::task::PolicyKind {
        self.policy_kind
    }

    /// The task's partial-result policy.
    pub const fn partial_result(&self) -> PartialResultPolicy {
        self.partial
    }

    /// The executor's transport-authenticated public key.
    pub const fn executor_key(&self) -> [u8; 32] {
        self.executor_key
    }

    /// Chunks received (and verified) so far.
    pub const fn chunks_received(&self) -> u64 {
        self.received
    }

    /// Bytes received (and verified) so far.
    pub const fn bytes_received(&self) -> u64 {
        self.received_bytes
    }

    /// The transcript hash over the chunks received so far.
    pub const fn transcript(&self) -> [u8; 32] {
        self.transcript
    }

    /// Input credits left.
    pub const fn input_credit(&self) -> u32 {
        self.in_credit
    }

    /// Handle one frame from the executor.
    ///
    /// `Err` means the frame was a violation (or a forged / oversized chunk)
    /// and the stream is now closed, with an `Error` frame queued. Frames
    /// after the stream is terminal are ignored.
    pub fn on_frame(&mut self, frame: Frame, now: Instant) -> Result<(), StreamError> {
        if self.is_terminal() {
            return Ok(());
        }
        match (self.state, frame) {
            (_, Frame::Error { reason, message }) => {
                self.close(StreamError::PeerAborted {
                    by: Side::Executor,
                    reason,
                    message,
                });
                Ok(())
            }
            (SubmitterState::Opening, Frame::Accepted(a)) => self.on_accepted(a, now),
            (SubmitterState::Active, Frame::Chunk(c)) => {
                self.on_chunk(c)?;
                self.last_progress = now;
                self.last_chunk_at = now;
                self.on_progress();
                if self.stalled == Some(StallKind::Producer) {
                    self.stalled = None;
                }
                if self.executor_credit() == 0 && self.zero_credit_since.is_none() {
                    self.zero_credit_since = Some(now);
                }
                Ok(())
            }
            (SubmitterState::Active, Frame::End(e)) => self.on_end(e),
            (SubmitterState::Active, Frame::Credit { n }) => {
                let balance = u64::from(self.in_credit) + u64::from(n);
                if balance > u64::from(self.eff.input_window) {
                    return Err(self.fail(StreamError::CreditViolation {
                        by: Side::Executor,
                        detail: format!(
                            "granted {n} input credits with {} outstanding: the window is {}",
                            self.in_credit, self.eff.input_window
                        ),
                    }));
                }
                // Lossless: `balance <= input_window: u32`.
                self.in_credit = balance as u32;
                Ok(())
            }
            (SubmitterState::Active, Frame::Ping { seq, ts_ms }) => {
                self.outbox.push_back(Frame::Pong { seq, ts_ms });
                Ok(())
            }
            (SubmitterState::Active, Frame::Pong { seq, .. }) => {
                if let Some(hb) = self.heartbeat.as_mut() {
                    hb.on_pong(seq, now);
                }
                Ok(())
            }
            (state, other) => {
                let detail = format!("unexpected {} frame while {state:?}", other.name());
                Err(self.fail(StreamError::Protocol {
                    by: Side::Executor,
                    detail,
                }))
            }
        }
    }

    /// The transport refused a frame whose header declared `declared` bytes:
    /// over [`SubmitterMachine::frame_cap`] from the header alone, or over
    /// [`SubmitterMachine::data_frame_cap`] once its first bytes showed it
    /// is a chunk. The executor tried to send a chunk over a cap. Closes the
    /// stream; nothing was allocated for the frame's body.
    pub fn on_oversized_frame(&mut self, declared: u64) -> StreamError {
        let chunk_cap = self.eff.max_chunk_bytes + CHUNK_FRAME_OVERHEAD as u64;
        let payload = declared.saturating_sub(CHUNK_FRAME_OVERHEAD as u64);
        let error = if declared > chunk_cap {
            StreamError::ChunkSizeExceeded {
                limit: self.eff.max_chunk_bytes,
                actual: payload,
            }
        } else {
            StreamError::StreamBytesExceeded {
                limit: self.eff.max_total_bytes,
                attempted: self.received_bytes.saturating_add(payload),
            }
        };
        self.fail(error)
    }

    /// The largest frame the executor may send next, enforced by the
    /// transport from the frame header: one chunk of at most the budget left
    /// in `max_total_bytes`, or a control frame.
    pub fn frame_cap(&self) -> usize {
        self.data_frame_cap().max(CONTROL_FRAME_MAX)
    }

    /// The largest `Chunk` frame the executor may send next: one chunk of at
    /// most the budget left. Unlike [`SubmitterMachine::frame_cap`] it is
    /// not raised to the control-frame bound, so the transport refuses a
    /// small chunk that would cross `max_total_bytes` as soon as it sees the
    /// frame is a chunk ([`super::frame::is_data_frame_prefix`]), before
    /// reading its body.
    pub fn data_frame_cap(&self) -> usize {
        let left = self.eff.max_total_bytes.saturating_sub(self.received_bytes);
        let chunk = self.eff.max_chunk_bytes.min(left);
        usize::try_from(chunk)
            .unwrap_or(usize::MAX)
            .saturating_add(CHUNK_FRAME_OVERHEAD)
    }

    /// The next verified chunk for the application. Consuming one grants the
    /// executor credit back (batched, see [`grant_threshold`]).
    ///
    /// Chunks received before the stream closed are always delivered first;
    /// the terminal status follows them.
    pub fn next_chunk(&mut self, now: Instant) -> ChunkPoll {
        if let Some(chunk) = self.buffer.pop_front() {
            if self.state == SubmitterState::Active {
                self.ungranted += 1;
                if self.ungranted >= grant_threshold(self.eff.credit_window) {
                    let n = self.ungranted;
                    self.outbox.push_back(Frame::Credit { n });
                    self.granted += u64::from(n);
                    self.ungranted = 0;
                    // The executor has credit again.
                    if self.zero_credit_since.take().is_some() {
                        self.last_chunk_at = now;
                    }
                    self.credit_stall_at = None;
                    if self.stalled == Some(StallKind::Credit) {
                        self.stalled = None;
                    }
                }
            }
            return ChunkPoll::Chunk(chunk);
        }
        match self.state {
            SubmitterState::Ended => match &self.end {
                Some(end) => ChunkPoll::Ended(end.clone()),
                None => ChunkPoll::Closed(StreamError::Closed(Reason::EndOfStream)),
            },
            SubmitterState::Closed(r) => {
                ChunkPoll::Closed(self.error.clone().unwrap_or(StreamError::Closed(r)))
            }
            SubmitterState::Opening | SubmitterState::Active => ChunkPoll::Pending,
        }
    }

    /// Queue one input chunk for the executor, or hand it back if there is no
    /// input credit yet.
    ///
    /// Input over the stream's own limits is refused locally (the stream
    /// stays open): this end does not send what the other end would have to
    /// abort on. The total counts the output received so far. Output that is
    /// still on the way can make the executor refuse input that passes here.
    pub fn send_input(&mut self, bytes: Vec<u8>, now: Instant) -> Result<InputSend, StreamError> {
        match self.state {
            SubmitterState::Ended => return Err(StreamError::Closed(Reason::EndOfStream)),
            SubmitterState::Closed(r) => return Err(StreamError::Closed(r)),
            SubmitterState::Opening => return Ok(InputSend::Blocked(bytes)),
            SubmitterState::Active => {}
        }
        if self.in_finished {
            return Err(StreamError::Protocol {
                by: Side::Submitter,
                detail: "input sent after finish_input".into(),
            });
        }
        let len = bytes.len() as u64;
        if len > self.eff.max_chunk_bytes {
            return Err(StreamError::ChunkSizeExceeded {
                limit: self.eff.max_chunk_bytes,
                actual: len,
            });
        }
        let sent = self.in_bytes.saturating_add(len);
        let attempted = sent.saturating_add(self.received_bytes);
        if attempted > self.eff.max_total_bytes {
            return Err(StreamError::StreamBytesExceeded {
                limit: self.eff.max_total_bytes,
                attempted,
            });
        }
        if self.in_credit == 0 {
            return Ok(InputSend::Blocked(bytes));
        }
        let seq = self.in_seq;
        self.outbox
            .push_back(Frame::Input(InputFrame { seq, bytes }));
        self.in_credit -= 1;
        self.in_seq += 1;
        self.in_bytes = sent;
        self.last_chunk_at = now;
        Ok(InputSend::Sent { seq })
    }

    /// Tell the executor no more input follows (at `now`: the executor has
    /// its last input from then on, and a producer stall is counted from
    /// then at the earliest). `Ok(false)` while the stream is still opening
    /// (retry after `Accepted`); idempotent once sent.
    pub fn finish_input(&mut self, now: Instant) -> Result<bool, StreamError> {
        match self.state {
            SubmitterState::Opening => Ok(false),
            SubmitterState::Active => {
                if !self.in_finished {
                    self.in_finished = true;
                    self.last_progress = self.last_progress.max(now);
                    self.outbox.push_back(Frame::InputEnd {
                        chunks: self.in_seq,
                        bytes: self.in_bytes,
                    });
                }
                Ok(true)
            }
            // The output already ended: nothing will read more input.
            SubmitterState::Ended => Ok(true),
            SubmitterState::Closed(r) => Err(StreamError::Closed(r)),
        }
    }

    /// Cancel the stream: queue `Cancel` and close.
    pub fn cancel(&mut self) {
        if !self.is_terminal() {
            self.outbox.push_back(Frame::Cancel {
                reason: Reason::Cancelled,
            });
            self.close(StreamError::Cancelled {
                by: Side::Submitter,
            });
        }
    }

    /// Close the stream because the executor is no longer trusted: queue
    /// `Cancel`, which tells it nothing about the reason. Chunks verified so
    /// far are still handed out.
    pub fn end_trust(&mut self, error: StreamError) {
        if !self.is_terminal() {
            self.outbox.push_back(Frame::Cancel {
                reason: Reason::Cancelled,
            });
            self.close(error);
        }
    }

    /// Close the stream because of `error`, telling the executor why.
    pub fn fail(&mut self, error: StreamError) -> StreamError {
        if !self.is_terminal() {
            self.outbox
                .push_back(Frame::error(error.reason(), error.to_string()));
            self.close(error.clone());
        }
        error
    }

    /// The transport under the stream failed or ended early.
    pub fn on_transport_lost(&mut self, detail: String) {
        if !self.is_terminal() {
            self.close(StreamError::Transport(detail));
        }
    }

    /// When the machine next needs [`SubmitterMachine::on_timeout`].
    pub fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            SubmitterState::Opening => Some(self.open_deadline.min(self.deadline)),
            SubmitterState::Active => {
                let next = self
                    .heartbeat
                    .as_ref()
                    .map_or(self.deadline, |hb| hb.deadline().min(self.deadline));
                [self.stall_deadline(), self.idle_deadline()]
                    .into_iter()
                    .flatten()
                    .chain([next])
                    .min()
            }
            SubmitterState::Ended | SubmitterState::Closed(_) => None,
        }
    }

    /// Run every timer due at `now`.
    pub fn on_timeout(&mut self, now: Instant) {
        if self.is_terminal() {
            return;
        }
        if self.state == SubmitterState::Opening && now >= self.open_deadline {
            let waited = now.saturating_duration_since(self.opened);
            self.fail(StreamError::Timeout {
                after_ms: u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
            });
            return;
        }
        if now >= self.deadline {
            self.fail(StreamError::Timeout {
                after_ms: self.timeout_ms,
            });
            return;
        }
        if let (Some(after), Some(true)) =
            (self.idle_after, self.idle_deadline().map(|at| now >= at))
        {
            self.outbox.push_back(Frame::Cancel {
                reason: Reason::Cancelled,
            });
            self.close(StreamError::IdleTimeout {
                after_ms: u64::try_from(after.as_millis()).unwrap_or(u64::MAX),
            });
            return;
        }
        self.check_stall(now);
        let beat = self.heartbeat.as_mut().and_then(|hb| hb.on_tick(now));
        match beat {
            Some(Beat::Ping { seq, ts_ms }) => self.outbox.push_back(Frame::Ping { seq, ts_ms }),
            Some(Beat::PeerLost { missed }) => {
                self.fail(StreamError::PeerLost { missed });
            }
            None => {}
        }
    }

    /// The executor showed that it is alive, in a way that counts like a
    /// `Pong` ([`Heartbeat::on_progress`]). Called for every verified chunk;
    /// the driver calls it for a `Ping` that arrives while this end's data
    /// frames are still on their way.
    pub fn on_progress(&mut self) {
        if let Some(hb) = self.heartbeat.as_mut() {
            hb.on_progress();
        }
    }

    /// Stop pinging the executor, and stop counting missed pongs: this end's
    /// write side is gone, so no ping can leave.
    pub fn stop_heartbeat(&mut self) {
        self.heartbeat = None;
        self.heartbeat_stopped = true;
    }

    /// The interval at which this end pings the executor.
    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_millis(u64::from(self.declared.heartbeat_ms))
    }

    /// The limits this end enforces on what it receives.
    pub(super) const fn receive_limits(&self) -> Effective {
        self.eff
    }

    /// Next frame to send.
    pub fn poll_transmit(&mut self) -> Option<Frame> {
        self.outbox.pop_front()
    }

    /// BLAKE3 of the component that the executor says it runs, once it has
    /// accepted the stream.
    pub const fn component(&self) -> Option<[u8; 32]> {
        self.component
    }

    /// Next event to report.
    pub fn poll_event(&mut self) -> Option<StreamEvent> {
        self.events.pop_front()
    }

    // ── internals ────────────────────────────────────────────────────────

    fn close(&mut self, error: StreamError) {
        let reason = error.reason();
        self.state = SubmitterState::Closed(reason);
        self.error = Some(error);
        self.events.push_back(StreamEvent::Closed {
            task_id: self.task_id,
            reason,
        });
    }

    fn violation(&mut self, detail: String) -> StreamError {
        self.fail(StreamError::Protocol {
            by: Side::Executor,
            detail,
        })
    }

    fn on_accepted(&mut self, a: AcceptedFrame, now: Instant) -> Result<(), StreamError> {
        if a.observed_policy_hash != self.policy_hash {
            return Err(self.fail(StreamError::PolicyHashMismatch {
                expected: self.policy_hash.to_hex(),
                observed: a.observed_policy_hash.to_hex(),
            }));
        }
        if self.wanted.is_some_and(|wanted| wanted != a.component) {
            return Err(self.fail(StreamError::ComponentMismatch {
                executor: PeerId::from_public_key_bytes(&self.executor_key).to_hex(),
                expected: self.wanted.map(hex::encode).unwrap_or_default(),
                reported: hex::encode(a.component),
            }));
        }
        self.component = Some(a.component);
        if a.input_window == 0 || a.input_window > MAX_INPUT_WINDOW {
            return Err(self.violation(format!(
                "Accepted with an input window of {} (must be 1..={MAX_INPUT_WINDOW})",
                a.input_window
            )));
        }
        if a.channel.credit_window == 0
            || a.channel.max_chunk_bytes == 0
            || a.channel.max_total_bytes == 0
        {
            return Err(self.violation("Accepted with a zero channel limit".into()));
        }
        // An executor may only lower limits. Whatever it claims, this end
        // enforces the smaller of the two, so an executor that "raises" a
        // limit gains nothing.
        self.eff = Effective {
            max_chunk_bytes: self.declared.max_chunk_bytes.min(a.channel.max_chunk_bytes),
            max_total_bytes: self.declared.max_total_bytes.min(a.channel.max_total_bytes),
            credit_window: self.declared.credit_window.min(a.channel.credit_window),
            input_window: a.input_window,
        };
        self.in_credit = a.input_window;
        self.state = SubmitterState::Active;
        self.credit_timeout = Duration::from_millis(
            self.declared
                .credit_exhaustion_timeout_ms
                .min(a.channel.credit_exhaustion_timeout_ms),
        );
        self.last_progress = now;
        self.last_chunk_at = now;
        let mut hb = Heartbeat::new(self.heartbeat_interval(), now);
        if let Some(Beat::Ping { seq, ts_ms }) = hb.on_tick(now) {
            self.outbox.push_back(Frame::Ping { seq, ts_ms });
        }
        if !self.heartbeat_stopped {
            self.heartbeat = Some(hb);
        }
        Ok(())
    }

    fn on_chunk(&mut self, c: ChunkFrame) -> Result<(), StreamError> {
        // 1. size — the DoS guards, before anything costs CPU.
        let len = c.bytes.len() as u64;
        if len > self.eff.max_chunk_bytes {
            return Err(self.fail(StreamError::ChunkSizeExceeded {
                limit: self.eff.max_chunk_bytes,
                actual: len,
            }));
        }
        let attempted = self.received_bytes.saturating_add(len);
        if attempted > self.eff.max_total_bytes {
            return Err(self.fail(StreamError::StreamBytesExceeded {
                limit: self.eff.max_total_bytes,
                attempted,
            }));
        }
        let allowance = chunk_allowance(self.eff.max_total_bytes);
        if self.received >= allowance {
            return Err(self.fail(StreamError::TooManyChunks { limit: allowance }));
        }
        // 2. credit.
        let allowed = u64::from(self.eff.credit_window) + self.granted;
        if self.received >= allowed {
            return Err(self.fail(StreamError::CreditViolation {
                by: Side::Executor,
                detail: format!(
                    "chunk {} sent without credit (window {}, granted {})",
                    c.seq, self.eff.credit_window, self.granted
                ),
            }));
        }
        // 3. sequence.
        if c.seq != self.received {
            let detail = if c.seq < self.received {
                format!(
                    "replayed chunk: sequence {} was already received (expected {})",
                    c.seq, self.received
                )
            } else {
                format!(
                    "out-of-order chunk: expected sequence {}, got {}",
                    self.received, c.seq
                )
            };
            return Err(self.fail(StreamError::BadChunkSignature {
                seq: c.seq,
                executor: self.verifier.executor().to_hex(),
                detail,
            }));
        }
        // 4. signature, against the transport-authenticated key.
        let hash = *blake3::hash(&c.bytes).as_bytes();
        if let Err(e) = self.verifier.verify_chunk(c.seq, &hash, &c.signature) {
            return Err(self.fail(e));
        }
        self.transcript = transcript_next(&self.transcript, c.seq, &hash);
        self.received += 1;
        self.received_bytes = attempted;
        self.buffer.push_back(VerifiedChunk {
            seq: c.seq,
            bytes: c.bytes,
            signature: c.signature,
        });
        Ok(())
    }

    fn on_end(&mut self, e: EndFrame) -> Result<(), StreamError> {
        if e.chunks != self.received || e.bytes != self.received_bytes {
            return Err(self.fail(StreamError::BadEnd(format!(
                "End claims {} chunks / {} bytes, {} / {} were received",
                e.chunks, e.bytes, self.received, self.received_bytes
            ))));
        }
        if e.transcript != self.transcript {
            return Err(self.fail(StreamError::BadEnd(
                "End transcript hash does not match the chunks received".into(),
            )));
        }
        if let Err(err) = self
            .verifier
            .verify_end(e.chunks, e.bytes, &e.transcript, &e.signature)
        {
            return Err(self.fail(err));
        }
        self.end = Some(EndSummary {
            chunks: e.chunks,
            bytes: e.bytes,
            transcript: e.transcript,
            signature: e.signature,
        });
        self.state = SubmitterState::Ended;
        self.events.push_back(StreamEvent::Closed {
            task_id: self.task_id,
            reason: Reason::EndOfStream,
        });
        Ok(())
    }
}
