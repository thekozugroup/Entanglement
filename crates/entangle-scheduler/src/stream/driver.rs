//! Async drivers: the pure state machines on real time, over a real
//! [`StreamIo`] — an iroh [`FramedStream`](entangle_mesh_iroh::FramedStream),
//! a tailnet [`SealedStream`](entangle_mesh_tailscale::SealedStream), or an
//! in-memory duplex.
//!
//! Each driver owns one stream and runs three things:
//!
//! * a **reader** task, reading one frame at a time under the per-frame caps
//!   the machine computes ([`ExecutorMachine::data_frame_cap`] /
//!   [`SubmitterMachine::data_frame_cap`] for chunk frames, the
//!   control-frame bound for the rest) — so an oversized chunk is refused
//!   from its header and kind, before its body is read or allocated;
//! * a **writer** task behind two small bounded queues, so a peer that stops
//!   reading blocks the writer, never the timers: heartbeats, stall
//!   detection and the wall-clock deadline keep running. Heartbeat and
//!   credit frames ([`Frame::is_urgent`]) have their own queue, which the
//!   writer always drains first: a `Pong` waits for at most the frame being
//!   written, never for every chunk queued for a slow link;
//! * the **loop** itself, which feeds frames, timer expiries and
//!   application requests into the machine and moves the frames it emits to
//!   the writer.
//!
//! On the executor, a plugin chunk is acknowledged — and the guest's
//! `yield-chunk` returns — only once the machine has signed it under credit
//! **and** the writer queue had room for it, so backpressure reaches the
//! plugin from the submitter's consumption and from the network alike.
//!
//! When a stream ends, each side flushes, finishes its send half, and waits
//! for the other side to finish too, so a final `End`, `Error` or `Cancel` is
//! delivered rather than cut off. An executor whose plugin is done keeps
//! sending for as long as frames move (`closing.rs`); every other close takes
//! a few seconds at most ([`LINGER`]).
//!
//! On a slow link this end's own `Ping` waits behind its data, and so does
//! the answer to it. What a peer cannot send unless it is alive therefore
//! counts like a `Pong`: a chunk, an input chunk, a grant of credit, and a
//! `Ping` that arrives while this end's data frames are still being written,
//! or can still be on their way after the transport took them (`transit.rs`).
//!
//! On the submitter, a write that fails does not end the stream by itself:
//! frames the executor sent before it went away are read first, for as long
//! as chunks keep arriving within three heartbeats of each other.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use entangle_host::{PluginChunk, StreamInput, StreamPortDriver};
use entangle_mesh_iroh::MeshConn;
use entangle_types::peer_id::PeerId;
use entangle_types::task::{PartialResultPolicy, StreamingTask, TaskId};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use super::closing::{close_stream, patience, CloseMode, Closing};
use super::error::{Reason, Side, StreamError};
use super::executor::{ExecutorMachine, InputPoll, SendOutcome};
use super::frame::{
    decode_frame, encode_frame_owned, is_data_frame_prefix, Frame, CHUNK_FRAME_OVERHEAD,
    CONTROL_FRAME_MAX, FRAME_KIND_PREFIX,
};
use super::heartbeat::MISSED_PONGS_LIMIT;
use super::partial::{finalize, StreamContext, StreamOutcome, StreamResult};
use super::submitter::{ChunkPoll, InputSend, SubmitterMachine, SubmitterOptions, VerifiedChunk};
use super::transit::InTransit;
use super::trust::{StreamTrust, TrustTimer};
use super::StreamEvent;
use crate::remote::PeerAllowlist;
use crate::reputation::{ReputationReason, ReputationStore};
use crate::transport::{FrameError, FrameRecv, FrameSend, StreamIo};

/// Data frames the writer queue holds before the loop stops taking new
/// plugin chunks.
const WRITE_QUEUE: usize = 8;

/// Urgent frames (heartbeat, credit) the writer's priority queue holds.
const URGENT_QUEUE: usize = 32;

/// Frames waiting for the writer queue beyond which the peer is treated as
/// gone (it has stopped reading while still sending, e.g. a ping flood).
pub(super) const MAX_PENDING_FRAMES: usize = 1024;

/// How long a side that has nothing more to deliver waits for its last frames
/// to be written, and then for the other side to finish, before closing.
pub const LINGER: Duration = Duration::from_secs(2);

/// A wake-up far enough away to mean "no timer".
const IDLE: Duration = Duration::from_secs(3600);

// ── reader / writer ─────────────────────────────────────────────────────────

pub(super) enum ReadItem {
    Frame(Vec<u8>),
    Eof,
    /// A data frame (or one refused from its header alone) over its cap.
    TooLarge(u64),
    /// A control frame over the control-frame bound.
    ControlTooLarge(u64),
    Failed(String),
}

/// Read frames in lockstep with the loop: each read waits for the data-frame
/// cap the loop computed **after** processing the previous frame, so the
/// cap always reflects the bytes already received (a reader running one
/// frame ahead would check the next header against a stale, larger budget).
///
/// A chunk / input frame is held to that cap, every other frame to
/// [`CONTROL_FRAME_MAX`]; which one a frame is, the reader learns from the
/// header and the two bytes after it, before reading the rest.
pub(super) fn spawn_reader(
    mut recv: Box<dyn FrameRecv>,
    first_data_cap: usize,
) -> (
    mpsc::Receiver<ReadItem>,
    mpsc::Sender<usize>,
    JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(1);
    let (cap_tx, mut cap_rx) = mpsc::channel::<usize>(1);
    let _ = cap_tx.try_send(first_data_cap);
    let task = tokio::spawn(async move {
        while let Some(data_cap) = cap_rx.recv().await {
            // `None`: refused from the header, before the kind was seen.
            let mut data_frame = None;
            let mut classify = |prefix: &[u8]| {
                let data = is_data_frame_prefix(prefix);
                data_frame = Some(data);
                if data {
                    data_cap
                } else {
                    CONTROL_FRAME_MAX
                }
            };
            let read = recv
                .recv_capped_by(
                    data_cap.max(CONTROL_FRAME_MAX),
                    FRAME_KIND_PREFIX,
                    &mut classify,
                )
                .await;
            let item = match read {
                Ok(Some(bytes)) => ReadItem::Frame(bytes),
                Ok(None) => ReadItem::Eof,
                Err(FrameError::TooLarge { declared, .. }) => match data_frame {
                    Some(false) => ReadItem::ControlTooLarge(declared),
                    Some(true) | None => ReadItem::TooLarge(declared),
                },
                Err(e) => ReadItem::Failed(e.to_string()),
            };
            let last = !matches!(item, ReadItem::Frame(_));
            if tx.send(item).await.is_err() || last {
                return;
            }
        }
    });
    (rx, cap_tx, task)
}

/// What the writer task has written so far.
#[derive(Copy, Clone, Debug, Default)]
pub(super) struct WriteProgress {
    /// Frames of both queues.
    pub(super) frames: u64,
    /// Frames of the data queue.
    pub(super) data: u64,
    /// When the last frame of the data queue was written.
    pub(super) last_data: Option<Instant>,
}

/// The writer task and its two queues: urgent frames go out before any
/// queued data frame; within each queue, order is kept.
pub(super) struct Writing {
    pub(super) urgent: mpsc::Sender<Vec<u8>>,
    pub(super) data: mpsc::Sender<Vec<u8>>,
    pub(super) progress: watch::Receiver<WriteProgress>,
    /// Frames handed to the data queue.
    pub(super) handed: u64,
    /// The frames of the data queue that the peer has not confirmed.
    in_transit: InTransit,
    /// Set: the writer drops the chunks that are still in its queue.
    pub(super) withhold: Arc<AtomicBool>,
    /// Aborted when dropped: what was not written by then is not sent.
    pub(super) task: AbortOnDrop<()>,
}

impl Writing {
    /// Send nothing of the output any more: trust in the peer ended. The
    /// frame that is being written, and what the transport has already taken,
    /// can still arrive there.
    fn withhold_chunks(&self, out: &mut Outbound) {
        *out = Outbound::default();
        self.withhold.store(true, Ordering::Release);
    }

    /// Queue `frame` in `out`. For a `Ping`, note how much data was written
    /// before it.
    fn queue(&mut self, frame: Frame, out: &mut Outbound) -> Result<(), StreamError> {
        if let Frame::Ping { seq, .. } = &frame {
            let written = self.progress.borrow().data;
            self.in_transit.ping(*seq, written);
        }
        out.push(frame)
    }

    /// `true` when `frame` is a `Ping` that counts like a `Pong`: this end's
    /// data is still on its way, so its own pings, or the answers to them,
    /// can be waiting behind it.
    ///
    /// Without that condition, a peer whose pongs are lost could keep a
    /// stream open with pings alone.
    fn ping_counts(
        &self,
        frame: &Frame,
        out: &Outbound,
        heartbeat: Duration,
        now: Instant,
    ) -> bool {
        matches!(frame, Frame::Ping { .. }) && self.data_moves(out, heartbeat, now)
    }

    /// While data frames wait to be written: `true` if the writer has
    /// completed one within the last three heartbeats. A transport that takes
    /// no more data does not look alive.
    ///
    /// Once the transport has taken all of them: `true` for as long as the
    /// unconfirmed ones may need on a slow link ([`InTransit`]).
    fn data_moves(&self, out: &Outbound, heartbeat: Duration, now: Instant) -> bool {
        let progress = *self.progress.borrow();
        if out.data.is_empty() && progress.data >= self.handed {
            return self.in_transit.may_be_moving(now);
        }
        progress
            .last_data
            .is_some_and(|at| now.saturating_duration_since(at) <= heartbeat * MISSED_PONGS_LIMIT)
    }
}

pub(super) fn spawn_writer(mut send: Box<dyn FrameSend>) -> Writing {
    let (urgent, mut urgent_rx) = mpsc::channel::<Vec<u8>>(URGENT_QUEUE);
    let (data, mut data_rx) = mpsc::channel::<Vec<u8>>(WRITE_QUEUE);
    let (report, progress) = watch::channel(WriteProgress::default());
    let withhold = Arc::new(AtomicBool::new(false));
    let withheld = Arc::clone(&withhold);
    let task = tokio::spawn(async move {
        loop {
            let (frame, is_data) = tokio::select! {
                biased;
                Some(frame) = urgent_rx.recv() => (frame, false),
                Some(frame) = data_rx.recv() => (frame, true),
                else => break,
            };
            let skip = is_data
                && withheld.load(Ordering::Acquire)
                && frame
                    .get(..FRAME_KIND_PREFIX)
                    .is_some_and(is_data_frame_prefix);
            if !skip {
                if let Err(e) = send.send(&frame).await {
                    tracing::debug!(target: super::STREAM_TRACE_TARGET, error = %e, "stream writer stopped");
                    return;
                }
            }
            report.send_modify(|p| {
                p.frames += 1;
                if is_data {
                    p.data += 1;
                    p.last_data = Some(Instant::now());
                }
            });
        }
        let _ = send.finish().await;
    });
    Writing {
        urgent,
        data,
        progress,
        handed: 0,
        in_transit: InTransit::default(),
        withhold,
        task: AbortOnDrop(task),
    }
}

/// The reader task and its two channels.
pub(super) struct Reading {
    pub(super) rx: mpsc::Receiver<ReadItem>,
    pub(super) caps: mpsc::Sender<usize>,
    pub(super) task: JoinHandle<()>,
}

/// Encoded frames waiting for room in the writer's queues.
#[derive(Default)]
pub(super) struct Outbound {
    pub(super) urgent: VecDeque<Vec<u8>>,
    pub(super) data: VecDeque<Vec<u8>>,
}

impl Outbound {
    /// Encode `frame` onto the queue its kind belongs to.
    pub(super) fn push(&mut self, frame: Frame) -> Result<(), StreamError> {
        let urgent = frame.is_urgent();
        let bytes = encode_frame_owned(frame)?;
        if urgent {
            self.urgent.push_back(bytes);
        } else {
            self.data.push_back(bytes);
        }
        Ok(())
    }

    pub(super) fn len(&self) -> usize {
        self.urgent.len() + self.data.len()
    }
}

/// Wait until `deadline` (or effectively forever without one).
pub(super) async fn sleep_until(deadline: Option<Instant>) {
    let at = deadline.unwrap_or_else(|| Instant::now() + IDLE);
    tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await;
}

// ── executor ────────────────────────────────────────────────────────────────

/// What an executor stream did.
#[derive(Clone, Debug)]
pub struct ExecutorReport {
    /// The task.
    pub task_id: TaskId,
    /// `Ok` when the plugin finished and the signed `End` was sent.
    pub outcome: Result<(), StreamError>,
    /// Chunks sent.
    pub chunks_sent: u64,
    /// Chunk bytes sent.
    pub bytes_sent: u64,
    /// Every event the stream reported, in order.
    pub events: Vec<StreamEvent>,
}

/// Run an executor stream to its end.
///
/// `port` is the driver end of the plugin's [`entangle_host::StreamPort`];
/// `plugin` is the plugin's execution (e.g. `Kernel::invoke_stream`),
/// resolving to `Err(text)` if it failed.
///
/// The plugin runs on **its own task**, not inside this loop, so a guest
/// that computes for a long time between two `yield-chunk` calls (an LLM's
/// prompt processing, say) never blocks this loop: heartbeats are still
/// answered, and credit, stall and deadline timers still run, while it
/// computes. A wasm guest also yields its worker thread at every epoch tick
/// (`LoadedStreamPlugin::run_stream`), so even as many computing guests as
/// the runtime has workers cannot starve these loops. The task is aborted when the stream
/// closes early (the guest's next host call fails first: its port is
/// dropped). `events` (optional) receives every [`StreamEvent`] as it
/// happens.
pub async fn drive_executor<P>(
    machine: ExecutorMachine,
    io: impl Into<StreamIo>,
    port: StreamPortDriver,
    plugin: P,
    events: Option<mpsc::UnboundedSender<StreamEvent>>,
) -> ExecutorReport
where
    P: Future<Output = Result<(), String>> + Send + 'static,
{
    let (send, recv, conn) = io.into().into_parts();
    let report = drive_executor_halves(machine, send, recv, port, plugin, events).await;
    if let Some(conn) = conn {
        conn.close();
    }
    report
}

/// [`drive_executor`] over an already-split stream.
pub async fn drive_executor_halves<P>(
    m: ExecutorMachine,
    send: Box<dyn FrameSend>,
    recv: Box<dyn FrameRecv>,
    port: StreamPortDriver,
    plugin: P,
    events: Option<mpsc::UnboundedSender<StreamEvent>>,
) -> ExecutorReport
where
    P: Future<Output = Result<(), String>> + Send + 'static,
{
    let options = ExecutorOptions {
        events,
        ..ExecutorOptions::default()
    };
    drive_executor_with(m, send, recv, port, plugin, options).await
}

/// Options for an executor stream beyond the machine's own.
#[derive(Clone, Debug, Default)]
pub struct ExecutorOptions {
    /// Receives every [`StreamEvent`] as it happens.
    pub events: Option<mpsc::UnboundedSender<StreamEvent>>,
    /// What the submitter has to go on satisfying while the stream runs.
    /// `None`: nothing is checked after the stream has started.
    pub trust: Option<StreamTrust>,
    /// Counts the stalls this executor declares, as `waited`: it only waits
    /// for credit (`entangle_scheduler_streams_stalled_total{outcome}`).
    pub metrics: Option<entangle_observability::Registry>,
}

/// What a peer is told when trust in it ends.
pub(super) const TRUST_ENDED_MESSAGE: &str = "no longer authorized";

/// [`drive_executor_halves`] with [`ExecutorOptions`].
pub async fn drive_executor_with<P>(
    mut m: ExecutorMachine,
    send: Box<dyn FrameSend>,
    recv: Box<dyn FrameRecv>,
    mut port: StreamPortDriver,
    plugin: P,
    options: ExecutorOptions,
) -> ExecutorReport
where
    P: Future<Output = Result<(), String>> + Send + 'static,
{
    let ExecutorOptions {
        events,
        trust,
        metrics,
    } = options;
    let mut trust = TrustTimer::new(trust, m.limits().heartbeat, Instant::now());
    let mut plugin = Box::pin(spawn_plugin(plugin));
    let (rx, caps, reader) = spawn_reader(recv, m.data_frame_cap());
    let mut reading = Reading {
        rx,
        caps,
        task: reader,
    };
    let mut wq = spawn_writer(send);
    let mut out = Outbound::default();
    let mut seen = Vec::new();
    let mut plugin_done = false;
    let mut plugin_result: Option<Result<(), String>> = None;
    let mut chunks_open = true;
    let mut pending: Option<PluginChunk> = None;
    let mut input_end_sent = false;

    loop {
        let now = Instant::now();
        // Timers first. The select below is biased towards inbound frames,
        // so a submitter that keeps the reader busy must not be able to
        // postpone the wall-clock deadline, the stall timers or the
        // heartbeat by flooding (say) zero-credit frames.
        if m.poll_timeout().is_some_and(|at| at <= now) {
            m.on_timeout(now);
        }
        if let Some(ended) = trust.due(now).filter(|_| !m.is_terminal()) {
            wq.withhold_chunks(&mut out);
            m.fail_with_message(ended, TRUST_ENDED_MESSAGE);
        }
        // A chunk the plugin is blocked on: send it if there is credit now.
        if let Some(chunk) = pending.take() {
            let PluginChunk { bytes, ack } = chunk;
            match m.try_send_chunk(bytes, now) {
                Ok(SendOutcome::Sent { .. }) => ack.sent(),
                Ok(SendOutcome::Blocked(bytes)) => pending = Some(PluginChunk { bytes, ack }),
                Err(e) => ack.refuse(e.to_string()),
            }
        }
        // Input for the plugin, while its channel has room.
        while !input_end_sent && port.input.capacity() > 0 {
            match m.next_input() {
                InputPoll::Chunk(bytes) => {
                    let _ = port.input.try_send(StreamInput::Chunk(bytes));
                }
                InputPoll::End => {
                    let _ = port.input.try_send(StreamInput::End);
                    input_end_sent = true;
                }
                InputPoll::Pending | InputPoll::Closed => break,
            }
        }
        // The plugin returned: end the stream.
        if pending.is_none() && !m.is_terminal() {
            match plugin_result.take() {
                Some(Ok(())) => {
                    let _ = m.finish(now);
                }
                Some(Err(e)) => {
                    m.fail(StreamError::Plugin(e));
                }
                None => {}
            }
        }
        move_frames_executor(&mut m, &mut wq, &mut out);
        while let Some(event) = m.poll_event() {
            if let (StreamEvent::Stalled(_), Some(reg)) = (&event, &metrics) {
                entangle_observability::catalog::stream_stalled(reg, StallReaction::Wait.outcome());
            }
            if let Some(tx) = &events {
                let _ = tx.send(event.clone());
            }
            seen.push(event);
        }
        if m.is_terminal() {
            if let Some(chunk) = pending.take() {
                chunk.ack.refuse(close_text(m.error()));
            }
            break;
        }
        if out.len() > MAX_PENDING_FRAMES {
            m.on_transport_lost("the submitter stopped reading the stream".into());
            continue;
        }
        let deadline = [m.poll_timeout(), trust.deadline()]
            .into_iter()
            .flatten()
            .min();
        let take_chunk = chunks_open && pending.is_none() && out.data.is_empty();
        // The plugin's input channel holds one item: when the guest takes
        // it, the next buffered chunk (or the input's end) must follow at
        // once, not at the loop's next unrelated wake-up.
        let feed_input = !input_end_sent && m.has_input();

        tokio::select! {
            biased;
            item = reading.rx.recv() => match item {
                Some(ReadItem::Frame(bytes)) => {
                    match decode_frame(&bytes, Side::Submitter) {
                        Ok(frame) => {
                            let now = Instant::now();
                            wq.in_transit.heard(&frame, now);
                            if wq.ping_counts(&frame, &out, m.limits().heartbeat, now) {
                                m.on_progress();
                            }
                            let _ = m.on_frame(frame, now);
                        }
                        Err(e) => { m.fail(e); }
                    }
                    let _ = reading.caps.try_send(m.data_frame_cap());
                }
                Some(ReadItem::TooLarge(declared)) => { m.on_oversized_frame(declared); }
                Some(ReadItem::ControlTooLarge(declared)) => {
                    m.fail(oversized_control_frame(Side::Submitter, declared));
                }
                Some(ReadItem::Eof) => m.on_transport_lost("the submitter closed its side of the stream".into()),
                // A transport may refuse the frames of a peer that has just
                // lost its trust. That is not a broken connection.
                Some(ReadItem::Failed(e)) => match trust.check() {
                    Some(ended) => {
                        wq.withhold_chunks(&mut out);
                        m.fail_with_message(ended, TRUST_ENDED_MESSAGE);
                    }
                    None => m.on_transport_lost(e),
                },
                None => m.on_transport_lost("stream reader stopped".into()),
            },
            permit = wq.urgent.reserve(), if !out.urgent.is_empty() => match permit {
                Ok(permit) => {
                    if let Some(frame) = out.urgent.pop_front() {
                        permit.send(frame);
                    }
                }
                Err(_) => m.on_transport_lost("stream writer stopped".into()),
            },
            permit = wq.data.reserve(), if !out.data.is_empty() => match permit {
                Ok(permit) => {
                    if let Some(frame) = out.data.pop_front() {
                        wq.in_transit.handed(frame.len(), Instant::now());
                        permit.send(frame);
                        wq.handed += 1;
                    }
                }
                Err(_) => m.on_transport_lost("stream writer stopped".into()),
            },
            () = sleep_until(deadline) => m.on_timeout(Instant::now()),
            permit = port.input.reserve(), if feed_input => match permit {
                Ok(permit) => match m.next_input() {
                    InputPoll::Chunk(bytes) => permit.send(StreamInput::Chunk(bytes)),
                    InputPoll::End => {
                        permit.send(StreamInput::End);
                        input_end_sent = true;
                    }
                    InputPoll::Pending | InputPoll::Closed => {}
                },
                // The guest dropped its port: it is gone or going.
                Err(_) => input_end_sent = true,
            },
            chunk = port.chunks.recv(), if take_chunk => match chunk {
                Some(chunk) => pending = Some(chunk),
                None => chunks_open = false,
            },
            result = &mut plugin, if !plugin_done => {
                plugin_done = true;
                plugin_result = Some(result);
                // The guest is gone; its port is closed.
                chunks_open = false;
            },
        }
    }

    // Close the plugin's input so a guest still reading sees the end.
    drop(port);
    let limits = *m.limits();
    let mode = match m.error() {
        // The submitter is there and wants the rest of the output, and the
        // reason why it stops.
        None
        | Some(
            StreamError::Plugin(_)
            | StreamError::StreamBytesExceeded { .. }
            | StreamError::ChunkSizeExceeded { .. }
            | StreamError::TooManyChunks { .. },
        ) => CloseMode::Flush {
            patience: patience(limits.heartbeat),
            deadline: m.deadline(),
        },
        Some(_) => CloseMode::Linger,
    };
    let mut close = Box::pin(close_stream(
        out,
        wq,
        reading,
        Closing {
            mode,
            reads_from: Side::Submitter,
            data_frame_cap: data_frame_cap(limits.max_chunk_bytes),
            max_data_frames: limits.input_window,
        },
        trust,
    ));
    // A guest that is still running gets a moment to see that its port is
    // closed. It is stopped before a long flush ends, and at once when the
    // submitter is no longer trusted.
    let grace = match m.error() {
        Some(StreamError::TrustEnded { .. }) => Duration::ZERO,
        _ => LINGER,
    };
    let closed = tokio::time::timeout(grace, &mut close).await;
    drop(plugin);
    let closed = match closed {
        Ok(closed) => closed,
        Err(_) => close.await,
    };
    let outcome = match (closed, m.error()) {
        (Err(ended), _) => Err(ended),
        (Ok(()), Some(e)) => Err(e.clone()),
        (Ok(()), None) => Ok(()),
    };
    if let Err(e) = &outcome {
        tracing::info!(
            target: super::STREAM_TRACE_TARGET,
            task = %m.task_id(),
            reason = %e.reason(),
            error = %e,
            chunks = m.chunks_sent(),
            "executor stream closed"
        );
    }
    ExecutorReport {
        task_id: m.task_id(),
        outcome,
        chunks_sent: m.chunks_sent(),
        bytes_sent: m.bytes_sent(),
        events: seen,
    }
}

fn move_frames_executor(m: &mut ExecutorMachine, wq: &mut Writing, out: &mut Outbound) {
    while let Some(frame) = m.poll_transmit() {
        if let Err(e) = wq.queue(frame, out) {
            m.fail(StreamError::Transport(e.to_string()));
        }
    }
}

/// Aborts a task when its owner lets go of it.
pub(super) struct AbortOnDrop<T>(pub(super) JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Run `plugin` on its own task; the returned future resolves with its
/// result and aborts the task if dropped first.
fn spawn_plugin<P>(plugin: P) -> impl Future<Output = Result<(), String>> + Send
where
    P: Future<Output = Result<(), String>> + Send + 'static,
{
    let mut task = AbortOnDrop(tokio::spawn(plugin));
    async move {
        match (&mut task.0).await {
            Ok(result) => result,
            Err(e) if e.is_cancelled() => Err("the plugin task was cancelled".to_owned()),
            Err(e) => {
                // The submitter gets the short text, this node's log the whole.
                tracing::error!(error = %e, "scheduler: a stream plugin panicked");
                Err("the plugin task panicked".to_owned())
            }
        }
    }
}

/// The largest data frame a stream with this chunk limit carries.
fn data_frame_cap(max_chunk_bytes: u64) -> usize {
    usize::try_from(max_chunk_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(CHUNK_FRAME_OVERHEAD)
}

/// `by` sent a non-data frame over the control-frame bound.
fn oversized_control_frame(by: Side, declared: u64) -> StreamError {
    StreamError::Protocol {
        by,
        detail: format!(
            "a {declared}-byte control frame exceeds the {CONTROL_FRAME_MAX}-byte bound"
        ),
    }
}

fn close_text(error: Option<&StreamError>) -> String {
    match error {
        Some(e) => format!("stream {}: {e}", e.reason()),
        None => "stream closed".to_owned(),
    }
}

// ── submitter ───────────────────────────────────────────────────────────────

/// What the scheduler does when the submitter observes a stall (spec
/// §7.1: "Scheduler may: (a) preempt and reassign, (b) extend the timeout
/// via a control frame, or (c) cancel the task").
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum StallReaction {
    /// Nothing: the executor's own timers run their course (a credit stall
    /// is cancelled as submitter-unresponsive after twice the
    /// credit-exhaustion timeout). The default, and how streams behaved
    /// before stall reactions existed.
    #[default]
    Wait,
    /// Cancel the stream: `Stalled → Cancelled` by the scheduler
    /// ([`StreamError::Preempted`]).
    Preempt,
    /// Extend the executor's stall timeout by `by` with an `Extend` control
    /// frame, at most `times` times per stream; after that, wait.
    Extend {
        /// Asked for per extension (the executor grants at most
        /// [`MAX_STALL_EXTENSION`](super::executor::MAX_STALL_EXTENSION),
        /// 30 minutes, per frame and honours at most
        /// [`MAX_STALL_EXTENSIONS`](super::executor::MAX_STALL_EXTENSIONS)
        /// frames per stream). The next extension is sent a margin before
        /// this one runs out, so `times` extensions buy about `times × by`
        /// (less the margins) beyond the first stall.
        by: Duration,
        /// Extensions per stream.
        times: u32,
    },
    /// Cancel the stream and restart it on another executor — the restart
    /// is done by a [`SupervisedStream`](super::SupervisedStream) under
    /// the task's retry policy; a bare [`StreamHandle`] just preempts.
    PreemptAndReassign,
}

impl StallReaction {
    /// The `outcome` label this reaction is counted under
    /// (`entangle_scheduler_streams_stalled_total`).
    pub const fn outcome(self) -> &'static str {
        match self {
            Self::Wait => "waited",
            Self::Preempt => "preempted",
            Self::Extend { .. } => "extended",
            Self::PreemptAndReassign => "reassigned",
        }
    }
}

/// How a submitter stream reacts to stalls and blames stalling executors.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StallPolicy {
    /// What to do about a stall.
    pub reaction: StallReaction,
    /// An executor's producer stalls (it held credit and sent nothing)
    /// within [`STALL_WINDOW`](crate::reputation::STALL_WINDOW) at which
    /// it loses reputation for stalling repeatedly (default 2). A stall
    /// after at least half of the task's `expected_output_bytes` costs
    /// reputation regardless.
    pub repeat_blame: u32,
}

impl Default for StallPolicy {
    fn default() -> Self {
        Self {
            reaction: StallReaction::Wait,
            repeat_blame: 2,
        }
    }
}

/// Options for a submitter stream beyond the machine's own.
#[derive(Clone, Debug, Default)]
pub struct StreamOptions {
    /// Open / deadline timing.
    pub submitter: SubmitterOptions,
    /// Where to record the executor's behaviour: violations (bad
    /// signatures, size or credit violations, a bad `End`) penalize it,
    /// a complete stream records a correct result.
    pub reputation: Option<Arc<ReputationStore>>,
    /// Receives every [`StreamEvent`] as it happens.
    pub events: Option<mpsc::UnboundedSender<StreamEvent>>,
    /// Where the capability token to present to the executor comes from:
    /// the `Open` frame carries a per-request attenuation of the token held
    /// for it (see [`crate::capability`]). `None` sends no token (an
    /// executor that requires one refuses the stream).
    pub capability: Option<std::sync::Arc<dyn crate::capability::CapabilityTokens>>,
    /// What to do about stalls, and when a stalling executor is blamed.
    pub stall: StallPolicy,
    /// Counts stalls by what was done about them
    /// (`entangle_scheduler_streams_stalled_total{outcome}`).
    pub metrics: Option<entangle_observability::Registry>,
    /// The executor has to stay on this allowlist while the stream runs
    /// ([`StreamError::TrustEnded`]). `None`: nothing is checked after the
    /// stream has started.
    pub trust: Option<Arc<dyn PeerAllowlist>>,
}

/// What a submitter stream did, for the partial-result policy and audit.
#[derive(Clone, Debug)]
pub struct SubmitterReport {
    /// How it ended.
    pub outcome: StreamOutcome,
    /// Facts for [`finalize`].
    pub context: StreamContext,
    /// The task's partial-result policy.
    pub policy: PartialResultPolicy,
    /// The executor's peer id.
    pub executor: PeerId,
    /// BLAKE3 of the component that the executor says it ran; `None` when it
    /// did not accept the stream.
    pub component: Option<[u8; 32]>,
}

/// Where the driver answers a command that can fail.
type Reply = oneshot::Sender<Result<(), StreamError>>;

enum Cmd {
    Next(oneshot::Sender<ChunkPoll>),
    Input(Vec<u8>, Reply),
    FinishInput(Reply),
    Cancel,
}

/// What became of a command sent to the driver.
enum Answer<T> {
    Given(T),
    /// The driver dropped the command. There will be no answer, and the
    /// receiver must not be polled again.
    Dropped,
    /// `cmds` is closed, but the driver may still hold the command and answer
    /// it.
    Open,
}

/// Wait for the driver's answer to a command sent on `cmds`, or until the
/// channel is closed.
///
/// Waiting on `rx` alone is not enough. A command sent at the moment the
/// driver drops its receiver can land in the channel after tokio has emptied
/// it. Nobody will read it, and it (with the reply sender inside) lives as
/// long as `cmds` does, so `rx` would stay pending forever.
async fn reply<C, T>(cmds: &mpsc::Sender<C>, rx: &mut oneshot::Receiver<T>) -> Answer<T> {
    tokio::select! {
        biased;
        answer = &mut *rx => answer.map_or(Answer::Dropped, Answer::Given),
        // An answer given just before the driver ended still counts.
        () = cmds.closed() => match rx.try_recv() {
            Ok(answer) => Answer::Given(answer),
            Err(oneshot::error::TryRecvError::Closed) => Answer::Dropped,
            Err(oneshot::error::TryRecvError::Empty) => Answer::Open,
        },
    }
}

struct Finished {
    report: SubmitterReport,
    remaining: VecDeque<VerifiedChunk>,
    terminal: ChunkPoll,
}

enum HandleState {
    Running {
        cmds: mpsc::Sender<Cmd>,
        join: JoinHandle<Finished>,
    },
    Done(Box<Finished>),
}

/// The application's handle on a submitter stream.
///
/// Chunks come out of [`StreamHandle::next`] verified and in order; taking
/// one grants the executor credit back, so a consumer that stops calling
/// `next` stalls the executor (and, after the credit-exhaustion timeout,
/// gets the stream cancelled as unresponsive). Dropping the handle cancels
/// the stream.
pub struct StreamHandle {
    state: HandleState,
    /// The driver's answer to a [`StreamHandle::next`] that was dropped
    /// before it returned. The driver may already have taken a chunk out of
    /// the machine for it, so the next call must read this answer first.
    pending: Option<oneshot::Receiver<ChunkPoll>>,
    task_id: TaskId,
    executor: PeerId,
    conn: Option<MeshConn>,
}

impl std::fmt::Debug for StreamHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamHandle")
            .field("task_id", &self.task_id)
            .field("executor", &self.executor)
            .field(
                "running",
                &matches!(self.state, HandleState::Running { .. }),
            )
            .finish()
    }
}

impl StreamHandle {
    /// Validate `task` (ATC-INT-4) and start streaming it over `io`, whose
    /// remote end is the executor. Its transport-authenticated key is what
    /// every chunk must verify against. A connection attached to `io`
    /// ([`StreamIo::with_connection`]) is kept open for the stream's
    /// lifetime, as with [`StreamHandle::with_connection`].
    ///
    /// Must be called inside a tokio runtime. Nothing is sent when it fails.
    pub fn start(
        io: impl Into<StreamIo>,
        task: &StreamingTask,
        options: StreamOptions,
    ) -> Result<Self, StreamError> {
        let io = io.into();
        let executor = io.remote_peer_id();
        let executor_key = io.remote_public_key();
        let (send, recv, conn) = io.into_parts();
        let mut machine =
            match SubmitterMachine::new(task, executor_key, options.submitter, Instant::now()) {
                Ok(m) => m,
                Err(e) => {
                    if let Some(conn) = conn {
                        conn.close();
                    }
                    return Err(e);
                }
            };
        if let Some(token) = crate::capability::present_to(
            options.capability.as_ref(),
            &executor,
            machine.capability_binding(),
            task.resources.gpu.is_some(),
        ) {
            machine.attach_capability(token);
        }
        let (cmds, cmd_rx) = mpsc::channel(8);
        let join = tokio::spawn(drive_submitter(
            machine, send, recv, cmd_rx, options, executor,
        ));
        Ok(Self {
            state: HandleState::Running { cmds, join },
            pending: None,
            task_id: task.id,
            executor,
            conn,
        })
    }

    /// Keep `conn` open for the stream's lifetime and close it when the
    /// handle is finished or dropped.
    #[must_use]
    pub fn with_connection(mut self, conn: MeshConn) -> Self {
        self.conn = Some(conn);
        self
    }

    /// The task.
    pub const fn task_id(&self) -> TaskId {
        self.task_id
    }

    /// The executor's (transport-authenticated) peer id.
    pub const fn executor(&self) -> PeerId {
        self.executor
    }

    /// The next verified chunk, or the stream's end: never
    /// [`ChunkPoll::Pending`]. After the end, keeps returning it.
    ///
    /// Cancel safe: a call that is dropped before it returns (in a
    /// `select!`, or under a timeout) loses no chunk. The next call returns
    /// what the dropped one would have returned.
    pub async fn next(&mut self) -> ChunkPoll {
        loop {
            match &mut self.state {
                HandleState::Done(done) => {
                    // An answer given before the driver ended comes before
                    // the chunks it left.
                    if let Some(poll) = self.pending.take().and_then(|mut rx| rx.try_recv().ok()) {
                        return poll;
                    }
                    return match done.remaining.pop_front() {
                        Some(chunk) => ChunkPoll::Chunk(chunk),
                        None => done.terminal.clone(),
                    };
                }
                HandleState::Running { cmds, .. } => {
                    if self.pending.is_none() {
                        if let Ok(slot) = cmds.reserve().await {
                            // No await between storing the receiver and
                            // sending the command.
                            let (tx, rx) = oneshot::channel();
                            self.pending = Some(rx);
                            slot.send(Cmd::Next(tx));
                        }
                    }
                    if let Some(rx) = &mut self.pending {
                        match reply(cmds, rx).await {
                            Answer::Given(poll) => {
                                self.pending = None;
                                return poll;
                            }
                            // The chunk, if there is one, is among those the
                            // driver leaves behind.
                            Answer::Dropped => self.pending = None,
                            // The receiver stays: an earlier call that was
                            // dropped while it joined the driver closes the
                            // channel too, and the driver can still answer.
                            Answer::Open => {}
                        }
                    }
                }
            }
            self.join_driver().await;
        }
    }

    /// Send one input chunk, waiting for input credit.
    ///
    /// Not cancel safe: if the call is dropped before it returns, the chunk
    /// may or may not have been sent.
    pub async fn send_input(&mut self, bytes: Vec<u8>) -> Result<(), StreamError> {
        let (tx, rx) = oneshot::channel();
        self.command(Cmd::Input(bytes, tx), rx).await
    }

    /// Tell the executor no more input follows.
    pub async fn finish_input(&mut self) -> Result<(), StreamError> {
        let (tx, rx) = oneshot::channel();
        self.command(Cmd::FinishInput(tx), rx).await
    }

    /// Cancel the stream.
    pub async fn cancel(&mut self) {
        if let HandleState::Running { cmds, .. } = &self.state {
            let _ = cmds.send(Cmd::Cancel).await;
        }
    }

    /// Consume every chunk and return the stream's result with its
    /// partial-result policy applied.
    pub async fn collect(mut self) -> StreamResult {
        let mut chunks = Vec::new();
        while let ChunkPoll::Chunk(chunk) = self.next().await {
            chunks.push(chunk);
        }
        let report = self.finish().await;
        finalize(report.policy, report.outcome, chunks, report.context)
    }

    /// End the stream and return its report: once it has ended this just
    /// collects the report; a stream still running is cancelled first.
    /// Chunks not yet taken with [`StreamHandle::next`] are discarded.
    pub async fn finish(mut self) -> SubmitterReport {
        self.join_driver().await;
        if let Some(conn) = self.conn.take() {
            conn.close();
        }
        match std::mem::replace(
            &mut self.state,
            HandleState::Done(Box::new(placeholder_finished(self.task_id, self.executor))),
        ) {
            HandleState::Done(done) => done.report,
            // `join_driver` always leaves `Done`.
            HandleState::Running { .. } => placeholder_finished(self.task_id, self.executor).report,
        }
    }

    async fn command<T>(
        &mut self,
        cmd: Cmd,
        mut rx: oneshot::Receiver<Result<T, StreamError>>,
    ) -> Result<T, StreamError> {
        if let HandleState::Running { cmds, .. } = &self.state {
            if cmds.send(cmd).await.is_ok() {
                if let Answer::Given(result) = reply(cmds, &mut rx).await {
                    return result;
                }
            }
        }
        self.join_driver().await;
        match &self.state {
            HandleState::Done(done) => Err(match &done.report.outcome {
                StreamOutcome::Complete(_) => StreamError::Closed(Reason::EndOfStream),
                StreamOutcome::Interrupted(e) => StreamError::Closed(e.reason()),
            }),
            HandleState::Running { .. } => Err(StreamError::Closed(Reason::Internal)),
        }
    }

    async fn join_driver(&mut self) {
        if let HandleState::Running { cmds, join } = &mut self.state {
            // Closing the command channel lets an idle driver finish: with no
            // handle left to consume, the stream is cancelled.
            let (closed_tx, _) = mpsc::channel(1);
            drop(std::mem::replace(cmds, closed_tx));
            let finished = match join.await {
                Ok(f) => f,
                Err(e) => {
                    let mut f = placeholder_finished(self.task_id, self.executor);
                    let err = StreamError::Transport(format!("stream driver failed: {e}"));
                    f.terminal = ChunkPoll::Closed(err.clone());
                    f.report.outcome = StreamOutcome::Interrupted(err);
                    f
                }
            };
            self.state = HandleState::Done(Box::new(finished));
        }
    }
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            conn.close();
        }
    }
}

fn placeholder_finished(task_id: TaskId, executor: PeerId) -> Finished {
    let err = StreamError::Closed(Reason::Internal);
    Finished {
        report: SubmitterReport {
            outcome: StreamOutcome::Interrupted(err.clone()),
            context: StreamContext {
                task_id,
                policy_hash: crate::work_unit::PolicyHash([0; 32]),
                request_digest: [0; 32],
                executor_key: [0; 32],
                received_chunks: 0,
                received_bytes: 0,
                minimum_useful_bytes: 0,
            },
            policy: PartialResultPolicy::Discard,
            executor,
            component: None,
        },
        remaining: VecDeque::new(),
        terminal: ChunkPoll::Closed(err),
    }
}

/// Apply `options.stall` to a stall the submitter machine reported: blame
/// the executor when it is at fault, react, and count the outcome.
fn react_to_stall(
    m: &mut SubmitterMachine,
    report: &super::StallReport,
    options: &StreamOptions,
    extensions: &mut u32,
    executor: PeerId,
) {
    // Blame (spec §7.1): only a producer stall is the executor's doing — a
    // credit stall is this end not consuming.
    if report.kind == super::StallKind::Producer {
        if let Some(store) = &options.reputation {
            let late = m
                .expected_output_bytes()
                .is_some_and(|expected| expected > 0 && report.bytes.saturating_mul(2) >= expected);
            let recent = store.note_stall(&executor, Instant::now());
            // Producer stalls only: `report.count` includes credit stalls,
            // which are this end's doing.
            let repeated = recent.max(report.producer_count as usize)
                >= options.stall.repeat_blame.max(1) as usize;
            if late || repeated {
                let score =
                    store.penalize(&executor, m.policy_kind(), ReputationReason::StalledStream);
                tracing::warn!(
                    target: super::STREAM_TRACE_TARGET,
                    peer = %executor,
                    late,
                    recent_stalls = recent,
                    score,
                    "stream executor penalized for stalling"
                );
            }
        }
    }
    let reaction = match options.stall.reaction {
        StallReaction::Extend { times, .. } if *extensions >= times => StallReaction::Wait,
        other => other,
    };
    match reaction {
        StallReaction::Wait => {}
        StallReaction::Preempt => m.preempt(report.kind, report.waited, false),
        StallReaction::PreemptAndReassign => m.preempt(report.kind, report.waited, true),
        StallReaction::Extend { by, .. } => {
            *extensions += 1;
            m.extend_stall(by, Instant::now());
        }
    }
    if let Some(reg) = &options.metrics {
        entangle_observability::catalog::stream_stalled(reg, reaction.outcome());
    }
}

/// Which `ReputationReason` an executor-attributable error earns.
fn penalty(error: &StreamError) -> Option<ReputationReason> {
    match error {
        StreamError::BadChunkSignature { .. } | StreamError::BadEnd(_) => {
            Some(ReputationReason::BadChunkSignature)
        }
        StreamError::StreamBytesExceeded { .. }
        | StreamError::ChunkSizeExceeded { .. }
        | StreamError::TooManyChunks { .. } => Some(ReputationReason::OversizedOutput),
        StreamError::CreditViolation {
            by: Side::Executor, ..
        }
        | StreamError::Protocol {
            by: Side::Executor, ..
        } => Some(ReputationReason::StreamProtocolViolation),
        StreamError::PolicyHashMismatch { .. } => Some(ReputationReason::PolicyHashMismatch),
        StreamError::ComponentMismatch { .. } => Some(ReputationReason::ComponentMismatch),
        _ => None,
    }
}

async fn drive_submitter(
    mut m: SubmitterMachine,
    send: Box<dyn FrameSend>,
    recv: Box<dyn FrameRecv>,
    mut cmds: mpsc::Receiver<Cmd>,
    options: StreamOptions,
    executor: PeerId,
) -> Finished {
    let (rx, caps, reader) = spawn_reader(recv, m.data_frame_cap());
    let mut reading = Reading {
        rx,
        caps,
        task: reader,
    };
    let mut wq = spawn_writer(send);
    let mut out = Outbound::default();
    let mut pending_next: Option<oneshot::Sender<ChunkPoll>> = None;
    let mut pending_input: Option<(Vec<u8>, Reply)> = None;
    let mut pending_finish: Option<Reply> = None;
    let mut cmds_open = true;
    let mut extensions: u32 = 0;
    // Set once the writer has stopped: when to give up on the reader too.
    // An executor that sends its last frames and goes away breaks the write
    // side first, while those frames still wait to be read, so the stream
    // ends when the reader does, not when the writer does. Every chunk moves
    // the time on, and the credit window bounds how many can still arrive: no
    // further credit can be sent. Other frames do not move it, or an executor
    // that only pings would hold the stream until its deadline.
    let mut writer_lost: Option<Instant> = None;
    let writer_patience = patience(m.heartbeat_interval());
    let mut trust = TrustTimer::new(
        options
            .trust
            .clone()
            .map(|allowlist| StreamTrust::new(executor, allowlist)),
        m.heartbeat_interval(),
        Instant::now(),
    );

    loop {
        // Timers first (see the executor loop): a flooding executor cannot
        // postpone the deadline or the heartbeat.
        let now = Instant::now();
        if m.poll_timeout().is_some_and(|at| at <= now) {
            m.on_timeout(now);
        }
        if let Some(ended) = trust.due(now).filter(|_| !m.is_terminal()) {
            wq.withhold_chunks(&mut out);
            m.end_trust(ended);
        }
        if writer_lost.is_some_and(|give_up| give_up <= now) {
            m.on_transport_lost("stream writer stopped".into());
        }
        if let Some(tx) = pending_next.take() {
            match m.next_chunk(now) {
                ChunkPoll::Pending => pending_next = Some(tx),
                poll => {
                    let _ = tx.send(poll);
                }
            }
        }
        if let Some((bytes, tx)) = pending_input.take() {
            match m.send_input(bytes, now) {
                Ok(InputSend::Sent { .. }) => {
                    let _ = tx.send(Ok(()));
                }
                Ok(InputSend::Blocked(bytes)) => pending_input = Some((bytes, tx)),
                Err(e) => {
                    let _ = tx.send(Err(e));
                }
            }
        }
        if pending_input.is_none() {
            if let Some(tx) = pending_finish.take() {
                match m.finish_input(Instant::now()) {
                    Ok(true) => {
                        let _ = tx.send(Ok(()));
                    }
                    Ok(false) => pending_finish = Some(tx),
                    Err(e) => {
                        let _ = tx.send(Err(e));
                    }
                }
            }
        }
        while let Some(frame) = m.poll_transmit() {
            if let Err(e) = wq.queue(frame, &mut out) {
                m.fail(StreamError::Transport(e.to_string()));
            }
        }
        while let Some(event) = m.poll_event() {
            if let StreamEvent::StallDetected(report) = &event {
                react_to_stall(&mut m, report, &options, &mut extensions, executor);
            }
            if let Some(tx) = &options.events {
                let _ = tx.send(event);
            }
        }
        // A reaction may have queued an `Extend` or a `Cancel`.
        while let Some(frame) = m.poll_transmit() {
            if let Err(e) = wq.queue(frame, &mut out) {
                m.fail(StreamError::Transport(e.to_string()));
            }
        }
        if m.is_terminal() {
            break;
        }
        if writer_lost.is_some() {
            // Nothing queued can be sent any more.
            out = Outbound::default();
        }
        if out.len() > MAX_PENDING_FRAMES {
            m.on_transport_lost("the executor stopped reading the stream".into());
            continue;
        }
        let deadline = [m.poll_timeout(), writer_lost, trust.deadline()]
            .into_iter()
            .flatten()
            .min();

        tokio::select! {
            biased;
            item = reading.rx.recv() => match item {
                Some(ReadItem::Frame(bytes)) => {
                    match decode_frame(&bytes, Side::Executor) {
                        Ok(frame) => {
                            let now = Instant::now();
                            let is_chunk = matches!(frame, Frame::Chunk(_));
                            wq.in_transit.heard(&frame, now);
                            if wq.ping_counts(&frame, &out, m.heartbeat_interval(), now) {
                                m.on_progress();
                            }
                            if m.on_frame(frame, now).is_ok() && is_chunk && writer_lost.is_some() {
                                writer_lost = Some(now + writer_patience);
                            }
                        }
                        Err(e) => { m.fail(e); }
                    }
                    let _ = reading.caps.try_send(m.data_frame_cap());
                }
                Some(ReadItem::TooLarge(declared)) => { m.on_oversized_frame(declared); }
                Some(ReadItem::ControlTooLarge(declared)) => {
                    m.fail(oversized_control_frame(Side::Executor, declared));
                }
                Some(ReadItem::Eof) => m.on_transport_lost("the executor closed its side of the stream".into()),
                Some(ReadItem::Failed(e)) => match trust.check() {
                    Some(ended) => {
                        wq.withhold_chunks(&mut out);
                        m.end_trust(ended);
                    }
                    None => m.on_transport_lost(e),
                },
                None => m.on_transport_lost("stream reader stopped".into()),
            },
            permit = wq.urgent.reserve(), if !out.urgent.is_empty() => match permit {
                Ok(permit) => {
                    if let Some(frame) = out.urgent.pop_front() {
                        permit.send(frame);
                    }
                }
                Err(_) => {
                    writer_lost = Some(Instant::now() + writer_patience);
                    m.stop_heartbeat();
                }
            },
            permit = wq.data.reserve(), if !out.data.is_empty() => match permit {
                Ok(permit) => {
                    if let Some(frame) = out.data.pop_front() {
                        wq.in_transit.handed(frame.len(), Instant::now());
                        permit.send(frame);
                        wq.handed += 1;
                    }
                }
                Err(_) => {
                    writer_lost = Some(Instant::now() + writer_patience);
                    m.stop_heartbeat();
                }
            },
            () = sleep_until(deadline) => m.on_timeout(Instant::now()),
            cmd = cmds.recv(), if cmds_open => match cmd {
                Some(Cmd::Next(tx)) => pending_next = Some(tx),
                Some(Cmd::Input(bytes, tx)) => {
                    if pending_input.is_some() {
                        let _ = tx.send(Err(StreamError::Protocol {
                            by: Side::Submitter,
                            detail: "send_input called while a previous call was pending".into(),
                        }));
                    } else {
                        pending_input = Some((bytes, tx));
                    }
                }
                Some(Cmd::FinishInput(tx)) => pending_finish = Some(tx),
                Some(Cmd::Cancel) => m.cancel(),
                None => {
                    // The handle is gone: nobody will consume the output.
                    cmds_open = false;
                    m.cancel();
                }
            },
        }
    }

    // Terminal: move the final frames out, then answer whatever is pending.
    while let Some(frame) = m.poll_transmit() {
        let _ = out.push(frame);
    }
    while let Some(event) = m.poll_event() {
        if let Some(tx) = &options.events {
            let _ = tx.send(event);
        }
    }
    let closed = m
        .error()
        .cloned()
        .unwrap_or(StreamError::Closed(Reason::EndOfStream));
    if let Some((_, tx)) = pending_input.take() {
        let _ = tx.send(Err(StreamError::Closed(closed.reason())));
    }
    if let Some(tx) = pending_finish.take() {
        let _ = tx.send(m.finish_input(Instant::now()).map(|_| ()));
    }
    if let Some(tx) = pending_next.take() {
        let _ = tx.send(m.next_chunk(Instant::now()));
    }
    let mut remaining = VecDeque::new();
    let terminal = loop {
        match m.next_chunk(Instant::now()) {
            ChunkPoll::Chunk(chunk) => remaining.push_back(chunk),
            other => break other,
        }
    };
    let limits = m.receive_limits();
    // Bounded by `LINGER`, so this end does not check trust again.
    let _ = close_stream(
        out,
        wq,
        reading,
        Closing {
            mode: CloseMode::Linger,
            reads_from: Side::Executor,
            data_frame_cap: data_frame_cap(limits.max_chunk_bytes),
            max_data_frames: limits.credit_window,
        },
        trust,
    )
    .await;

    let outcome = match &terminal {
        ChunkPoll::Ended(end) => StreamOutcome::Complete(end.clone()),
        ChunkPoll::Closed(e) => StreamOutcome::Interrupted(e.clone()),
        ChunkPoll::Chunk(_) | ChunkPoll::Pending => {
            StreamOutcome::Interrupted(StreamError::Closed(Reason::Internal))
        }
    };
    if let Some(store) = &options.reputation {
        match &outcome {
            StreamOutcome::Complete(_) => {
                store.record_correct(&executor, m.policy_kind());
            }
            StreamOutcome::Interrupted(e) => {
                if let Some(reason) = penalty(e) {
                    let score = store.penalize(&executor, m.policy_kind(), reason);
                    tracing::warn!(
                        target: super::STREAM_TRACE_TARGET,
                        peer = %executor,
                        reason = reason.as_str(),
                        score,
                        "stream executor penalized"
                    );
                }
            }
        }
    }
    Finished {
        report: SubmitterReport {
            outcome,
            context: StreamContext {
                task_id: m.task_id(),
                policy_hash: m.policy_hash(),
                request_digest: m.request_digest(),
                executor_key: m.executor_key(),
                received_chunks: m.chunks_received(),
                received_bytes: m.bytes_received(),
                minimum_useful_bytes: m.minimum_useful_bytes(),
            },
            policy: m.partial_result(),
            executor,
            component: m.component(),
        },
        remaining,
        terminal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command that reaches the channel just after the driver dropped its
    /// receiver is never read. The caller must still get an answer.
    #[tokio::test]
    async fn a_command_stranded_in_the_channel_is_not_waited_for() {
        let (cmds, driver) = mpsc::channel::<oneshot::Sender<u8>>(1);
        let (tx, mut rx) = oneshot::channel();
        // The race, one step at a time: `send` gets its slot, the driver
        // goes away and empties the channel, `send` writes the command.
        let slot = cmds.reserve().await.unwrap();
        drop(driver);
        slot.send(tx);
        let answer = tokio::time::timeout(Duration::from_secs(5), reply(&cmds, &mut rx))
            .await
            .expect("the driver is gone, so the wait ends");
        assert!(matches!(answer, Answer::Open));
    }

    /// An answer the driver gave before it went away is not lost.
    #[tokio::test]
    async fn an_answer_given_before_the_driver_ended_counts() {
        let (cmds, driver) = mpsc::channel::<oneshot::Sender<u8>>(1);
        let (tx, mut rx) = oneshot::channel();
        tx.send(7).unwrap();
        drop(driver);
        assert!(matches!(reply(&cmds, &mut rx).await, Answer::Given(7)));
    }

    fn chunk(seq: u64) -> VerifiedChunk {
        VerifiedChunk {
            seq,
            bytes: vec![seq as u8],
            signature: super::super::frame::Signature64::from_bytes([0; 64]),
        }
    }

    /// A call that is dropped while it joins the driver closes the command
    /// channel although the driver still runs. A chunk that an earlier
    /// dropped `next` asked for can arrive after that, and must come first.
    #[tokio::test]
    async fn a_dropped_next_and_a_dropped_send_input_lose_no_chunk() {
        let executor = PeerId::from_public_key_bytes(&[1; 32]);
        let task_id = uuid::Uuid::new_v4();
        let (cmds, mut cmd_rx) = mpsc::channel(8);
        let (go, wait_for_go) = oneshot::channel::<()>();
        let join = tokio::spawn(async move {
            let Some(Cmd::Next(answer)) = cmd_rx.recv().await else {
                panic!("expected a request for the next chunk");
            };
            wait_for_go.await.unwrap();
            let _ = answer.send(ChunkPoll::Chunk(chunk(0)));
            let mut done = placeholder_finished(task_id, executor);
            done.remaining.push_back(chunk(1));
            done
        });
        let mut handle = StreamHandle {
            state: HandleState::Running { cmds, join },
            pending: None,
            task_id,
            executor,
            conn: None,
        };
        let short = Duration::from_millis(20);
        assert!(tokio::time::timeout(short, handle.next()).await.is_err());
        // What a `send_input` that finds the driver gone does last.
        assert!(tokio::time::timeout(short, handle.join_driver())
            .await
            .is_err());
        // The channel is closed, the driver still runs: no answer yet.
        assert!(tokio::time::timeout(short, handle.next()).await.is_err());
        go.send(()).unwrap();
        for seq in 0..2 {
            let next = tokio::time::timeout(Duration::from_secs(10), handle.next())
                .await
                .expect("an answer");
            assert!(
                matches!(&next, ChunkPoll::Chunk(c) if c.seq == seq),
                "expected chunk {seq}, got {next:?}"
            );
        }
        assert!(matches!(handle.next().await, ChunkPoll::Closed(_)));
    }

    /// The driver ends without reading a request for the next chunk. A call
    /// that has seen this and is dropped while it joins the driver leaves
    /// nothing behind that the next call could not poll.
    #[tokio::test]
    async fn a_next_dropped_after_its_request_was_discarded_loses_no_chunk() {
        let executor = PeerId::from_public_key_bytes(&[1; 32]);
        let task_id = uuid::Uuid::new_v4();
        let (cmds, mut cmd_rx) = mpsc::channel(8);
        let (discarded, wait_for_discarded) = oneshot::channel::<()>();
        let (go, wait_for_go) = oneshot::channel::<()>();
        let join = tokio::spawn(async move {
            drop(cmd_rx.recv().await);
            drop(cmd_rx);
            discarded.send(()).unwrap();
            wait_for_go.await.unwrap();
            let mut done = placeholder_finished(task_id, executor);
            done.remaining.push_back(chunk(0));
            done
        });
        let mut handle = StreamHandle {
            state: HandleState::Running { cmds, join },
            pending: None,
            task_id,
            executor,
            conn: None,
        };
        {
            let mut next = Box::pin(handle.next());
            tokio::select! {
                biased;
                poll = &mut next => panic!("no chunk was given yet, got {poll:?}"),
                done = wait_for_discarded => done.unwrap(),
            }
            // Polled once more, the call sees that there will be no answer
            // and waits for the driver.
            tokio::select! {
                biased;
                poll = &mut next => panic!("the driver still runs, got {poll:?}"),
                () = std::future::ready(()) => {}
            }
        }
        go.send(()).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(10), handle.next())
            .await
            .expect("the driver has ended");
        assert_eq!(next, ChunkPoll::Chunk(chunk(0)));
    }

    /// A `Ping` counts as a sign of life only while this end's own data is
    /// what keeps its pings and their answers from moving.
    #[tokio::test]
    async fn a_ping_counts_only_behind_a_moving_backlog() {
        let heartbeat = Duration::from_secs(1);
        let now = Instant::now() + Duration::from_secs(60);
        let ago = |secs| Some(now - Duration::from_secs(secs));
        let unconfirmed = std::cell::Cell::new(0);
        let moves = |handed, data, last_data, waiting: Option<Vec<u8>>| {
            let (urgent, _) = mpsc::channel(1);
            let (data_tx, _) = mpsc::channel(1);
            let (_report, progress) = watch::channel(WriteProgress {
                frames: data,
                data,
                last_data,
            });
            let mut in_transit = InTransit::default();
            if unconfirmed.get() > 0 {
                in_transit.handed(unconfirmed.get(), now - Duration::from_secs(5));
            }
            let writing = Writing {
                urgent,
                data: data_tx,
                progress,
                handed,
                in_transit,
                withhold: Arc::default(),
                task: AbortOnDrop(tokio::spawn(async {})),
            };
            let out = Outbound {
                data: waiting.into_iter().collect(),
                ..Outbound::default()
            };
            writing.data_moves(&out, heartbeat, now)
        };
        // Frames wait in the writer's queue, or in front of it, and the last
        // one was written a moment ago.
        assert!(moves(5, 3, ago(1), None));
        assert!(moves(3, 3, ago(3), Some(vec![0])));
        // Everything is written: nothing holds this end's pings back.
        assert!(!moves(3, 3, ago(0), None));
        unconfirmed.set(100);
        assert!(!moves(3, 3, ago(0), None));
        // Unless the transport may still be busy with what it took.
        unconfirmed.set(1 << 20);
        assert!(moves(3, 3, ago(5), None));
        // The transport takes nothing any more, or never did.
        assert!(!moves(5, 3, ago(4), None));
        assert!(!moves(5, 0, None, None));
    }
}
