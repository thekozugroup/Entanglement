//! The closing phase of a stream: what a driver does once its machine is
//! terminal.
//!
//! Two modes ([`CloseMode`]):
//!
//! * **Flush**: this end has output that the other end still wants: the last
//!   chunks and the signed `End`, or the `Error` that explains why the output
//!   stops. Frames go out for as long as they move: each one has to be
//!   written within the patience of the stream (three heartbeats, at least
//!   [`LINGER`]), and all of them before the stream's wall-clock deadline.
//!   `Ping`s are answered until the last data frame is written, so a slow
//!   link does not look like a lost peer to the other end.
//! * **Linger**: everything else. [`LINGER`] to write what is queued and
//!   [`LINGER`] to let the other end finish.
//!
//! In both modes what the other end still sends is read and discarded,
//! because an input chunk that nobody reads would make a transport reset the
//! stream, and the last output with it. Reading stops after one credit window
//! of data frames, which a peer that keeps to its credit cannot exceed.
//!
//! A long flush goes on checking that the peer is trusted, and stops at once
//! when it is not.

use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use super::driver::{
    sleep_until, Outbound, ReadItem, Reading, Writing, LINGER, MAX_PENDING_FRAMES,
};
use super::error::{Side, StreamError};
use super::frame::{decode_frame, is_data_frame_prefix, Frame, FRAME_KIND_PREFIX};
use super::heartbeat::MISSED_PONGS_LIMIT;
use super::trust::TrustTimer;

/// How long a peer may take for one step of a stream that ends: three
/// heartbeats, as for a running stream, but never less than [`LINGER`].
pub(super) fn patience(heartbeat: Duration) -> Duration {
    (heartbeat * MISSED_PONGS_LIMIT).max(LINGER)
}

/// How much time a closing stream gets. See the module docs.
#[derive(Copy, Clone, Debug)]
pub(super) enum CloseMode {
    /// Until nothing moves for `patience`, and at most until `deadline`.
    Flush {
        /// The longest wait for one frame to move.
        patience: Duration,
        /// The end of the whole phase (never less than [`LINGER`] away).
        deadline: Instant,
    },
    /// [`LINGER`] for each direction.
    Linger,
}

/// What the closing phase needs to know about the stream.
#[derive(Copy, Clone, Debug)]
pub(super) struct Closing {
    pub(super) mode: CloseMode,
    /// Which end the discarded frames come from.
    pub(super) reads_from: Side,
    /// The largest data frame that is read (and discarded).
    pub(super) data_frame_cap: usize,
    /// The data frames the other end can still have credit for.
    pub(super) max_data_frames: u32,
}

/// Send what is left in `out`, close the writer, and let the peer finish its
/// side.
///
/// A writer that is not done in time is aborted rather than left parked on a
/// write that may never complete, which would keep its queued frames and the
/// stream alive after this function returns. Dropping the stream's send half
/// unfinished resets a QUIC stream, so the transport lets go of it too.
///
/// `Err` when trust in the peer ended before a flush was over. The rest of
/// the output is then not sent.
pub(super) async fn close_stream(
    out: Outbound,
    writing: Writing,
    reading: Reading,
    closing: Closing,
    mut trust: TrustTimer,
) -> Result<(), StreamError> {
    let mut inbound = Inbound {
        reading,
        closing,
        open: true,
        data_frames: 0,
    };
    let result = match closing.mode {
        CloseMode::Flush { patience, deadline } => {
            let deadline = deadline.max(Instant::now() + LINGER);
            let inbound = &mut inbound;
            let work = async move {
                // A peer that did not take the output has already had all the
                // time there is.
                if flush(out, writing, inbound, patience, deadline).await {
                    drain(inbound, patience, deadline).await;
                }
            };
            tokio::select! {
                biased;
                ended = trust_ends(&mut trust) => Err(ended),
                () = work => Ok(()),
            }
        }
        CloseMode::Linger => {
            let until = || Instant::now() + LINGER;
            flush(out, writing, &mut inbound, LINGER, until()).await;
            drain(&mut inbound, LINGER, until()).await;
            Ok(())
        }
    };
    inbound.reading.task.abort();
    result
}

/// Resolves when a trust check fails.
async fn trust_ends(trust: &mut TrustTimer) -> StreamError {
    loop {
        if let Some(ended) = trust.due(Instant::now()) {
            return ended;
        }
        match trust.deadline() {
            Some(at) => sleep_until(Some(at)).await,
            None => std::future::pending().await,
        }
    }
}

/// The frames of the other end, read and discarded.
struct Inbound {
    reading: Reading,
    closing: Closing,
    /// Something may still arrive.
    open: bool,
    data_frames: u32,
}

impl Inbound {
    /// Read one frame. Returns the answer it needs, if it is a `Ping`.
    /// Never resolves once nothing more can arrive. Cancel safe.
    async fn next(&mut self) -> Option<Frame> {
        if !self.open {
            std::future::pending::<()>().await;
        }
        let Some(ReadItem::Frame(bytes)) = self.reading.rx.recv().await else {
            self.open = false;
            return None;
        };
        let data = bytes
            .get(..FRAME_KIND_PREFIX)
            .is_some_and(is_data_frame_prefix);
        if data {
            self.data_frames = self.data_frames.saturating_add(1);
            if self.data_frames > self.closing.max_data_frames {
                self.open = false;
                return None;
            }
        }
        let _ = self.reading.caps.try_send(self.closing.data_frame_cap);
        if data {
            return None;
        }
        match decode_frame(&bytes, self.closing.reads_from) {
            Ok(Frame::Ping { seq, ts_ms }) => Some(Frame::Pong { seq, ts_ms }),
            _ => None,
        }
    }
}

/// A slot in the queue behind `tx`; `None` when the writer is gone. Never
/// resolves for a queue that was closed.
async fn slot(tx: Option<&mpsc::Sender<Vec<u8>>>) -> Option<mpsc::Permit<'_, Vec<u8>>> {
    match tx {
        Some(tx) => tx.reserve().await.ok(),
        None => std::future::pending().await,
    }
}

/// Write everything in `out` and finish the send half, or abort the writer
/// when no frame moved for `patience`, at `deadline`, or when the peer makes
/// this end queue more answers than it reads. `false` when it was aborted.
async fn flush(
    mut out: Outbound,
    writing: Writing,
    inbound: &mut Inbound,
    patience: Duration,
    deadline: Instant,
) -> bool {
    let Writing {
        urgent,
        data,
        mut progress,
        mut handed,
        task: mut writer,
        ..
    } = writing;
    let (mut urgent, mut data) = (Some(urgent), Some(data));
    let mut writer_gone = false;
    let mut reports = true;
    let mut give_up = Instant::now() + patience;
    loop {
        if writer_gone || (out.data.is_empty() && data.is_some()) {
            data = None;
        }
        // The urgent queue closes last: `Ping`s are answered while the
        // writer still works through its data queue. An answer after the
        // last data frame helps nobody.
        if writer_gone || (data.is_none() && progress.borrow().data >= handed) {
            urgent = None;
            out = Outbound::default();
        }
        if Instant::now() >= give_up.min(deadline) || out.len() > MAX_PENDING_FRAMES {
            return false;
        }
        tokio::select! {
            biased;
            _ = &mut writer.0 => return true,
            changed = progress.changed(), if reports => match changed {
                Ok(()) => give_up = Instant::now() + patience,
                Err(_) => reports = false,
            },
            permit = slot(urgent.as_ref()), if !out.urgent.is_empty() => match permit {
                Some(permit) => {
                    if let Some(frame) = out.urgent.pop_front() {
                        permit.send(frame);
                    }
                }
                None => writer_gone = true,
            },
            permit = slot(data.as_ref()), if !out.data.is_empty() => match permit {
                Some(permit) => {
                    if let Some(frame) = out.data.pop_front() {
                        permit.send(frame);
                        handed += 1;
                    }
                }
                None => writer_gone = true,
            },
            answer = inbound.next() => {
                if let Some(pong) = answer.filter(|_| urgent.is_some()) {
                    let _ = out.push(pong);
                }
            }
            () = sleep_until(Some(give_up.min(deadline))) => {}
        }
    }
}

/// Discard what still arrives, until the peer finishes its side, is silent
/// for `silence`, sends more than its credit allows, or `deadline` passes.
async fn drain(inbound: &mut Inbound, silence: Duration, deadline: Instant) {
    let mut give_up = Instant::now() + silence;
    while inbound.open && Instant::now() < give_up.min(deadline) {
        tokio::select! {
            biased;
            _ = inbound.next() => give_up = Instant::now() + silence,
            () = sleep_until(Some(give_up.min(deadline))) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use entangle_types::peer_id::PeerId;
    use parking_lot::Mutex;

    use super::super::driver::{spawn_reader, spawn_writer};
    use super::super::trust::StreamTrust;
    use super::*;
    use crate::transport::{FrameError, FrameRecv, FrameSend};

    struct Records(Arc<Mutex<Vec<Vec<u8>>>>);

    #[async_trait::async_trait]
    impl FrameSend for Records {
        async fn send(&mut self, payload: &[u8]) -> Result<(), FrameError> {
            self.0.lock().push(payload.to_vec());
            Ok(())
        }
        async fn finish(&mut self) -> Result<(), FrameError> {
            Ok(())
        }
    }

    struct Silent;

    #[async_trait::async_trait]
    impl FrameRecv for Silent {
        async fn recv_capped(&mut self, _: usize) -> Result<Option<Vec<u8>>, FrameError> {
            std::future::pending().await
        }
        async fn recv_capped_by(
            &mut self,
            _: usize,
            _: usize,
            _: &mut (dyn for<'p> FnMut(&'p [u8]) -> usize + Send),
        ) -> Result<Option<Vec<u8>>, FrameError> {
            std::future::pending().await
        }
    }

    /// Close a stream with two frames left, one of them already in the
    /// writer's queue. The first trust check is due at once.
    async fn close_with(trusted: bool) -> (Result<(), StreamError>, usize) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut writing = spawn_writer(Box::new(Records(Arc::clone(&sent))));
        // The writer runs on this thread, so it has not started yet.
        writing.data.try_send(vec![1]).unwrap();
        writing.handed = 1;
        let mut out = Outbound::default();
        out.data.push_back(vec![2]);
        let (rx, caps, task) = spawn_reader(Box::new(Silent), 64);
        let peer = PeerId::from_public_key_bytes(&[1; 32]);
        let allowlist: crate::StaticAllowlist = trusted.then_some(peer).into_iter().collect();
        let trust =
            StreamTrust::new(peer, Arc::new(allowlist)).with_interval(Duration::from_millis(1));
        let trust = TrustTimer::new(Some(trust), Duration::ZERO, Instant::now());
        // Blocks the thread, so the writer still does not start.
        std::thread::sleep(Duration::from_millis(5));
        let closing = Closing {
            mode: CloseMode::Flush {
                patience: Duration::from_millis(50),
                deadline: Instant::now(),
            },
            reads_from: Side::Submitter,
            data_frame_cap: 64,
            max_data_frames: 1,
        };
        let closed = close_stream(out, writing, Reading { rx, caps, task }, closing, trust).await;
        // Let a writer that was left behind write.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let sent = sent.lock().len();
        (closed, sent)
    }

    #[tokio::test]
    async fn nothing_is_written_once_trust_has_ended() {
        assert_eq!(close_with(true).await, (Ok(()), 2));
        let (closed, sent) = close_with(false).await;
        assert!(
            matches!(closed, Err(StreamError::TrustEnded { .. })),
            "{closed:?}"
        );
        assert_eq!(sent, 0);
    }
}
