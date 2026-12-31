//! One request/response exchange with its own limits, and the progress
//! frames a server sends while it works on the answer.
//!
//! The default limit of [`MeshConn::request`](crate::MeshConn::request) (the
//! transport's `request_timeout`) suits control traffic. A request whose
//! answer takes long to compute needs two different limits instead: how long
//! the answer may take at all ([`ExchangeLimits::total`]) and how long the
//! peer may be silent before it is taken for lost
//! ([`ExchangeLimits::silence`]). The server keeps the second one from
//! running out by sending a small agreed frame every few seconds
//! ([`Progress`]) before the answer, on the same stream.
//!
//! `entangle-mesh-tailscale` has the same types: neither crate depends on
//! the other.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use entangle_types::peer_id::PeerId;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::error::MeshIrohError;
use crate::transport::{MeshConn, MeshRequest};

/// Limits of one request/response exchange on a connection that is up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeLimits {
    /// How long the whole exchange may take. Past it the exchange fails with
    /// [`MeshIrohError::RequestTimeout`].
    pub total: Duration,
    /// How long the peer may be silent: no byte of the request accepted and
    /// no byte of an answer or progress frame received. Past it the exchange
    /// fails with [`MeshIrohError::PeerSilent`]. After the request is written
    /// the peer gets up to 16 s more, by the size of the request, because
    /// the end of it may still be in send buffers. `None`: no such limit.
    pub silence: Option<Duration>,
    /// The largest answer to accept, checked against the declared length
    /// before anything is allocated. The connection's own frame cap applies
    /// as well.
    pub max_response_bytes: usize,
    /// A frame that is not the answer but only says that the peer is still
    /// working on it: frames equal to it are dropped and reading goes on.
    pub progress_frame: Option<Vec<u8>>,
}

/// What a server sends while it works on an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The time between two progress frames.
    pub every: Duration,
    /// The frame. It must differ from every possible answer.
    pub frame: Vec<u8>,
}

/// Decides on the [`Progress`] of one request from who sent it and its
/// payload, before the handler sees it. `None`: the requester hears nothing
/// before the answer.
pub type ProgressFor = Arc<dyn Fn(PeerId, &[u8]) -> Option<Progress> + Send + Sync>;

/// The extra silence allowed after a request of `len` bytes was written: one
/// second for each 256 KiB that can still be in send buffers, which hold a
/// few MiB at most.
fn buffered_request_grace(len: usize) -> Duration {
    Duration::from_secs((len.min(4 * 1024 * 1024) / (256 * 1024)) as u64)
}

/// The moment until which the peer may be silent, moved on by every byte.
#[derive(Debug)]
pub(crate) struct Activity {
    silence: Option<Duration>,
    until: Mutex<Instant>,
}

impl Activity {
    pub(crate) fn new(silence: Option<Duration>) -> Self {
        let activity = Self {
            silence,
            until: Mutex::new(Instant::now()),
        };
        activity.extend(Duration::ZERO);
        activity
    }

    /// Something was heard from the peer: the silence starts again, `extra`
    /// longer than usual.
    fn extend(&self, extra: Duration) {
        if let Some(silence) = self.silence {
            *self.until.lock().unwrap_or_else(PoisonError::into_inner) =
                Instant::now() + silence + extra;
        }
    }

    pub(crate) fn request_written(&self, len: usize) {
        self.extend(buffered_request_grace(len));
    }

    /// Returns once the peer has been silent for too long.
    pub(crate) async fn silent(&self) -> Duration {
        let Some(silence) = self.silence else {
            return std::future::pending().await;
        };
        loop {
            let until = *self.until.lock().unwrap_or_else(PoisonError::into_inner);
            if Instant::now() >= until {
                return silence;
            }
            tokio::time::sleep_until(until).await;
        }
    }
}

/// A stream half that notes in an [`Activity`] when bytes move.
pub(crate) struct Watched<'a, T> {
    inner: &'a mut T,
    activity: &'a Activity,
}

impl<'a, T> Watched<'a, T> {
    pub(crate) fn new(inner: &'a mut T, activity: &'a Activity) -> Self {
        Self { inner, activity }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Watched<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut *self.inner).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.activity.extend(Duration::ZERO);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Watched<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(&mut *self.inner).poll_write(cx, buf))?;
        if written > 0 {
            self.activity.extend(Duration::ZERO);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Answer `request` with what `work` returns.
///
/// With `progress`, its frame is sent each time its interval passes before
/// `work` is done, and `work` is dropped, which cancels it, as soon as this
/// side notices that nobody waits for the answer any more: the connection
/// has ended (closed by the peer, or silent for the QUIC idle timeout) or a
/// progress frame cannot be delivered to its stream.
pub(crate) async fn answer(
    conn: &MeshConn,
    mut request: MeshRequest,
    work: impl Future<Output = Vec<u8>>,
    progress: Option<&Progress>,
) -> Result<(), MeshIrohError> {
    let Some(progress) = progress else {
        let response = work.await;
        return request.respond(&response).await;
    };
    let mut ticks = tokio::time::interval_at(Instant::now() + progress.every, progress.every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::pin!(work);
    let response = loop {
        tokio::select! {
            response = &mut work => break response,
            () = conn.closed() => {
                return Err(MeshIrohError::Stream(
                    "the requester is gone; the work on its answer was stopped".into(),
                ))
            }
            _ = ticks.tick() => {}
        }
        // The frame is a few bytes, so this waits only for a requester that
        // reads nothing at all.
        match tokio::time::timeout(progress.every, request.send_progress(&progress.frame)).await {
            Ok(sent) => sent?,
            Err(_) => return Err(MeshIrohError::PeerSilent(progress.every)),
        }
    };
    request.respond(&response).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;

    #[tokio::test(start_paused = true)]
    async fn silence_runs_from_the_last_byte() {
        let activity = Activity::new(Some(Duration::from_secs(20)));
        let start = Instant::now();
        let mut sink = tokio::io::sink();
        let mut writer = Watched::new(&mut sink, &activity);
        tokio::time::sleep(Duration::from_secs(15)).await;
        writer.write_all(b"x").await.expect("write");
        assert_eq!(activity.silent().await, Duration::from_secs(20));
        assert_eq!(start.elapsed().as_secs(), 35);
    }

    #[tokio::test(start_paused = true)]
    async fn a_large_request_gets_time_to_leave_the_send_buffers() {
        for (len, wait) in [(100, 20), (1024 * 1024, 24), (16 * 1024 * 1024, 36)] {
            let activity = Activity::new(Some(Duration::from_secs(20)));
            let start = Instant::now();
            activity.request_written(len);
            activity.silent().await;
            assert_eq!(start.elapsed().as_secs(), wait, "{len} bytes");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_limit_silence_is_never_reported() {
        let activity = Activity::new(None);
        tokio::time::timeout(Duration::from_secs(3600), activity.silent())
            .await
            .expect_err("no silence limit was set");
    }
}
