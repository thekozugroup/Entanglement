//! The calls and streams running on a loaded plugin, and how unloading the
//! plugin waits for them and then stops them (spec §9.4.1 step 4).
//!
//! An unload removes the plugin from the kernel's map first, so nothing new
//! starts on it. It then waits for the running calls until a deadline, stops
//! the calls that are left, and waits at most [`STOP_GRACE`] for them to go
//! away.
//!
//! A call is stopped by dropping its future. A native plugin's process group
//! is killed by that. A wasm guest waiting for the host is dropped at once,
//! and one that computes is dropped when it next yields, which its epoch
//! callback makes it do every 50 ms or less. Not interruptible is code that
//! runs in the host or in a single wasm instruction: compiling a component
//! for a lazily activated plugin, one bulk memory operation, a file operation
//! already handed to a blocking thread. Such a call is reported as still
//! running; it is dropped when that code returns, before any further
//! guest code runs.

use entangle_types::plugin_id::PluginId;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// How long an unload lets running calls and streams finish before it stops
/// them, unless the caller chooses another time.
pub const DEFAULT_DRAIN: Duration = Duration::from_secs(10);

/// How long an unload waits for the calls it stopped to go away.
pub const STOP_GRACE: Duration = Duration::from_secs(5);

/// What became of the calls and streams that were running on a plugin when
/// it was unloaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrainReport {
    /// The plugin.
    pub plugin: PluginId,
    /// Calls that ended by themselves before the deadline: they returned,
    /// failed, reached their own timeout, or lost a network grant.
    pub finished: u32,
    /// Calls stopped at the deadline (`ENTANGLE-E0874`), or before it because
    /// the publisher was revoked (`ENTANGLE-E0951`).
    pub cancelled: u32,
    /// Calls that could not be interrupted within [`STOP_GRACE`] (see the
    /// module documentation). The plugin's grants are released all the same.
    pub still_running: u32,
}

impl DrainReport {
    /// No calls were running on `plugin`.
    pub(crate) fn none(plugin: &PluginId) -> Self {
        Self {
            plugin: plugin.clone(),
            finished: 0,
            cancelled: 0,
            still_running: 0,
        }
    }

    /// Count the calls of `other` too.
    pub(crate) fn add(&mut self, other: &Self) {
        self.finished += other.finished;
        self.cancelled += other.cancelled;
        self.still_running += other.still_running;
    }
}

/// The running calls of one loaded plugin.
pub(crate) struct Inflight {
    running: watch::Sender<u32>,
    stop: watch::Sender<bool>,
    stopped: AtomicU32,
}

impl Inflight {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            running: watch::Sender::new(0),
            stop: watch::Sender::new(false),
            stopped: AtomicU32::new(0),
        })
    }

    /// Count one more running call, until the token is dropped.
    pub(crate) fn enter(self: &Arc<Self>) -> InflightToken {
        self.running.send_modify(|n| *n += 1);
        InflightToken(Arc::clone(self))
    }

    /// Whether no call is running now.
    pub(crate) fn is_idle(&self) -> bool {
        *self.running.borrow() == 0
    }

    /// Wait until no call is running.
    pub(crate) async fn idle(&self) {
        // The sender lives in `self`, so the wait cannot fail.
        let _ = self.running.subscribe().wait_for(|n| *n == 0).await;
    }

    /// Wait for the running calls until `deadline`, then stop the rest and
    /// wait at most `grace` for them to go away. Call it once no new call can
    /// start.
    pub(crate) async fn drain(
        &self,
        plugin: &PluginId,
        deadline: Instant,
        grace: Duration,
    ) -> DrainReport {
        let total = *self.running.borrow();
        if tokio::time::timeout_at(deadline, self.idle())
            .await
            .is_err()
        {
            self.stop.send_replace(true);
            let _ = tokio::time::timeout(grace, self.idle()).await;
        }
        let still_running = *self.running.borrow();
        let ended = total.saturating_sub(still_running);
        let cancelled = self.stopped.load(Ordering::Acquire).min(ended);
        DrainReport {
            plugin: plugin.clone(),
            finished: ended - cancelled,
            cancelled,
            still_running,
        }
    }
}

/// One running call's share of [`Inflight`].
pub(crate) struct InflightToken(Arc<Inflight>);

impl InflightToken {
    /// Count this call as stopped. For a caller that ends the call by dropping
    /// the future of [`InflightToken::run`], which does not learn of it.
    pub(crate) fn stopped_by_caller(&self) {
        self.0.stopped.fetch_add(1, Ordering::Release);
    }

    /// Run `call` unless it is stopped first: then `call` is dropped and the
    /// result is `None`. A call that was stopped before is not started; the
    /// result of a started one is always returned when it is ready.
    pub(crate) async fn run<T>(&self, call: impl Future<Output = T>) -> Option<T> {
        let mut stop = self.0.stop.subscribe();
        if !*stop.borrow_and_update() {
            tokio::select! {
                biased;
                result = call => return Some(result),
                _ = stop.wait_for(|stop| *stop) => {}
            }
        }
        self.0.stopped.fetch_add(1, Ordering::Release);
        None
    }
}

impl Drop for InflightToken {
    fn drop(&mut self) {
        self.0.running.send_modify(|n| *n -= 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> PluginId {
        "aabbccddeeff00112233445566778899/p@0.1.0".parse().unwrap()
    }

    #[tokio::test]
    async fn a_call_that_cannot_be_interrupted_does_not_hold_up_the_drain() {
        let inflight = Inflight::new();
        // Never polls `run`, as a call blocked in host code would not.
        let stuck = inflight.enter();
        let stoppable = inflight.enter();
        let call = tokio::spawn(async move { stoppable.run(std::future::pending::<()>()).await });
        let short = inflight.enter();
        tokio::spawn(async move { short.run(tokio::task::yield_now()).await });

        let deadline = Instant::now() + Duration::from_millis(100);
        let id = id();
        let drain = inflight.drain(&id, deadline, Duration::from_millis(100));
        let report = tokio::time::timeout(Duration::from_secs(30), drain)
            .await
            .expect("the drain is bounded");
        assert!(Instant::now() >= deadline, "stopped before the deadline");
        assert_eq!(
            (report.finished, report.cancelled, report.still_running),
            (1, 1, 1)
        );
        assert_eq!(call.await.unwrap(), None);
        drop(stuck);
        inflight.idle().await;
    }

    /// A call has two parts, getting the instance and running it. The stop
    /// can come during the first one, which may not be interruptible.
    #[tokio::test]
    async fn a_call_that_was_stopped_is_not_started() {
        let inflight = Inflight::new();
        let token = inflight.enter();
        let report = inflight.drain(&id(), Instant::now(), Duration::ZERO).await;
        assert_eq!(report.still_running, 1);
        let mut ran = false;
        let result = token.run(async { ran = true }).await;
        assert_eq!((result, ran), (None, false));
    }

    #[tokio::test]
    async fn an_idle_plugin_drains_at_once() {
        let hour = Duration::from_secs(3600);
        let inflight = Inflight::new();
        let id = id();
        let drain = inflight.drain(&id, Instant::now() + hour, hour);
        let report = tokio::time::timeout(Duration::from_secs(30), drain)
            .await
            .expect("nothing to wait for");
        assert_eq!(
            (report.finished, report.cancelled, report.still_running),
            (0, 0, 0)
        );
    }
}
