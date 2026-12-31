//! Asking the workers for their reports ([`crate::report`]).
//!
//! | The worker | is asked again |
//! |---|---|
//! | entered the pool and was never asked | at once |
//! | gave a report, or did not answer | after [`ASK_INTERVAL`], give or take a fifth |
//! | refused a task because the plugin is not loaded there | as soon as [`ASK_AGAIN`] has passed since the last question |
//! | gives no reports, speaks another protocol version, or does not accept work from this node | after [`REFUSED_INTERVAL`], because each question may write a line into its log |
//!
//! At most [`CONCURRENT`] questions are open at a time, each for at most
//! [`ASK_TIMEOUT`]. When more workers are due than that, those that answered
//! the last time come first, so that many workers that are switched off
//! cannot make the reports of the others old.
//!
//! [`ReportPoller::refresh`] asks at once, for a task that nobody seems to be
//! able to run.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use entangle_types::peer_id::PeerId;
use parking_lot::Mutex;
use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;

use crate::remote::RemoteDispatch;
use crate::report::ReportError;
use crate::worker::{ReportStatus, WorkerPool};

/// The usual time between two questions to a worker.
pub const ASK_INTERVAL: Duration = Duration::from_secs(20);
/// The same for a worker that refuses the question.
pub const REFUSED_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// The shortest time between two questions to a worker.
pub const ASK_AGAIN: Duration = Duration::from_secs(1);
/// The same for a worker that refused the last question.
const REFUSED_AGAIN: Duration = Duration::from_secs(10);
/// How long a worker has to answer.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(5);
/// The most questions open at a time. Refreshes have as many of their own.
pub const CONCURRENT: usize = 8;

/// Asks the pool's workers for their reports. See the module docs.
pub struct ReportPoller {
    remote: Arc<RemoteDispatch>,
    pool: WorkerPool,
    ttl: Duration,
    asked: Mutex<HashMap<PeerId, Asked>>,
    /// Told after every question.
    answered: Notify,
    /// The places of the questions of all refreshes.
    places: Semaphore,
}

impl std::fmt::Debug for ReportPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportPoller").finish_non_exhaustive()
    }
}

/// The questions to one worker.
struct Asked {
    /// When the last one began, if there was one.
    at: Option<Instant>,
    open: bool,
    /// How many have ended.
    ended: u64,
    /// A refresh is about to ask.
    queued: bool,
    /// How long after `at` the next one is due.
    pause: Duration,
    /// The kind of refusal that was logged last, so that it is logged once.
    logged: Option<std::mem::Discriminant<ReportError>>,
}

impl Default for Asked {
    fn default() -> Self {
        Self {
            at: None,
            open: false,
            ended: 0,
            queued: false,
            pause: ASK_INTERVAL,
            logged: None,
        }
    }
}

/// Marks a question as ended, however it ends.
struct Open<'a> {
    poller: &'a ReportPoller,
    peer: PeerId,
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        if let Some(asked) = self.poller.asked.lock().get_mut(&self.peer) {
            asked.open = false;
            asked.ended += 1;
        }
        self.poller.answered.notify_waiters();
    }
}

impl ReportPoller {
    /// A poller for the workers of `pool` that were updated within `ttl`.
    pub fn new(remote: Arc<RemoteDispatch>, pool: WorkerPool, ttl: Duration) -> Self {
        Self {
            remote,
            pool,
            ttl,
            asked: Mutex::default(),
            answered: Notify::new(),
            places: Semaphore::new(CONCURRENT),
        }
    }

    /// Ask the workers in turn. Never returns.
    pub async fn run(self: Arc<Self>) {
        let mut open = tokio::task::JoinSet::new();
        loop {
            let mut due = self.due(Instant::now());
            // Not later than this, because a change of trust wakes nobody.
            let mut next = Instant::now() + ASK_INTERVAL;
            // Best first; the last one is taken first.
            while let Some((at, peer)) = due.pop() {
                if at > Instant::now() {
                    next = next.min(at);
                } else if open.len() < CONCURRENT {
                    if self.begin(peer) {
                        let this = Arc::clone(&self);
                        open.spawn(async move { this.ask(peer).await });
                    }
                } else {
                    // Go on when a question ends.
                    break;
                }
            }
            let full = open.len() >= CONCURRENT;
            tokio::select! {
                Some(_) = open.join_next(), if !open.is_empty() => {}
                () = tokio::time::sleep_until(next), if !full => {}
                () = self.pool.ask_soon.notified(), if !full => {}
            }
        }
    }

    /// Ask every worker whose report may have changed, and wait at most
    /// `max_wait` for the answers. An answer counts when it arrives after
    /// this call. Calls at the same time share the questions, one by one: a
    /// call that comes while a slow worker keeps an earlier one waiting still
    /// asks the workers that have answered that one.
    pub async fn refresh(self: &Arc<Self>, max_wait: Duration) {
        let now = Instant::now();
        // The workers to hear from, with the questions that had ended.
        let mut wanted: Vec<(PeerId, u64)> = Vec::new();
        for (peer, status) in self.workers() {
            let mut asked = self.asked.lock();
            let entry = asked.entry(peer).or_default();
            let since = entry.at.map(|at| now.duration_since(at));
            match status {
                // It would use up the time of the caller.
                ReportStatus::Failed => continue,
                ReportStatus::Unsupported
                | ReportStatus::OtherVersion(_)
                | ReportStatus::NotAuthorized
                    if since.is_some_and(|s| s < REFUSED_AGAIN) =>
                {
                    continue
                }
                _ => {}
            }
            wanted.push((peer, entry.ended));
            if !entry.open && !std::mem::replace(&mut entry.queued, true) {
                // On a task of its own, because a caller that gives up must
                // not end the question of the others.
                let this = Arc::clone(self);
                tokio::spawn(async move { this.ask_queued(peer).await });
            }
        }
        let _ = tokio::time::timeout(max_wait, self.heard_from(&wanted)).await;
    }

    /// Resolves when a question to each of `wanted` has ended since.
    async fn heard_from(&self, wanted: &[(PeerId, u64)]) {
        loop {
            let answered = self.answered.notified();
            tokio::pin!(answered);
            answered.as_mut().enable();
            let waiting = {
                let asked = self.asked.lock();
                wanted
                    .iter()
                    .any(|(peer, ended)| asked.get(peer).is_some_and(|a| a.ended == *ended))
            };
            if !waiting {
                return;
            }
            answered.await;
        }
    }

    /// The question of a refresh to `peer`, as soon as it may be asked again.
    /// What was asked a moment ago may have changed since.
    async fn ask_queued(&self, peer: PeerId) {
        loop {
            let last = self.asked.lock().get(&peer).and_then(|a| a.at);
            if let Some(at) = last.filter(|at| at.elapsed() < ASK_AGAIN) {
                tokio::time::sleep_until(at + ASK_AGAIN).await;
                // The poller may have asked meanwhile.
                continue;
            }
            // An error is not possible: the semaphore is never closed.
            let _place = self.places.acquire().await;
            {
                let mut asked = self.asked.lock();
                let entry = asked.entry(peer).or_default();
                if entry.at != last {
                    continue;
                }
                entry.queued = false;
            }
            // One that is open began after it was queued.
            if self.begin(peer) {
                self.ask(peer).await;
            }
            return;
        }
    }

    /// The workers that may be asked, with what is known about them.
    fn workers(&self) -> Vec<(PeerId, ReportStatus)> {
        let local = self.remote.local_peer_id();
        let mut workers: Vec<(PeerId, ReportStatus)> = self
            .pool
            .inner
            .read()
            .workers
            .iter()
            .filter(|(peer, e)| **peer != local && e.at.elapsed() < self.ttl)
            .map(|(peer, e)| {
                let status = if e.wanted {
                    ReportStatus::None
                } else {
                    e.status
                };
                (*peer, status)
            })
            .collect();
        let admitted = self.pool.admitted(workers.iter().map(|(p, _)| *p));
        workers.retain(|(p, _)| admitted.contains(p));
        workers
    }

    /// When each worker is due, the one to ask first last. Forgets the
    /// workers that left the pool.
    fn due(&self, now: Instant) -> Vec<(Instant, PeerId)> {
        let workers = self.workers();
        let mut asked = self.asked.lock();
        let present: HashSet<PeerId> = workers.iter().map(|(p, _)| *p).collect();
        asked.retain(|peer, a| a.open || a.queued || present.contains(peer));
        let mut due: Vec<(bool, Instant, PeerId)> = workers
            .into_iter()
            .filter_map(|(peer, status)| {
                let at = match asked.get(&peer) {
                    Some(a) if a.open => return None,
                    // Never asked since it entered the pool, or refused a
                    // task since.
                    Some(a) if status == ReportStatus::None => a.at.map(|at| at + ASK_AGAIN),
                    Some(a) => a.at.map(|at| at + a.pause),
                    None => None,
                };
                let at = at.unwrap_or(now);
                Some((status == ReportStatus::Failed, at, peer))
            })
            .collect();
        due.sort_by(|a, b| b.cmp(a));
        due.into_iter().map(|(_, at, peer)| (at, peer)).collect()
    }

    /// Mark a question to `peer` as open, unless one is.
    fn begin(&self, peer: PeerId) -> bool {
        let mut asked = self.asked.lock();
        let entry = asked.entry(peer).or_default();
        if entry.open {
            return false;
        }
        entry.open = true;
        entry.at = Some(Instant::now());
        true
    }

    /// One question, begun with [`ReportPoller::begin`].
    async fn ask(&self, peer: PeerId) {
        let _open = Open { poller: self, peer };
        let answer = self.remote.worker_report(peer, ASK_TIMEOUT).await;
        let (status, pause) = match &answer {
            Ok(_) => (ReportStatus::Current, jitter(ASK_INTERVAL)),
            Err(ReportError::Unsupported) => (ReportStatus::Unsupported, REFUSED_INTERVAL),
            Err(ReportError::OtherVersion { got }) => {
                (ReportStatus::OtherVersion(*got), REFUSED_INTERVAL)
            }
            Err(ReportError::NotAuthorized) => (ReportStatus::NotAuthorized, REFUSED_INTERVAL),
            Err(ReportError::Invalid(_) | ReportError::Failed(_)) => {
                (ReportStatus::Failed, jitter(ASK_INTERVAL))
            }
        };
        let news = {
            let mut asked = self.asked.lock();
            let Some(entry) = asked.get_mut(&peer) else {
                return;
            };
            entry.pause = pause;
            match &answer {
                Ok(_) => {
                    entry.logged = None;
                    false
                }
                // Normal for a node that is switched off.
                Err(ReportError::Failed(_)) => false,
                Err(e) => {
                    let kind = Some(std::mem::discriminant(e));
                    std::mem::replace(&mut entry.logged, kind) != kind
                }
            }
        };
        match answer {
            Ok(report) => {
                self.pool.set_report(&peer, report);
            }
            Err(e) => {
                self.pool.set_report_status(&peer, status);
                match e {
                    _ if !news => tracing::debug!(%peer, error = %e, "no capability report"),
                    ReportError::Unsupported => tracing::info!(
                        %peer,
                        "{e}; it is placed by what mDNS says about it, or as a node with one core"
                    ),
                    ReportError::Invalid(_) => {
                        tracing::warn!(%peer, "{e}; the report is ignored");
                    }
                    _ => tracing::warn!(%peer, "{e}; no task is sent to it"),
                }
            }
        }
    }
}

/// `d`, a fifth more or less, so that nodes that started together do not ask
/// together.
fn jitter(d: Duration) -> Duration {
    let random = uuid::Uuid::new_v4().as_bytes()[0];
    d.mul_f64(0.8 + 0.4 * f64::from(random) / 255.0)
}

#[cfg(test)]
mod tests;
