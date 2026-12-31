//! Worker advertisement and pool management.

use entangle_types::{
    peer_id::PeerId,
    resource::{GpuRequirement, NpuRequirement},
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use entangle_types::plugin_id::PluginId;
// The age of an entry and of a report, in time that tests can pause.
use tokio::time::Instant as Clock;

use crate::remote::PeerAllowlist;
use crate::report::{slots_for, PluginState, WorkerReport};

/// Hardware capability advertisement from a worker peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerInfo {
    /// Peer identifier.
    pub peer_id: PeerId,
    /// Human-readable display name for the node.
    pub display_name: String,
    /// Number of logical CPU cores available (fractional allowed).
    pub cpu_cores: f32,
    /// Total host memory in bytes.
    pub memory_bytes: u64,
    /// GPU capability, if present.
    pub gpu: Option<GpuRequirement>,
    /// NPU capability, if present.
    pub npu: Option<NpuRequirement>,
    /// Bandwidth in bps as the peer advertised it; `0` when unknown. Nothing
    /// measures it, and a daemon advertises `0`.
    pub network_bandwidth_bps: u64,
    /// Round-trip latency to the local node in milliseconds.
    pub rtt_ms: u32,
    /// Load: tasks running there divided by its task slots. The pool
    /// computes it ([`WorkerPool::live`]); what a source writes here is added
    /// to it until the worker has given a report.
    pub load: f32,
    /// Wall-clock cost factor (e.g., 1.0 = local desktop, 5.0 = metered cell).
    pub cost: f32,
    /// Custom resources that the operator of the node declares
    /// (`[compute.resources]`).
    #[serde(default)]
    pub custom: BTreeMap<String, f32>,
}

/// Reasons a [`WorkerInfo`] advertisement fails validation.
///
/// Advertisements arrive from untrusted sources (e.g. unauthenticated mDNS),
/// so numeric fields parsed off the wire may be `NaN`, infinite, or negative.
/// [`WorkerInfo::validate`] rejects such adverts before they can reach the
/// placement scorer.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum WorkerValidationError {
    /// `cpu_cores` was not a finite, non-negative number.
    #[error("cpu_cores must be finite and non-negative, got {0}")]
    CpuCores(f32),
    /// `cost` was not a finite, non-negative number.
    #[error("cost must be finite and non-negative, got {0}")]
    Cost(f32),
    /// `load` was not a finite number.
    #[error("load must be finite, got {0}")]
    Load(f32),
    /// The custom resources are out of range.
    #[error(transparent)]
    Custom(#[from] entangle_types::resource::ResourceSpecError),
}

impl WorkerInfo {
    /// Validate that the advertised numeric fields are well-formed.
    ///
    /// `cpu_cores` and `cost` must be finite and non-negative; `load` must be
    /// finite. This is the gate that keeps poisoned adverts (`NaN`/`inf`,
    /// parsed from an unauthenticated mDNS packet) out of the pool and away
    /// from [`choose`](crate::placement::choose).
    pub fn validate(&self) -> Result<(), WorkerValidationError> {
        if !self.cpu_cores.is_finite() || self.cpu_cores < 0.0 {
            return Err(WorkerValidationError::CpuCores(self.cpu_cores));
        }
        if !self.cost.is_finite() || self.cost < 0.0 {
            return Err(WorkerValidationError::Cost(self.cost));
        }
        if !self.load.is_finite() {
            return Err(WorkerValidationError::Load(self.load));
        }
        entangle_types::resource::validate_custom(&self.custom)?;
        Ok(())
    }
}

/// Worker pool with TTL-based liveness.
///
/// The pool also keeps the round-trip times this node **measured** to its
/// workers ([`WorkerPool::set_measured_rtt`], fed by
/// [`RttProber`](crate::rtt::RttProber)): a measurement younger than
/// [`MEASURED_RTT_MAX_AGE`] replaces the `rtt_ms` an advertisement carries
/// (the feeders can only put a constant there — 5 ms on the LAN, 20 ms on
/// the tailnet), and the constant is used again once there is none. A
/// probe that got no answer is recorded as the probe timeout, so the
/// constant stands only for a worker not yet probed.
///
/// # Two descriptions of a worker
///
/// An entry holds what a source said about the worker
/// ([`WorkerPool::upsert`]: an mDNS record, or a default) and, apart from it,
/// what the worker said about itself ([`WorkerPool::set_report`], fed by
/// [`ReportPoller`](crate::report_poll::ReportPoller)). A new record of a
/// source never touches the report. Once there is a report, the hardware and
/// the cost come from it for as long as the worker is in the pool, also when
/// the report is old: hardware does not change, and an mDNS record is not
/// authenticated. What changes quickly, the running tasks and the plugins,
/// counts only while the report is younger than [`REPORT_MAX_AGE`].
///
/// The report outlives the entry ([`WorkerPool::remove`]) and is used again
/// when the worker returns, so a source that stops knowing a worker does not
/// turn the next record of a source into its description.
///
/// A source that knows only that the worker exists puts it in with
/// [`WorkerPool::upsert_unknown`].
///
/// The pool also counts the attempts that this node has running on each
/// worker ([`Reservation`]).
#[derive(Clone)]
pub struct WorkerPool {
    pub(crate) inner: Arc<RwLock<Inner>>,
    /// Hard cap on the number of distinct workers retained. Prevents an
    /// unauthenticated peer from flooding the pool with fresh identities.
    max_workers: usize,
    /// Measured RTT (ms) per worker, and when it was measured. Only kept
    /// for workers in the pool, so bounded by `max_workers`.
    measured: Arc<RwLock<HashMap<PeerId, (u32, Instant)>>>,
    /// Who may be given work, asked on every [`WorkerPool::live`].
    allowlist: Option<Arc<dyn PeerAllowlist>>,
    /// Told when a worker should be asked for its report soon.
    pub(crate) ask_soon: Arc<tokio::sync::Notify>,
}

/// How long a report says which plugins a worker has and what it runs.
pub const REPORT_MAX_AGE: Duration = Duration::from_secs(60);

/// How long the pool remembers that a worker refused a plugin.
const REFUSAL_MAX_AGE: Duration = Duration::from_secs(60);

/// The most refused plugins remembered for one worker.
const MAX_REFUSALS: usize = 256;

/// What the pool's lock protects.
#[derive(Default)]
pub(crate) struct Inner {
    pub(crate) workers: HashMap<PeerId, Entry>,
    /// Attempts of this node per node, this one included. A counter stays
    /// while a [`Reservation`] holds it, also when the worker leaves the pool
    /// and returns. It is cloned only under the write lock.
    held: HashMap<PeerId, Arc<AtomicU32>>,
    /// What workers that left the pool had said, for their return. At most
    /// as many as the pool holds workers.
    kept: HashMap<PeerId, Kept>,
    /// The number of reports received.
    reports: u64,
}

/// See [`Inner::kept`].
struct Kept {
    status: ReportStatus,
    report: Option<HeldReport>,
    refused: HashMap<PluginId, Clock>,
    /// When the worker left.
    at: Clock,
}

/// One worker.
pub(crate) struct Entry {
    source: WorkerInfo,
    /// Whether the source knows the hardware, or `source` holds what is
    /// assumed of a node of which nothing is known.
    described: bool,
    pub(crate) at: Clock,
    pub(crate) status: ReportStatus,
    pub(crate) report: Option<HeldReport>,
    /// Plugins the worker refused as not loaded, and when.
    refused: HashMap<PluginId, Clock>,
    /// It should be asked for a report before its turn.
    pub(crate) wanted: bool,
    /// When the last question for a report ended.
    asked_at: Option<Clock>,
}

pub(crate) struct HeldReport {
    pub(crate) report: Arc<WorkerReport>,
    pub(crate) at: Clock,
    pub(crate) revision: u64,
    /// The running tasks in it that this node did not send.
    foreign: u32,
}

/// What the last question for a report came to.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ReportStatus {
    /// Not asked yet.
    #[default]
    None,
    /// It sent a report.
    Current,
    /// It speaks the protocol but does not give reports.
    Unsupported,
    /// It speaks this other version of the protocol, so it runs no task of
    /// this node.
    OtherVersion(u16),
    /// It does not accept work from this node.
    NotAuthorized,
    /// It did not answer, or not with a valid report.
    Failed,
}

impl ReportStatus {
    /// Stable label for `diag/mesh`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Current => "current",
            Self::Unsupported => "unsupported",
            Self::OtherVersion(_) => "other-version",
            Self::NotAuthorized => "not-authorized",
            Self::Failed => "failed",
        }
    }

    /// Whether the worker runs no task of this node whatever it has.
    pub const fn refuses_tasks(self) -> bool {
        matches!(self, Self::OtherVersion(_) | Self::NotAuthorized)
    }
}

impl Entry {
    fn new(source: WorkerInfo, described: bool, kept: Option<Kept>) -> Self {
        let returns = kept.is_some();
        let kept = kept.unwrap_or(Kept {
            status: ReportStatus::None,
            report: None,
            refused: HashMap::new(),
            at: Clock::now(),
        });
        Self {
            source,
            described,
            at: Clock::now(),
            status: match kept.status {
                // It may be back because it was switched on.
                ReportStatus::Failed => ReportStatus::None,
                status => status,
            },
            report: kept.report,
            refused: kept.refused,
            wanted: returns,
            asked_at: None,
        }
    }

    /// Whether the hardware comes from the worker or from a source.
    pub(crate) fn hardware_known(&self) -> bool {
        self.described || self.report.is_some()
    }

    /// The report, while it still says what runs and which plugins there are.
    fn fresh(&self) -> Option<&HeldReport> {
        self.report
            .as_ref()
            .filter(|r| r.at.elapsed() < REPORT_MAX_AGE)
    }

    pub(crate) fn slots(&self) -> u32 {
        match &self.report {
            Some(held) => held.report.task_slots.max(1),
            None => slots_for(self.source.cpu_cores),
        }
    }

    /// Tasks running there, `held` of them from this node.
    pub(crate) fn occupied(&self, held: u32) -> u32 {
        held.saturating_add(self.fresh().map_or(0, |r| r.foreign))
    }

    /// The description for placement.
    pub(crate) fn info(&self, held: u32) -> WorkerInfo {
        let mut info = self.source.clone();
        if let Some(held) = &self.report {
            held.report.describe(&mut info);
            info.load = 0.0;
        }
        info.load += self.occupied(held) as f32 / self.slots() as f32;
        info
    }

    /// Whether the worker has `plugin`; a refusal lately counts more than a
    /// report that is older than it.
    pub(crate) fn knows(&self, plugin: &PluginId, name: &str, stream: bool) -> Knows {
        let refused = self
            .refused
            .get(plugin)
            .is_some_and(|at| at.elapsed() < REFUSAL_MAX_AGE);
        if refused {
            return Knows::Refused;
        }
        Knows::Report(match self.fresh() {
            Some(held) => held.report.knows(name, stream),
            None => PluginState::Unknown,
        })
    }

    /// The component the worker reports for the plugin `name`, if its report
    /// is recent and lists the plugin.
    pub(crate) fn component(&self, name: &str, stream: bool) -> Option<[u8; 32]> {
        self.fresh()?.report.component(name, stream)
    }

    pub(crate) fn revision(&self) -> u64 {
        self.report.as_ref().map_or(0, |r| r.revision)
    }
}

/// What the pool knows about a plugin on a worker.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Knows {
    Report(PluginState),
    Refused,
}

impl Inner {
    pub(crate) fn held(&self, peer: &PeerId) -> u32 {
        self.held
            .get(peer)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    /// Count one more attempt on `peer` and forget the counters nobody uses.
    pub(crate) fn hold(&mut self, peer: PeerId) -> Reservation {
        self.prune_counters();
        let count = Arc::clone(self.held.entry(peer).or_default());
        count.fetch_add(1, Ordering::Relaxed);
        Reservation {
            peer,
            count,
            revision: self.workers.get(&peer).map_or(0, Entry::revision),
        }
    }

    /// Keep what a worker that leaves the pool has said.
    fn keep(&mut self, peer: PeerId, entry: Entry, limit: usize) {
        let said_something = entry.report.is_some()
            || !entry.refused.is_empty()
            || !matches!(entry.status, ReportStatus::None | ReportStatus::Failed);
        if !said_something {
            return;
        }
        if self.kept.len() >= limit {
            let oldest = self.kept.iter().min_by_key(|(_, k)| k.at).map(|(p, _)| *p);
            if let Some(oldest) = oldest {
                self.kept.remove(&oldest);
            }
        }
        self.kept.insert(
            peer,
            Kept {
                status: entry.status,
                report: entry.report,
                refused: entry.refused,
                at: Clock::now(),
            },
        );
    }

    fn prune_counters(&mut self) {
        self.held.retain(|_, count| Arc::strong_count(count) > 1);
    }
}

/// An attempt that this node has running on a node, or is about to start.
/// It counts towards the load of that node until it is dropped, so tasks
/// that are placed at the same time see each other.
#[derive(Debug)]
#[must_use = "the place is free again when the reservation is dropped"]
pub struct Reservation {
    peer: PeerId,
    count: Arc<AtomicU32>,
    revision: u64,
}

impl Reservation {
    /// The node.
    pub const fn peer(&self) -> PeerId {
        self.peer
    }

    /// The report the choice was made with (0: none), for
    /// [`WorkerPool::forget_plugin`].
    pub const fn revision(&self) -> u64 {
        self.revision
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A worker as the pool sees it ([`WorkerPool::snapshot`]).
#[derive(Clone, Debug)]
pub struct WorkerSnapshot {
    /// The description placement uses.
    pub info: WorkerInfo,
    /// What the last question for a report came to.
    pub status: ReportStatus,
    /// The time since that question ended, if one did.
    pub asked_ago: Option<Duration>,
    /// The last report and its age.
    pub report: Option<(Arc<WorkerReport>, Duration)>,
    /// How many tasks it wants to run at once.
    pub task_slots: u32,
    /// Attempts of this node that run there.
    pub reserved: u32,
}

/// How long a measured round-trip time stands in for the advertised one.
pub const MEASURED_RTT_MAX_AGE: Duration = Duration::from_secs(10 * 60);

impl Default for WorkerPool {
    fn default() -> Self {
        Self {
            inner: Arc::default(),
            max_workers: Self::DEFAULT_MAX_WORKERS,
            measured: Arc::default(),
            allowlist: None,
            ask_soon: Arc::default(),
        }
    }
}

impl WorkerPool {
    /// Default cap on the number of distinct workers retained.
    pub const DEFAULT_MAX_WORKERS: usize = 4096;

    /// Create a new empty pool with the default [`Self::DEFAULT_MAX_WORKERS`] cap.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an empty pool with a custom `max_workers` cap.
    pub fn with_max_workers(max_workers: usize) -> Self {
        Self {
            max_workers,
            ..Self::default()
        }
    }

    /// Offer only workers `allowlist` admits at the moment of the query, so a
    /// peer that lost its trust is not selected even while its entry is
    /// still in the pool. Without an allowlist every entry is offered.
    #[must_use]
    pub fn with_allowlist(mut self, allowlist: Arc<dyn PeerAllowlist>) -> Self {
        self.allowlist = Some(allowlist);
        self
    }

    /// Record a measured round-trip time to `peer` (a pool member): its
    /// entry's `rtt_ms` becomes it now, and every later advertisement of
    /// the peer is corrected to it while it is younger than
    /// [`MEASURED_RTT_MAX_AGE`]. The entry's liveness is not refreshed (a
    /// probe answer is not an advertisement). Returns whether `peer` is in
    /// the pool.
    pub fn set_measured_rtt(&self, peer: &PeerId, rtt: Duration) -> bool {
        let ms = u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX).max(1);
        let mut inner = self.inner.write();
        let Some(entry) = inner.workers.get_mut(peer) else {
            return false;
        };
        entry.source.rtt_ms = ms;
        self.measured.write().insert(*peer, (ms, Instant::now()));
        true
    }

    /// Forget the measured round-trip time to `peer` (its probes stopped
    /// answering): its advertisements' own `rtt_ms` applies again from the
    /// next one.
    pub fn clear_measured_rtt(&self, peer: &PeerId) {
        self.measured.write().remove(peer);
    }

    /// The measured round-trip time to `peer`, in ms, if it is recent.
    pub fn measured_rtt(&self, peer: &PeerId) -> Option<u32> {
        self.measured
            .read()
            .get(peer)
            .filter(|(_, at)| at.elapsed() < MEASURED_RTT_MAX_AGE)
            .map(|(ms, _)| *ms)
    }

    /// Insert or refresh a worker, returning whether the pool was updated.
    ///
    /// Returns `false` (making no change) when either:
    /// - `info` fails [`WorkerInfo::validate`] (poisoned `NaN`/`inf`/negative
    ///   fields), or
    /// - inserting a **new** peer would exceed the pool's `max_workers` cap.
    ///
    /// Refreshing an already-known peer is always permitted, even at the cap.
    /// The TTL clock resets on every successful call.
    pub fn upsert(&self, info: WorkerInfo) -> bool {
        self.put(info, true)
    }

    /// [`WorkerPool::upsert`] for a worker of which only the address is
    /// known: the hardware in `info` is an assumption. Placement goes by it
    /// until there is a report, but does not state it as a fact
    /// ([`Exclusion::HardwareUnknown`](crate::placement::Exclusion::HardwareUnknown)).
    pub fn upsert_unknown(&self, info: WorkerInfo) -> bool {
        self.put(info, false)
    }

    fn put(&self, info: WorkerInfo, described: bool) -> bool {
        if info.validate().is_err() {
            return false;
        }
        let mut info = info;
        if let Some(ms) = self.measured_rtt(&info.peer_id) {
            info.rtt_ms = ms;
        }
        let mut guard = self.inner.write();
        if let Some(entry) = guard.workers.get_mut(&info.peer_id) {
            entry.source = info;
            entry.described = described;
            entry.at = Clock::now();
            return true;
        }
        if guard.workers.len() >= self.max_workers {
            return false;
        }
        let kept = guard.kept.remove(&info.peer_id);
        let entry = Entry::new(info, described, kept);
        guard.workers.insert(entry.source.peer_id, entry);
        drop(guard);
        self.ask_soon.notify_one();
        true
    }

    /// Keep what `peer` said about itself. Returns whether it is in the pool.
    pub fn set_report(&self, peer: &PeerId, report: WorkerReport) -> bool {
        let mut guard = self.inner.write();
        let own = guard.held(peer);
        guard.reports += 1;
        let revision = guard.reports;
        let Some(entry) = guard.workers.get_mut(peer) else {
            return false;
        };
        entry.refused.retain(|plugin, _| {
            let name = plugin.to_string();
            report.knows(&name, false) != PluginState::Loaded
        });
        entry.status = ReportStatus::Current;
        entry.wanted = false;
        entry.asked_at = Some(Clock::now());
        entry.report = Some(HeldReport {
            // The node counts every call that runs there, those of this node
            // included.
            foreign: report.running_tasks.saturating_sub(own),
            report: Arc::new(report),
            at: Clock::now(),
            revision,
        });
        true
    }

    /// Keep that `peer` gave no report, and why. An answer that says there is
    /// none removes the report it gave before; a missing answer does not.
    pub fn set_report_status(&self, peer: &PeerId, status: ReportStatus) {
        let mut guard = self.inner.write();
        if let Some(entry) = guard.workers.get_mut(peer) {
            entry.status = status;
            entry.wanted = false;
            entry.asked_at = Some(Clock::now());
            if matches!(
                status,
                ReportStatus::Unsupported | ReportStatus::OtherVersion(_)
            ) {
                entry.report = None;
            }
        }
    }

    /// `peer` refused a task because `plugin` is not loaded there: do not
    /// choose it for this plugin for a minute, and ask it for a new report.
    /// `revision` is the report the choice was made with
    /// ([`Reservation::revision`]); a newer one is believed instead.
    pub fn forget_plugin(&self, peer: &PeerId, plugin: &PluginId, revision: u64) {
        let mut guard = self.inner.write();
        let Some(entry) = guard.workers.get_mut(peer) else {
            return;
        };
        if entry.revision() == revision {
            entry.refused.retain(|_, at| at.elapsed() < REFUSAL_MAX_AGE);
            if entry.refused.len() >= MAX_REFUSALS {
                let oldest = entry.refused.iter().min_by_key(|(_, at)| **at);
                if let Some(oldest) = oldest.map(|(p, _)| p.clone()) {
                    entry.refused.remove(&oldest);
                }
            }
            entry.refused.insert(plugin.clone(), Clock::now());
        }
        entry.wanted = true;
        drop(guard);
        self.ask_soon.notify_one();
    }

    /// Ask `peer` for a new report before its turn.
    pub fn ask_again(&self, peer: &PeerId) {
        if let Some(entry) = self.inner.write().workers.get_mut(peer) {
            entry.wanted = true;
        }
        self.ask_soon.notify_one();
    }

    /// Count an attempt on `peer`, which was chosen without
    /// [`WorkerPool::reserve`].
    pub fn hold(&self, peer: PeerId) -> Reservation {
        self.inner.write().hold(peer)
    }

    /// The attempts of this node that run on `peer`.
    pub fn reserved(&self, peer: &PeerId) -> u32 {
        self.inner.read().held(peer)
    }

    /// Every worker as [`WorkerPool::live`] selects them, with where its
    /// description comes from.
    pub fn snapshot(&self, ttl: Duration) -> HashMap<PeerId, WorkerSnapshot> {
        let mut out: HashMap<PeerId, WorkerSnapshot> = {
            let guard = self.inner.read();
            guard
                .workers
                .iter()
                .filter(|(_, e)| e.at.elapsed() < ttl)
                .map(|(peer, e)| {
                    let reserved = guard.held(peer);
                    let snapshot = WorkerSnapshot {
                        info: e.info(reserved),
                        status: e.status,
                        asked_ago: e.asked_at.map(|at| at.elapsed()),
                        report: e
                            .report
                            .as_ref()
                            .map(|r| (Arc::clone(&r.report), r.at.elapsed())),
                        task_slots: e.slots(),
                        reserved,
                    };
                    (*peer, snapshot)
                })
                .collect()
        };
        let admitted = self.admitted(out.keys().copied());
        out.retain(|peer, _| admitted.contains(peer));
        out
    }

    /// Those of `peers` that may be given work. Never called under the
    /// pool's lock, because the allowlist may read a file.
    pub(crate) fn admitted(
        &self,
        peers: impl Iterator<Item = PeerId>,
    ) -> std::collections::HashSet<PeerId> {
        peers
            .filter(|p| self.allowlist.as_ref().is_none_or(|a| a.is_authorized(p)))
            .collect()
    }

    /// Remove a worker that no source knows any more. What it said about
    /// itself is kept for its return; [`WorkerPool::forget_reports`] drops
    /// that.
    pub fn remove(&self, peer_id: &PeerId) -> Option<WorkerInfo> {
        self.measured.write().remove(peer_id);
        let mut guard = self.inner.write();
        guard.prune_counters();
        let entry = guard.workers.remove(peer_id)?;
        let source = entry.source.clone();
        guard.keep(*peer_id, entry, self.max_workers);
        Some(source)
    }

    /// Of the workers that left the pool, forget what those said that are
    /// not `trusted` any more.
    pub fn forget_reports(&self, trusted: impl Fn(&PeerId) -> bool) {
        // Mostly there is none, and `trusted` is not asked under the lock.
        let gone: Vec<PeerId> = {
            let guard = self.inner.read();
            guard.kept.keys().copied().collect()
        };
        let gone: Vec<PeerId> = gone.into_iter().filter(|p| !trusted(p)).collect();
        if !gone.is_empty() {
            let mut guard = self.inner.write();
            for peer in gone {
                guard.kept.remove(&peer);
            }
        }
    }

    /// Return all workers whose last update was within `ttl` and that the
    /// allowlist admits ([`WorkerPool::with_allowlist`]).
    ///
    /// This is the **placement view**: [`choose`](crate::placement::choose)
    /// runs against this TTL-filtered slice, not the full set counted by
    /// [`WorkerPool::len`].
    pub fn live(&self, ttl: Duration) -> Vec<WorkerInfo> {
        let mut live: Vec<WorkerInfo> = {
            let guard = self.inner.read();
            guard
                .workers
                .iter()
                .filter(|(_, e)| e.at.elapsed() < ttl)
                .map(|(peer, e)| e.info(guard.held(peer)))
                .collect()
        };
        let admitted = self.admitted(live.iter().map(|w| w.peer_id));
        live.retain(|w| admitted.contains(&w.peer_id));
        live
    }

    /// Number of workers currently retained, **including entries that have
    /// expired but not yet been pruned** by [`WorkerPool::remove_stale`].
    ///
    /// For the set eligible for placement, use [`WorkerPool::live`].
    pub fn len(&self) -> usize {
        self.inner.read().workers.len()
    }

    /// Whether the pool holds no workers at all (expired or not).
    ///
    /// See [`WorkerPool::len`]; the placement view is [`WorkerPool::live`].
    pub fn is_empty(&self) -> bool {
        self.inner.read().workers.is_empty()
    }

    /// Drop every worker whose last update is older than `ttl` and return
    /// how many were removed.
    ///
    /// The maintenance loop in `entangled` calls this on a fixed interval
    /// so stale peers don't grow the pool unboundedly.
    pub fn remove_stale(&self, ttl: Duration) -> usize {
        let mut guard = self.inner.write();
        let before = guard.workers.len();
        let stale: Vec<PeerId> = guard
            .workers
            .iter()
            .filter(|(_, e)| e.at.elapsed() >= ttl)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in stale {
            if let Some(entry) = guard.workers.remove(&peer) {
                guard.keep(peer, entry, self.max_workers);
            }
        }
        guard.prune_counters();
        self.measured
            .write()
            .retain(|peer, _| guard.workers.contains_key(peer));
        before - guard.workers.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_measured_rtt_overrides_the_advertised_constant_until_cleared() {
        let pool = WorkerPool::new();
        let p = make_peer(9);
        assert!(
            !pool.set_measured_rtt(&p, Duration::from_millis(40)),
            "not a member"
        );
        let mut advert = make_worker(p);
        advert.rtt_ms = 5;
        pool.upsert(advert.clone());
        assert!(pool.set_measured_rtt(&p, Duration::from_millis(40)));
        assert_eq!(pool.live(Duration::MAX)[0].rtt_ms, 40);
        // The next advertisement still carries the constant: corrected.
        pool.upsert(advert.clone());
        assert_eq!(pool.live(Duration::MAX)[0].rtt_ms, 40);
        assert_eq!(pool.measured_rtt(&p), Some(40));
        pool.clear_measured_rtt(&p);
        pool.upsert(advert);
        assert_eq!(
            pool.live(Duration::MAX)[0].rtt_ms,
            5,
            "back to the advertised value"
        );
        // Leaving the pool forgets the measurement.
        pool.set_measured_rtt(&p, Duration::from_millis(7));
        pool.remove(&p);
        assert_eq!(pool.measured_rtt(&p), None);
    }

    fn make_peer(byte: u8) -> PeerId {
        PeerId::from_public_key_bytes(&[byte; 32])
    }

    fn make_worker(peer_id: PeerId) -> WorkerInfo {
        WorkerInfo {
            peer_id,
            display_name: "test-node".into(),
            cpu_cores: 4.0,
            memory_bytes: 8 * 1024 * 1024 * 1024,
            gpu: None,
            npu: None,
            network_bandwidth_bps: 1_000_000_000,
            rtt_ms: 1,
            load: 0.1,
            cost: 1.0,
            custom: Default::default(),
        }
    }

    #[test]
    fn pool_upsert_and_live_returns_recent_only() {
        let pool = WorkerPool::new();
        let peer = make_peer(1);
        pool.upsert(make_worker(peer));

        // Very generous TTL — worker should appear.
        let live = pool.live(Duration::from_secs(60));
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].peer_id, peer);
    }

    /// An allowlist that changes while it is in use.
    #[derive(Debug, Default)]
    struct Changing(RwLock<std::collections::HashSet<PeerId>>);

    impl PeerAllowlist for Changing {
        fn is_authorized(&self, peer: &PeerId) -> bool {
            self.0.read().contains(peer)
        }
    }

    #[test]
    fn a_peer_that_loses_its_trust_is_not_offered_any_more() {
        let allowed = Arc::new(Changing::default());
        let pool = WorkerPool::new().with_allowlist(allowed.clone());
        let (a, b) = (make_peer(1), make_peer(2));
        allowed.0.write().extend([a, b]);
        pool.upsert(make_worker(a));
        pool.upsert(make_worker(b));
        let ttl = Duration::from_secs(60);
        assert_eq!(pool.live(ttl).len(), 2);

        allowed.0.write().remove(&a);
        let live = pool.clone().live(ttl);
        assert_eq!(live.len(), 1, "a clone asks the same allowlist");
        assert_eq!(live[0].peer_id, b);
        assert_eq!(pool.len(), 2, "the entry itself stays until it is removed");
    }

    #[test]
    fn pool_remove_drops_worker() {
        let pool = WorkerPool::new();
        let peer = make_peer(2);
        pool.upsert(make_worker(peer));
        assert_eq!(pool.len(), 1);

        let removed = pool.remove(&peer);
        assert!(removed.is_some());
        assert_eq!(removed.unwrap().peer_id, peer);
        assert!(pool.is_empty());
    }

    fn report(cores: f32) -> WorkerReport {
        WorkerReport {
            v: crate::report::REPORT_VERSION,
            cpu_cores: cores,
            memory_bytes: 0,
            gpu: None,
            npu: None,
            custom: vec![],
            cost: 1.0,
            task_slots: 1,
            running_tasks: 0,
            free_stream_slots: 0,
            plugins: vec![],
            plugins_omitted: 0,
        }
    }

    /// What a worker said is used again when it returns, whichever way it
    /// left the pool, except that it did not answer.
    #[test]
    fn what_a_worker_said_waits_for_its_return() {
        let pool = WorkerPool::new();
        let peer = PeerId::from_public_key_bytes(&[1; 32]);
        let other = PeerId::from_public_key_bytes(&[2; 32]);
        let plugin: PluginId = "0123456789abcdef0123456789abcdef/x@1.0.0".parse().unwrap();
        let leave: [fn(&WorkerPool, &PeerId); 2] = [
            |pool, peer| drop(pool.remove(peer)),
            |pool, _| assert!(pool.remove_stale(Duration::ZERO) > 0),
        ];
        for leave in leave {
            pool.upsert(make_worker(peer));
            pool.set_report(&peer, report(9.0));
            let revision = pool.inner.read().reports;
            pool.forget_plugin(&peer, &plugin, revision);
            for (status, returns) in [
                (ReportStatus::NotAuthorized, ReportStatus::NotAuthorized),
                (ReportStatus::Failed, ReportStatus::None),
            ] {
                pool.set_report_status(&peer, status);
                leave(&pool, &peer);
                assert!(pool.is_empty());
                pool.upsert(make_worker(peer));
                let snapshot = pool.snapshot(Duration::MAX).remove(&peer).unwrap();
                assert_eq!((snapshot.info.cpu_cores, snapshot.status), (9.0, returns));
                let inner = pool.inner.read();
                let entry = &inner.workers[&peer];
                assert_eq!(entry.knows(&plugin, "", false), Knows::Refused);
                assert!(entry.wanted, "and it is asked soon");
            }
            leave(&pool, &peer);
            pool.forget_reports(|p| *p == other);
            assert!(pool.inner.read().kept.is_empty());
        }
    }

    #[test]
    fn what_is_kept_of_absent_workers_is_bounded() {
        let pool = WorkerPool::with_max_workers(2);
        let peers = [1, 2, 3].map(|b| PeerId::from_public_key_bytes(&[b; 32]));
        for peer in peers {
            pool.upsert(make_worker(peer));
            pool.set_report(&peer, report(9.0));
            pool.remove(&peer);
        }
        let inner = pool.inner.read();
        assert_eq!(inner.kept.len(), 2);
        assert!(
            !inner.kept.contains_key(&peers[0]),
            "the first one to leave"
        );
        drop(inner);
        // One that said nothing leaves nothing.
        pool.forget_reports(|_| false);
        pool.upsert(make_worker(peers[0]));
        pool.remove(&peers[0]);
        assert!(pool.inner.read().kept.is_empty());
    }

    #[test]
    fn remove_stale_drops_old_workers_returns_count() {
        let pool = WorkerPool::new();
        pool.upsert(make_worker(make_peer(10)));
        pool.upsert(make_worker(make_peer(11)));
        // Zero TTL = everything is stale.
        let removed = pool.remove_stale(Duration::from_nanos(0));
        assert_eq!(removed, 2);
        assert!(pool.is_empty());
    }

    #[test]
    fn remove_stale_keeps_fresh_workers() {
        let pool = WorkerPool::new();
        pool.upsert(make_worker(make_peer(12)));
        // Very generous TTL = nothing is stale.
        let removed = pool.remove_stale(Duration::from_secs(3600));
        assert_eq!(removed, 0);
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn live_filters_by_ttl() {
        let pool = WorkerPool::new();
        let peer = make_peer(3);
        pool.upsert(make_worker(peer));

        // Zero TTL — nothing should be live.
        let live = pool.live(Duration::from_nanos(0));
        assert!(live.is_empty(), "zero-TTL should return no workers");

        // Long TTL — should appear.
        let live = pool.live(Duration::from_secs(3600));
        assert_eq!(live.len(), 1);
    }

    #[test]
    fn validate_flags_poisoned_numeric_fields() {
        assert!(make_worker(make_peer(1)).validate().is_ok());

        let mut nan_cpu = make_worker(make_peer(1));
        nan_cpu.cpu_cores = f32::NAN;
        assert!(matches!(
            nan_cpu.validate(),
            Err(WorkerValidationError::CpuCores(_))
        ));

        let mut neg_cpu = make_worker(make_peer(1));
        neg_cpu.cpu_cores = -1.0;
        assert!(matches!(
            neg_cpu.validate(),
            Err(WorkerValidationError::CpuCores(_))
        ));

        let mut inf_cost = make_worker(make_peer(1));
        inf_cost.cost = f32::INFINITY;
        assert!(matches!(
            inf_cost.validate(),
            Err(WorkerValidationError::Cost(_))
        ));

        let mut nan_load = make_worker(make_peer(1));
        nan_load.load = f32::NAN;
        assert!(matches!(
            nan_load.validate(),
            Err(WorkerValidationError::Load(_))
        ));
    }

    #[test]
    fn upsert_rejects_poisoned_worker() {
        let pool = WorkerPool::new();
        let mut poisoned = make_worker(make_peer(1));
        poisoned.cpu_cores = f32::NAN;
        assert!(
            !pool.upsert(poisoned),
            "NaN-cpu advert must be rejected by upsert"
        );
        assert!(pool.is_empty(), "rejected advert must not enter the pool");
    }

    #[test]
    fn upsert_enforces_max_workers_cap() {
        let pool = WorkerPool::with_max_workers(2);
        assert!(pool.upsert(make_worker(make_peer(1))));
        assert!(pool.upsert(make_worker(make_peer(2))));
        // A third *distinct* peer exceeds the cap and is refused.
        assert!(
            !pool.upsert(make_worker(make_peer(3))),
            "new peer beyond the cap must be rejected"
        );
        assert_eq!(pool.len(), 2);
        // Refreshing an already-known peer is still allowed at the cap.
        assert!(
            pool.upsert(make_worker(make_peer(1))),
            "refresh of a known peer must succeed even at the cap"
        );
        assert_eq!(pool.len(), 2);
    }

    /// Every `WorkerInfo` field survives a JSON round trip, so no field is
    /// skipped or renamed on one side only. Peers do not exchange this type:
    /// the daemon fills it from mDNS records and its configuration.
    #[test]
    fn worker_info_json_roundtrip_preserves_all_fields() {
        use entangle_types::resource::{GpuBackend, GpuRequirement, NpuRequirement};

        let original = WorkerInfo {
            peer_id: make_peer(0xAA),
            display_name: "gpu-node".into(),
            cpu_cores: 12.5,
            memory_bytes: 32 * 1024 * 1024 * 1024,
            gpu: Some(GpuRequirement {
                vram_min_bytes: 8 * 1024 * 1024 * 1024,
                backend: GpuBackend::Cuda,
            }),
            npu: Some(NpuRequirement {
                vendor: "apple".into(),
            }),
            network_bandwidth_bps: 10_000_000_000,
            rtt_ms: 12,
            load: 0.42,
            cost: 1.5,
            custom: Default::default(),
        };
        let json = serde_json::to_string(&original).expect("serialise");
        let parsed: WorkerInfo = serde_json::from_str(&json).expect("deserialise");

        assert_eq!(parsed.peer_id, original.peer_id);
        assert_eq!(parsed.display_name, original.display_name);
        assert_eq!(parsed.cpu_cores, original.cpu_cores);
        assert_eq!(parsed.memory_bytes, original.memory_bytes);
        assert!(parsed.gpu.is_some());
        let gpu = parsed.gpu.unwrap();
        assert_eq!(gpu.vram_min_bytes, 8 * 1024 * 1024 * 1024);
        assert_eq!(gpu.backend, GpuBackend::Cuda);
        let npu = parsed.npu.expect("npu round-trip");
        assert_eq!(npu.vendor, "apple");
        assert_eq!(parsed.network_bandwidth_bps, original.network_bandwidth_bps);
        assert_eq!(parsed.rtt_ms, original.rtt_ms);
        assert!((parsed.load - original.load).abs() < f32::EPSILON);
        assert_eq!(parsed.cost, original.cost);
    }
}
