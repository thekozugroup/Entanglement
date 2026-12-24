//! Worker advertisement and pool management.

use entangle_types::{
    peer_id::PeerId,
    resource::{GpuRequirement, NpuRequirement},
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::remote::PeerAllowlist;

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
    /// Measured upstream bandwidth in bps (best estimate, updated on heartbeat).
    pub network_bandwidth_bps: u64,
    /// Round-trip latency to the local node in milliseconds.
    pub rtt_ms: u32,
    /// Current load: 0.0 = idle, 1.0 = saturated.
    pub load: f32,
    /// Wall-clock cost factor (e.g., 1.0 = local desktop, 5.0 = metered cell).
    pub cost: f32,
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
#[derive(Clone)]
pub struct WorkerPool {
    inner: Arc<RwLock<HashMap<PeerId, (WorkerInfo, Instant)>>>,
    /// Hard cap on the number of distinct workers retained. Prevents an
    /// unauthenticated peer from flooding the pool with fresh identities.
    max_workers: usize,
    /// Measured RTT (ms) per worker, and when it was measured. Only kept
    /// for workers in the pool, so bounded by `max_workers`.
    measured: Arc<RwLock<HashMap<PeerId, (u32, Instant)>>>,
    /// Who may be given work, asked on every [`WorkerPool::live`].
    allowlist: Option<Arc<dyn PeerAllowlist>>,
}

/// How long a measured round-trip time stands in for the advertised one.
pub const MEASURED_RTT_MAX_AGE: Duration = Duration::from_secs(10 * 60);

impl Default for WorkerPool {
    fn default() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            max_workers: Self::DEFAULT_MAX_WORKERS,
            measured: Arc::default(),
            allowlist: None,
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
            inner: Arc::new(RwLock::new(HashMap::new())),
            max_workers,
            measured: Arc::default(),
            allowlist: None,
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
        let Some((info, _)) = inner.get_mut(peer) else {
            return false;
        };
        info.rtt_ms = ms;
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
        if info.validate().is_err() {
            return false;
        }
        let mut info = info;
        if let Some(ms) = self.measured_rtt(&info.peer_id) {
            info.rtt_ms = ms;
        }
        let mut guard = self.inner.write();
        if !guard.contains_key(&info.peer_id) && guard.len() >= self.max_workers {
            return false;
        }
        guard.insert(info.peer_id, (info, Instant::now()));
        true
    }

    /// Remove a worker (peer revoked, network gone, etc.).
    pub fn remove(&self, peer_id: &PeerId) -> Option<WorkerInfo> {
        self.measured.write().remove(peer_id);
        self.inner.write().remove(peer_id).map(|(info, _)| info)
    }

    /// Return all workers whose last update was within `ttl` and that the
    /// allowlist admits ([`WorkerPool::with_allowlist`]).
    ///
    /// This is the **placement view**: [`choose`](crate::placement::choose)
    /// runs against this TTL-filtered slice, not the full set counted by
    /// [`WorkerPool::len`].
    pub fn live(&self, ttl: Duration) -> Vec<WorkerInfo> {
        let now = Instant::now();
        let mut live: Vec<WorkerInfo> = self
            .inner
            .read()
            .values()
            .filter(|(_, ts)| now.duration_since(*ts) < ttl)
            .map(|(info, _)| info.clone())
            .collect();
        // After the lock is released: the allowlist may read a file.
        if let Some(allowlist) = &self.allowlist {
            live.retain(|w| allowlist.is_authorized(&w.peer_id));
        }
        live
    }

    /// Number of workers currently retained, **including entries that have
    /// expired but not yet been pruned** by [`WorkerPool::remove_stale`].
    ///
    /// For the set eligible for placement, use [`WorkerPool::live`].
    pub fn len(&self) -> usize {
        self.inner.read().len()
    }

    /// Whether the pool holds no workers at all (expired or not).
    ///
    /// See [`WorkerPool::len`]; the placement view is [`WorkerPool::live`].
    pub fn is_empty(&self) -> bool {
        self.inner.read().is_empty()
    }

    /// Drop every worker whose last update is older than `ttl` and return
    /// how many were removed.
    ///
    /// The maintenance loop in `entangled` calls this on a fixed interval
    /// so stale peers don't grow the pool unboundedly.
    pub fn remove_stale(&self, ttl: Duration) -> usize {
        let now = Instant::now();
        let mut guard = self.inner.write();
        let before = guard.len();
        guard.retain(|_, (_, ts)| now.duration_since(*ts) < ttl);
        self.measured
            .write()
            .retain(|peer, _| guard.contains_key(peer));
        before - guard.len()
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

    /// Wire-format roundtrip: every `WorkerInfo` field survives JSON serde.
    ///
    /// `WorkerInfo` is the on-the-wire shape carried inside chitchat gossip
    /// (spec §6.4.1 / §7.2); breaking serde compatibility would silently
    /// drop fields on the receiver.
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
