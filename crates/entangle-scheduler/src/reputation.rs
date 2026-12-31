//! Per-peer correctness reputation (spec §7.5 Layer 3).
//!
//! > EWMA of `correct / total` per peer per policy variant. Thresholds
//! > 0.95 / 0.90 / 0.80. Reputation is maintained *separately* per policy: a
//! > peer can be trusted for `Deterministic` jobs and not for
//! > `SemanticEquivalent`, and that asymmetry is preserved.
//!
//! Each `(peer, policy kind)` pair carries an exponentially weighted moving
//! average of a per-task correctness indicator (1 = the peer's replica was
//! accepted, 0 = it was not), plus the raw counts for audit:
//!
//! ```text
//! score' = (1 - alpha) * score + alpha * x        x ∈ {0, 1}
//! ```
//!
//! A peer nobody has observed starts at [`INITIAL_SCORE`] (1.0): placement
//! only ever targets peers this node already trusts (the scheduler allowlist),
//! so the prior is "trusted until shown otherwise". With the default
//! `alpha = 0.1`, one failure takes a fresh peer to 0.90 ([`ReputationTier::Good`]),
//! two to 0.81 ([`ReputationTier::Probation`]), three to 0.729
//! ([`ReputationTier::Excluded`]) — and an excluded peer is no longer chosen as
//! a replica target for that policy variant.
//!
//! What lowers a score, and why, is a [`ReputationReason`]: an oversized
//! output (INV-INT-2), a policy-hash echo that does not match (INV-INT-1), a
//! replica that disagreed with the accepted quorum, an output the metric
//! could not compare with any other replica's, an accepted output that a
//! Layer-2 spot-check failed to reproduce, or — for a spot-check executor —
//! a re-run that a tie-breaker contradicted ([`crate::spot_check`]). A
//! spot-check that confirms an accepted output credits the replicas behind
//! it.
//!
//! # The end of an exclusion
//!
//! An excluded peer gets no work, so it could never show that it is well
//! again. [`EXCLUSION_ENDS`] after the last observation its score therefore
//! reads as [`PROBATION_THRESHOLD`]: it is on probation, one more fault
//! excludes it again at once, and one success leaves it on probation.
//!
//! # What is kept
//!
//! The store is per-node: it records this submitter's own observations and is
//! never sent to anybody. It holds at most [`MAX_RECORDS`] records. The daemon
//! writes them to a file ([`ReputationStore::snapshot`],
//! [`ReputationStore::restore`]), so an exclusion outlives a restart.

use std::collections::HashMap;

use entangle_types::peer_id::PeerId;
use entangle_types::task::PolicyKind;
use parking_lot::RwLock;

/// Score of a peer with no recorded observations.
pub const INITIAL_SCORE: f64 = 1.0;
/// Default EWMA smoothing factor.
pub const DEFAULT_ALPHA: f64 = 0.1;
/// At or above: [`ReputationTier::Trusted`].
pub const TRUSTED_THRESHOLD: f64 = 0.95;
/// At or above (and below trusted): [`ReputationTier::Good`].
pub const GOOD_THRESHOLD: f64 = 0.90;
/// At or above (and below good): [`ReputationTier::Probation`]. Below it:
/// [`ReputationTier::Excluded`].
pub const PROBATION_THRESHOLD: f64 = 0.80;

/// How long after the last observation an exclusion ends.
pub const EXCLUSION_ENDS: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
/// The most records kept. Beyond it the record that was not touched for the
/// longest time goes, an excluded one only when all are.
pub const MAX_RECORDS: usize = 4096;

/// Coarse standing derived from a score and the spec thresholds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReputationTier {
    /// `score < 0.80` — not selected as a replica target for this policy.
    Excluded,
    /// `0.80 <= score < 0.90`.
    Probation,
    /// `0.90 <= score < 0.95`.
    Good,
    /// `score >= 0.95`.
    Trusted,
}

impl ReputationTier {
    /// Stable lowercase label (metric label value).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Excluded => "excluded",
            Self::Probation => "probation",
            Self::Good => "good",
            Self::Trusted => "trusted",
        }
    }

    /// The tier a `score` falls in.
    pub fn of(score: f64) -> Self {
        if score >= TRUSTED_THRESHOLD {
            Self::Trusted
        } else if score >= GOOD_THRESHOLD {
            Self::Good
        } else if score >= PROBATION_THRESHOLD {
            Self::Probation
        } else {
            Self::Excluded
        }
    }
}

/// Why a peer's score was lowered.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReputationReason {
    /// Its result exceeded the task's `max_output_bytes` (INV-INT-2).
    OversizedOutput,
    /// Its echoed policy hash differed from the dispatched one (INV-INT-1).
    PolicyHashMismatch,
    /// It reported another component than the one the task names
    /// (`ENTANGLE-E0215`).
    ComponentMismatch,
    /// Its replica disagreed with the accepted quorum / majority.
    DisagreedWithQuorum,
    /// Every metric comparison involving its output failed (the metric
    /// trapped, timed out, ran out of memory or broke its contract) while
    /// other replicas' outputs compared fine.
    IncomparableOutput,
    /// As a stream executor, it sent a chunk (or `End`) whose signature or
    /// sequence did not verify (ATC-STR-3).
    BadChunkSignature,
    /// As a stream executor, it broke the stream protocol: data without
    /// credit, or a frame invalid in the stream's state.
    StreamProtocolViolation,
    /// Its replica produced (or agreed with) an accepted output that a
    /// Layer-2 spot-check re-run on another executor did not reproduce
    /// (spec §7.5, `ENTANGLE-E0319`): an attestation failure.
    SpotCheckMismatch,
    /// As a Layer-2 spot-check executor, its re-run contradicted an accepted
    /// output that an independent tie-breaking re-run then reproduced: it
    /// lost the tie.
    SpotCheckDissent,
    /// As a stream executor, it stopped producing while it held credit —
    /// after delivering at least half of the stream's expected output, or
    /// not for the first time (spec §7.1 stall blame: "a peer that
    /// consistently stalls after 50% completion is reputation-downranked
    /// separately from peers that fail-fast").
    StalledStream,
}

impl ReputationReason {
    /// Stable label for logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OversizedOutput => "oversized-output",
            Self::PolicyHashMismatch => "policy-hash-mismatch",
            Self::ComponentMismatch => "component-mismatch",
            Self::DisagreedWithQuorum => "disagreed-with-quorum",
            Self::IncomparableOutput => "incomparable-output",
            Self::BadChunkSignature => "bad-chunk-signature",
            Self::StreamProtocolViolation => "stream-protocol-violation",
            Self::SpotCheckMismatch => "spot-check-mismatch",
            Self::SpotCheckDissent => "spot-check-dissent",
            Self::StalledStream => "stalled-stream",
        }
    }
}

/// One `(peer, policy kind)` record.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct PeerRecord {
    /// Current EWMA score in `[0, 1]`.
    pub score: f64,
    /// Observations recorded as correct.
    pub correct: u64,
    /// All observations recorded.
    pub total: u64,
    /// When the last observation was made, in Unix seconds.
    pub updated: u64,
}

impl PeerRecord {
    /// The record as it counts at `now` (see the module docs).
    fn at(mut self, now: u64) -> Self {
        let ended = now.saturating_sub(self.updated) >= EXCLUSION_ENDS.as_secs();
        if ended && self.score < PROBATION_THRESHOLD {
            self.score = PROBATION_THRESHOLD;
        }
        self
    }
}

impl Default for PeerRecord {
    fn default() -> Self {
        Self {
            score: INITIAL_SCORE,
            correct: 0,
            total: 0,
            updated: 0,
        }
    }
}

/// Unix seconds.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// In-memory reputation store. Cheap to share behind an `Arc`.
#[derive(Debug)]
pub struct ReputationStore {
    clock: fn() -> u64,
    /// Told after every observation.
    changed: tokio::sync::Notify,
    alpha: f64,
    records: RwLock<Records>,
    /// Recent stream stalls per executor ([`ReputationStore::note_stall`]).
    stalls: parking_lot::Mutex<HashMap<PeerId, std::collections::VecDeque<std::time::Instant>>>,
}

/// How long a stream stall counts towards "stalls repeatedly".
pub const STALL_WINDOW: std::time::Duration = std::time::Duration::from_secs(3600);

/// Executors whose recent stalls are remembered; beyond it the store
/// forgets the peer whose latest stall is oldest.
pub const STALL_PEERS: usize = 4096;

impl Default for ReputationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ReputationStore {
    /// A store with [`DEFAULT_ALPHA`].
    pub fn new() -> Self {
        Self::with_alpha(DEFAULT_ALPHA)
    }

    /// A store with a custom smoothing factor, clamped to `(0, 1]` (a
    /// non-finite or non-positive value falls back to [`DEFAULT_ALPHA`]).
    pub fn with_alpha(alpha: f64) -> Self {
        let alpha = if alpha.is_finite() && alpha > 0.0 {
            alpha.min(1.0)
        } else {
            DEFAULT_ALPHA
        };
        Self {
            clock: unix_now,
            changed: tokio::sync::Notify::new(),
            alpha,
            records: RwLock::new(HashMap::new()),
            stalls: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    /// Take the time (Unix seconds) from `clock`, for tests.
    #[must_use]
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    /// Wait until an observation was recorded after the last call returned.
    /// For one caller.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Every record, in the order of the peer ids.
    pub fn snapshot(&self) -> Vec<(PeerId, PolicyKind, PeerRecord)> {
        let mut all: Vec<_> = self
            .records
            .read()
            .iter()
            .map(|((peer, kind), record)| (*peer, *kind, *record))
            .collect();
        all.sort_by_key(|(peer, kind, _)| (*peer, *kind));
        all
    }

    /// Put `records` in, where this store has no observation of its own. A
    /// time in the future becomes now, so that no exclusion lasts longer than
    /// it should.
    pub fn restore(&self, records: impl IntoIterator<Item = (PeerId, PolicyKind, PeerRecord)>) {
        let now = (self.clock)();
        let mut all = self.records.write();
        for (peer, kind, mut record) in records {
            record.updated = record.updated.min(now);
            all.entry((peer, kind)).or_insert(record);
        }
        make_room(&mut all, MAX_RECORDS, now);
    }

    /// Note that `peer` stalled a stream at `now`; returns how many stalls
    /// of it fall within [`STALL_WINDOW`], this one included. Bounded:
    /// at most 64 stalls per peer and [`STALL_PEERS`] peers are kept.
    pub fn note_stall(&self, peer: &PeerId, now: std::time::Instant) -> usize {
        let mut stalls = self.stalls.lock();
        if !stalls.contains_key(peer) && stalls.len() >= STALL_PEERS {
            let oldest = stalls
                .iter()
                .min_by_key(|(_, at)| at.back().copied())
                .map(|(p, _)| *p);
            if let Some(p) = oldest {
                stalls.remove(&p);
            }
        }
        let at = stalls.entry(*peer).or_default();
        while at
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > STALL_WINDOW)
        {
            at.pop_front();
        }
        if at.len() >= 64 {
            at.pop_front();
        }
        at.push_back(now);
        at.len()
    }

    /// How many observed peers sit in each tier, per policy kind: one entry
    /// per `(kind, tier)` with at least one peer. Peers never observed for a
    /// kind (still at [`INITIAL_SCORE`]) are not counted.
    pub fn tier_counts(&self) -> Vec<(PolicyKind, ReputationTier, usize)> {
        let mut counts: std::collections::BTreeMap<(PolicyKind, ReputationTier), usize> =
            std::collections::BTreeMap::new();
        let now = (self.clock)();
        for ((_, kind), rec) in self.records.read().iter() {
            *counts
                .entry((*kind, ReputationTier::of(rec.at(now).score)))
                .or_default() += 1;
        }
        let mut out: Vec<_> = counts.into_iter().map(|((k, t), n)| (k, t, n)).collect();
        out.sort();
        out
    }

    /// The peer's score for `kind` ([`INITIAL_SCORE`] if never observed).
    pub fn get(&self, peer: &PeerId, kind: PolicyKind) -> f64 {
        self.record(peer, kind).score
    }

    /// The peer's full record for `kind` (a default record if never observed).
    pub fn record(&self, peer: &PeerId, kind: PolicyKind) -> PeerRecord {
        self.records
            .read()
            .get(&(*peer, kind))
            .map(|record| record.at((self.clock)()))
            .unwrap_or_default()
    }

    /// The peer's tier for `kind`.
    pub fn tier(&self, peer: &PeerId, kind: PolicyKind) -> ReputationTier {
        ReputationTier::of(self.get(peer, kind))
    }

    /// Whether the peer may be chosen as a replica target for `kind`.
    pub fn is_eligible(&self, peer: &PeerId, kind: PolicyKind) -> bool {
        self.tier(peer, kind) != ReputationTier::Excluded
    }

    /// Record that the peer's replica was accepted. Returns the new score.
    pub fn record_correct(&self, peer: &PeerId, kind: PolicyKind) -> f64 {
        self.observe(peer, kind, true)
    }

    /// Record that the peer misbehaved. Returns the new (strictly lower,
    /// unless already 0) score.
    pub fn penalize(&self, peer: &PeerId, kind: PolicyKind, reason: ReputationReason) -> f64 {
        let score = self.observe(peer, kind, false);
        tracing::info!(
            target: "entangle::telemetry",
            event = "ReputationPenalty",
            peer_id = %peer,
            policy = %kind,
            reason = reason.as_str(),
            score,
            "peer reputation lowered"
        );
        score
    }

    fn observe(&self, peer: &PeerId, kind: PolicyKind, correct: bool) -> f64 {
        let now = (self.clock)();
        let mut records = self.records.write();
        if !records.contains_key(&(*peer, kind)) {
            make_room(&mut records, MAX_RECORDS - 1, now);
        }
        let rec = records.entry((*peer, kind)).or_default();
        *rec = PeerRecord {
            updated: now,
            ..rec.at(now)
        };
        let x = if correct { 1.0 } else { 0.0 };
        rec.score = ((1.0 - self.alpha) * rec.score + self.alpha * x).clamp(0.0, 1.0);
        rec.total += 1;
        if correct {
            rec.correct += 1;
        }
        let score = rec.score;
        drop(records);
        self.changed.notify_one();
        score
    }
}

type Records = HashMap<(PeerId, PolicyKind), PeerRecord>;

/// Forget records until at most `max` are left (see [`MAX_RECORDS`]).
fn make_room(records: &mut Records, max: usize, now: u64) {
    let excess = records.len().saturating_sub(max);
    if excess == 0 {
        return;
    }
    let mut order: Vec<_> = records
        .iter()
        .map(|(key, r)| (r.at(now).score < PROBATION_THRESHOLD, r.updated, *key))
        .collect();
    order.sort();
    for (_, _, key) in order.into_iter().take(excess) {
        records.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(b: u8) -> PeerId {
        PeerId::from_public_key_bytes(&[b; 32])
    }

    #[test]
    fn an_unknown_peer_starts_trusted() {
        let store = ReputationStore::new();
        assert_eq!(
            store.get(&peer(1), PolicyKind::Deterministic),
            INITIAL_SCORE
        );
        assert_eq!(
            store.tier(&peer(1), PolicyKind::Deterministic),
            ReputationTier::Trusted
        );
        assert_eq!(store.record(&peer(1), PolicyKind::Deterministic).total, 0);
    }

    #[test]
    fn penalties_walk_down_the_spec_thresholds() {
        let store = ReputationStore::new();
        let p = peer(2);
        let k = PolicyKind::SemanticEquivalent;
        let r = ReputationReason::DisagreedWithQuorum;
        let s1 = store.penalize(&p, k, r);
        assert!((s1 - 0.9).abs() < 1e-12, "{s1}");
        assert_eq!(store.tier(&p, k), ReputationTier::Good);
        let s2 = store.penalize(&p, k, r);
        assert!((s2 - 0.81).abs() < 1e-12, "{s2}");
        assert_eq!(store.tier(&p, k), ReputationTier::Probation);
        assert!(store.is_eligible(&p, k));
        let s3 = store.penalize(&p, k, r);
        assert!(s3 < PROBATION_THRESHOLD, "{s3}");
        assert_eq!(store.tier(&p, k), ReputationTier::Excluded);
        assert!(!store.is_eligible(&p, k));
        let rec = store.record(&p, k);
        assert_eq!((rec.correct, rec.total), (0, 3));
    }

    #[test]
    fn correct_results_recover_a_score() {
        let store = ReputationStore::new();
        let p = peer(3);
        let k = PolicyKind::Deterministic;
        let low = store.penalize(&p, k, ReputationReason::OversizedOutput);
        let up = store.record_correct(&p, k);
        assert!(up > low);
        assert!(up <= 1.0);
        let rec = store.record(&p, k);
        assert_eq!((rec.correct, rec.total), (1, 2));
    }

    /// Spec: reputation is kept separately per policy variant.
    #[test]
    fn reputation_is_per_policy_variant() {
        let store = ReputationStore::new();
        let p = peer(4);
        for _ in 0..5 {
            store.penalize(
                &p,
                PolicyKind::SemanticEquivalent,
                ReputationReason::DisagreedWithQuorum,
            );
        }
        assert_eq!(
            store.tier(&p, PolicyKind::SemanticEquivalent),
            ReputationTier::Excluded
        );
        assert_eq!(store.get(&p, PolicyKind::Deterministic), INITIAL_SCORE);
        assert!(store.is_eligible(&p, PolicyKind::Deterministic));
        // And per peer.
        assert_eq!(
            store.get(&peer(5), PolicyKind::SemanticEquivalent),
            INITIAL_SCORE
        );
    }

    #[test]
    fn tier_boundaries_are_inclusive_lower_bounds() {
        assert_eq!(ReputationTier::of(1.0), ReputationTier::Trusted);
        assert_eq!(ReputationTier::of(0.95), ReputationTier::Trusted);
        assert_eq!(ReputationTier::of(0.9499), ReputationTier::Good);
        assert_eq!(ReputationTier::of(0.90), ReputationTier::Good);
        assert_eq!(ReputationTier::of(0.8999), ReputationTier::Probation);
        assert_eq!(ReputationTier::of(0.80), ReputationTier::Probation);
        assert_eq!(ReputationTier::of(0.7999), ReputationTier::Excluded);
        assert_eq!(ReputationTier::of(0.0), ReputationTier::Excluded);
    }

    #[test]
    fn a_bad_alpha_falls_back_to_the_default() {
        for alpha in [f64::NAN, -1.0, 0.0, f64::INFINITY] {
            let store = ReputationStore::with_alpha(alpha);
            let s = store.penalize(
                &peer(6),
                PolicyKind::None,
                ReputationReason::OversizedOutput,
            );
            assert!((s - 0.9).abs() < 1e-12, "alpha {alpha}: {s}");
        }
        let store = ReputationStore::with_alpha(5.0);
        assert_eq!(
            store.penalize(
                &peer(6),
                PolicyKind::None,
                ReputationReason::OversizedOutput
            ),
            0.0,
            "alpha is clamped to 1"
        );
    }

    thread_local! {
        static NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(1_000_000) };
    }

    fn later(secs: u64) {
        NOW.with(|n| n.set(n.get() + secs));
    }

    fn timed() -> ReputationStore {
        ReputationStore::new().with_clock(|| NOW.with(std::cell::Cell::get))
    }

    /// Whatever the score was, a day later the peer is on probation: a fault
    /// excludes it again, a success does not make it trusted.
    #[test]
    fn an_exclusion_ends_on_probation_after_a_day() {
        let day = EXCLUSION_ENDS.as_secs();
        for faults in [3, 60] {
            for (correct, tier) in [
                (true, ReputationTier::Probation),
                (false, ReputationTier::Excluded),
            ] {
                let store = timed();
                let p = peer(1);
                for _ in 0..faults {
                    store.penalize(&p, PolicyKind::None, ReputationReason::OversizedOutput);
                }
                later(day - 1);
                assert!(!store.is_eligible(&p, PolicyKind::None));
                let excluded = |s: &ReputationStore| {
                    s.tier_counts() == [(PolicyKind::None, ReputationTier::Excluded, 1)]
                };
                assert!(excluded(&store));
                later(1);
                assert!(store.is_eligible(&p, PolicyKind::None));
                assert_eq!(store.get(&p, PolicyKind::None), PROBATION_THRESHOLD);
                assert!(!excluded(&store));
                store.observe(&p, PolicyKind::None, correct);
                assert_eq!(store.tier(&p, PolicyKind::None), tier, "{faults} faults");
            }
        }
    }

    #[test]
    fn records_survive_a_restart_and_a_future_time_becomes_now() {
        let store = timed();
        store.record_correct(&peer(1), PolicyKind::None);
        for _ in 0..3 {
            store.penalize(
                &peer(2),
                PolicyKind::Deterministic,
                ReputationReason::DisagreedWithQuorum,
            );
        }
        let mut saved = store.snapshot();
        assert_eq!(saved.len(), 2);
        let next = timed();
        next.restore(saved.clone());
        assert_eq!(next.snapshot(), saved);
        assert!(!next.is_eligible(&peer(2), PolicyKind::Deterministic));

        for (_, _, record) in &mut saved {
            record.updated += 1_000_000_000;
        }
        let next = timed();
        next.restore(saved);
        later(EXCLUSION_ENDS.as_secs());
        assert!(next.is_eligible(&peer(2), PolicyKind::Deterministic));
        // What was observed since is not overwritten.
        let seen = next.record_correct(&peer(1), PolicyKind::None);
        next.restore([(peer(1), PolicyKind::None, PeerRecord::default())]);
        assert_eq!(next.record(&peer(1), PolicyKind::None).total, 2);
        assert_eq!(next.get(&peer(1), PolicyKind::None), seen);
    }

    /// Many records push out old ones, and those of excluded peers last: a
    /// peer cannot clear its record by causing many others.
    #[test]
    fn the_store_is_bounded_and_keeps_exclusions() {
        let id = |i: usize| {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&i.to_le_bytes());
            PeerId::from_public_key_bytes(&key)
        };
        let store = timed();
        for _ in 0..3 {
            store.penalize(&id(0), PolicyKind::None, ReputationReason::OversizedOutput);
        }
        for i in 1..=MAX_RECORDS + 10 {
            later(1);
            store.record_correct(&id(i), PolicyKind::None);
        }
        let all = store.snapshot();
        assert_eq!(all.len(), MAX_RECORDS);
        assert!(!store.is_eligible(&id(0), PolicyKind::None));
        assert_eq!(store.record(&id(5), PolicyKind::None).total, 0, "gone");
        assert_eq!(store.record(&id(4000), PolicyKind::None).total, 1);

        let next = timed();
        next.restore(all.into_iter().chain((5000..6000).map(|i| {
            (
                id(i),
                PolicyKind::None,
                PeerRecord {
                    updated: 1,
                    ..PeerRecord::default()
                },
            )
        })));
        assert_eq!(next.snapshot().len(), MAX_RECORDS);
        assert!(!next.is_eligible(&id(0), PolicyKind::None));
    }

    #[tokio::test]
    async fn an_observation_wakes_whoever_saves_the_records() {
        let store = ReputationStore::new();
        store.record_correct(&peer(1), PolicyKind::None);
        store.record_correct(&peer(1), PolicyKind::None);
        store.changed().await;
        let again = tokio::time::timeout(std::time::Duration::from_millis(20), store.changed());
        assert!(again.await.is_err(), "two changes, one wake-up");
    }
}
