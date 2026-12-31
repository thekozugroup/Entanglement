//! The receiving end of a relay (spec §6.4): checks a bridge cap and counts
//! the bytes relayed under it.
//!
//! [`BridgeReceiver`] belongs to one node. It checks the four things the spec
//! asks of the receiver — origin, bridge, destination and expiry — and the
//! local revocation set, then hands out a [`RelaySession`]. Every frame passes
//! [`RelaySession::accept_frame`], which enforces expiry, bytes per second and
//! the lifetime byte cap.
//!
//! The count belongs to the token, not to the session: verifying the same
//! token again, or a copy the bridge attenuated further, continues it. It is
//! kept until the token has expired by the wall clock and by the monotonic
//! clock, so a wall clock that jumps ahead and is corrected does not reset it.
//!
//! Limits of this module:
//! * The counts are in memory. After a restart of the node a token that has
//!   not expired yet (at most one hour) starts again at zero.
//! * Revocation is checked when a token is verified, not per frame. A caller
//!   that keeps a session open must verify the token again to notice it.
//! * Nothing calls this yet: there is no transport bridge. The receiver's own
//!   delegation to the bridge (the second side of the opt-in) is not checked
//!   here.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use entangle_types::peer_id::PeerId;

use crate::{
    bridge::{
        verify_bridge_cap, BridgeBudget, BridgeError, BridgeFacts, BridgeVerifyContext,
        BRIDGE_RATE_LIMIT_MAX_BPS,
    },
    errors::BiscuitError,
    templates::{now_unix_secs, root_public_key, RevocationList},
};

/// The capability an endpoint delegates to a bridge (spec §6.4).
pub const MESH_RELAY: &str = "mesh.relay";

/// How many bridge caps a [`BridgeReceiver`] counts bytes for at one time.
pub const DEFAULT_MAX_CAPS: usize = 4_096;

/// How many of them may come from one issuing endpoint, so that one paired
/// peer cannot use up the table for the others.
pub const DEFAULT_MAX_CAPS_PER_ORIGIN: usize = 256;

// ─── Rate limit ─────────────────────────────────────────────────────────────

/// Width of one slot of the sliding window.
const SLOT_MILLIS: u128 = 20;
/// Slots that can hold bytes accepted less than one second ago. The oldest one
/// is counted in full, so the window is never shorter than one second.
const WINDOW_SLOTS: u64 = 51;

/// Bytes accepted during the last second, in slots of [`SLOT_MILLIS`].
#[derive(Debug)]
struct RateWindow {
    start: Instant,
    /// `(slot number, bytes)`, oldest first; at most [`WINDOW_SLOTS`] entries.
    slots: VecDeque<(u64, u64)>,
    sum: u64,
}

impl RateWindow {
    /// Drop what is older than one second and return the current slot. Time
    /// never runs backwards here: an `at` before the newest slot counts there.
    fn advance(&mut self, at: Instant) -> u64 {
        let millis = at.saturating_duration_since(self.start).as_millis();
        let slot = u64::try_from(millis / SLOT_MILLIS).unwrap_or(u64::MAX);
        let slot = self.slots.back().map_or(slot, |&(last, _)| last.max(slot));
        while let Some(&(old, bytes)) = self.slots.front() {
            if slot - old < WINDOW_SLOTS {
                break;
            }
            self.slots.pop_front();
            self.sum -= bytes;
        }
        slot
    }

    fn add(&mut self, slot: u64, bytes: u64) {
        self.sum += bytes;
        match self.slots.back_mut() {
            Some((last, held)) if *last == slot => *held += bytes,
            _ => self.slots.push_back((slot, bytes)),
        }
    }
}

/// The byte count and the rate limit of one bridge cap, shared by every
/// session that uses it.
///
/// In any period of one second at most `rate_limit_bps` bytes are accepted.
/// There is no burst allowance, so a frame longer than `rate_limit_bps` is
/// always refused: a bridge must split its traffic into smaller frames.
#[derive(Debug)]
pub struct BridgeMeter {
    rate_limit_bps: u64,
    budget: BridgeBudget,
    window: Mutex<RateWindow>,
}

impl BridgeMeter {
    /// A meter with nothing counted yet, for a cap that allows
    /// `rate_limit_bps` and `total_bytes_cap`.
    pub fn new(rate_limit_bps: u64, total_bytes_cap: u64) -> Self {
        Self {
            // The ceiling also keeps the sums below far from overflowing.
            rate_limit_bps: rate_limit_bps.min(BRIDGE_RATE_LIMIT_MAX_BPS),
            budget: BridgeBudget::new(total_bytes_cap),
            window: Mutex::new(RateWindow {
                start: Instant::now(),
                slots: VecDeque::new(),
                sum: 0,
            }),
        }
    }

    /// The lifetime byte count.
    pub fn budget(&self) -> &BridgeBudget {
        &self.budget
    }

    /// Count `bytes` relayed at `at`, or refuse them and count nothing:
    /// [`BridgeError::BridgeBudgetExhausted`] once the lifetime cap would be
    /// passed, [`BridgeError::RateExceeded`] if too much was relayed during
    /// the last second.
    pub fn try_relay(&self, bytes: u64, at: Instant) -> Result<(), BridgeError> {
        // Held over both checks, so two frames cannot each pass one of them
        // and then exceed the limit together.
        let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
        let slot = window.advance(at);
        let in_rate = window
            .sum
            .checked_add(bytes)
            .is_some_and(|sum| sum <= self.rate_limit_bps);
        if !in_rate {
            // The lifetime cap is the reason that does not go away.
            if bytes > self.budget.remaining() {
                self.budget.try_consume(bytes)?;
            }
            return Err(BridgeError::RateExceeded {
                limit: self.rate_limit_bps,
                recent: window.sum,
                requested: bytes,
            });
        }
        self.budget.try_consume(bytes)?;
        if bytes > 0 {
            window.add(slot, bytes);
        }
        Ok(())
    }
}

// ─── Receiver ───────────────────────────────────────────────────────────────

/// A verified bridge cap in use. Cheap to clone; clones share the count.
#[derive(Clone, Debug)]
pub struct RelaySession {
    facts: BridgeFacts,
    meter: Arc<BridgeMeter>,
}

impl RelaySession {
    /// What the token allows.
    pub fn facts(&self) -> &BridgeFacts {
        &self.facts
    }

    /// The count shared by every session of this token.
    pub fn meter(&self) -> &BridgeMeter {
        &self.meter
    }

    /// Accept a relayed frame of `bytes` bytes now, or refuse it because the
    /// token has expired or a byte limit is reached. The caller must drop a
    /// refused frame.
    pub fn accept_frame(&self, bytes: u64) -> Result<(), BridgeError> {
        self.accept_frame_at(bytes, now_unix_secs(), Instant::now())
    }

    /// [`Self::accept_frame`] at an explicit time: `now` in Unix seconds for
    /// the expiry, `at` for the rate limit.
    pub fn accept_frame_at(&self, bytes: u64, now: i64, at: Instant) -> Result<(), BridgeError> {
        if now >= self.facts.expires {
            return Err(BiscuitError::Verify(format!(
                "token expired at {} (now={now})",
                self.facts.expires
            ))
            .into());
        }
        self.meter.try_relay(bytes, at)
    }
}

#[derive(Debug)]
struct Counted {
    meter: Arc<BridgeMeter>,
    /// When no token with this cap id is valid any more, by the wall clock.
    until: i64,
    /// The same moment by the monotonic clock: the latest that any verification
    /// of the cap gave.
    hold_until: Instant,
}

/// Verifies the bridge caps presented to this node and keeps one
/// [`BridgeMeter`] per cap.
#[derive(Debug)]
pub struct BridgeReceiver {
    local: PeerId,
    revocations: Arc<dyn RevocationList>,
    /// Keyed by issuing endpoint and [`BridgeFacts::cap_id`].
    caps: Mutex<HashMap<(PeerId, Vec<u8>), Counted>>,
    max_caps: usize,
    max_caps_per_origin: usize,
}

impl BridgeReceiver {
    /// A receiver for the node with identity key `local_public_key`. Its peer
    /// id is derived from the key and is the only destination it accepts.
    pub fn new(local_public_key: &[u8; 32], revocations: Arc<dyn RevocationList>) -> Self {
        Self {
            local: PeerId::from_public_key_bytes(local_public_key),
            revocations,
            caps: Mutex::new(HashMap::new()),
            max_caps: DEFAULT_MAX_CAPS,
            max_caps_per_origin: DEFAULT_MAX_CAPS_PER_ORIGIN,
        }
    }

    /// Count bytes for at most `max_caps` caps, `per_origin` of them from one
    /// issuing endpoint (each at least 1).
    #[must_use]
    pub fn with_limits(mut self, max_caps: usize, per_origin: usize) -> Self {
        self.max_caps = max_caps.max(1);
        self.max_caps_per_origin = per_origin.max(1);
        self
    }

    /// Verify `token` now. See [`Self::verify_at`].
    pub fn verify(
        &self,
        token: &[u8],
        origin_public_key: &[u8; 32],
        bridge: PeerId,
    ) -> Result<RelaySession, BridgeError> {
        self.verify_at(
            token,
            origin_public_key,
            bridge,
            now_unix_secs(),
            Instant::now(),
        )
    }

    /// Verify a bridge cap for traffic that arrives at this node.
    ///
    /// * `origin_public_key` — the key of the endpoint the traffic claims to
    ///   come from, taken from this node's list of paired peers. The token
    ///   must be signed by it.
    /// * `bridge` — the peer the transport authenticated on the connection the
    ///   traffic arrived on. The token must be issued to it.
    ///
    /// The token must grant [`MESH_RELAY`], pass [`verify_bridge_cap`] with
    /// this node as destination, and not be revoked here.
    ///
    /// `now` in Unix seconds is for the expiry. `at` is the same moment on the
    /// monotonic clock, for how long the byte count is kept.
    pub fn verify_at(
        &self,
        token: &[u8],
        origin_public_key: &[u8; 32],
        bridge: PeerId,
        now: i64,
        at: Instant,
    ) -> Result<RelaySession, BridgeError> {
        let root = root_public_key(origin_public_key)
            .map_err(|e| BiscuitError::Parse(format!("origin key: {e}")))?;
        let facts = verify_bridge_cap(
            token,
            &root,
            &BridgeVerifyContext {
                now_unix_secs: now,
                bridge_peer_id: bridge,
                expected_destination: self.local,
                require_capability: MESH_RELAY.to_owned(),
            },
        )?;
        match self.revocations.any_revoked(&facts.revocation_ids) {
            Ok(false) => {}
            Ok(true) => return Err(BridgeError::Revoked),
            Err(e) => return Err(BridgeError::RevocationsUnavailable(e)),
        }
        let origin = PeerId::from_public_key_bytes(origin_public_key);
        let meter = self.meter_for(origin, &facts, now, at)?;
        Ok(RelaySession { facts, meter })
    }

    /// The meter of `facts`' cap; a new one if the cap was not seen yet.
    fn meter_for(
        &self,
        origin: PeerId,
        facts: &BridgeFacts,
        now: i64,
        at: Instant,
    ) -> Result<Arc<BridgeMeter>, BridgeError> {
        let mut caps = self.caps.lock().unwrap_or_else(|e| e.into_inner());
        let key = (origin, facts.cap_id.clone());
        // At most BRIDGE_TTL_MAX_SECS: the cap was just verified.
        let left = u64::try_from(facts.cap_expires.saturating_sub(now)).unwrap_or(0);
        let hold_until = at + Duration::from_secs(left);
        if let Some(counted) = caps.get_mut(&key) {
            counted.hold_until = counted.hold_until.max(hold_until);
            return Ok(Arc::clone(&counted.meter));
        }
        // A cap whose last valid moment has passed is refused as expired, so
        // forgetting its count cannot give it a new one. The wall clock alone
        // does not show that the moment has passed: if it jumps ahead and is
        // corrected, the cap is valid again.
        caps.retain(|_, counted| counted.until > now || counted.hold_until > at);
        if caps.len() >= self.max_caps {
            return Err(BridgeError::TooManyCaps(format!("{}", caps.len())));
        }
        let held = caps.keys().filter(|(peer, _)| *peer == origin).count();
        if held >= self.max_caps_per_origin {
            return Err(BridgeError::TooManyCaps(format!(
                "{held} issued by {}",
                origin.to_hex()
            )));
        }
        let meter = Arc::new(BridgeMeter::new(
            facts.rate_limit_bps,
            facts.total_bytes_cap,
        ));
        caps.insert(
            key,
            Counted {
                meter: Arc::clone(&meter),
                until: facts.cap_expires,
                hold_until,
            },
        );
        Ok(meter)
    }
}
