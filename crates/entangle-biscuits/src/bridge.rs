//! Bridge cap attenuation rules (spec §6.4).
//!
//! An endpoint that lets a bridge relay traffic to a peer it cannot reach
//! directly gives the bridge a token. Its authority block names the bridge as
//! holder (`peer("<bridge id>")`) and grants a capability; one appended block
//! holds five mandatory restrictions:
//!
//! 1. `dest_pin("<peer-id-hex>")` — the only peer the bridge may relay to.
//! 2. `rate_limit_bps(N)` — max bytes/sec, N <= 1_048_576 (1 MiB/s).
//! 3. `total_bytes_cap(N)` — lifetime byte cap, N <= 1_073_741_824 (1 GiB).
//! 4. `expires(T)` — T - now <= 3600 (1 hour).
//! 5. `bridge(true)` — explicit marker.
//!
//! The endpoint must give the bridge only the finished token. With the base
//! token (the authority block alone) the bridge could append the restrictions
//! itself, again and again, each time with a new byte count.
//!
//! [`verify_bridge_cap`] checks the token alone. It keeps no state, so it does
//! not count bytes and does not know revoked tokens: an endpoint that receives
//! relayed traffic uses [`crate::relay::BridgeReceiver`], which does both.
//!
//! There is no bridge yet: no network path creates, sends or accepts these
//! tokens, so their format may still change.

use std::sync::atomic::{AtomicU64, Ordering};

use biscuit_auth::PublicKey;
use entangle_types::peer_id::PeerId;

use crate::{
    claims::ClaimSet,
    content,
    errors::BiscuitError,
    verifier::{check_capability, check_expiry, parse},
};

// ─── Constants ──────────────────────────────────────────────────────────────

/// Maximum TTL for a bridge cap: 1 hour (spec §6.4).
pub const BRIDGE_TTL_MAX_SECS: i64 = 3_600;

/// Maximum rate limit for a bridge cap: 1 MiB/s (spec §6.4).
pub const BRIDGE_RATE_LIMIT_MAX_BPS: u64 = 1_048_576;

/// Maximum lifetime byte cap for a bridge cap: 1 GiB (spec §6.4).
pub const BRIDGE_TOTAL_BYTES_MAX: u64 = 1_073_741_824;

// ─── Error type ─────────────────────────────────────────────────────────────

/// Errors specific to bridge cap verification.
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// ENTANGLE-E0420: a required bridge attenuation fact is missing.
    #[error("ENTANGLE-E0420: bridge cap missing required fact: {0}")]
    AttenuationMissing(&'static str),
    /// ENTANGLE-E0421: the bridge TTL exceeds the 1-hour ceiling.
    #[error("ENTANGLE-E0421: bridge TTL {ttl}s exceeds maximum {max}s")]
    TtlTooLong {
        /// Actual TTL in seconds.
        ttl: i64,
        /// Maximum allowed TTL in seconds.
        max: i64,
    },
    /// ENTANGLE-E0422: rate_limit_bps exceeds the 1 MiB/s ceiling.
    #[error("ENTANGLE-E0422: bridge rate_limit_bps {actual} exceeds maximum {max}")]
    RateLimitTooHigh {
        /// Actual rate limit in bytes per second.
        actual: u64,
        /// Maximum allowed rate limit in bytes per second.
        max: u64,
    },
    /// ENTANGLE-E0423: total_bytes_cap exceeds the 1 GiB ceiling.
    #[error("ENTANGLE-E0423: bridge total_bytes_cap {actual} exceeds maximum {max}")]
    TotalBytesTooLarge {
        /// Actual total bytes cap.
        actual: u64,
        /// Maximum allowed total bytes cap.
        max: u64,
    },
    /// ENTANGLE-E0424: dest_pin peer does not match the expected destination.
    #[error("ENTANGLE-E0424: dest_pin '{got}' != expected destination '{expected}'")]
    DestPinMismatch {
        /// The dest_pin value found in the token.
        got: String,
        /// The expected destination peer hex.
        expected: String,
    },
    /// ENTANGLE-E0425: relaying `requested` more bytes would exceed the cap
    /// (`used + requested > cap`). Nothing is consumed when this is returned.
    #[error("ENTANGLE-E0425: bridge byte budget exhausted (cap {cap}, used {used}, requested {requested})")]
    BridgeBudgetExhausted {
        /// The verified `total_bytes_cap` the budget was built from.
        cap: u64,
        /// Bytes already consumed against the cap.
        used: u64,
        /// Bytes the caller attempted to consume.
        requested: u64,
    },
    /// ENTANGLE-E0128: the token was not issued to the bridge that uses it.
    #[error("ENTANGLE-E0128: bridge cap was issued to {issued_to}, but the bridge is {bridge}")]
    WrongBridge {
        /// The `peer` fact of the authority block (`nobody` when absent).
        issued_to: String,
        /// The identity the transport authenticated.
        bridge: String,
    },
    /// ENTANGLE-E0129: a bridge fact stands in the authority block. The
    /// restrictions must be an attenuation of the endpoint's grant.
    #[error(
        "ENTANGLE-E0129: `{0}` stands in the authority block; bridge facts must be in an \
         appended attenuation block"
    )]
    NotAnAttenuation(&'static str),
    /// ENTANGLE-E0133: relaying `requested` more bytes would exceed the
    /// bytes per second the token allows. Nothing is consumed.
    #[error("ENTANGLE-E0133: bridge rate limit of {limit} bytes/s exceeded ({recent} bytes in the last second, requested {requested})")]
    RateExceeded {
        /// The verified `rate_limit_bps`.
        limit: u64,
        /// Bytes accepted during the last second.
        recent: u64,
        /// Bytes the caller attempted to relay.
        requested: u64,
    },
    /// ENTANGLE-E0134: a revocation id of the token is in the local
    /// revocation set.
    #[error("ENTANGLE-E0134: bridge cap has been revoked on this node")]
    Revoked,
    /// ENTANGLE-E0135: the local revocation set could not be read, so no
    /// bridge cap is accepted.
    #[error("ENTANGLE-E0135: the local revocation set could not be read, so no bridge cap is accepted: {0}")]
    RevocationsUnavailable(String),
    /// ENTANGLE-E0136: this node already counts bytes for as many bridge
    /// caps as it can. A further one is refused, not accepted uncounted.
    #[error("ENTANGLE-E0136: too many live bridge caps to count bytes for ({0})")]
    TooManyCaps(String),
    /// Wraps a lower-level biscuit error.
    #[error("biscuit: {0}")]
    Biscuit(#[from] BiscuitError),
}

// ─── Context / result types ─────────────────────────────────────────────────

/// Context required to verify a bridge cap.
#[derive(Clone, Debug)]
pub struct BridgeVerifyContext {
    /// Unix timestamp (seconds) representing "now".
    pub now_unix_secs: i64,
    /// The bridge that uses the token: at the bridge its own identity, at the
    /// receiving endpoint the identity the transport authenticated.
    pub bridge_peer_id: PeerId,
    /// The peer the traffic is for: at the receiving endpoint its own
    /// identity, never a value taken from the message.
    pub expected_destination: PeerId,
    /// The capability surface name that must be present.
    pub require_capability: String,
}

/// Typed facts extracted from a verified bridge cap.
#[derive(Clone, Debug)]
pub struct BridgeFacts {
    /// Capability surface names granted by the token's **authority block**.
    ///
    /// Appended attenuation blocks cannot add capabilities (the verifier
    /// rejects tokens that try), so this is the complete grant set.
    pub capabilities: Vec<String>,
    /// The bridge the token was issued to.
    pub bridge: PeerId,
    /// The pinned destination peer.
    pub dest_pin: PeerId,
    /// Max bytes/sec granted.
    pub rate_limit_bps: u64,
    /// Lifetime byte cap.
    pub total_bytes_cap: u64,
    /// Absolute expiry as a Unix timestamp: the earliest in the token.
    pub expires: i64,
    /// Identifies this bridge cap for byte counting: the revocation id of the
    /// block with the five restrictions. A holder can append blocks but cannot
    /// replace this one, so it cannot get a fresh byte count.
    pub cap_id: Vec<u8>,
    /// When every token with this [`cap_id`](Self::cap_id) has expired. Later
    /// than [`expires`](Self::expires) if a holder appended an earlier expiry.
    pub cap_expires: i64,
    /// The token's revocation ids, authority block first.
    pub revocation_ids: Vec<Vec<u8>>,
}

// ─── Public API ─────────────────────────────────────────────────────────────

/// Verify a bridge cap: signatures under `root_pubkey` (the endpoint that
/// issued it), strict content, holder, capability, and the five mandatory
/// attenuations with their bounds.
///
/// Returns [`BridgeFacts`] on success, or a [`BridgeError`] describing the
/// first violated constraint. Does not check revocation and does not count
/// bytes (see the module docs).
pub fn verify_bridge_cap(
    biscuit_bytes: &[u8],
    root_pubkey: &PublicKey,
    ctx: &BridgeVerifyContext,
) -> Result<BridgeFacts, BridgeError> {
    let biscuit = parse(biscuit_bytes, root_pubkey)?;
    let facts = content::read(&biscuit, ctx.now_unix_secs)?;
    if let Some(name) = facts.bridge_fact_in_authority {
        return Err(BridgeError::NotAnAttenuation(name));
    }
    check_expiry(&facts, ctx.now_unix_secs)?;
    if facts.issued_to != Some(ctx.bridge_peer_id) {
        return Err(BridgeError::WrongBridge {
            issued_to: facts
                .issued_to
                .map_or_else(|| "nobody".to_owned(), |p| p.to_hex()),
            bridge: ctx.bridge_peer_id.to_hex(),
        });
    }
    check_capability(&facts, &ctx.require_capability)?;

    let missing = BridgeError::AttenuationMissing;
    let block = facts.bridge.unwrap_or_default();
    // 1. bridge(true) marker
    if !block.marker {
        return Err(missing("bridge(true)"));
    }

    // 2. dest_pin
    let dest_pin = block.dest_pin.ok_or(missing("dest_pin"))?;
    if dest_pin != ctx.expected_destination {
        return Err(BridgeError::DestPinMismatch {
            got: dest_pin.to_hex(),
            expected: ctx.expected_destination.to_hex(),
        });
    }

    // 3. rate_limit_bps
    let rate_limit_bps = block.rate_limit_bps.ok_or(missing("rate_limit_bps"))?;
    if rate_limit_bps > BRIDGE_RATE_LIMIT_MAX_BPS {
        return Err(BridgeError::RateLimitTooHigh {
            actual: rate_limit_bps,
            max: BRIDGE_RATE_LIMIT_MAX_BPS,
        });
    }

    // 4. total_bytes_cap
    let total_bytes_cap = block.total_bytes_cap.ok_or(missing("total_bytes_cap"))?;
    if total_bytes_cap > BRIDGE_TOTAL_BYTES_MAX {
        return Err(BridgeError::TotalBytesTooLarge {
            actual: total_bytes_cap,
            max: BRIDGE_TOTAL_BYTES_MAX,
        });
    }

    // 5. expires: the bridge block's own fact must be within the ceiling, even
    // if another block expires earlier.
    let own_expires = block.expires.ok_or(missing("expires"))?;
    let ttl = own_expires.saturating_sub(ctx.now_unix_secs);
    if ttl > BRIDGE_TTL_MAX_SECS {
        return Err(BridgeError::TtlTooLong {
            ttl,
            max: BRIDGE_TTL_MAX_SECS,
        });
    }

    let revocation_ids = biscuit.revocation_identifiers();
    let cap_id = revocation_ids.get(block.index).cloned().ok_or_else(|| {
        BiscuitError::Parse(format!("block {} has no revocation id", block.index))
    })?;
    Ok(BridgeFacts {
        capabilities: facts.capabilities,
        bridge: ctx.bridge_peer_id,
        dest_pin,
        rate_limit_bps,
        total_bytes_cap,
        expires: facts.expires.unwrap_or(own_expires),
        cap_id,
        cap_expires: block.chain_expires.unwrap_or(own_expires),
        revocation_ids,
    })
}

/// Cumulative byte budget for one verified bridge cap (spec §6.4, ATC-BRG-6).
///
/// Built from the `total_bytes_cap` of a [`BridgeFacts`] returned by
/// [`verify_bridge_cap`]. Each relayed chunk calls [`try_consume`](Self::try_consume);
/// once the lifetime cap is reached every further consume is refused.
///
/// The counter is an [`AtomicU64`] advanced by a compare-exchange loop, so one
/// budget can be shared (e.g. behind an `Arc`) by concurrent relay tasks and the
/// cap can never be overshot by a race. Consumption is all-or-nothing: a refused
/// request leaves the counter unchanged.
///
/// Each call of [`from_facts`](Self::from_facts) starts a new count.
/// [`crate::relay::BridgeReceiver`] keeps one budget per token.
#[derive(Debug)]
pub struct BridgeBudget {
    cap: u64,
    used: AtomicU64,
}

impl BridgeBudget {
    /// Create a budget with the given lifetime byte cap and nothing used yet.
    pub fn new(total_bytes_cap: u64) -> Self {
        Self {
            cap: total_bytes_cap,
            used: AtomicU64::new(0),
        }
    }

    /// Create a budget from a verified bridge cap's facts.
    pub fn from_facts(facts: &BridgeFacts) -> Self {
        Self::new(facts.total_bytes_cap)
    }

    /// The lifetime byte cap this budget enforces.
    pub fn cap(&self) -> u64 {
        self.cap
    }

    /// Bytes consumed so far.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    /// Bytes still available (`cap - used`).
    pub fn remaining(&self) -> u64 {
        // `used` never exceeds `cap` (see `try_consume`), so this cannot underflow.
        self.cap.saturating_sub(self.used())
    }

    /// Atomically consume `n` bytes from the budget.
    ///
    /// Succeeds only if `used + n <= cap`; otherwise returns
    /// [`BridgeError::BridgeBudgetExhausted`] and leaves the counter untouched.
    /// `n == 0` always succeeds. The addition is overflow-checked, so an
    /// enormous `n` is refused rather than wrapping.
    pub fn try_consume(&self, n: u64) -> Result<(), BridgeError> {
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            let exhausted = BridgeError::BridgeBudgetExhausted {
                cap: self.cap,
                used: current,
                requested: n,
            };
            let next = current
                .checked_add(n)
                .filter(|&next| next <= self.cap)
                .ok_or(exhausted)?;
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }
}

/// Build a [`ClaimSet`] containing the 5 mandatory bridge attenuation facts.
///
/// Pass the result to [`crate::attenuate_biscuit`] to produce a fully-attenuated
/// bridge cap. The base token must name the bridge as holder. The values are not
/// checked here; [`verify_bridge_cap`] refuses values above the ceilings.
pub fn make_bridge_attenuation(
    dest_peer: PeerId,
    rate_limit_bps: u64,
    total_bytes_cap: u64,
    expires_unix: i64,
) -> ClaimSet {
    ClaimSet::new()
        .dest_pin(dest_peer)
        .rate_limit_bps(rate_limit_bps)
        .total_bytes_cap(total_bytes_cap)
        .expires(expires_unix)
        .bridge_marker()
}
