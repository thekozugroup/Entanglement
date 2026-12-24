//! Biscuit verification and fact extraction (spec §6).
//!
//! [`parse`] checks the signatures, [`verify`] reads the token and decides
//! whether it grants a capability to this node.
//!
//! **Trust scoping** (spec §6.4, SECURITY.md): attenuation can only *narrow*
//! a token, never widen it. `capability(...)` and `peer(...)` are accepted in
//! the **authority block** only (block 0, signed by the root key); in an
//! appended block they refuse the token. `expires` is accepted in every block
//! and the earliest one counts.
//!
//! The verifier refuses what it does not understand: unknown facts, rules,
//! facts with a wrong type, a second value for a fact, and checks it cannot
//! evaluate. Checks over `time` are evaluated. See [`ContentError`].
//!
//! Two kinds of token do not come here: bridge tokens
//! ([`crate::bridge::verify_bridge_cap`]) and the per-request tokens of
//! remote work ([`crate::templates`]).

use biscuit_auth::{Biscuit, PublicKey};
use entangle_types::peer_id::PeerId;

pub use crate::content::ContentError;
use crate::{
    content::{self, TokenFacts},
    errors::BiscuitError,
    templates::MAX_TOKEN_BYTES,
};

// ─── Public context / result types ─────────────────────────────────────────

/// Caller-supplied context for verifying a biscuit.
#[derive(Clone, Debug)]
pub struct VerifyContext {
    /// Unix timestamp (seconds) representing "now". Used for expiry checks.
    pub now_unix_secs: i64,
    /// Identity of the local node accepting the token.
    pub local_peer_id: PeerId,
}

/// Facts extracted from a verified biscuit.
#[derive(Clone, Debug, Default)]
pub struct ExtractedFacts {
    /// `capability("…")` facts of the **authority block**.
    pub authority_capabilities: Vec<String>,
    /// `peer("…")` — the peer this token was issued to, if present.
    pub issued_to: Option<PeerId>,
    /// `expires(N)` — the earliest expiry across all blocks, if any.
    pub expires: Option<i64>,
}

// ─── Public API ─────────────────────────────────────────────────────────────

/// Parse raw biscuit bytes and verify the signature chain under `root_pubkey`.
/// Refuses more than [`MAX_TOKEN_BYTES`] bytes before parsing.
pub fn parse(bytes: &[u8], root_pubkey: &PublicKey) -> Result<Biscuit, BiscuitError> {
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err(BiscuitError::Parse(format!(
            "{} bytes exceeds the {MAX_TOKEN_BYTES}-byte cap",
            bytes.len()
        )));
    }
    Biscuit::from(bytes, root_pubkey).map_err(|e| BiscuitError::Parse(e.to_string()))
}

/// Verify a biscuit and extract its typed facts.
///
/// The token is accepted when all of this holds:
/// 1. Every block holds only content the verifier understands, and every
///    check holds ([`ContentError`]).
/// 2. It is not a bridge token. A bridge token grants a relay, limited to one
///    destination and a byte count that this function does not enforce, so it
///    is refused as a direct grant.
/// 3. The earliest `expires`, if there is one, is in the future.
/// 4. The `peer` fact, if there is one, names this node.
/// 5. The authority block grants `require_capability`.
pub fn verify(
    biscuit: &Biscuit,
    ctx: &VerifyContext,
    require_capability: &str,
) -> Result<ExtractedFacts, BiscuitError> {
    let facts = content::read(biscuit, ctx.now_unix_secs)?;
    if facts.bridge.is_some() || facts.bridge_fact_in_authority.is_some() {
        return Err(ContentError::Unexpected(
            "a bridge token cannot be used as a direct grant".into(),
        )
        .into());
    }
    check_expiry(&facts, ctx.now_unix_secs)?;
    if let Some(issued) = facts.issued_to.filter(|p| *p != ctx.local_peer_id) {
        return Err(BiscuitError::Verify(format!(
            "token issued to peer {} but local peer is {}",
            issued.to_hex(),
            ctx.local_peer_id.to_hex()
        )));
    }
    check_capability(&facts, require_capability)?;
    Ok(ExtractedFacts {
        authority_capabilities: facts.capabilities,
        issued_to: facts.issued_to,
        expires: facts.expires,
    })
}

/// Refuse a token whose earliest expiry has passed (`now >= expires`).
pub(crate) fn check_expiry(facts: &TokenFacts, now: i64) -> Result<(), BiscuitError> {
    match facts.expires {
        Some(exp) if now >= exp => Err(BiscuitError::Verify(format!(
            "token expired at {exp} (now={now})"
        ))),
        _ => Ok(()),
    }
}

/// Refuse a token whose authority block does not grant `required`.
pub(crate) fn check_capability(facts: &TokenFacts, required: &str) -> Result<(), BiscuitError> {
    if facts.capabilities.iter().any(|c| c == required) {
        return Ok(());
    }
    Err(BiscuitError::Verify(format!(
        "required capability '{required}' not present in authority block"
    )))
}
