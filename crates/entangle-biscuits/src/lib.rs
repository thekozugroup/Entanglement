//! Capability tokens (biscuits) for cross-node authorization.
//!
//! See `docs/architecture.md` §6.4 (bridge attenuation) and §6.5 (revocation).
//!
//! Implements spec §6 (capability delegation), §6.4 (bridge cap attenuation
//! rules) and §6.6 (curated templates, [`templates`]: `mesh.peer`,
//! `compute.gpu-job`, `agent.session`, and the per-request token protocol that
//! gates remote work).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bridge;
pub mod claims;
mod content;
/// Error types for the `entangle-biscuits` crate.
pub mod errors;
pub mod mint;
mod quote;
pub mod relay;
pub mod templates;
pub mod verifier;

pub use bridge::{
    make_bridge_attenuation, verify_bridge_cap, BridgeBudget, BridgeError, BridgeFacts,
    BridgeVerifyContext, BRIDGE_RATE_LIMIT_MAX_BPS, BRIDGE_TOTAL_BYTES_MAX, BRIDGE_TTL_MAX_SECS,
};
pub use claims::{Claim, ClaimSet};
pub use errors::BiscuitError;
pub use mint::{attenuate_biscuit, mint};
pub use relay::{BridgeMeter, BridgeReceiver, RelaySession, MESH_RELAY};
pub use verifier::{parse, verify, ContentError, ExtractedFacts, VerifyContext};

/// Re-export the biscuit-auth public key type for use by callers (e.g. entangle-broker).
pub use biscuit_auth::PublicKey;
