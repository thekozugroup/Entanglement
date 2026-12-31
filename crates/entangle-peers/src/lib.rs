//! Persistent peer allowlist for the Entanglement daemon.
//!
//! The [`PeerStore`] enforces spec §11 #16: in multi-node mode, the daemon
//! refuses to start until at least one trusted peer is present.  `PeerStore`
//! is the source of truth for authenticated, trusted peers.
//!
//! # Distinction from `entangle-mesh-local::PeerSeen`
//! [`PeerStore`] holds **authenticated, trusted** peers.  The mesh-local crate
//! introduces `PeerSeen` for unauthenticated mDNS sightings; the two
//! types are intentionally separate.
//!
//! # Trust levels
//! [`TrustLevel::may_execute`] decides who may submit and run work,
//! [`TrustLevel::may_connect`] who may connect and be queried. Every gate
//! uses one of the two.
//!
//! # Persistence
//! By default the store is backed by `~/.entangle/peers.toml`.  Each entry is
//! stored as a `[[peer]]` TOML array-of-tables for human readability and easy
//! manual editing. A paired peer's record also carries the `mesh.peer`
//! capability token this node presents to it and the revocation ids of the
//! token this node issued to it; [`RevocationStore`]
//! (`~/.entangle/revoked-tokens.toml`) is the local set of revoked token ids.
//!
//! Both stores follow their file: a change by another process counts from the
//! next query on. A file that exists but cannot be read or parsed denies
//! everything it governs (`ENTANGLE-E0107`); only a missing file is empty.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod cache;
/// Which peers may be trusted for correct results.
pub mod correctness;
/// Error types for peer store operations.
pub mod errors;
/// When each peer last answered, in a file of its own.
mod last_seen;
pub mod pairing;
/// [`TrustedPeer`] and [`TrustLevel`] domain types.
pub mod peer;
/// The local set of revoked capability-token ids.
pub mod revocations;
/// [`PeerStore`] implementation with TOML persistence.
pub mod store;

pub use errors::PeerStoreError;
pub use last_seen::{LAST_SEEN_FILE, LAST_SEEN_STEP_SECS};
pub use pairing::PENDING_NOTE;
pub use peer::{TrustLevel, TrustedPeer};
pub use revocations::{RevocationStore, RevokedToken, REVOCATIONS_FILE};
pub use store::PeerStore;
