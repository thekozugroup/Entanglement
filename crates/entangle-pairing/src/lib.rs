//! Pairing-flow primitives — short codes, fingerprints, signed envelopes — and
//! the two ways to move them between devices.
//!
//! See `docs/architecture.md` §6.3 for the protocol design and §11 for the
//! threat model.
//!
//! # Two channels, one set of guarantees
//!
//! * The **copy-paste** channel: a human carries base64 blobs between the
//!   machines. It needs no network at all, which is why it survives as the
//!   air-gapped / cross-network escape hatch (`entangle pair --manual`, which
//!   drives the messages of [`envelope`] itself).
//! * [`net`] + [`mesh`] + [`confirm`] drive the **over-the-network** channel:
//!   the device showing the code listens on QUIC, the other device finds it
//!   over mDNS and dials it. This is what `entangle pair` does by default.
//!
//! On both each device signs the code and a nonce with its identity key, and
//! both end at the same mutual-TOFU outcome. What differs is who speaks first,
//! what may be revealed to a caller that has not yet proved it can read the
//! code, and that a network signature also names the connection. [`net`]'s
//! module docs explain the differences and why they matter.
//!
//! # Protocol sketch (copy-paste)
//!
//! 1. Initiator calls [`PairingCode::generate`] and displays it OOB.
//! 2. Initiator sends a [`envelope::PairingRequest`] containing a BLAKE3
//!    commitment to the code (via [`envelope::make_code_commit`]) and a random
//!    nonce. The responder cannot learn the code from this commitment alone.
//! 3. The user of the responder compares the fingerprints and agrees by
//!    entering the code. The responder signs `signing_payload(code, nonce)`
//!    and sends [`envelope::PairingAccept`].
//! 4. Initiator verifies the signature, asks its user to compare the
//!    fingerprints, then sends [`envelope::PairingFinalize`] signed over the
//!    same payload, with its `mesh.peer` capability token ([`grant`], spec
//!    §6.3 step 4) for the responder.
//! 5. The responder verifies it and sends its own token in a
//!    [`envelope::PairingGrant`].
//! 6. Both sides store each other's public key as TOFU; future sessions are
//!    authenticated without a code.
//!
//! On both channels no token is made before both users have agreed. It is the
//! token the other device presents with every remote request it sends this one.
//!
//! Entropy source: [`rand_core::OsRng`] (system CSPRNG on all platforms).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// 6-digit short-code generation, parsing, and display.
pub mod code;
pub mod confirm;
/// Signed wire envelopes and commitment/payload helpers.
pub mod envelope;
/// Error types for this crate.
pub mod errors;
/// 8-byte human-readable public-key fingerprint.
pub mod fingerprint;
/// The `mesh.peer` capability tokens a pairing exchanges.
pub mod grant;
/// Pairing over the live mesh transport (QUIC + mDNS).
pub mod mesh;
/// Transport-independent state machines for pairing over a network link.
pub mod net;
/// The record of the other device.
pub mod session;
pub mod tailnet;

pub use code::PairingCode;
pub use confirm::{AcceptedPairing, ConfirmError, Granted, PendingPairing};
pub use envelope::{
    fingerprint_from_hex, make_code_commit, signing_payload, PairingAccept, PairingFinalize,
    PairingGrant, PairingRequest,
};
pub use errors::{CodeError, FingerprintError, PairingError};
pub use fingerprint::ShortFingerprint;
pub use mesh::{
    dial_and_pair, discover_pairing_hosts, parse_node_addr, start_pairing_transport, IrohPeer,
    PairingCandidate, PairingListener, PairingMeshError, PairingRelays, PairingTarget, RelayKey,
};
pub use net::{
    AbortReason, ConnectionKeys, Dialer, Handled, HostConfig, HostSession, PairingNetError,
    PairingOffer, PairingWire, RejectReason, SessionEnd, DEFAULT_MAX_ATTEMPTS, DEFAULT_SESSION_TTL,
};
pub use session::PairedPeer;
