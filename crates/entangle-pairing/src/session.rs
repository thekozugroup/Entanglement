//! The record of the other device that the exchange over the network yields.

use crate::fingerprint::ShortFingerprint;
use entangle_types::peer_id::PeerId;

/// The other device of a pairing, as its connection authenticated it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPeer {
    /// Stable identifier for the remote peer.
    pub peer_id: PeerId,
    /// Remote peer's Ed25519 public key, hex-encoded.
    pub pubkey_hex: String,
    /// Human-readable display name of the remote device.
    pub display_name: String,
    /// Short fingerprint for future verification.
    pub fingerprint: ShortFingerprint,
}
