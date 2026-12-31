/// Errors produced by [`crate::PeerStore`] operations.
#[derive(Debug, thiserror::Error)]
pub enum PeerStoreError {
    /// An I/O error occurred reading or writing the on-disk TOML file.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// The on-disk TOML could not be parsed: the place and the parser's
    /// message. The parser's own error is not kept, because it quotes the
    /// damaged line, which may hold a capability token.
    #[error("toml parse: {0}")]
    Parse(String),
    /// Failed to serialize the store to TOML.
    #[error("toml serialize: {0}")]
    Serialize(#[from] toml::ser::Error),
    /// Requested peer was not found in the store.
    #[error("peer not found: {0}")]
    NotFound(String),
    /// A hex string was malformed.
    #[error("invalid hex: {0}")]
    Hex(String),
    /// `ENTANGLE-E0107` — a trust file (`peers.toml`, `revoked-tokens.toml`)
    /// exists but cannot be read or parsed. It is never treated as empty:
    /// everything it governs is refused until it is fixed.
    #[error(
        "ENTANGLE-E0107: {} cannot be used, so everything it governs is refused until it is \
         fixed: {}",
        path.display(),
        reason.trim_end()
    )]
    Unusable {
        /// The trust file.
        path: std::path::PathBuf,
        /// Why it cannot be read or parsed.
        reason: String,
    },
    /// `ENTANGLE-E0290` — a trust file cannot be locked, or belongs to
    /// another user ([`entangle_fsutil::check_owner`]). It was not changed.
    #[error("ENTANGLE-E0290: cannot change {}: {source}", path.display())]
    Unwritable {
        /// The trust file.
        path: std::path::PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// `ENTANGLE-E0108` — the peer may not run work: it is not paired, only
    /// an observer, or revoked.
    #[error("ENTANGLE-E0108: peer {peer} is not trusted to run work: {reason}")]
    NotTrusted {
        /// The peer.
        peer: entangle_types::peer_id::PeerId,
        /// Its state in the allowlist, and what to do about it.
        reason: &'static str,
    },
    /// The stored public key does not derive to the recorded peer id.
    #[error("peer id/key mismatch for {0}")]
    IdKeyMismatch(String),
}
