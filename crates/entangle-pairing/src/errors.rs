use entangle_types::text::clean_line;

/// Longest detail in an error message, in characters.
const MAX_DETAIL: usize = 600;

/// `text` as an error message shows it. What the other device sent can be part
/// of it, and the message is printed to a terminal.
pub(crate) fn shown(text: &str) -> String {
    clean_line(text, MAX_DETAIL)
}

/// Top-level pairing error, aggregating all sub-errors.
#[derive(Debug, thiserror::Error)]
pub enum PairingError {
    /// Wraps a code parsing or range error.
    #[error("code: {0}")]
    Code(#[from] CodeError),
    /// Wraps a fingerprint parsing error.
    #[error("fingerprint: {0}")]
    Fingerprint(#[from] FingerprintError),
    /// Malformed envelope field.
    #[error("envelope: {}", shown(.0))]
    Envelope(String),
    /// Ed25519 signature check failed.
    #[error("verify: signature does not match expected key")]
    VerifyFailed,
    /// `ENTANGLE-E0886` — the pairing exchange timestamp is stale: the code
    /// expired (spec §6.3 failure modes).
    #[error(
        "ENTANGLE-E0886: code expired (the exchange is {0}s old); ask the device that showed the \
         code to run `entangle pair` again for a new one"
    )]
    Expired(u64),
    /// Pairing codes did not match.
    #[error("code mismatch")]
    CodeMismatch,
    /// Hex decode failure.
    #[error("invalid hex: {0}")]
    Hex(String),
    /// The `mesh.peer` capability token could not be minted, or the one the
    /// other device sent is not a valid grant to this device.
    #[error("capability token: {}", shown(.0))]
    Grant(String),
}

/// Errors arising from [`crate::PairingCode`] parsing or construction.
#[derive(Debug, thiserror::Error)]
pub enum CodeError {
    /// The input string could not be parsed as a 6-digit decimal number.
    #[error("malformed code: {0}")]
    Malformed(String),
    /// The parsed number is outside `[100_000, 999_999]`.
    #[error("out of range: {0}")]
    OutOfRange(u32),
}

/// Errors arising from [`crate::ShortFingerprint`] parsing.
#[derive(Debug, thiserror::Error)]
pub enum FingerprintError {
    /// Wrong number of hex digits after stripping separators.
    #[error("invalid length: {0}")]
    Length(usize),
    /// `hex::decode` failure.
    #[error("invalid hex: {0}")]
    Hex(String),
}
