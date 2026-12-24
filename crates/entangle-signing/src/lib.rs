//! Ed25519 publisher-key signing, verification, and per-user trust keyring.
//!
//! See spec §3.6 (artifact signing), §10.1 (trust footprint) in
//! `docs/architecture.md`.
//!
//! **Phase**: 1 (required for all plugin loads; signing is mandatory).
//!
//! # Key types
//! - [`sign_artifact`] / [`verify_artifact`] — sign or verify a raw byte slice.
//! - [`IdentityKeyPair`] — publisher signing key (Ed25519); generated via `entangle init`.
//! - [`CosignPolicy`] — the optional second signature: a cosign bundle checked by the `cosign` program.
//! - [`Keyring`] — in-memory set of trusted publisher keys loaded from `~/.entangle/keyring.toml`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod artifact;
pub mod cosign;
pub mod keypair;
pub mod keyring;
pub mod release;
pub mod shamir;
pub mod signature;

pub use artifact::{sign_artifact, sign_artifact_at, verify_artifact, VerificationError};
pub use cosign::{CosignError, CosignPolicy, COSIGN_BUNDLE_SUFFIX};
pub use keypair::{IdentityKeyPair, IdentityPublicKey, KeypairError};
pub use keyring::{Keyring, KeyringError, TrustEntry};
pub use signature::{Signature, SignatureBundle, SignatureError};
