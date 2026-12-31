//! Ed25519 identity keypair — generation, serialization, and fingerprinting.

use ed25519_dalek::{
    pkcs8::{spki::der::pem::LineEnding, DecodePrivateKey, EncodePrivateKey},
    SigningKey, VerifyingKey,
};
use thiserror::Error;

use crate::signature::{Signature, SignatureError};

/// Errors from keypair operations.
#[derive(Debug, Error)]
pub enum KeypairError {
    /// Public key bytes were invalid.
    #[error("invalid public key bytes")]
    InvalidPublicKey,
    /// PEM parse or encode failure.
    #[error("pem parse: {0}")]
    Pem(String),
}

/// An Ed25519 signing keypair (contains the private key — handle with care).
///
/// `Debug` shows only the fingerprint hex; the secret is never printed.
#[derive(Clone)]
pub struct IdentityKeyPair {
    signing: SigningKey,
}

impl std::fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("fingerprint", &self.fingerprint_hex())
            .finish_non_exhaustive()
    }
}

impl IdentityKeyPair {
    /// Generate a new keypair using the OS random number generator.
    pub fn generate() -> Self {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).expect("the operating system supplies random bytes");
        Self::from_seed(&seed)
    }

    /// Construct from a 32-byte seed (deterministic).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// Return the corresponding public key.
    pub fn public(&self) -> IdentityPublicKey {
        IdentityPublicKey {
            verifying: self.signing.verifying_key(),
        }
    }

    /// BLAKE3-16 fingerprint over the verifying key bytes.
    pub fn fingerprint(&self) -> [u8; 16] {
        let vk = self.signing.verifying_key();
        let hash = blake3::hash(vk.as_bytes());
        let mut fp = [0u8; 16];
        fp.copy_from_slice(&hash.as_bytes()[..16]);
        fp
    }

    /// Hex-encoded fingerprint.
    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.fingerprint())
    }

    /// Sign a message, producing a detached `Signature`.
    pub fn sign(&self, msg: &[u8]) -> Signature {
        use ed25519_dalek::Signer as _;
        let raw: ed25519_dalek::Signature = self.signing.sign(msg);
        Signature(raw.to_bytes())
    }

    /// Serialize to PKCS#8 PEM (via ed25519_dalek's `pem` feature).
    pub fn to_pem(&self) -> String {
        self.signing
            .to_pkcs8_pem(LineEnding::LF)
            .expect("ed25519 key always serializes to PKCS#8")
            .to_string()
    }

    /// Deserialize from PKCS#8 PEM.
    pub fn from_pem(pem: &str) -> Result<Self, KeypairError> {
        let signing =
            SigningKey::from_pkcs8_pem(pem).map_err(|e| KeypairError::Pem(e.to_string()))?;
        Ok(Self { signing })
    }
}

/// An Ed25519 public key used to verify signatures.
///
/// `Debug` shows only the fingerprint hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityPublicKey {
    verifying: VerifyingKey,
}

impl std::fmt::Debug for IdentityPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityPublicKey")
            .field("fingerprint", &self.fingerprint_hex())
            .finish()
    }
}

impl IdentityPublicKey {
    /// Construct from raw 32-byte compressed Edwards point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, KeypairError> {
        let verifying =
            VerifyingKey::from_bytes(bytes).map_err(|_| KeypairError::InvalidPublicKey)?;
        Ok(Self { verifying })
    }

    /// Raw 32-byte compressed Edwards point.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.verifying.as_bytes()
    }

    /// BLAKE3-16 fingerprint over the verifying key bytes.
    pub fn fingerprint(&self) -> [u8; 16] {
        let hash = blake3::hash(self.verifying.as_bytes());
        let mut fp = [0u8; 16];
        fp.copy_from_slice(&hash.as_bytes()[..16]);
        fp
    }

    /// Hex-encoded fingerprint.
    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.fingerprint())
    }

    /// Verify a detached signature over `msg`.
    ///
    /// This is the check of RFC 8032 without the extra conditions of
    /// [`Self::verify_strict`]: under a public key of small order, one
    /// signature is valid for many or all messages. Use it only for a key
    /// that is trusted before the check.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), SignatureError> {
        use ed25519_dalek::Verifier as _;
        let raw = ed25519_dalek::Signature::from_bytes(&sig.0);
        self.verifying
            .verify(msg, &raw)
            .map_err(|e| SignatureError::VerificationFailed(e.to_string()))
    }

    /// Verify a detached signature over `msg`, and refuse a public key or a
    /// signature point `R` of small order.
    ///
    /// With such a key one signature is valid for many or all messages, and
    /// nobody needs a private key to make it. Use this check for a statement
    /// that brings its own key, such as a revocation or a change of identity:
    /// there a valid signature must prove that the holder of the key signed
    /// exactly this message.
    ///
    /// Like [`Self::verify`], it also refuses a scalar `s` that is not below
    /// the group order and an `R` that is not the canonical encoding of the
    /// point that the equation gives, so a signature has no second encoding
    /// that passes. It does not require the public key itself to be encoded
    /// canonically.
    pub fn verify_strict(&self, msg: &[u8], sig: &Signature) -> Result<(), SignatureError> {
        let raw = ed25519_dalek::Signature::from_bytes(&sig.0);
        self.verifying
            .verify_strict(msg, &raw)
            .map_err(|e| SignatureError::VerificationFailed(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The order of the Ed25519 base point, little endian.
    const GROUP_ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    #[test]
    fn verify_strict_accepts_exactly_what_was_signed() {
        let pair = IdentityKeyPair::from_seed(&[7; 32]);
        let other = IdentityKeyPair::from_seed(&[8; 32]).public();
        for msg in [&b""[..], b"revoke", &[0xff; 300]] {
            let sig = pair.sign(msg);
            pair.public().verify_strict(msg, &sig).unwrap();
            assert!(other.verify_strict(msg, &sig).is_err());
            assert!(pair.public().verify_strict(b"other", &sig).is_err());
            for byte in 0..64 {
                let mut changed = sig;
                changed.0[byte] ^= 1;
                assert!(
                    pair.public().verify_strict(msg, &changed).is_err(),
                    "byte {byte}"
                );
            }
        }
    }

    /// The neutral element as public key and as `R`, with `s = 0`: the
    /// equation `s·B = R + k·A` holds for every message.
    #[test]
    fn verify_strict_refuses_a_key_of_small_order_that_verify_accepts() {
        let mut neutral = [0u8; 32];
        neutral[0] = 1;
        let key = IdentityPublicKey::from_bytes(&neutral).unwrap();
        let mut forged = Signature([0; 64]);
        forged.0[..32].copy_from_slice(&neutral);
        for msg in [&b"revoke key A"[..], b"revoke key B", b""] {
            key.verify(msg, &forged).unwrap();
            let err = key.verify_strict(msg, &forged).unwrap_err();
            assert!(matches!(err, SignatureError::VerificationFailed(_)));
        }

        // Order 2, the point (0, -1): valid for about half of all messages.
        let mut order_two = [0xff; 32];
        (order_two[0], order_two[31]) = (0xec, 0x7f);
        let key = IdentityPublicKey::from_bytes(&order_two).unwrap();
        let messages: Vec<[u8; 1]> = (0..64).map(|n| [n]).collect();
        let accepted = |m: &&[u8; 1]| key.verify(&m[..], &forged).is_ok();
        assert!(messages.iter().filter(accepted).count() > 0);
        assert!(messages
            .iter()
            .all(|m| key.verify_strict(m, &forged).is_err()));
    }

    /// `s` and `s + group order` solve the same equation. Only the smaller
    /// one is a signature, or one statement would have two encodings.
    #[test]
    fn a_second_encoding_of_a_signature_is_refused() {
        let pair = IdentityKeyPair::from_seed(&[7; 32]);
        let mut sig = pair.sign(b"msg");
        let mut carry = 0u16;
        for (byte, add) in sig.0[32..].iter_mut().zip(GROUP_ORDER) {
            carry += u16::from(*byte) + u16::from(add);
            *byte = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        assert_eq!(carry, 0);
        assert!(pair.public().verify_strict(b"msg", &sig).is_err());
        assert!(pair.public().verify(b"msg", &sig).is_err());
    }
}
