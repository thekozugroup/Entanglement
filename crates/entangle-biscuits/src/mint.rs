//! Biscuit minting and attenuation helpers (spec §6).
//!
//! [`mint`] creates a new root biscuit from a [`PrivateKey`] and an initial [`ClaimSet`].
//! [`attenuate_biscuit`] appends an attenuation block signed by a fresh ephemeral key.

use biscuit_auth::{builder::BlockBuilder, Biscuit, PrivateKey, PublicKey};

use crate::{claims::ClaimSet, errors::BiscuitError, verifier::parse};

/// Mint a new biscuit token from `root_key` with the given claim set as the
/// authority block.
pub fn mint(root_key: &PrivateKey, claims: &ClaimSet) -> Result<Vec<u8>, BiscuitError> {
    let mut builder = Biscuit::builder();
    for claim in &claims.claims {
        builder = builder
            .fact(claim.to_fact()?)
            .map_err(|e| BiscuitError::Build(e.to_string()))?;
    }
    let biscuit = builder
        .build(root_key)
        .map_err(|e| BiscuitError::Build(e.to_string()))?;
    biscuit
        .to_vec()
        .map_err(|e| BiscuitError::Build(e.to_string()))
}

/// Append an attenuation block to an existing biscuit.
///
/// The new block is signed by a fresh ephemeral key (biscuit-auth default).
pub fn attenuate_biscuit(
    biscuit_bytes: &[u8],
    root_pubkey: &PublicKey,
    extra_claims: &ClaimSet,
) -> Result<Vec<u8>, BiscuitError> {
    let biscuit = parse(biscuit_bytes, root_pubkey)?;

    let mut block = BlockBuilder::new();
    for claim in &extra_claims.claims {
        block = block
            .fact(claim.to_fact()?)
            .map_err(|e| BiscuitError::Build(e.to_string()))?;
    }

    let attenuated = biscuit
        .append(block)
        .map_err(|e| BiscuitError::Build(e.to_string()))?;
    attenuated
        .to_vec()
        .map_err(|e| BiscuitError::Build(e.to_string()))
}
