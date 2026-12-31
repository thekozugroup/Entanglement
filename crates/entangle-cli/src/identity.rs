//! `~/.entangle/identity.key` persistence — generate or load the node keypair.

use anyhow::Context;
use entangle_signing::IdentityKeyPair;
use std::path::Path;

/// Load the identity keypair from `path`, or generate and save a new one.
///
/// A new key file has mode `0600` and its whole content from the moment it
/// exists, and never replaces another one (see
/// [`entangle_fsutil::create_private_file`]).
pub fn ensure_identity(path: &Path) -> anyhow::Result<IdentityKeyPair> {
    if path.exists() {
        let pem = std::fs::read_to_string(path).context("read identity.key")?;
        IdentityKeyPair::from_pem(&pem)
            .context("parse identity.key")
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    } else {
        let kp = IdentityKeyPair::generate();
        entangle_fsutil::create_private_file(path, kp.to_pem().as_bytes())
            .with_context(|| format!("create {}", path.display()))?;
        Ok(kp)
    }
}
