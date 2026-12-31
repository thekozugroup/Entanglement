//! `trust/apply-revocations`: enforce the set of revoked publisher keys that
//! `entangle trust` has changed on disk.
//!
//! The daemon reads its own file. The request carries no keys, so the only
//! way to change what is revoked is to change that file.

use crate::state::DaemonState;
use entangle_rpc::methods::TrustApplyRevocationsResult;
use entangle_runtime::{AppliedRevocations, RuntimeError};

/// Read the set and put it in force. Returns once no new call to a plugin of
/// a revoked publisher can start; calls still running end within the grace
/// time of the result.
pub async fn apply_revocations(
    state: &DaemonState,
) -> Result<TrustApplyRevocationsResult, RuntimeError> {
    let AppliedRevocations {
        revoked,
        unloaded,
        draining,
        grace,
    } = state.kernel.apply_revocations().await?;
    if !unloaded.is_empty() {
        state.persist_plugins();
    }
    Ok(TrustApplyRevocationsResult {
        revoked: revoked.iter().map(hex::encode).collect(),
        unloaded: unloaded.iter().map(ToString::to_string).collect(),
        draining: draining.iter().map(ToString::to_string).collect(),
        grace_ms: u64::try_from(grace.as_millis()).unwrap_or(u64::MAX),
    })
}
