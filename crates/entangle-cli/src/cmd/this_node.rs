//! What this machine offers to a task that runs in the process of the command
//! (`--allow-local`), described as the daemon describes its own node.

use entangle_scheduler::WorkerInfo;
use entangle_types::peer_id::PeerId;

use crate::cmd::trusted_executors;

/// The hardware of this machine and the custom resources of the config file.
/// `id` is the id of this node.
pub fn describe(id: PeerId) -> anyhow::Result<WorkerInfo> {
    let hardware = entangle_mesh_local::hardware::detect();
    let mut node = entangle_bin::capabilities::describe(id, "this node", &hardware);
    node.custom = trusted_executors::compute_policy()?.custom;
    Ok(node)
}
