//! Plugins that run only for callers on this node.
//!
//! A capability token (`mesh.peer`) lets a peer submit work. It says nothing
//! about control over this host. A plugin that holds the Docker socket acts on
//! the host's containers, and its operator set it up for a local agent, so a
//! peer's task never runs it, whatever trust level the peer has.

use entangle_runtime::Kernel;
use entangle_types::capability::CapabilityKind;
use entangle_types::plugin_id::PluginId;

/// The capability that keeps `plugin` from running for a peer, if it declares
/// one. A capability that was denied or revoked counts too. `None` also when
/// the plugin is not loaded here.
pub fn host_only_capability(kernel: &Kernel, plugin: &PluginId) -> Option<String> {
    let resolved = kernel.resolve(plugin)?;
    kernel
        .capability_report(&resolved)?
        .into_iter()
        .map(|status| status.capability)
        .find(|c| matches!(c, CapabilityKind::HostDockerSocket))
        .map(|c| c.key().into_owned())
}
