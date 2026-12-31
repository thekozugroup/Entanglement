//! What produces the output of a stream on the executor.
//!
//! [`StreamServer`](super::StreamServer) does the security checks, the limits
//! and the protocol. The work itself is behind [`StreamExecutor`]: the stream
//! plugins of the kernel, and what is added with
//! [`StreamServer::with_executor`](super::StreamServer::with_executor), for
//! example an adapter to an inference server.

use std::sync::Arc;

use entangle_host::StreamPort;
use entangle_runtime::Kernel;
use entangle_types::plugin_id::PluginId;

/// Runs streaming tasks for a [`StreamServer`](super::StreamServer).
///
/// The server has checked the peer, its token, the policy and the limits
/// before it asks an executor anything.
#[async_trait::async_trait]
pub trait StreamExecutor: std::fmt::Debug + Send + Sync {
    /// Everything this executor serves, with the digest that
    /// [`StreamExecutor::serves`] gives for it. For reports about this node.
    fn plugins(&self) -> Vec<(PluginId, [u8; 32])>;

    /// Whether this executor can run `plugin` now. `Ok` with a digest that
    /// identifies what would run: of the component, or of the adapter's
    /// identity. `Err` with the text that the peer is told.
    fn serves(&self, plugin: &PluginId) -> Result<[u8; 32], String>;

    /// Run `plugin` on `input`, if `component` is still the digest that
    /// [`StreamExecutor::serves`] gives for it, and fail otherwise: the peer
    /// was told that this is what runs. Read further input from `port` and write the
    /// output to it. Return when the output is complete, or with an error
    /// text after `timeout_ms` at the latest.
    ///
    /// The stream may close at any time. Its calls on `port` then fail, and
    /// this future is dropped. Dropping it must stop the work.
    async fn run(
        &self,
        plugin: PluginId,
        input: Vec<u8>,
        port: StreamPort,
        timeout_ms: u64,
        component: [u8; 32],
    ) -> Result<(), String>;
}

/// The stream plugins that are loaded in the kernel.
pub(super) struct KernelExecutor(pub(super) Arc<Kernel>);

impl std::fmt::Debug for KernelExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KernelExecutor")
    }
}

#[async_trait::async_trait]
impl StreamExecutor for KernelExecutor {
    /// Empty: what is loaded in the kernel is reported by the kernel.
    fn plugins(&self) -> Vec<(PluginId, [u8; 32])> {
        Vec::new()
    }

    fn serves(&self, plugin: &PluginId) -> Result<[u8; 32], String> {
        match self.0.plugin_world(plugin) {
            Some("stream-plugin") => {}
            Some(world) => {
                return Err(format!(
                    "plugin {plugin} is a `{world}` plugin, not a stream plugin"
                ))
            }
            None => return Err(format!("plugin {plugin} is not loaded on this node")),
        }
        // The version that answers for `plugin` after a hot reload.
        self.0
            .component(plugin)
            .ok_or_else(|| format!("plugin {plugin} is not loaded on this node"))
    }

    async fn run(
        &self,
        plugin: PluginId,
        input: Vec<u8>,
        port: StreamPort,
        timeout_ms: u64,
        component: [u8; 32],
    ) -> Result<(), String> {
        self.0
            .invoke_stream_pinned(&plugin, &input, port, timeout_ms, Some(component))
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}
