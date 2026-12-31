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
    /// output to it. Return when the output is complete, or after `timeout_ms`
    /// at the latest with an error, whose text the peer is told.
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
            .map_err(|e| {
                // The submitter gets the short text, this node's log the whole.
                tracing::warn!(%plugin, error = %e, "scheduler: stream failed");
                e.peer_text()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{digest, Publisher};

    const LINES: &[u8] = include_bytes!("../../tests/fixtures/stream-lines.wasm");

    /// The peer was told which component runs. When another one has taken its
    /// place since, the stream fails and yields nothing.
    #[tokio::test]
    async fn a_stream_runs_only_the_component_that_was_announced() {
        let publisher = Publisher::new();
        let kernel = publisher.kernel();
        let id = publisher.load(&kernel, LINES, "").await;
        let executor = KernelExecutor(Arc::clone(&kernel));
        let announced = executor.serves(&id).expect("loaded");
        assert_eq!(announced, digest(LINES));

        // The same program with an empty custom section: another artifact.
        let rebuilt = [LINES, &[0, 2, 1, b'x']].concat();
        kernel.unload(&id).await.expect("unloads");
        publisher.load(&kernel, &rebuilt, "").await;
        let current = executor.serves(&id).expect("loaded");
        assert_eq!(current, digest(&rebuilt));

        let run = |component| {
            let (port, driver) = entangle_host::stream_port(4);
            let input = b"a\nb\n".to_vec();
            (
                executor.run(id.clone(), input, port, 20_000, component),
                driver,
            )
        };
        let (stream, mut driver) = run(announced);
        let why = stream.await.expect_err("it was replaced");
        assert!(why.starts_with("ENTANGLE-E0214"), "{why}");
        assert!(driver.chunks.recv().await.is_none(), "no chunk");

        let (stream, mut driver) = run(current);
        tokio::select! {
            ended = stream => panic!("ended without a chunk: {ended:?}"),
            chunk = driver.chunks.recv() => assert_eq!(chunk.expect("a chunk").bytes, b"a\n"),
        }
    }

    /// The submitter gets the same text as for a task without a stream.
    #[tokio::test]
    async fn an_error_of_this_node_is_not_described_to_the_submitter() {
        let publisher = Publisher::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let mut config = entangle_runtime::KernelConfig::default();
        config.native.data_dir = Some(data.clone());
        let kernel = publisher.kernel_with(config);
        let extra = "tier = 2\n[capabilities]\n\"storage.local\" = {}";
        let id = publisher.load(&kernel, LINES, extra).await;
        // A file is where the storage of the plugin should be.
        let _ = std::fs::remove_dir_all(&data);
        std::fs::write(&data, "").expect("writes");
        let (port, _driver) = entangle_host::stream_port(4);
        let executor = KernelExecutor(kernel);
        let stream = executor.run(id, Vec::new(), port, 20_000, digest(LINES));
        let why = stream.await.expect_err("nowhere to store");
        let text =
            "the plugin could not be started; the log of the node that ran it has the details";
        assert_eq!(why, format!("ENTANGLE-E0509: {text}"));
    }
}
