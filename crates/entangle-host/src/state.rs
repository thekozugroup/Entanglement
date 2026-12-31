//! [`HostState`] — per-plugin store data carrying WASI context and observability buffers.

use crate::capability::{CapTable, CapabilityContext, NetLiveness, WasiGrants};
use crate::errors::HostError;
use crate::lookup::NameLookup;
use crate::net::Via;
use crate::open_files::OpenFiles;
use crate::socket_create::OpenSockets;
use crate::udp_inbound::InboundRules;
use entangle_types::{plugin_id::PluginId, tier::Tier};
use wasmtime::component::ResourceTable;
use wasmtime::{Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

/// Default cap on the size a single guest linear memory may grow to (256 MiB).
pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 256 * 1024 * 1024;
/// Default cap on the number of elements in a single guest table.
pub const DEFAULT_TABLE_ELEMENTS_LIMIT: usize = 100_000;
/// Default cap on the number of core instances a store may create.
pub const DEFAULT_INSTANCES_LIMIT: usize = 64;
/// Default cap on the number of tables a store may create.
pub const DEFAULT_TABLES_LIMIT: usize = 64;
/// Default cap on the number of linear memories a store may create.
pub const DEFAULT_MEMORIES_LIMIT: usize = 16;

/// Most bytes one host call may allocate on the host to take over values from
/// the guest (128 MiB). wasmtime 36 would allow 2 GiB.
pub const MAX_HOSTCALL_BYTES: usize = 128 * 1024 * 1024;
/// Most random bytes a guest may ask for in one call (64 MiB). wasmtime-wasi 36
/// would allow 2 GiB.
pub const MAX_RANDOM_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of log lines retained per invocation (excluding the
/// truncation marker).
pub const MAX_LOG_LINES: usize = 1_000;
/// Maximum total bytes of log message text retained per invocation.
pub const MAX_LOG_BYTES: usize = 256 * 1024;

/// Per-invocation resource caps applied to a plugin's Wasmtime store.
///
/// Converted into a [`wasmtime::StoreLimits`] that is installed via
/// [`Store::limiter`][wasmtime::Store::limiter] before instantiation, so both
/// instantiation-time allocations and runtime `memory.grow` / `table.grow`
/// are bounded.
#[derive(Debug, Clone, Copy)]
pub struct ResourceLimits {
    /// Maximum bytes a single linear memory may grow to.
    pub memory_bytes: usize,
    /// Maximum elements a single table may grow to.
    pub table_elements: usize,
    /// Maximum number of core instances in the store.
    pub instances: usize,
    /// Maximum number of tables in the store.
    pub tables: usize,
    /// Maximum number of linear memories in the store.
    pub memories: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            table_elements: DEFAULT_TABLE_ELEMENTS_LIMIT,
            instances: DEFAULT_INSTANCES_LIMIT,
            tables: DEFAULT_TABLES_LIMIT,
            memories: DEFAULT_MEMORIES_LIMIT,
        }
    }
}

impl ResourceLimits {
    /// Build the [`StoreLimits`] enforcing these caps.
    ///
    /// `trap_on_grow_failure` is enabled so a denied `memory.grow` /
    /// `table.grow` raises a trap the host classifies as
    /// [`HostError::ResourceExhausted`][crate::HostError::ResourceExhausted],
    /// instead of returning `-1` to the guest (which Rust guests turn into an
    /// opaque OOM abort).
    pub(crate) fn to_store_limits(self) -> StoreLimits {
        StoreLimitsBuilder::new()
            .memory_size(self.memory_bytes)
            .table_elements(self.table_elements)
            .instances(self.instances)
            .tables(self.tables)
            .memories(self.memories)
            .trap_on_grow_failure(true)
            .build()
    }
}

/// A store for one instance, with the caps of `state` on what the guest
/// allocates (instantiation-time memories included) and
/// [`MAX_HOSTCALL_BYTES`] on what its host calls allocate.
pub(crate) fn guest_store(engine: &Engine, state: HostState) -> Store<HostState> {
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    store.set_hostcall_fuel(MAX_HOSTCALL_BYTES);
    store
}

/// Per-plugin host state stored inside a Wasmtime [`Store`].
///
/// Implements [`WasiView`] so that `wasmtime_wasi::p2::add_to_linker_async`
/// can wire up the WASI 0.2 host implementations.
///
/// The WASI context is minimal unless the broker granted more: no
/// environment variables, no arguments, stdin closed, stdout and stderr captured
/// as log events (see [`crate::output`]). A
/// [`WasiGrants`] (derived from broker grants, see [`crate::capability`])
/// adds exactly its preopens and socket rules; without one there are no
/// filesystem preopens and TCP, UDP and DNS are disabled.
pub struct HostState {
    /// The plugin this store belongs to.
    pub plugin_id: PluginId,
    /// The effective capability tier for this plugin invocation.
    pub effective_tier: Tier,
    /// Accumulated log lines emitted by the plugin via the logging stub.
    ///
    /// Each entry is `(level, message)`. Used by tests and observability
    /// hooks. Capped at [`MAX_LOG_LINES`] lines / [`MAX_LOG_BYTES`] bytes —
    /// append via [`HostState::push_log`] so the cap is enforced.
    pub log_buffer: Vec<(String, String)>,
    /// Resource caps for this store; installed via `Store::limiter`.
    pub(crate) limits: StoreLimits,
    /// Total message bytes accumulated in `log_buffer`.
    log_bytes: usize,
    /// Whether the log buffer has been truncated (marker already emitted).
    log_truncated: bool,
    /// `capability.fetch` handles held by this instance.
    pub(crate) caps: CapTable,
    /// How the guest's name lookups are answered (see `crate::lookup`).
    pub(crate) lookup: NameLookup,
    /// Which sources its UDP sockets may receive from (see
    /// `crate::udp_inbound`); `None` (no network grant): none, and it may
    /// not open a socket either (see `crate::socket_create`).
    pub(crate) inbound: Option<InboundRules>,
    /// The sockets it has open.
    pub(crate) sockets: OpenSockets,
    /// The files and directories it has open (see `crate::open_files`).
    pub(crate) files: OpenFiles,
    /// The chunk channels of a streaming invocation (`stream-plugin` world);
    /// `None` for a one-shot call.
    pub(crate) stream: Option<crate::stream::StreamPort>,
    pub(crate) table: ResourceTable,
    wasi: WasiCtx,
}

impl HostState {
    /// Create a new [`HostState`] with a minimal WASI context and the default
    /// [`ResourceLimits`].
    ///
    /// Stdout and stderr become log events; there are no filesystem preopens, environment
    /// variables, or pre-opened sockets by default.
    pub fn new(plugin_id: PluginId, effective_tier: Tier) -> Self {
        Self::with_limits(plugin_id, effective_tier, ResourceLimits::default())
    }

    /// Create a new [`HostState`] with a minimal WASI context and explicit
    /// per-invocation [`ResourceLimits`].
    ///
    /// No preopens, no network, and no capability broker: every
    /// `capability.fetch` is refused.
    pub fn with_limits(plugin_id: PluginId, effective_tier: Tier, limits: ResourceLimits) -> Self {
        let mut builder = WasiCtxBuilder::new();
        builder.max_random_size(MAX_RANDOM_BYTES);
        // Plugin stdout/stderr become log events for this plugin (see
        // `crate::output`), visible with `entangle logs <plugin-id>`.
        let (out, err) = crate::output::CapturedOutput::pair(&plugin_id);
        builder.stdout(out).stderr(err);
        // No network: no TCP, no UDP, no DNS (addresses are denied by
        // default too; this makes the refusal explicit). wasmtime-wasi 36
        // asks these switches when a socket is used; that none is opened is
        // decided in `crate::socket_create`.
        builder
            .allow_tcp(false)
            .allow_udp(false)
            .allow_ip_name_lookup(false);
        Self::from_parts(
            plugin_id,
            effective_tier,
            limits,
            builder.build(),
            None,
            NameLookup::default(),
            None,
        )
    }

    /// Create a [`HostState`] whose WASI context realises `grants` (see
    /// [`crate::capability::realise`]) and whose `capability.fetch` decides
    /// through `ctx`'s broker.
    ///
    /// `hash_seed` is what `wasi:random/insecure-seed` returns; `None`: a
    /// random number, another one for each instance.
    ///
    /// Fails with [`HostError::StorageScope`] if a granted directory cannot
    /// be opened.
    pub fn with_capabilities(
        plugin_id: PluginId,
        effective_tier: Tier,
        limits: ResourceLimits,
        grants: &WasiGrants,
        ctx: Option<CapabilityContext>,
        hash_seed: Option<u128>,
    ) -> Result<Self, HostError> {
        let mut builder = WasiCtxBuilder::new();
        builder.max_random_size(MAX_RANDOM_BYTES);
        if let Some(seed) = hash_seed {
            builder.insecure_random_seed(seed);
        }
        let (out, err) = crate::output::CapturedOutput::pair(&plugin_id);
        builder.stdout(out).stderr(err);
        for p in &grants.preopens {
            let (dir, file) = if p.writable {
                (DirPerms::all(), FilePerms::all())
            } else {
                (DirPerms::READ, FilePerms::READ)
            };
            builder
                .preopened_dir(&p.host, &p.guest, dir, file)
                .map_err(|e| HostError::StorageScope {
                    path: p.host.clone(),
                    source: std::io::Error::other(e.to_string()),
                })?;
        }
        let net = grants.net.clone();
        let any = net.any();
        builder
            .allow_tcp(any)
            .allow_udp(any)
            // Name lookups are answered by `crate::lookup` from the grants,
            // never by wasmtime-wasi's resolver: keep its switch off too.
            .allow_ip_name_lookup(false);
        let live = ctx
            .as_ref()
            .map(|c| NetLiveness::new(c, &plugin_id, grants));
        let lookup = NameLookup {
            enabled: any,
            pinned: if net.wan {
                grants.pinned_names.clone()
            } else {
                Vec::new()
            },
            live: live.clone(),
        };
        let inbound = any.then(|| InboundRules {
            rules: net.clone(),
            live: live.clone(),
        });
        if any {
            // Every socket use is checked against the rules AND against the
            // broker: a grant revoked mid-invocation refuses new sockets.
            let plugin = plugin_id.clone();
            builder.socket_addr_check(move |addr, use_| {
                let allowed = match net.check(addr, use_) {
                    None => false,
                    Some(Via::LocalBind) => true,
                    Some(Via::Lan) => live.as_ref().is_none_or(NetLiveness::lan_live),
                    Some(Via::Wan) => live.as_ref().is_none_or(NetLiveness::wan_live),
                };
                if !allowed {
                    tracing::debug!(plugin = %plugin, %addr, use_ = ?use_, "socket address refused");
                }
                Box::pin(async move { allowed })
            });
        }
        let mut state = Self::from_parts(
            plugin_id,
            effective_tier,
            limits,
            builder.build(),
            ctx,
            lookup,
            inbound,
        );
        state.files = OpenFiles::with_preopened(grants.preopens.len());
        Ok(state)
    }

    fn from_parts(
        plugin_id: PluginId,
        effective_tier: Tier,
        limits: ResourceLimits,
        wasi: WasiCtx,
        ctx: Option<CapabilityContext>,
        lookup: NameLookup,
        inbound: Option<InboundRules>,
    ) -> Self {
        Self {
            caps: CapTable::new(ctx, plugin_id.clone()),
            lookup,
            inbound,
            sockets: OpenSockets::default(),
            files: OpenFiles::default(),
            plugin_id,
            effective_tier,
            log_buffer: Vec::new(),
            limits: limits.to_store_limits(),
            log_bytes: 0,
            log_truncated: false,
            stream: None,
            table: ResourceTable::new(),
            wasi,
        }
    }

    /// Append a log line, enforcing the [`MAX_LOG_LINES`] / [`MAX_LOG_BYTES`]
    /// caps.
    ///
    /// Once either cap is reached a single truncation marker is appended (and
    /// emitted as plugin output, like every accepted line) and all further
    /// lines are dropped, so a misbehaving guest cannot balloon host memory
    /// through the logging import.
    pub fn push_log(&mut self, level: &str, message: String) {
        if self.log_truncated {
            return;
        }
        if self.log_buffer.len() >= MAX_LOG_LINES
            || self.log_bytes.saturating_add(message.len()) > MAX_LOG_BYTES
        {
            self.log_truncated = true;
            let marker =
                format!("[log truncated: exceeded {MAX_LOG_LINES} lines or {MAX_LOG_BYTES} bytes]");
            // Shown in `entangle logs <plugin>` too, so the operator can tell
            // the later lines were dropped.
            crate::output::emit_line(&self.plugin_id, "warn", "log", &marker);
            self.log_buffer.push(("warn".to_string(), marker));
            return;
        }
        self.log_bytes += message.len();
        crate::output::emit_line(&self.plugin_id, level, "log", &message);
        self.log_buffer.push((level.to_string(), message));
    }
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> HostState {
        let plugin_id: PluginId = "aabbccddeeff00112233445566778899/test-plugin@0.1.0"
            .parse()
            .unwrap();
        HostState::new(plugin_id, Tier::Pure)
    }

    #[test]
    fn push_log_caps_line_count_with_single_marker() {
        let mut state = test_state();
        for i in 0..(MAX_LOG_LINES + 100) {
            state.push_log("info", format!("line {i}"));
        }
        // MAX_LOG_LINES real lines plus exactly one truncation marker.
        assert_eq!(state.log_buffer.len(), MAX_LOG_LINES + 1);
        let (level, msg) = state.log_buffer.last().unwrap();
        assert_eq!(level, "warn");
        assert!(msg.contains("log truncated"), "unexpected marker: {msg}");
        // The marker appears exactly once.
        let markers = state
            .log_buffer
            .iter()
            .filter(|(_, m)| m.contains("log truncated"))
            .count();
        assert_eq!(markers, 1);
    }

    #[test]
    fn push_log_caps_total_bytes_with_single_marker() {
        let mut state = test_state();
        let big = "x".repeat(64 * 1024);
        for _ in 0..10 {
            state.push_log("info", big.clone());
        }
        // 4 lines of 64 KiB fit under the 256 KiB cap; the 5th trips it.
        assert_eq!(state.log_buffer.len(), MAX_LOG_BYTES / (64 * 1024) + 1);
        let (level, msg) = state.log_buffer.last().unwrap();
        assert_eq!(level, "warn");
        assert!(msg.contains("log truncated"), "unexpected marker: {msg}");
    }

    /// The guest `log` import's truncation is visible in `entangle logs`:
    /// the marker is emitted as plugin output, once, and nothing after it.
    #[test]
    fn push_log_truncation_is_emitted_as_plugin_output() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::prelude::*;

        #[derive(Clone, Default)]
        struct Messages(Arc<Mutex<Vec<(tracing::Level, String)>>>);
        struct V(String);
        impl tracing::field::Visit for V {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                if f.name() == "message" {
                    self.0 = format!("{v:?}");
                }
            }
        }
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Messages {
            fn on_event(
                &self,
                e: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if e.metadata().target() == crate::output::TARGET {
                    let mut v = V(String::new());
                    e.record(&mut v);
                    self.0.lock().unwrap().push((*e.metadata().level(), v.0));
                }
            }
        }

        let sink = Messages::default();
        let sub = tracing_subscriber::registry().with(sink.clone());
        tracing::subscriber::with_default(sub, || {
            let mut state = test_state();
            for i in 0..(MAX_LOG_LINES + 500) {
                state.push_log("info", format!("line {i}"));
            }
        });
        let got = sink.0.lock().unwrap().clone();
        assert_eq!(got.len(), MAX_LOG_LINES + 1, "cap plus one marker");
        let (level, last) = got.last().unwrap();
        assert_eq!(*level, tracing::Level::WARN);
        assert!(last.contains("log truncated"), "{last}");
        assert_eq!(
            got.iter()
                .filter(|(_, m)| m.contains("log truncated"))
                .count(),
            1
        );
    }

    #[test]
    fn one_request_for_random_bytes_is_bounded() {
        use wasmtime_wasi::p2::bindings::random::{insecure, random};
        let mut with_grants = HostState::with_capabilities(
            test_state().plugin_id,
            Tier::Pure,
            ResourceLimits::default(),
            &WasiGrants::default(),
            None,
            None,
        )
        .unwrap();
        for state in [&mut test_state(), &mut with_grants] {
            let rng = state.ctx().ctx.random();
            assert_eq!(random::Host::get_random_bytes(rng, 32).unwrap().len(), 32);
            assert!(random::Host::get_random_bytes(rng, MAX_RANDOM_BYTES + 1).is_err());
            assert!(insecure::Host::get_insecure_random_bytes(rng, MAX_RANDOM_BYTES + 1).is_err());
        }
    }

    #[test]
    fn push_log_under_caps_is_unchanged() {
        let mut state = test_state();
        state.push_log("info", "hello".to_string());
        state.push_log("error", "world".to_string());
        assert_eq!(
            state.log_buffer,
            vec![
                ("info".to_string(), "hello".to_string()),
                ("error".to_string(), "world".to_string()),
            ]
        );
    }
}
