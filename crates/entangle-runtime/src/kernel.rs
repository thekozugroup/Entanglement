//! The [`Kernel`] — top-level orchestrator that wires together all subsystems.

use crate::{
    drain::{DrainReport, Inflight, InflightToken, DEFAULT_DRAIN, STOP_GRACE},
    errors::RuntimeError,
    lifecycle::{LifecycleEvent, LifecyclePhase},
    loader::{read_cosign_bundle, read_signature, PluginPackage},
    native::{NativeConfig, NativePlugin},
    slot::{ActiveGuard, Events, WasmSlot},
    trust::KeyringSource,
};
use entangle_broker::{
    Broker, BrokerError, BrokerPolicy, CapabilityPattern, CapabilityStatus, GrantId,
};
use entangle_host::{
    check_runtime_kind, CapabilityContext, CompiledPlugin, DeclaredRuntime, HostEngine, StreamPort,
    StreamRunResult,
};
use entangle_ipc::{Bus, Topic};
use entangle_manifest::lifecycle::Lifecycle;
use entangle_manifest::limits::PluginLimits;
use entangle_manifest::Runtime;
use entangle_manifest::{loader::LoadError, validate::validate, ValidatedManifest};
use entangle_observability::catalog::{self, names, PluginLabels};
use entangle_observability::Registry;
use entangle_signing::{
    verify_artifact, verify_publisher_binding, CosignPolicy, Keyring, SignatureBundle,
};
use entangle_types::{plugin_id::PluginId, tier::Tier};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tracing::Instrument as _;

mod precompile;
mod revocation;
pub use precompile::{PrecompileJob, PrecompilePlan, Precompiled};
pub use revocation::{AppliedRevocations, DEFAULT_REVOCATION_GRACE};

use revocation::RevocationState;

/// The topic every [`LifecycleEvent`] is published on.
const LIFECYCLE_TOPIC: &str = "runtime.plugin.lifecycle";

/// Daemon-wide configuration for the [`Kernel`].
#[derive(Clone, Debug)]
pub struct KernelConfig {
    /// Maximum tier plugins are allowed to declare. Plugins above this are
    /// refused at broker registration (spec §9.4.1).
    pub max_tier_allowed: Tier,
    /// Whether multi-node mesh mode is active (spec §11 #16).
    pub multi_node: bool,
    /// Capacity of the lifecycle event bus (number of buffered envelopes).
    pub bus_capacity: usize,
    /// Native (tier 4–5) plugin settings: sandbox opt-out, storage root,
    /// limits (spec §3.4). `native.data_dir` is the storage root for **both**
    /// runtimes: wasm plugins' storage grants are preopened from the same
    /// directories (see `entangle_host::storage`).
    pub native: NativeConfig,
    /// `[security] deny_capabilities`: capabilities the broker never grants,
    /// whatever a manifest declares (spec §4.5). A plugin declaring one still
    /// loads, without it.
    pub denied_capabilities: Vec<CapabilityPattern>,
    /// `[plugins] disabled`: plugin ids (`<publisher>/<name>@<version>`) the
    /// kernel refuses to load (`ENTANGLE-E0759`), e.g. those unloaded by a
    /// `max_tier_allowed` lowering. Updatable at run time with
    /// [`Kernel::set_disabled_plugins`].
    pub disabled_plugins: Vec<String>,
    /// The on-disk AOT compilation cache (`[runtime] aot_cache`; spec §3.3
    /// "pre-compile"): wasm components are deserialized from a verified
    /// entry instead of compiled when one exists. `None` (the default):
    /// every load compiles. A cache directory that cannot be used is
    /// logged (`ENTANGLE-E0786`) and the kernel runs without one.
    pub aot_cache: Option<crate::AotCacheConfig>,
    /// `[trust] require_cosign`: refuse a plugin without a cosign signature
    /// that this policy accepts, in addition to the publisher signature that
    /// every plugin needs. `None` (the default): cosign bundles are not
    /// looked at.
    pub cosign: Option<entangle_signing::CosignPolicy>,
    /// How long calls still running on a plugin of a revoked publisher may go
    /// on before they are stopped ([`Kernel::apply_revocations`]).
    pub revocation_grace: std::time::Duration,
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            max_tier_allowed: Tier::Native,
            multi_node: false,
            bus_capacity: 1024,
            native: NativeConfig::default(),
            denied_capabilities: Vec::new(),
            disabled_plugins: Vec::new(),
            cosign: None,
            aot_cache: None,
            revocation_grace: DEFAULT_REVOCATION_GRACE,
        }
    }
}

// ── internal per-plugin record ───────────────────────────────────────────────

struct LoadedRecord {
    effective_tier: Tier,
    plugin: PluginImpl,
    /// The grants a native plugin's sandbox profile was derived from (empty
    /// for wasm, whose context is re-derived from the broker per
    /// invocation). The profile is fixed at load, so once any of them is
    /// revoked the plugin is refused until it is reloaded — never run with
    /// authority the broker has withdrawn.
    sandbox_grants: Vec<entangle_broker::GrantedCapability>,
    loaded_at: Instant,
    /// The running invocations. Each one enters while the record is still in
    /// the map, so once the record is removed only those already counted are
    /// left to drain.
    inflight: Arc<Inflight>,
    /// Where it was loaded from and what was verified.
    source: PluginSource,
}

/// Where a loaded plugin came from (see [`Kernel::loaded_source`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginSource {
    /// The package directory it was loaded from.
    pub dir: std::path::PathBuf,
    /// BLAKE3 (hex) of the verified artifact.
    pub artifact_digest: String,
    /// BLAKE3 (hex) of the verified manifest (`entangle.toml`).
    pub manifest_digest: String,
    /// Its `[lifecycle]`.
    pub lifecycle: Lifecycle,
    /// What the verified manifest declares about determinism
    /// ([`entangle_manifest::determinism::nondeterminism`]), read from the
    /// very bytes that were verified at load — not from the file, which
    /// may change afterwards. `Err` (the parser's message) when the
    /// declaration keys have the wrong type: nothing can then be said, and
    /// a check must fail closed.
    pub nondeterminism: Result<Vec<String>, String>,
    /// The functions its component imports, read when it was compiled
    /// ([`CompiledPlugin::imported_functions`]). Empty for a native plugin.
    pub imports: Vec<String>,
}

impl PluginSource {
    /// `artifact_digest` as bytes.
    pub fn component(&self) -> Option<[u8; 32]> {
        let mut digest = [0u8; 32];
        hex::decode_to_slice(&self.artifact_digest, &mut digest).ok()?;
        Some(digest)
    }
}

/// The output of a one-shot call and what produced it
/// ([`Kernel::invoke_pinned`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedOutput {
    /// The output bytes.
    pub output: Vec<u8>,
    /// BLAKE3 of the artifact that ran.
    pub component: [u8; 32],
}

/// What a one-shot call asks for besides its input.
#[derive(Clone, Copy, Default)]
struct CallSpec {
    /// The artifact that must run.
    component: Option<[u8; 32]>,
    /// The seed of the plugin's hash maps.
    hash_seed: Option<u128>,
}

/// The seed of a plugin's hash maps in a `Deterministic` run. It is a
/// function of the input, so every replica iterates in the same order, and
/// nobody can prepare colliding keys for a seed known beforehand.
fn hash_seed(input: &[u8]) -> u128 {
    let key = blake3::derive_key("entangle/wasi/insecure-seed/v1", input);
    let mut seed = [0u8; 16];
    seed.copy_from_slice(&key[..16]);
    u128::from_be_bytes(seed)
}

/// A plugin this kernel can run now ([`Kernel::inventory`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedPlugin {
    /// The plugin.
    pub id: PluginId,
    /// BLAKE3 of its verified artifact.
    pub digest: [u8; 32],
    /// `"plugin"` (one-shot) or `"stream-plugin"`.
    pub world: &'static str,
    /// The versions a hot reload replaced with this one. Calls that name
    /// them run on this one.
    pub replaces: Vec<PluginId>,
}

/// A plugin as reported by the lowering workflow ([`Kernel::plugins_above`],
/// [`Kernel::affected_by`]).
#[derive(Clone, Debug)]
pub struct LoadedPluginInfo {
    /// The plugin.
    pub plugin: PluginId,
    /// Its effective tier.
    pub tier: Tier,
    /// True for a native subprocess, false for a Wasm component.
    pub native: bool,
    /// Time since it was loaded.
    pub uptime: std::time::Duration,
    /// True for a version that is not loaded any more (a hot reload replaced
    /// it, or it is being unloaded) while calls still run on it.
    pub draining: bool,
}

/// Result of [`Kernel::apply_max_tier`].
#[derive(Clone, Debug)]
pub struct MaxTierOutcome {
    /// Ceiling before the call.
    pub old: Tier,
    /// Ceiling now in force.
    pub new: Tier,
    /// Plugins that were unloaded to honour it.
    pub unloaded: Vec<PluginId>,
    /// What became of the calls running on them, and on versions above the
    /// new ceiling that a hot reload or an earlier unload had already
    /// replaced or removed. Sorted by plugin id.
    pub drains: Vec<DrainReport>,
}

/// A requested change of the tier ceiling (see [`Kernel::change_max_tier`]).
#[derive(Clone, Copy, Debug)]
pub struct MaxTierChange<'a> {
    /// The new ceiling.
    pub new: Tier,
    /// Unload plugins above it. When `false` and there are any, the change
    /// is refused.
    pub unload: bool,
    /// The plugins the operator agreed to unload; any other one above the
    /// new ceiling makes the change fail. `None`: all of them.
    pub confirmed: Option<&'a [PluginId]>,
    /// How long running calls and streams may finish before they are
    /// stopped, for all affected plugins together.
    pub drain: std::time::Duration,
}

impl MaxTierChange<'_> {
    /// Change the ceiling to `new`, with the default drain time and without
    /// permission to unload anything.
    pub fn to(new: Tier) -> Self {
        Self {
            new,
            unload: false,
            confirmed: None,
            drain: DEFAULT_DRAIN,
        }
    }
}

/// Why [`Kernel::change_max_tier`] refused. Nothing was changed.
#[derive(Clone, Debug)]
pub enum MaxTierRefusal {
    /// Lowering would unload these plugins, or stop calls still running on
    /// them, and that was not authorised.
    NeedsUnload(Vec<LoadedPluginInfo>),
    /// Unloading was authorised for a confirmed list of plugins, but these
    /// plugins above the new ceiling are not on it (typically loaded after
    /// the operator saw the list). They are never unloaded unseen.
    Unconfirmed(Vec<LoadedPluginInfo>),
    /// A hot reload was in progress and did not finish in time.
    ReloadInProgress,
    /// The caller could not save the new ceiling; this is its message.
    NotSaved(String),
}

/// Options for [`Kernel::load_plugin`] that matter when the load replaces
/// another version of an already loaded plugin (hot reload, spec §3.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadOptions {
    /// Accept a new version that declares capabilities the loaded version
    /// does not (with exactly the same parameters), or a higher tier. Without
    /// it such a reload is refused with the capability diff
    /// (`ENTANGLE-E0781`): every upgrade re-asks for consent (spec §4.4.1
    /// case B).
    pub accept_new_capabilities: bool,
    /// Accept a version lower than the loaded one (`ENTANGLE-E0782`
    /// otherwise).
    pub allow_downgrade: bool,
}

/// What a load must find in its package, checked by
/// [`Kernel::load_plugin_expecting`] on the very bytes it then verifies,
/// before anything is registered, granted, compiled or swapped. The daemon
/// restores its recorded plugins with it at startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedPackage {
    /// The plugin id the manifest must declare.
    pub plugin_id: PluginId,
    /// BLAKE3 (hex) the artifact must have.
    pub artifact_digest: String,
    /// BLAKE3 (hex) the manifest must have.
    pub manifest_digest: String,
    /// Capability keys (`storage.local`, ...) revoked as soon as they are
    /// granted, before the plugin can be called: a run-time revocation
    /// carried across a restart. A native plugin's sandbox is derived
    /// without them. A key the manifest does not declare is logged and
    /// skipped.
    pub revoked: Vec<String>,
    /// How long the cosign program may run, if that is less than the kernel's
    /// own limit.
    pub cosign_timeout: Option<std::time::Duration>,
    /// Refuse to replace another version of the plugin that is loaded.
    pub only_if_absent: bool,
}

/// What [`Kernel::load_plugin`] did.
#[derive(Clone, Debug)]
pub struct LoadOutcome {
    /// The plugin now loaded.
    pub plugin_id: PluginId,
    /// Set when this load replaced another version of the plugin.
    pub replaced: Option<Replaced>,
}

/// The version a hot reload replaced.
#[derive(Clone, Debug)]
pub struct Replaced {
    /// Its id.
    pub previous: PluginId,
    /// Whether the new version's `migrate` hook ran (`false`: it exports
    /// none, plain drain-and-swap).
    pub migrated: bool,
    /// Turns `true` once the replaced version's calls and streams have
    /// finished and it was unloaded (its `Unloaded` event published).
    pub drained: tokio::sync::watch::Receiver<bool>,
}

/// How a reload changes what a plugin may do: the capabilities the new
/// version declares that the loaded one does not declare with exactly the
/// same parameters (`added`), the reverse (`removed`), and the effective
/// tiers. Shown to the operator when a reload needs consent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityDiff {
    /// `key (params)` of each newly declared capability.
    pub added: Vec<String>,
    /// `key (params)` of each capability no longer declared.
    pub removed: Vec<String>,
    /// Effective tier of the loaded version, and of the new one.
    pub tier: (Tier, Tier),
}

impl CapabilityDiff {
    /// The diff from `old` (at `old_tier`) to `new` (at `new_tier`).
    pub fn between(
        old: &[entangle_types::capability::CapabilityKind],
        old_tier: Tier,
        new: &[entangle_types::capability::CapabilityKind],
        new_tier: Tier,
    ) -> Self {
        let show = |c: &entangle_types::capability::CapabilityKind| {
            let params = c.params();
            if params.is_empty() {
                c.key().into_owned()
            } else {
                format!("{} ({params})", c.key())
            }
        };
        Self {
            added: new.iter().filter(|c| !old.contains(c)).map(show).collect(),
            removed: old.iter().filter(|c| !new.contains(c)).map(show).collect(),
            tier: (old_tier, new_tier),
        }
    }

    /// Whether the new version may do more: a new capability or a higher
    /// tier. Removing capabilities or lowering the tier is not.
    pub fn is_increase(&self) -> bool {
        !self.added.is_empty() || self.tier.1 > self.tier.0
    }
}

impl std::fmt::Display for CapabilityDiff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for a in &self.added {
            writeln!(f, "  + {a}")?;
        }
        for r in &self.removed {
            writeln!(f, "  - {r}")?;
        }
        let (old, new) = self.tier;
        if old == new {
            write!(f, "  tier {} (unchanged)", old as u8)
        } else {
            write!(f, "  tier {} -> {}", old as u8, new as u8)
        }
    }
}

/// A reload refused for want of consent ([`RuntimeError::ReloadNeedsConsent`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentRequired {
    /// The loaded version.
    pub from: PluginId,
    /// The version offered.
    pub to: PluginId,
    /// What changes.
    pub diff: CapabilityDiff,
}

/// Asked during a load whether it is still to go on ([`Kernel::load_plugin_if`]).
type StillWanted<'a> = &'a (dyn Fn() -> Result<(), RuntimeError> + Send + Sync);

/// How long a `migrate` hook may run.
const MIGRATE_TIMEOUT_MS: u64 = 30_000;

/// How a loaded plugin executes.
#[derive(Clone)]
enum PluginImpl {
    /// Wasm component in the shared Wasmtime engine, of either
    /// `entangle:plugin` world (one-shot `run` or `start-stream`), behind
    /// its instance slot (lazy activation, idle teardown).
    Wasm(Arc<WasmSlot>),
    /// Native executable in a sandboxed subprocess (see [`crate::native`]).
    /// Native plugins are one-shot only.
    Native(Arc<NativePlugin>),
}

impl PluginImpl {
    /// The `entangle:plugin` world this plugin implements: `"plugin"` or
    /// `"stream-plugin"`.
    fn world(&self) -> &'static str {
        match self {
            Self::Wasm(p) => p.world(),
            Self::Native(_) => "plugin",
        }
    }

    fn imports(&self) -> Vec<String> {
        match self {
            Self::Wasm(p) => p.imports().to_vec(),
            Self::Native(_) => Vec::new(),
        }
    }
}

/// What [`Kernel::record`] takes from a loaded plugin for one call.
struct Called {
    /// The version that answers.
    id: PluginId,
    plugin: PluginImpl,
    effective_tier: Tier,
    /// BLAKE3 of its artifact.
    component: [u8; 32],
    inflight: InflightToken,
}

/// The kernel's metric state (see [`Kernel::with_metrics`]).
struct KernelMetrics {
    registry: Registry,
    /// Bounds the `plugin` label (see [`PluginLabels`]).
    labels: PluginLabels,
    /// Load time of every loaded plugin, read by the scrape-time collector.
    loaded_at: Arc<Mutex<HashMap<String, Instant>>>,
}

// ── Kernel ───────────────────────────────────────────────────────────────────

/// Top-level runtime kernel.
///
/// Owns the host engine, capability broker, trusted keyring, and the lifecycle
/// IPC bus. Call [`Kernel::load_plugin_from_dir`] to run the full five-step
/// load pipeline (spec §3).
pub struct Kernel {
    config: KernelConfig,
    engine: HostEngine,
    /// Shared with every wasm plugin's [`CapabilityContext`], which asks it
    /// for `capability.fetch` decisions and reads the plugin's grants.
    broker: Arc<Broker>,
    keyring: KeyringSource,
    plugins: RwLock<HashMap<PluginId, LoadedRecord>>,
    bus: Bus<LifecycleEvent>,
    /// Publishes on `bus`, on the single lifecycle topic (built once so
    /// `emit` does not re-parse and re-validate the same literal each
    /// time); cloned into idle reapers and drain tasks.
    events: Events,
    /// Metrics sink; `None` until [`Kernel::with_metrics`].
    metrics: Option<KernelMetrics>,
    /// Plugin ids refused at load (`[plugins] disabled`), shared with the
    /// metric registry (see [`Kernel::disabled_plugins`]).
    disabled: DisabledPlugins,
    /// The AOT compilation cache, when configured and usable.
    aot: Option<Arc<crate::AotCache>>,
    /// Ids of versions replaced by a hot reload → the version now loaded:
    /// calls addressed to a replaced version go to its successor.
    aliases: RwLock<HashMap<PluginId, PluginId>>,
    /// Versions out of `plugins` (replaced or unloaded) but still registered
    /// with the broker while their calls and streams finish, each with a
    /// watch that turns `true` once it is unregistered.
    draining: Draining,
    /// One lock per plugin (publisher and name), held by a load from before
    /// it looks for the loaded version until its swap, and by an unload while
    /// it takes the plugin out of `plugins`: loads, reloads and unloads of
    /// one plugin are serialised, so the version a reload was checked against
    /// (and migrated from) is still the one loaded when it swaps.
    reload_locks: ReloadLocks,
    /// Held shared by a hot reload from before its new version is
    /// registered until its swap, by any other load while it enters
    /// `plugins`, and exclusively by [`Kernel::change_max_tier`] while it
    /// saves and changes the ceiling: a ceiling lowering never lands between
    /// a reload's `migrate` hook (which changes storage both versions share,
    /// irreversibly) and its swap, and no plugin is added between the moment
    /// the affected plugins are computed and the moment they are removed.
    reload_gate: tokio::sync::RwLock<()>,
    /// The revoked publisher keys in force. Shared with the tasks that end a
    /// grace time.
    revocation: Arc<RevocationState>,
    /// One-shot calls running now ([`Kernel::active_invocations`]).
    active: AtomicUsize,
}

/// Counts a one-shot call for as long as it runs, however it ends.
struct ActiveCall<'a>(&'a AtomicUsize);

impl<'a> ActiveCall<'a> {
    fn begin(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count)
    }
}

impl Drop for ActiveCall<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The per-plugin locks of [`Kernel`] (its `reload_locks` field), by
/// publisher and name.
type ReloadLocks = Arc<Mutex<HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>>>;

/// A held per-plugin lock; dropping it releases the lock and forgets it once
/// nobody else holds or waits for it.
struct PluginLock {
    key: (String, String),
    locks: ReloadLocks,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for PluginLock {
    fn drop(&mut self) {
        drop(self.guard.take());
        let mut locks = self.locks.lock();
        // Only the map's own handle left: nobody holds or awaits it (taking
        // a handle needs the map lock, held here).
        if locks
            .get(&self.key)
            .is_some_and(|l| Arc::strong_count(l) == 1)
        {
            locks.remove(&self.key);
        }
    }
}

/// The kernel's set of draining versions (its `draining` field).
type Draining = Arc<Mutex<HashMap<PluginId, DrainingVersion>>>;

/// A version that is out of the map while its calls finish.
#[derive(Clone)]
struct DrainingVersion {
    /// Turns `true` once it is unregistered.
    done: tokio::sync::watch::Receiver<bool>,
    tier: Tier,
    native: bool,
    loaded_at: Instant,
    inflight: Arc<Inflight>,
}

impl DrainingVersion {
    /// Whether a change of the ceiling from `old` to `new` puts it above.
    fn newly_above(&self, old: Tier, new: Tier) -> bool {
        self.tier > new && self.tier <= old
    }

    /// Stop the calls that still run at `deadline`, unless an earlier one
    /// is set. Whoever marked the version draining unregisters it.
    async fn stop_by(mut self, id: PluginId, deadline: tokio::time::Instant) -> DrainReport {
        let report = self.inflight.drain(&id, deadline, STOP_GRACE).await;
        log_drain(&report);
        if report.still_running == 0 {
            // No call is left to wait for, so this takes a moment only. An
            // error means that it is unregistered or never will be.
            let _ = self.done.wait_for(|done| *done).await;
        }
        report
    }
}

/// A version marked draining (see [`Kernel::mark_draining`]): removed from
/// the set — and its watch set to `true` — by [`DrainingMark::finish`] once
/// it is unregistered; dropped unfinished (a cancelled unload), it is only
/// removed.
struct DrainingMark {
    draining: Draining,
    id: PluginId,
    tx: Option<tokio::sync::watch::Sender<bool>>,
}

impl DrainingMark {
    /// The version is unregistered: waiting loads may go ahead.
    fn finish(mut self) {
        self.draining.lock().remove(&self.id);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(true);
        }
    }

    /// Turns `true` on [`DrainingMark::finish`].
    fn watch(&self) -> tokio::sync::watch::Receiver<bool> {
        self.tx
            .as_ref()
            .map(tokio::sync::watch::Sender::subscribe)
            .unwrap_or_else(|| tokio::sync::watch::channel(true).1)
    }
}

impl Drop for DrainingMark {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.draining.lock().remove(&self.id);
        }
    }
}

/// How long a load of a version that is still draining waits for the drain
/// to end before it is refused (`ENTANGLE-E0790`).
const DRAINING_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a change of the tier ceiling waits for a hot reload in progress
/// before it is refused ([`MaxTierRefusal::ReloadInProgress`]).
const RELOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The `[plugins] disabled` set: plugin ids refused at load. Cheap to clone;
/// clones share one set, so an update through
/// [`Kernel::set_disabled_plugins`] reaches every holder (the kernel's own
/// load path and the submitter's `MetricRegistry`).
#[derive(Clone, Debug, Default)]
pub struct DisabledPlugins(Arc<RwLock<std::collections::HashSet<String>>>);

impl DisabledPlugins {
    /// A set holding `ids`.
    pub fn new(ids: impl IntoIterator<Item = String>) -> Self {
        Self(Arc::new(RwLock::new(ids.into_iter().collect())))
    }

    /// Whether `id` is disabled.
    pub fn contains(&self, id: &PluginId) -> bool {
        self.0.read().contains(&id.to_string())
    }

    /// Replace the whole set.
    pub fn replace(&self, ids: impl IntoIterator<Item = String>) {
        *self.0.write() = ids.into_iter().collect();
    }
}

impl Kernel {
    /// Construct a new kernel with the given config and trusted keyring.
    ///
    /// `keyring` is a [`Keyring`], fixed for the kernel's lifetime, or a
    /// [`KeyringSource::file`], read again for every load: a long-lived
    /// process uses the file, so that a publisher added or removed counts
    /// from the next load on.
    pub fn new(
        config: KernelConfig,
        keyring: impl Into<KeyringSource>,
    ) -> Result<Self, RuntimeError> {
        let policy = BrokerPolicy {
            max_tier_allowed: config.max_tier_allowed,
            multi_node: config.multi_node,
            peer_allowlist_populated: false,
            denied_capabilities: config.denied_capabilities.clone(),
        };
        let engine = HostEngine::new().map_err(entangle_host::HostError::LinkerSetup)?;
        // Staged native binaries left behind by a process that died without
        // unloading (SIGKILL, OOM kill) would otherwise accumulate across
        // restarts. Only copies no live process holds are removed, so a
        // running daemon sharing this root keeps its own. The system temp
        // dir (no root configured) is left to the OS's tmp cleaning.
        if let Some(root) = &config.native.staging_dir {
            crate::native::sweep_stale_staging(root);
        }
        let aot = config
            .aot_cache
            .clone()
            .and_then(|cfg| match crate::AotCache::open(cfg) {
                Ok(cache) => Some(Arc::new(cache)),
                Err(e) => {
                    tracing::warn!(error = %e, "AOT compilation cache disabled; every load compiles");
                    None
                }
            });
        let bus = Bus::new(config.bus_capacity);
        Ok(Self {
            aot,
            events: Events::new(
                bus.handle(),
                Topic::new(LIFECYCLE_TOPIC).expect("static topic is valid"),
            ),
            bus,
            broker: Arc::new(Broker::new(policy)),
            engine,
            keyring: keyring.into(),
            plugins: RwLock::new(HashMap::new()),
            disabled: DisabledPlugins::new(config.disabled_plugins.iter().cloned()),
            config,
            metrics: None,
            aliases: RwLock::new(HashMap::new()),
            draining: Arc::default(),
            reload_locks: Arc::default(),
            reload_gate: tokio::sync::RwLock::new(()),
            revocation: RevocationState::new(),
            active: AtomicUsize::new(0),
        })
    }

    /// Replace the set of plugin ids refused at load (`[plugins] disabled`).
    ///
    /// Already-loaded plugins are not unloaded; this only gates later loads.
    pub fn set_disabled_plugins(&self, ids: impl IntoIterator<Item = String>) {
        self.disabled.replace(ids);
    }

    /// Whether `[plugins] disabled` currently names `id`.
    pub fn is_plugin_disabled(&self, id: &PluginId) -> bool {
        self.disabled.contains(id)
    }

    fn check_disabled(&self, id: &PluginId) -> Result<(), RuntimeError> {
        if self.is_plugin_disabled(id) {
            return Err(RuntimeError::PluginDisabled(id.clone()));
        }
        Ok(())
    }

    /// The live `[plugins] disabled` set, shared: later
    /// [`Kernel::set_disabled_plugins`] calls are seen through it. Give it to
    /// a [`crate::MetricRegistry`] so metric packages honour the list too.
    pub fn disabled_plugins(&self) -> DisabledPlugins {
        self.disabled.clone()
    }

    /// The cosign requirement this kernel loads plugins under, if any.
    pub fn cosign_policy(&self) -> Option<&entangle_signing::CosignPolicy> {
        self.config.cosign.as_ref()
    }

    /// Record this kernel's activity into `registry`.
    ///
    /// Records plugin invocations (count, duration, errors by code class),
    /// capability grants and denials (through the broker), the loaded-plugin
    /// count and per-plugin uptime. The `plugin` label is bounded: the first
    /// [`catalog::PLUGIN_LABEL_LIMIT`] distinct plugin ids get their own
    /// series, later ones fold into `other`.
    #[must_use]
    pub fn with_metrics(self, registry: Registry) -> Self {
        if let Some(aot) = &self.aot {
            aot.attach_metrics(registry.clone());
        }
        let labels = PluginLabels::new();
        let loaded_at: Arc<Mutex<HashMap<String, Instant>>> = Arc::default();
        {
            let (labels, loaded_at) = (labels.clone(), Arc::clone(&loaded_at));
            registry.register_collector(move |r| {
                let loaded = loaded_at.lock();
                r.set_gauge(
                    names::PLUGINS_LOADED,
                    "Plugins currently loaded",
                    &[],
                    loaded.len() as f64,
                );
                // Rebuild so series for unloaded plugins disappear.
                r.clear_family(names::PLUGIN_UPTIME);
                for (id, since) in loaded.iter() {
                    let label = labels.label(id);
                    if label == catalog::OTHER_PLUGIN {
                        continue;
                    }
                    r.set_gauge(
                        names::PLUGIN_UPTIME,
                        "Seconds since the plugin was loaded",
                        &[("plugin", &label)],
                        since.elapsed().as_secs_f64(),
                    );
                }
            });
        }
        // The broker is shared only once plugins load; until then this is
        // the sole handle. A kernel with plugins loaded keeps its broker
        // (and records broker metrics nowhere) rather than splitting it.
        let broker = match Arc::try_unwrap(self.broker) {
            Ok(b) => Arc::new(b.with_metrics(registry.clone())),
            Err(shared) => {
                tracing::warn!("Kernel::with_metrics after plugins were loaded: broker metrics are not recorded");
                shared
            }
        };
        Self {
            broker,
            metrics: Some(KernelMetrics {
                registry,
                labels,
                loaded_at,
            }),
            ..self
        }
    }

    /// The AOT compilation cache in use, if any (the daemon's maintenance
    /// loop garbage-collects it).
    pub fn aot_cache(&self) -> Option<Arc<crate::AotCache>> {
        self.aot.clone()
    }

    /// Access the capability broker.
    pub fn broker(&self) -> &Broker {
        &self.broker
    }

    /// Every declared capability of a loaded plugin and where it stands
    /// (granted, denied by policy, revoked) — `entangle perms list`.
    /// `None` when the plugin is not loaded.
    pub fn capability_report(&self, plugin: &PluginId) -> Option<Vec<CapabilityStatus>> {
        self.broker.capability_report(plugin)
    }

    /// Revoke a loaded plugin's capability by manifest key (`net.wan`,
    /// `storage.local`, ...) — `entangle perms revoke` (spec §4.6). Takes
    /// effect at once for `capability.fetch` and for a wasm plugin's network
    /// (new sockets and lookups are refused, and an invocation running on a
    /// revoked network grant is stopped with `ENTANGLE-E0511`), and
    /// from the next invocation for wasm storage. A native plugin whose
    /// sandbox was derived from a revoked grant is refused
    /// (`ENTANGLE-E0125`) until it is reloaded. Returns the grants withdrawn.
    ///
    /// `plugin` may name a version replaced by a hot reload (see
    /// [`Kernel::resolve`]): the capability is then revoked from the version
    /// answering for that id — where calls and streams addressed to it run —
    /// and from the replaced version too while its calls and streams drain.
    /// It is an error only when neither declares it.
    pub fn revoke_capability(
        &self,
        plugin: &PluginId,
        key: &str,
    ) -> Result<Vec<GrantId>, RuntimeError> {
        let current = match self.resolve(plugin) {
            Some(current) if current != *plugin => current,
            // Loaded under this id, or not loaded at all (the broker says
            // which, e.g. a version still draining).
            _ => return Ok(self.broker.revoke(plugin, key)?),
        };
        let on_current = self.broker.revoke(&current, key);
        let on_replaced = self
            .broker
            .capability_report(plugin)
            .map(|_| self.broker.revoke(plugin, key));
        match (on_current, on_replaced) {
            (Ok(mut a), Some(Ok(b))) => {
                a.extend(b);
                Ok(a)
            }
            (Ok(a), _) | (Err(_), Some(Ok(a))) => Ok(a),
            (Err(e), _) => Err(e.into()),
        }
    }

    /// Access the lifecycle IPC bus.
    pub fn bus(&self) -> &Bus<LifecycleEvent> {
        &self.bus
    }

    /// The keyring this kernel checks signatures against, for components that
    /// must trust the same publishers.
    pub fn keyring(&self) -> KeyringSource {
        self.keyring.clone()
    }

    /// Run the full five-step plugin load pipeline (spec §3).
    ///
    /// Steps:
    /// 1. Parse and validate the manifest (`entangle.toml`) from the exact
    ///    bytes covered by the signature, refuse a tier above
    ///    `max_tier_allowed` (ATC-MAN-4) and duplicate plugin ids up front.
    /// 2. Verify the signature bundle over the artifact **and** manifest
    ///    bytes against the trusted keyring, read again now if it is a file
    ///    (one that cannot be used refuses the load), then bind the verified
    ///    signer to the publisher named in the manifest. Check the artifact's
    ///    magic bytes against the declared runtime (ATC-MAN-3).
    /// 3. Register the plugin with the capability broker and resolve its
    ///    declared capabilities (spec §4.5, [`Broker::grant_declared`]): each
    ///    is granted, or — when the operator's `deny_capabilities` policy
    ///    refuses it — denied, audited and logged, and the plugin loads
    ///    without it.
    /// 4. Wasm: compile the artifact with the host engine and realise the
    ///    grants once (creating storage directories) so a grant that cannot
    ///    be realised fails the load. Native: derive the sandbox from the
    ///    grants, plan it (refusing when none is available), and stage the
    ///    verified bytes (see [`crate::native`]). On failure the broker
    ///    registration — and with it every grant — is rolled back; no
    ///    partial state remains.
    /// 5. Emit lifecycle events on the IPC bus after each step.
    ///
    /// Returns the [`PluginId`] on success, or the first error encountered.
    ///
    /// The manifest's tier and capability declarations are only trusted after
    /// step 2: the signature covers `BLAKE3(manifest)`, so editing
    /// `entangle.toml` post-signing (e.g. raising the tier) fails verification
    /// with [`entangle_signing::VerificationError::ManifestHashMismatch`].
    pub async fn load_plugin_from_dir(&self, dir: &Path) -> Result<PluginId, RuntimeError> {
        self.load_plugin(dir, LoadOptions::default())
            .await
            .map(|o| o.plugin_id)
    }

    /// [`Kernel::load_plugin_from_dir`], which also **hot-reloads** (spec
    /// §3.1, §3.3): when another version of the same plugin (same publisher
    /// and name) is loaded, the new version goes through the whole pipeline
    /// above while the old one keeps serving, and then replaces it:
    ///
    /// 1. A version lower than the loaded one is refused unless
    ///    `opts.allow_downgrade` (`ENTANGLE-E0782`); a new version that
    ///    declares a capability the loaded one does not, or has a higher
    ///    tier, is refused unless `opts.accept_new_capabilities`
    ///    (`ENTANGLE-E0781`, carrying the [`CapabilityDiff`]). Checked on
    ///    the verified manifest, before the broker sees the new version.
    /// 2. If the new component exports the `migrate` hook, it runs in a
    ///    fresh instance of the new version, with the version being replaced
    ///    (`migrate(from-version)`). A failure (`err`, a trap, a timeout)
    ///    refuses the reload (`ENTANGLE-E0783`) and keeps the old version;
    ///    without the hook the swap is a plain drain-and-swap.
    /// 3. The swap is atomic: from then on new calls and streams — including
    ///    ones addressed to the old version's id — run on the new version;
    ///    calls and streams already running on the old one finish there.
    /// 4. The old version is drained in the background exactly as by
    ///    [`Kernel::unload`] (its grants released once its last call or
    ///    stream ended, then `Unloaded`); [`Replaced::drained`] reports it.
    ///
    /// Loads and unloads of one plugin are serialised: a second load waits
    /// for the first to swap (or fail) and is then checked against — and
    /// migrates from — the version the first installed. A tier-ceiling
    /// lowering ([`Kernel::apply_max_tier`]) waits for reloads under way.
    /// So every refusal comes before the `migrate` hook: a hook runs only
    /// for a version that then goes live, and `Migrated` is published after
    /// the swap. (The old version still serves while the hook runs, and its
    /// calls and streams in flight finish during the drain: a hook must
    /// tolerate the old version writing in the old format meanwhile.)
    ///
    /// Loading the version already loaded is [`RuntimeError::AlreadyLoaded`]
    /// as before (unload it, or bump the version).
    pub async fn load_plugin(
        &self,
        dir: &Path,
        opts: LoadOptions,
    ) -> Result<LoadOutcome, RuntimeError> {
        self.load_inner(dir, opts, None, &|| Ok(())).await
    }

    /// [`Kernel::load_plugin`] of a package that must be exactly `expected`
    /// (its id and the digests of its artifact and manifest), with
    /// `expected.revoked` withdrawn before the plugin can be called.
    ///
    /// A package that differs is refused with
    /// [`RuntimeError::PackageChanged`] (`ENTANGLE-E0791`) before anything
    /// of it runs or is recorded: no broker registration, grant, storage
    /// directory, compile, native staging, `migrate` hook or swap of another
    /// version of the plugin. The comparison is made on the bytes read once
    /// and then verified, so a file replaced in between cannot slip past.
    pub async fn load_plugin_expecting(
        &self,
        dir: &Path,
        opts: LoadOptions,
        expected: &ExpectedPackage,
    ) -> Result<LoadOutcome, RuntimeError> {
        self.load_inner(dir, opts, Some(expected), &|| Ok(())).await
    }

    /// [`Kernel::load_plugin`], or [`Kernel::load_plugin_expecting`] with
    /// `expected`, that asks `still_wanted` before each step that follows a
    /// slow one: after the cosign check, after the compilation of a new
    /// version and before its `migrate` hook, and before the plugin goes live.
    ///
    /// The operator may have decided otherwise meanwhile. An error of
    /// `still_wanted` refuses the load, and nothing of the package stays
    /// registered or granted. The disabled plugins are looked up again after
    /// each answer, so it may also bring them up to date
    /// ([`Kernel::set_disabled_plugins`]). It is not asked, and they are not
    /// looked up, once a `migrate` hook has converted the stored data: that
    /// version goes live, as if it was disabled just after its load.
    pub async fn load_plugin_if(
        &self,
        dir: &Path,
        opts: LoadOptions,
        expected: Option<&ExpectedPackage>,
        still_wanted: StillWanted<'_>,
    ) -> Result<LoadOutcome, RuntimeError> {
        self.load_inner(dir, opts, expected, still_wanted).await
    }

    async fn load_inner(
        &self,
        dir: &Path,
        opts: LoadOptions,
        expected: Option<&ExpectedPackage>,
        still_wanted: StillWanted<'_>,
    ) -> Result<LoadOutcome, RuntimeError> {
        // The package's real, absolute path: what is recorded (and restored
        // by the daemon after a restart, from whatever working directory)
        // must not depend on this process's working directory or on `..`
        // and symbolic links in the path given. A directory that does not
        // resolve is reported by the read below.
        let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let pkg = blocking(move || Ok(PluginPackage::from_directory(&dir)?)).await?;

        // ── Step 1: Manifest ─────────────────────────────────────────────────
        // Parse from the in-memory bytes (the same bytes step 2 hashes), not
        // from a second disk read that could observe a different file.
        let (manifest, lifecycle, limits) = parse_manifest(&pkg.manifest_bytes)?;
        let plugin_id = manifest.plugin_id.clone();
        let effective_tier = manifest.effective_tier;
        let artifact_digest = blake3::hash(&pkg.bytes).to_hex().to_string();
        let manifest_digest = blake3::hash(&pkg.manifest_bytes).to_hex().to_string();
        // Spec §7.5: what these verified bytes declare about determinism.
        let nondeterminism = std::str::from_utf8(&pkg.manifest_bytes)
            .map_err(|e| e.to_string())
            .and_then(|text| {
                entangle_manifest::determinism::nondeterminism(text).map_err(|e| e.to_string())
            });

        // The package the caller expects, or nothing at all.
        if let Some(exp) = expected {
            if plugin_id != exp.plugin_id
                || artifact_digest != exp.artifact_digest
                || manifest_digest != exp.manifest_digest
            {
                return Err(RuntimeError::PackageChanged {
                    dir: pkg.dir.clone(),
                    expected: Box::new(exp.plugin_id.clone()),
                    found: Box::new(plugin_id),
                });
            }
        }

        // Operator-disabled plugins (`[plugins] disabled`) never load, whatever
        // their signature says; refusing needs no verified manifest.
        self.check_disabled(&plugin_id)?;

        // Tier ceiling FIRST (spec §9.4.1, ATC-MAN-4): a plugin above
        // `max_tier_allowed` is refused before any signature work, broker
        // registration, capability grant, or file write. Refusing on an
        // as-yet-unverified manifest is safe — refusal never grants anything —
        // and the broker re-checks the verified manifest at registration.
        self.broker
            .policy()
            .check_plugin_load(effective_tier)
            .map_err(BrokerError::from)?;

        // Not yet under the plugin lock, so checked again below; here it
        // saves the checks of step 2 for a plugin that is loaded.
        if self.plugins.read().contains_key(&plugin_id) {
            return Err(RuntimeError::AlreadyLoaded(plugin_id));
        }

        // The cosign program can run for a minute. It is done before the
        // plugin lock and the reload gate are taken, so that unloading the
        // plugin and lowering the tier ceiling do not wait for it. Step 2
        // checks the publisher signature on the same bytes again, against the
        // keyring as it is then.
        let (pkg, manifest, signature) = {
            let source = self.keyring.clone();
            let mut cosign = self.config.cosign.clone();
            if let (Some(policy), Some(limit)) =
                (&mut cosign, expected.and_then(|e| e.cosign_timeout))
            {
                policy.timeout = policy.timeout.min(limit);
            }
            blocking(move || {
                let signature = read_signature(&pkg.signature_path)?;
                if let Some(policy) = &cosign {
                    verify_publisher(&pkg, &manifest, &signature.1, &source.load()?)?;
                    verify_cosign(&pkg, &signature.0, policy)?;
                }
                Ok((pkg, manifest, signature.1))
            })
            .await?
        };

        // Loads, reloads and unloads of this plugin are serialised from here
        // to the swap: the version found loaded below stays the one loaded.
        let _plugin_lock = self.lock_plugin(&plugin_id).await;

        // Duplicate check — before any broker or host state exists, so
        // a rejected re-load leaves the running plugin fully intact.
        if self.plugins.read().contains_key(&plugin_id) {
            return Err(RuntimeError::AlreadyLoaded(plugin_id));
        }
        // This exact version, replaced or unloaded, still finishing calls or
        // streams: it holds its broker registration until they end. Wait a
        // little (a call about to return), then say so — rather than letting
        // the broker refuse a duplicate registration of an id no listing
        // shows any more.
        let draining = self.draining.lock().get(&plugin_id).map(|d| d.done.clone());
        if let Some(mut rx) = draining {
            let done = tokio::time::timeout(DRAINING_WAIT, rx.wait_for(|d| *d)).await;
            if !matches!(done, Ok(Ok(_))) {
                return Err(RuntimeError::StillDraining(Box::new(plugin_id)));
            }
        }
        // The checks above can have taken a minute.
        still_wanted()?;
        self.check_disabled(&plugin_id)?;
        // Another version of the same plugin: this load is a hot reload.
        let previous = self.loaded_version_of(&plugin_id);
        if previous.is_some() && expected.is_some_and(|e| e.only_if_absent) {
            return Err(RuntimeError::ReloadRaced(Box::new(plugin_id)));
        }
        // A reload's `migrate` hook changes storage the old version keeps
        // using; every refusal must come before it. The ceiling is fixed from
        // here to the swap (a lowering waits for this gate), so it is checked
        // again now and holds at the swap.
        let reload_gate = match &previous {
            Some(prev) => {
                let gate = self.reload_gate.read().await;
                // A ceiling lowering that held the gate may have unloaded it.
                if !self.plugins.read().contains_key(prev) {
                    self.record_reload("refused");
                    return Err(RuntimeError::ReloadRaced(Box::new(plugin_id)));
                }
                self.broker
                    .policy()
                    .check_plugin_load(effective_tier)
                    .map_err(BrokerError::from)?;
                Some(gate)
            }
            None => None,
        };

        self.emit(
            &plugin_id,
            effective_tier,
            LifecyclePhase::ManifestValidated,
        );

        // ── Step 2: Signature (artifact + manifest) ──────────────────────────
        // Reads the keyring and hashes the artifact: not on the async threads.
        let (pkg, manifest) = {
            let source = self.keyring.clone();
            blocking(move || {
                verify_publisher(&pkg, &manifest, &signature, &source.load()?)?;
                Ok((pkg, manifest))
            })
            .await?
        };
        self.emit(
            &plugin_id,
            effective_tier,
            LifecyclePhase::SignatureVerified,
        );

        // ── Step 2c: Runtime kind (ATC-MAN-3) ────────────────────────────────
        // The verified bytes must be what the manifest says they are.
        let runtime = manifest.runtime;
        let declared = match runtime {
            Runtime::Wasm => DeclaredRuntime::Wasm,
            Runtime::Native => DeclaredRuntime::Native,
        };
        check_runtime_kind(declared, &pkg.bytes)?;

        // ── Step 2d: Reload consent (spec §4.4.1 case B) ─────────────────────
        if let Some(prev) = &previous {
            if let Err(e) = self.check_reload(prev, &manifest, opts) {
                self.record_reload("refused");
                return Err(e);
            }
        }
        // ── Step 3: Broker ───────────────────────────────────────────────────
        // register_plugin takes ownership of ValidatedManifest (not Clone).
        self.broker.register_plugin(manifest)?;
        self.emit(&plugin_id, effective_tier, LifecyclePhase::Registered);

        // ── Step 4: Capabilities, then host / native sandbox ─────────────────
        // On failure, roll back the broker registration (which also releases
        // any grants, audited) so no partial state remains.
        let plugin = match self.resolve_capabilities(&plugin_id) {
            Err(e) => Err(e),
            Ok(mut grants) => {
                // Revocations carried over (a restore): withdrawn before the
                // plugin exists anywhere it could be called, and before a
                // native sandbox is derived from the grants.
                if let Some(exp) = expected {
                    for key in &exp.revoked {
                        if let Err(e) = self.broker.revoke(&plugin_id, key) {
                            tracing::warn!(plugin = %plugin_id, capability = %key, error = %e, "could not re-apply a recorded revocation");
                        }
                    }
                    grants.retain(|g| self.broker.is_live(&plugin_id, g.grant_id));
                }
                match runtime {
                    Runtime::Wasm => self
                        .prepare_wasm(
                            &plugin_id,
                            &pkg,
                            effective_tier,
                            lifecycle,
                            previous.as_ref(),
                            still_wanted,
                        )
                        .await
                        .map(|(p, migrated)| (p, Vec::new(), migrated)),
                    Runtime::Native => self
                        .prepare_native(&plugin_id, &pkg, &grants, &limits)
                        .map(|n| (PluginImpl::Native(Arc::new(n)), grants, false)),
                }
            }
        };
        let (plugin, sandbox_grants, migrated) = match plugin {
            Ok(p) => p,
            Err(e) => {
                let _ = self.broker.unregister_plugin(&plugin_id);
                if matches!(e, RuntimeError::MigrateFailed { .. }) {
                    self.record_reload("migrate_failed");
                }
                return Err(e);
            }
        };
        // ── Bookkeeping ───────────────────────────────────────────────────────
        // A concurrent load of the same id would have failed at broker
        // registration (insert-only), so the slot is expected to be vacant;
        // never overwrite an existing record.
        //
        // The ceiling is checked again here, under the `plugins` write lock
        // that `apply_max_tier` holds while it lowers the ceiling and computes
        // the delta set: the checks above ran under the ceiling in force at
        // that time, and a lowering in between (while the component compiled
        // or the native binary was staged) neither saw this plugin, which is
        // not in `plugins` yet, nor refused it. Under the lock either the
        // lowering already happened (refused here) or it happens after the
        // insert (it then sees and unloads the plugin).
        let _gate = match reload_gate {
            Some(gate) => gate,
            None => self.reload_gate.read().await,
        };
        // The caller may read a file, so it is asked before the lock is taken.
        // After a `migrate` hook this version goes live in any case.
        let wanted = if migrated { Ok(()) } else { still_wanted() };
        let replaced_record = {
            let mut plugins = self.plugins.write();
            let disabled = || self.check_disabled(&plugin_id);
            if let Err(e) = wanted.and_then(|()| if migrated { Ok(()) } else { disabled() }) {
                drop(plugins);
                let _ = self.broker.unregister_plugin(&plugin_id);
                return Err(e);
            }
            // As for the ceiling: `apply_revocations` puts its set in force
            // under this lock, and the signature was checked before.
            if let Err(revoked) = self.revocation.check(&plugin_id) {
                drop(plugins);
                let _ = self.broker.unregister_plugin(&plugin_id);
                return Err(revoked.into());
            }
            if let Err(e) = self.broker.policy().check_plugin_load(effective_tier) {
                drop(plugins);
                let _ = self.broker.unregister_plugin(&plugin_id);
                return Err(BrokerError::from(e).into());
            }
            if plugins.contains_key(&plugin_id) {
                drop(plugins);
                return Err(RuntimeError::AlreadyLoaded(plugin_id));
            }
            // The version this load was checked against (consent, downgrade,
            // migrate) must still be the one loaded. The plugin lock held
            // since the checks makes this hold (loads and unloads of the
            // plugin wait for it), as the reload gate makes the ceiling
            // check above hold for a reload; both stay as a last line of
            // defence, never leaving two versions loaded or skipping a check.
            let current = plugins
                .keys()
                .find(|p| {
                    p.publisher == plugin_id.publisher
                        && p.name == plugin_id.name
                        && **p != plugin_id
                })
                .cloned();
            if current != previous {
                drop(plugins);
                let _ = self.broker.unregister_plugin(&plugin_id);
                self.record_reload("refused");
                return Err(RuntimeError::ReloadRaced(Box::new(plugin_id)));
            }
            // The swap: the old version leaves the map (new calls can no
            // longer take its in-flight token) in the same step as the new
            // one enters it, and calls for the old id are routed to the new.
            let replaced = previous
                .as_ref()
                .and_then(|prev| plugins.remove(prev).map(|r| (prev.clone(), r)));
            if let Some((prev, _)) = &replaced {
                let mut aliases = self.aliases.write();
                for target in aliases.values_mut() {
                    if target == prev {
                        *target = plugin_id.clone();
                    }
                }
                aliases.insert(prev.clone(), plugin_id.clone());
                aliases.remove(&plugin_id);
            }
            match plugins.entry(plugin_id.clone()) {
                std::collections::hash_map::Entry::Occupied(_) => {
                    return Err(RuntimeError::AlreadyLoaded(plugin_id));
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    let loaded_at = Instant::now();
                    if let PluginImpl::Wasm(wasm) = &plugin {
                        crate::slot::spawn_idle_reaper(
                            wasm,
                            self.events.clone(),
                            self.metrics.as_ref().map(|m| {
                                (m.registry.clone(), m.labels.label(&plugin_id.to_string()))
                            }),
                        );
                    }
                    let imports = plugin.imports();
                    slot.insert(LoadedRecord {
                        effective_tier,
                        plugin,
                        sandbox_grants,
                        loaded_at,
                        inflight: Inflight::new(),
                        source: PluginSource {
                            dir: pkg.dir.clone(),
                            artifact_digest,
                            manifest_digest,
                            lifecycle,
                            nondeterminism,
                            imports,
                        },
                    });
                    if let Some(m) = &self.metrics {
                        m.loaded_at.lock().insert(plugin_id.to_string(), loaded_at);
                    }
                }
            }
            replaced
        };
        // Published once the swap committed: a hook that ran for a version
        // that then never went live is impossible (see `reload_gate`), and
        // this event never claims one.
        if migrated {
            self.emit(&plugin_id, effective_tier, LifecyclePhase::Migrated);
        }
        self.emit(&plugin_id, effective_tier, LifecyclePhase::Loaded);

        let replaced = replaced_record.map(|(previous, record)| {
            tracing::info!(
                from = %previous,
                to = %plugin_id,
                migrated,
                "plugin hot-reloaded; the old version drains"
            );
            self.record_reload("swapped");
            Replaced {
                drained: self.drain_in_background(previous.clone(), record),
                previous,
                migrated,
            }
        });
        Ok(LoadOutcome {
            plugin_id,
            replaced,
        })
    }

    /// The loaded version of `id`'s plugin (same publisher and name), other
    /// than `id` itself.
    fn loaded_version_of(&self, id: &PluginId) -> Option<PluginId> {
        self.plugins
            .read()
            .keys()
            .find(|p| p.publisher == id.publisher && p.name == id.name && p.version != id.version)
            .cloned()
    }

    /// Take `id`'s plugin lock (see the `reload_locks` field), waiting for
    /// a load or unload of the same plugin in progress.
    async fn lock_plugin(&self, id: &PluginId) -> PluginLock {
        let key = (id.publisher.clone(), id.name.clone());
        let lock = Arc::clone(self.reload_locks.lock().entry(key.clone()).or_default());
        let guard = lock.lock_owned().await;
        PluginLock {
            key,
            locks: Arc::clone(&self.reload_locks),
            guard: Some(guard),
        }
    }

    /// Refuse a reload from `prev` to `manifest` that downgrades without
    /// `allow_downgrade` or widens authority without
    /// `accept_new_capabilities`.
    fn check_reload(
        &self,
        prev: &PluginId,
        manifest: &ValidatedManifest,
        opts: LoadOptions,
    ) -> Result<(), RuntimeError> {
        let to = &manifest.plugin_id;
        if to.version < prev.version && !opts.allow_downgrade {
            return Err(RuntimeError::ReloadDowngrade {
                from: Box::new(prev.clone()),
                to: Box::new(to.clone()),
            });
        }
        let old_tier = self
            .plugins
            .read()
            .get(prev)
            .map(|r| r.effective_tier)
            .unwrap_or(Tier::Pure);
        let old_caps = self.broker.declared(prev).unwrap_or_default();
        let diff = CapabilityDiff::between(
            &old_caps,
            old_tier,
            &manifest.capabilities,
            manifest.effective_tier,
        );
        if diff.is_increase() && !opts.accept_new_capabilities {
            return Err(RuntimeError::ReloadNeedsConsent(Box::new(
                ConsentRequired {
                    from: prev.clone(),
                    to: to.clone(),
                    diff,
                },
            )));
        }
        Ok(())
    }

    fn record_reload(&self, outcome: &str) {
        if let Some(m) = &self.metrics {
            catalog::plugin_reload(&m.registry, outcome);
        }
    }

    /// Wait for `record`'s calls and streams to end, then release its grants
    /// and publish `Unloaded` — [`Kernel::unload`] for a record already out
    /// of the map — without holding up the caller.
    fn drain_in_background(
        &self,
        id: PluginId,
        record: LoadedRecord,
    ) -> tokio::sync::watch::Receiver<bool> {
        if let PluginImpl::Wasm(slot) = &record.plugin {
            slot.retire();
        }
        if let Some(m) = &self.metrics {
            m.loaded_at.lock().remove(&id.to_string());
        }
        // Called while the reload still holds the plugin lock: a load of
        // this id waits for the drain from the moment it is possible.
        let mark = self.mark_draining(&id, &record);
        let rx = mark.watch();
        let broker = Arc::clone(&self.broker);
        let events = self.events.clone();
        tokio::spawn(async move {
            record.inflight.idle().await;
            if let Err(e) = broker.unregister_plugin(&id) {
                tracing::warn!(plugin = %id, error = %e, "replaced plugin version was already unregistered");
            }
            mark.finish();
            events.emit(&id, record.effective_tier, LifecyclePhase::Unloaded);
        });
        rx
    }

    /// Mark `id` draining: out of `plugins` but still registered with the
    /// broker until its calls and streams end. A load of it waits for (or is
    /// refused during) the drain instead of racing the registration.
    fn mark_draining(&self, id: &PluginId, record: &LoadedRecord) -> DrainingMark {
        let (tx, rx) = tokio::sync::watch::channel(false);
        self.draining.lock().insert(
            id.clone(),
            DrainingVersion {
                done: rx,
                tier: record.effective_tier,
                native: matches!(record.plugin, PluginImpl::Native(_)),
                loaded_at: record.loaded_at,
                inflight: Arc::clone(&record.inflight),
            },
        );
        DrainingMark {
            draining: Arc::clone(&self.draining),
            id: id.clone(),
            tx: Some(tx),
        }
    }

    /// Invoke a loaded plugin's `run` export with `input` bytes; returns the
    /// plugin's output bytes.
    ///
    /// Emits [`LifecyclePhase::Activated`] before calling into the plugin and
    /// [`LifecyclePhase::Idled`] after it returns (whether or not it errors).
    /// Dropping the future stops the plugin; the call is then counted as
    /// `cancelled`, and `Idled` is emitted as well.
    pub async fn invoke(
        &self,
        plugin_id: &PluginId,
        input: &[u8],
        timeout_ms: u64,
    ) -> Result<Vec<u8>, RuntimeError> {
        self.invoke_pinned(plugin_id, input, timeout_ms, None)
            .await
            .map(|out| out.output)
    }

    /// As [`Kernel::invoke`], and report which artifact ran. With `component`
    /// the call runs only if the plugin that answers for `plugin_id` was
    /// loaded from the artifact with this BLAKE3 digest;
    /// [`RuntimeError::ComponentMismatch`] otherwise.
    pub async fn invoke_pinned(
        &self,
        plugin_id: &PluginId,
        input: &[u8],
        timeout_ms: u64,
        component: Option<[u8; 32]>,
    ) -> Result<PinnedOutput, RuntimeError> {
        let spec = CallSpec {
            component,
            hash_seed: None,
        };
        self.invoke_as(plugin_id, input, timeout_ms, spec).await
    }

    /// Run `task` once, whatever its integrity policy asks for: the artifact
    /// it names, and for `Deterministic` with a hash seed that depends only
    /// on the input. Verifying the output is up to the caller.
    pub async fn invoke_once(
        &self,
        task: &entangle_types::task::OneShotTask,
    ) -> Result<PinnedOutput, RuntimeError> {
        let deterministic = matches!(
            task.integrity,
            entangle_types::task::IntegrityPolicy::Deterministic { .. }
        );
        let spec = CallSpec {
            component: task.component,
            hash_seed: deterministic.then(|| hash_seed(&task.input)),
        };
        self.invoke_as(&task.plugin, &task.input, task.timeout_ms, spec)
            .await
    }

    async fn invoke_as(
        &self,
        plugin_id: &PluginId,
        input: &[u8],
        timeout_ms: u64,
        spec: CallSpec,
    ) -> Result<PinnedOutput, RuntimeError> {
        let mut recorder = InvocationRecorder {
            kernel: self,
            plugin_id,
            started: Instant::now(),
            done: false,
        };
        let span = tracing::info_span!(
            "plugin.invoke",
            plugin = %plugin_id,
            world = "plugin",
            input_bytes = input.len() as u64,
            otel.status_code = tracing::field::Empty,
            otel.status_message = tracing::field::Empty,
        );
        let result = self
            .invoke_inner(plugin_id, input, timeout_ms, spec)
            .instrument(span.clone())
            .await;
        // The call's result, not what the plugin printed, is the span's status.
        if let Err(e) = &result {
            entangle_observability::context::record_error(&span, &e.to_string());
        }
        drop(span);
        recorder.finish(&result);
        result
    }

    async fn invoke_inner(
        &self,
        plugin_id: &PluginId,
        input: &[u8],
        timeout_ms: u64,
        spec: CallSpec,
    ) -> Result<PinnedOutput, RuntimeError> {
        // Acquire the read lock, clone what we need, then release it before
        // the async call so we don't hold a lock across an .await point.
        // The in-flight token is held until this invocation returns, so an
        // unload (or a ceiling lowering) waits for it, or stops it at the
        // drain deadline, before unregistering the plugin.
        let Called {
            id: resolved,
            plugin,
            effective_tier,
            component,
            inflight,
        } = self.record(plugin_id, spec.component)?;
        let plugin_id = &resolved;
        if plugin.world() != "plugin" {
            return Err(RuntimeError::WrongWorld {
                plugin: plugin_id.clone(),
                expected: "plugin",
                actual: plugin.world(),
            });
        }
        let _active = ActiveCall::begin(&self.active);
        // The instance (created now for a lazy or idled-out plugin, which
        // publishes `Instantiated`), held active until the call ends.
        let stopped = || self.stopped(plugin_id);
        let instance = inflight
            .run(self.instance(&plugin))
            .await
            .ok_or_else(stopped)??;

        self.emit(plugin_id, effective_tier, LifecyclePhase::Activated);
        let _idle = IdleOnDrop {
            kernel: self,
            plugin_id,
            effective_tier,
        };
        // The plugin call is contained (spec §2.1, `entangle_core::fault`):
        // a panic in host code it reaches — outside the broker's critical
        // sections — fails this call, whose store and instance are discarded
        // with it, instead of ending the daemon.
        let call = async {
            match (plugin, instance) {
                (_, Some((CompiledPlugin::OneShot(p), _active))) => p
                    .run_one_shot_with(
                        &self.engine,
                        input,
                        timeout_ms,
                        entangle_host::RunOptions {
                            hash_seed: spec.hash_seed,
                            ..Default::default()
                        },
                    )
                    .await
                    .map(|r| r.output)
                    .map_err(RuntimeError::from),
                (_, Some((CompiledPlugin::Stream(_), _))) => {
                    unreachable!("stream plugins are refused above")
                }
                (PluginImpl::Native(n), None) => n
                    .invoke(input, timeout_ms)
                    .await
                    .map_err(RuntimeError::from),
                (PluginImpl::Wasm(_), None) => unreachable!("a wasm plugin has an instance"),
            }
        };
        let call = inflight.run(entangle_core::fault::contain(call));
        let result = match self.revocation.run(plugin_id, call).await {
            Err(revoked) => {
                inflight.stopped_by_caller();
                Err(revoked.into())
            }
            Ok(None) => Err(stopped()),
            Ok(Some(contained)) => contained.unwrap_or_else(|p| {
                Err(RuntimeError::HostPanicked {
                    plugin: plugin_id.clone(),
                    message: p.message,
                })
            }),
        };
        result.map(|output| PinnedOutput { output, component })
    }

    /// The sandbox plan a loaded native plugin runs under (`None` for wasm
    /// plugins and unknown ids).
    pub fn native_sandbox(&self, plugin_id: &PluginId) -> Option<entangle_sandbox::Plan> {
        match &self.plugins.read().get(plugin_id)?.plugin {
            PluginImpl::Native(n) => Some(n.plan().clone()),
            PluginImpl::Wasm(_) => None,
        }
    }

    /// Resolve the plugin's declared capabilities through the broker
    /// (spec §4.5): the standing grants both runtimes realise. Capabilities
    /// the operator's policy denies are audited by the broker and logged
    /// here; the plugin loads without them.
    fn resolve_capabilities(
        &self,
        plugin_id: &PluginId,
    ) -> Result<Vec<entangle_broker::GrantedCapability>, RuntimeError> {
        let resolution = self.broker.grant_declared(plugin_id)?;
        for (cap, why) in &resolution.denied {
            tracing::warn!(plugin = %plugin_id, capability = %cap.key(), reason = %why, "declared capability denied; plugin loads without it");
        }
        Ok(resolution.granted)
    }

    /// Compile the component (of either `entangle:plugin` world), attach the
    /// broker and storage root, and realise the standing grants once so an
    /// unrealisable grant (no storage root, a symlinked scope) fails the load
    /// instead of every invocation or stream.
    async fn prepare_wasm(
        &self,
        plugin_id: &PluginId,
        pkg: &PluginPackage,
        effective_tier: Tier,
        lifecycle: Lifecycle,
        replacing: Option<&PluginId>,
        still_wanted: StillWanted<'_>,
    ) -> Result<(PluginImpl, bool), RuntimeError> {
        let mut ctx = CapabilityContext::new(Arc::clone(&self.broker));
        if let Some(root) = &self.config.native.data_dir {
            ctx = ctx.with_storage_root(root);
        }
        // Either world: a stream plugin's instances realise exactly the
        // grants a one-shot plugin's do (preopens, socket rules, pinned
        // names, live revocation).
        let (plugin, lookup) = CompiledPlugin::from_bytes_cached(
            &self.engine,
            &pkg.bytes,
            plugin_id.clone(),
            effective_tier,
            self.aot.as_deref(),
        )?;
        if let Some(lookup) = lookup {
            tracing::debug!(plugin = %plugin_id, ?lookup, "AOT cache");
        }
        let plugin = plugin.with_capabilities(ctx.clone());
        plugin.realise_capabilities().await?;
        // Hot reload: the new version's `migrate` hook, before anything is
        // routed to it (spec §3.3).
        let mut migrated = false;
        if let Some(prev) = replacing {
            // Asked before the hook: a version that has converted the data stays wanted.
            still_wanted()?;
            self.check_disabled(plugin_id)?;
            let from = prev.version.to_string();
            let failed = |message: String| RuntimeError::MigrateFailed {
                from: Box::new(prev.clone()),
                to: Box::new(plugin_id.clone()),
                message,
            };
            let hook = plugin.run_migrate(&self.engine, &from, MIGRATE_TIMEOUT_MS);
            let outcome = self
                .revocation
                .run(plugin_id, entangle_core::fault::contain(hook))
                .await?
                .map_err(|p| failed(format!("panicked: {}", p.message)))?;
            match outcome {
                Ok(entangle_host::MigrateOutcome::NoHook) => {}
                Ok(entangle_host::MigrateOutcome::Migrated) => migrated = true,
                Ok(entangle_host::MigrateOutcome::Refused(message)) => return Err(failed(message)),
                Err(e) => return Err(failed(e.to_string())),
            }
        }
        // Compiled either way, so a lazy plugin's component is known good
        // (and in the AOT cache) at load; only an eager one keeps it
        // resident (`[lifecycle]`, spec §4.4).
        Ok((
            PluginImpl::Wasm(Arc::new(WasmSlot::new(
                plugin,
                ctx,
                &pkg.bytes,
                plugin_id.clone(),
                effective_tier,
                lifecycle,
            ))),
            migrated,
        ))
    }

    /// The instance a call or stream of `plugin` runs on, with the guard
    /// keeping it active (`None` for a native plugin, which has none).
    async fn instance(
        &self,
        plugin: &PluginImpl,
    ) -> Result<Option<(CompiledPlugin, ActiveGuard)>, RuntimeError> {
        match plugin {
            PluginImpl::Wasm(slot) => Ok(Some(
                slot.acquire(&self.engine, self.aot.as_deref(), &self.events)
                    .await?,
            )),
            PluginImpl::Native(_) => Ok(None),
        }
    }

    /// Derive the sandbox from the standing grants and stage the verified
    /// binary.
    fn prepare_native(
        &self,
        plugin_id: &PluginId,
        pkg: &PluginPackage,
        grants: &[entangle_broker::GrantedCapability],
        limits: &PluginLimits,
    ) -> Result<NativePlugin, RuntimeError> {
        Ok(NativePlugin::prepare(
            plugin_id,
            &pkg.bytes,
            Some(&pkg.dir),
            grants,
            limits,
            &self.config.native,
        )?)
    }

    /// Run a loaded `stream-plugin` component's `start-stream(input)` with
    /// `port` attached, until the plugin returns (spec §7.1).
    ///
    /// Chunks the plugin yields, and input it reads, flow through `port`;
    /// the caller drives the other end. Bounded by `timeout_ms` exactly as a
    /// one-shot invocation is, and given exactly its capabilities: the
    /// stream's instance realises the plugin's broker grants as they stand
    /// when it starts, and a network grant withdrawn while it runs stops it
    /// (`ENTANGLE-E0511`). A one-shot plugin is [`RuntimeError::WrongWorld`].
    ///
    /// Recorded like a one-shot invocation: a `plugin.invoke` span (with
    /// `world = "stream-plugin"`), and — with [`Kernel::with_metrics`] —
    /// `entangle_plugin_streams_total{plugin, outcome}` (`ok`, `error`, or
    /// `cancelled` when the stream is torn down before the plugin returns:
    /// the future is dropped, the plugin fails after `port` was closed under
    /// it — a refused chunk, a closed input — or it hits its timeout),
    /// `entangle_plugin_stream_duration_seconds{plugin}` and, on failure,
    /// `entangle_plugin_errors_total{plugin, class}`. The `plugin` label is
    /// bounded exactly as for one-shot invocations.
    pub async fn invoke_stream(
        &self,
        plugin_id: &PluginId,
        input: &[u8],
        port: StreamPort,
        timeout_ms: u64,
    ) -> Result<StreamRunResult, RuntimeError> {
        self.invoke_stream_pinned(plugin_id, input, port, timeout_ms, None)
            .await
    }

    /// As [`Kernel::invoke_stream`], but only if the plugin that answers for
    /// `plugin_id` was loaded from the artifact with the BLAKE3 digest
    /// `component`, when one is given; [`RuntimeError::ComponentMismatch`]
    /// otherwise.
    pub async fn invoke_stream_pinned(
        &self,
        plugin_id: &PluginId,
        input: &[u8],
        port: StreamPort,
        timeout_ms: u64,
        component: Option<[u8; 32]>,
    ) -> Result<StreamRunResult, RuntimeError> {
        let span = tracing::info_span!(
            "plugin.invoke",
            plugin = %plugin_id,
            world = "stream-plugin",
            input_bytes = input.len() as u64,
            otel.status_code = tracing::field::Empty,
            otel.status_message = tracing::field::Empty,
        );
        // Records the outcome on every path, including the future being
        // dropped mid-stream (`cancelled`).
        let mut recorder = StreamRecorder {
            kernel: self,
            plugin_id,
            started: Instant::now(),
            done: false,
        };
        // The executor tears a stream down under its plugin (refuses the
        // pending chunk, closes the input) and only then drops this future:
        // the plugin's resulting failure is the teardown, not its own.
        let teardown = port.teardown_signal();
        let result = self
            .invoke_stream_inner(plugin_id, input, port, timeout_ms, component)
            .instrument(span.clone())
            .await;
        let torn_down = teardown.torn_down();
        // A failure caused by the executor tearing the stream down is not the
        // plugin's: only its own failures mark the span.
        if let (Err(e), false) = (&result, torn_down) {
            entangle_observability::context::record_error(&span, &e.to_string());
        }
        drop(span);
        recorder.finish(&result, torn_down);
        result
    }

    async fn invoke_stream_inner(
        &self,
        plugin_id: &PluginId,
        input: &[u8],
        port: StreamPort,
        timeout_ms: u64,
        component: Option<[u8; 32]>,
    ) -> Result<StreamRunResult, RuntimeError> {
        // The in-flight token is held for the whole stream, exactly as for a
        // one-shot invocation: an unload, and so a ceiling lowering that
        // affects this plugin, waits for the stream to end (it returns, times
        // out, or its future is dropped), or stops it at the drain deadline,
        // before releasing the plugin's grants.
        // It is declared before the `Idled` guard, so it is released after
        // `Idled` is published.
        let Called {
            id: resolved,
            plugin,
            effective_tier,
            inflight,
            ..
        } = self.record(plugin_id, component)?;
        let plugin_id = &resolved;
        if plugin.world() != "stream-plugin" {
            return Err(RuntimeError::WrongWorld {
                plugin: plugin_id.clone(),
                expected: "stream-plugin",
                actual: plugin.world(),
            });
        }
        // Held for the whole stream: a plugin with a stream in progress is
        // active and never torn down for idleness.
        let stopped = || self.stopped(plugin_id);
        let instance = inflight
            .run(self.instance(&plugin))
            .await
            .ok_or_else(stopped)??;
        let Some((CompiledPlugin::Stream(plugin), _active)) = instance else {
            unreachable!("a stream-plugin world plugin is a wasm stream component");
        };

        self.emit(plugin_id, effective_tier, LifecyclePhase::Activated);
        // A stream routinely ends before the plugin returns (cancel, PeerLost,
        // a size cap): the caller then drops this future. A drop guard
        // publishes `Idled` on that path as well as on normal return.
        let _idle = IdleOnDrop {
            kernel: self,
            plugin_id,
            effective_tier,
        };
        // Contained exactly like a one-shot call (spec §2.1).
        let run = entangle_core::fault::contain(plugin.run_stream(
            &self.engine,
            input,
            port,
            timeout_ms,
            entangle_host::state::ResourceLimits::default(),
        ));
        let result = self
            .revocation
            .run(plugin_id, inflight.run(run))
            .await
            .inspect_err(|_| inflight.stopped_by_caller())?
            .ok_or_else(stopped)?
            .map_err(|p| RuntimeError::HostPanicked {
                plugin: plugin_id.clone(),
                message: p.message,
            })?;
        Ok(result?)
    }

    /// The `entangle:plugin` world of the plugin answering for `plugin_id`
    /// (see [`Kernel::resolve`]): `"plugin"` (one-shot `run`) or
    /// `"stream-plugin"` (`start-stream`). `None` when nothing answers.
    pub fn plugin_world(&self, plugin_id: &PluginId) -> Option<&'static str> {
        let plugins = self.plugins.read();
        self.resolve_in(&plugins, plugin_id)
            .and_then(|id| plugins.get(&id))
            .map(|record| record.plugin.world())
    }

    /// The loaded plugin that answers calls and streams addressed to
    /// `requested`: `requested` itself when it is loaded, the version that
    /// replaced it by a hot reload (spec §3.3) when that one is, `None`
    /// otherwise. Every "is this plugin loaded" check outside the kernel
    /// should ask this, so it agrees with where [`Kernel::invoke`] and
    /// [`Kernel::invoke_stream`] route the call.
    pub fn resolve(&self, requested: &PluginId) -> Option<PluginId> {
        self.resolve_in(&self.plugins.read(), requested)
    }

    fn resolve_in(
        &self,
        plugins: &HashMap<PluginId, LoadedRecord>,
        requested: &PluginId,
    ) -> Option<PluginId> {
        if plugins.contains_key(requested) {
            return Some(requested.clone());
        }
        self.aliases
            .read()
            .get(requested)
            .filter(|current| plugins.contains_key(*current))
            .cloned()
    }

    /// Whether a loaded plugin has a resident instance: a wasm plugin
    /// before its first call under lazy activation, or after an idle
    /// teardown, has none (`[lifecycle]`, spec §4.4). Native plugins run a
    /// fresh process per call and report `false`. `None` when not loaded.
    pub fn is_instantiated(&self, plugin_id: &PluginId) -> Option<bool> {
        self.plugins
            .read()
            .get(plugin_id)
            .map(|record| match &record.plugin {
                PluginImpl::Wasm(slot) => slot.is_instantiated(),
                PluginImpl::Native(_) => false,
            })
    }

    /// Where a loaded plugin was loaded from, the digest of its verified
    /// artifact and its `[lifecycle]` (what the daemon's plugin-state file
    /// records). `None` when not loaded.
    pub fn loaded_source(&self, plugin_id: &PluginId) -> Option<PluginSource> {
        self.plugins
            .read()
            .get(plugin_id)
            .map(|record| record.source.clone())
    }

    /// BLAKE3 of the artifact that answers calls of `plugin`
    /// ([`Kernel::resolve`]); `None` when nothing answers.
    pub fn component(&self, plugin: &PluginId) -> Option<[u8; 32]> {
        let plugins = self.plugins.read();
        let id = self.resolve_in(&plugins, plugin)?;
        plugins.get(&id)?.source.component()
    }

    /// Why a loaded plugin may not start a call now, if so.
    fn check_startable(&self, id: &PluginId, record: &LoadedRecord) -> Result<(), RuntimeError> {
        // Above a ceiling lowered since it loaded (it is waiting to be
        // drained and unloaded): suspended, nothing new starts.
        self.broker
            .check_tier(record.effective_tier)
            .map_err(BrokerError::from)?;
        // A native sandbox cannot shed a revoked grant: refuse instead.
        if let Some(g) = record
            .sandbox_grants
            .iter()
            .find(|g| !self.broker.is_live(id, g.grant_id))
        {
            return Err(RuntimeError::Broker(BrokerError::CapabilityRevoked {
                plugin: id.clone(),
                capability: g.kind.key().into_owned(),
            }));
        }
        Ok(())
    }

    /// The plugins this kernel can run now, sorted by id. A loaded plugin
    /// whose calls are refused (above the ceiling, or a native plugin with a
    /// revoked sandbox grant) is left out.
    pub fn inventory(&self) -> Vec<LoadedPlugin> {
        let plugins = self.plugins.read();
        let mut replaced: HashMap<PluginId, Vec<PluginId>> = HashMap::new();
        for (old, current) in self.aliases.read().iter() {
            if !plugins.contains_key(old) {
                replaced
                    .entry(current.clone())
                    .or_default()
                    .push(old.clone());
            }
        }
        let mut out: Vec<LoadedPlugin> = plugins
            .iter()
            .filter(|(id, record)| self.check_startable(id, record).is_ok())
            .filter_map(|(id, record)| {
                let digest = record.source.component()?;
                let mut replaces = replaced.remove(id).unwrap_or_default();
                replaces.sort_by(|a, b| b.version.cmp(&a.version));
                Some(LoadedPlugin {
                    id: id.clone(),
                    digest,
                    world: record.plugin.world(),
                    replaces,
                })
            })
            .collect();
        out.sort_by_cached_key(|p| p.id.to_string());
        out
    }

    /// Whether a call of `plugin` as `world` (`"plugin"` or
    /// `"stream-plugin"`) would start now: the plugin, or the version that
    /// replaced it, is loaded with this world and may run
    /// ([`Kernel::inventory`]).
    pub fn serves(&self, plugin: &PluginId, world: &str) -> bool {
        let plugins = self.plugins.read();
        self.resolve_in(&plugins, plugin)
            .and_then(|id| plugins.get_key_value(&id))
            .is_some_and(|(id, record)| {
                record.plugin.world() == world && self.check_startable(id, record).is_ok()
            })
    }

    /// One-shot calls running now, whoever started them. Streams are not
    /// counted.
    pub fn active_invocations(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    /// Clone a loaded plugin's id (the version answering for `requested`,
    /// after a hot reload), implementation and tier and take its in-flight
    /// token, releasing the lock before any `.await`. A plugin
    /// above the ceiling in force (lowered since it loaded) is refused
    /// (`ENTANGLE-E0043`), one loaded from another artifact than `expected`
    /// is refused (`ENTANGLE-E0214`), and a native plugin whose sandbox was derived
    /// from a grant since revoked is refused (`ENTANGLE-E0125`) until it is
    /// reloaded.
    ///
    /// The caller holds the token for as long as the plugin's code runs
    /// (a one-shot call or a whole stream) and runs that code through
    /// [`InflightToken::run`]. The token is taken while the record is still
    /// in the map, so an unload that removes the record afterwards counts it.
    fn record(
        &self,
        requested: &PluginId,
        expected: Option<[u8; 32]>,
    ) -> Result<Called, RuntimeError> {
        let plugins = self.plugins.read();
        // A version replaced by a hot reload answers through its successor.
        let (plugin_id, record) = self
            .resolve_in(&plugins, requested)
            .and_then(|id| plugins.get_key_value(&id))
            .ok_or_else(|| RuntimeError::NotLoaded(requested.clone()))?;
        self.check_startable(plugin_id, record)?;
        // Compared with the record that runs, under the same lock: a hot
        // reload cannot put another artifact between the check and the run.
        let component = record.source.component().unwrap_or_default();
        if let Some(expected) = expected.filter(|expected| *expected != component) {
            return Err(RuntimeError::ComponentMismatch {
                plugin: plugin_id.clone(),
                expected,
            });
        }
        Ok(Called {
            id: plugin_id.clone(),
            plugin: record.plugin.clone(),
            effective_tier: record.effective_tier,
            component,
            inflight: record.inflight.enter(),
        })
    }

    /// Invoke a [`entangle_types::task::OneShotTask`] honoring its
    /// [`entangle_types::task::IntegrityPolicy`] (spec §7.5).
    ///
    /// Phase 1 enforcement:
    /// Every run goes through [`Kernel::invoke_once`], so each one runs the
    /// artifact the task names, if it names one.
    ///
    /// - `IntegrityPolicy::None` — one run.
    /// - `IntegrityPolicy::TrustedExecutor` — checks that `local_peer` appears in
    ///   the allowlist; then one run.
    /// - `IntegrityPolicy::Deterministic { replicas: N }` — when `N >= 2`, runs the
    ///   plugin locally `N` times and BLAKE3-compares all outputs. Returns the
    ///   canonical (first) output on agreement, [`RuntimeError::Integrity`] on mismatch.
    ///   `N == 0` or `N == 1` are treated as no-ops (single invocation).
    /// - `IntegrityPolicy::SemanticEquivalent` — returns
    ///   [`IntegrityError::VerifierRequired`]: it is verified by the
    ///   submitter's scheduler pipeline (`entangle_scheduler::Dispatcher`),
    ///   which replicates across peers and runs the signed metric.
    /// - `IntegrityPolicy::Attested` — returns [`IntegrityError::NotImplemented`]
    ///   (TEE attestation is unsupported until Phase 4+).
    ///
    /// [`IntegrityError::NotImplemented`]: crate::integrity::IntegrityError::NotImplemented
    /// [`IntegrityError::VerifierRequired`]: crate::integrity::IntegrityError::VerifierRequired
    pub async fn invoke_with_integrity(
        &self,
        task: &entangle_types::task::OneShotTask,
        local_peer: entangle_types::peer_id::PeerId,
    ) -> Result<PinnedOutput, RuntimeError> {
        use crate::integrity::{
            check_trusted_executor, verify_deterministic, IntegrityError, ReplicaOutput,
        };
        use entangle_types::task::IntegrityPolicy;

        match &task.integrity {
            IntegrityPolicy::None => self.invoke_once(task).await,
            IntegrityPolicy::TrustedExecutor { .. } => {
                check_trusted_executor(&task.integrity, &local_peer)?;
                self.invoke_once(task).await
            }
            IntegrityPolicy::Deterministic { replicas } => {
                if *replicas == 0 || *replicas == 1 {
                    // N=0 and N=1 are no-ops: fall through to a single invoke.
                    return self.invoke_once(task).await;
                }
                let mut outs: Vec<ReplicaOutput> = Vec::with_capacity(*replicas as usize);
                let mut component = None;
                for _ in 0..*replicas {
                    let run = self.invoke_once(task).await?;
                    // The first output is returned, so its artifact is reported.
                    component.get_or_insert(run.component);
                    let bytes = run.output;
                    let h = blake3::hash(&bytes);
                    outs.push(ReplicaOutput {
                        blake3: *h.as_bytes(),
                        bytes,
                    });
                }
                let chosen = verify_deterministic(&outs, *replicas)?;
                Ok(PinnedOutput {
                    output: chosen.bytes.clone(),
                    component: component.unwrap_or_default(),
                })
            }
            IntegrityPolicy::SemanticEquivalent { .. } => Err(RuntimeError::Integrity(
                IntegrityError::VerifierRequired("SemanticEquivalent"),
            )),
            IntegrityPolicy::Attested { .. } => Err(RuntimeError::Integrity(
                IntegrityError::NotImplemented("Attested"),
            )),
        }
    }

    /// Unload a currently-loaded plugin: [`Kernel::unload_within`] with
    /// [`DEFAULT_DRAIN`].
    pub async fn unload(&self, plugin: &PluginId) -> Result<(), RuntimeError> {
        self.unload_within(plugin, DEFAULT_DRAIN).await.map(|_| ())
    }

    /// Unload a currently-loaded plugin, letting its running calls finish
    /// for at most `drain`.
    ///
    /// From the moment this is called new invocations and streams fail with
    /// [`RuntimeError::NotLoaded`]. Invocations already running, one-shot
    /// ([`Kernel::invoke`]) and streaming ([`Kernel::invoke_stream`]) alike,
    /// are waited for; the ones still running after `drain` are stopped and
    /// fail with [`RuntimeError::Stopped`]. The report says how many ended
    /// each way, and how many could not be interrupted (see
    /// [`DrainReport`]). Only then is the plugin de-registered from the
    /// broker, which releases its grants, and [`LifecyclePhase::Unloaded`]
    /// published. Once started, the unload completes even if this future is
    /// dropped.
    ///
    /// Calls still running on versions of the plugin that a hot reload
    /// replaced end with it: they get the same deadline, and the report
    /// counts them too. `plugin` may also name a version that is only
    /// draining (replaced, or being unloaded with a longer drain time): its
    /// calls then get the new deadline, and the loaded version stays.
    pub async fn unload_within(
        &self,
        plugin: &PluginId,
        drain: std::time::Duration,
    ) -> Result<DrainReport, RuntimeError> {
        self.unload_with(plugin, drain, || {}).await
    }

    /// [`Kernel::unload_within`], calling `taken_out` once the plugin is out
    /// of the kernel's map (it is no longer listed) and before its running
    /// calls are waited for: the moment to record that it is gone.
    pub async fn unload_with(
        &self,
        plugin: &PluginId,
        drain: std::time::Duration,
        taken_out: impl FnOnce(),
    ) -> Result<DrainReport, RuntimeError> {
        // Not while a load of this plugin is between its checks and its swap
        // (it would swap against a version that is gone); the drain below
        // runs without the lock.
        let plugin_lock = self.lock_plugin(plugin).await;
        // Read before the plugin is taken out, which marks it draining too.
        let mut replaced: Vec<(PluginId, DrainingVersion)> = self
            .draining
            .lock()
            .iter()
            .filter(|(id, _)| id.publisher == plugin.publisher && id.name == plugin.name)
            .map(|(id, d)| (id.clone(), d.clone()))
            .collect();
        let leaving = self.take_out(&mut self.plugins.write(), plugin);
        if leaving.is_none() {
            replaced.retain(|(id, _)| id == plugin);
            if replaced.is_empty() {
                return Err(RuntimeError::NotLoaded(plugin.clone()));
            }
        }
        drop(plugin_lock);
        taken_out();
        let deadline = deadline_in(drain);
        let finish = leaving.map(|l| l.finish(self, deadline));
        let mut total = DrainReport::none(plugin);
        let (total, unregistered) = joined(async move {
            let mut others = tokio::task::JoinSet::new();
            for (id, version) in replaced {
                others.spawn(version.stop_by(id, deadline));
            }
            let mut unregistered = Ok(());
            if let Some(finish) = finish {
                let (report, result) = finish.await;
                total.add(&report);
                unregistered = result;
            }
            while let Some(done) = others.join_next().await {
                match done {
                    Ok(report) => total.add(&report),
                    Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
                    Err(_) => {}
                }
            }
            (total, unregistered)
        })
        .await;
        unregistered?;
        Ok(total)
    }

    /// Remove `plugin` from the map: nothing new starts on it from here on.
    /// [`Leaving::finish`] then drains it.
    fn take_out(
        &self,
        plugins: &mut HashMap<PluginId, LoadedRecord>,
        plugin: &PluginId,
    ) -> Option<Leaving> {
        let record = plugins.remove(plugin)?;
        // Replaced versions answered through this one: no longer.
        self.aliases.write().retain(|_, current| current != plugin);
        // Draining from before the plugin lock (or the map's) is released: a
        // load of this id waits for the drain rather than racing the broker
        // registration still held.
        let mark = self.mark_draining(plugin, &record);
        if let Some(m) = &self.metrics {
            m.loaded_at.lock().remove(&plugin.to_string());
        }
        if let PluginImpl::Wasm(slot) = &record.plugin {
            slot.retire();
        }
        Some(Leaving {
            id: plugin.clone(),
            record,
            mark,
        })
    }

    /// The tier ceiling currently in force (may differ from the configured
    /// one after [`Kernel::apply_max_tier`]).
    pub fn max_tier_allowed(&self) -> Tier {
        self.broker.policy().max_tier_allowed
    }

    /// Loaded plugins whose effective tier exceeds `ceiling` — the delta set
    /// of the lowering workflow (spec §9.4.1) — with their tier and whether
    /// they are native subprocesses, sorted by plugin id.
    pub fn plugins_above(&self, ceiling: Tier) -> Vec<LoadedPluginInfo> {
        Self::above(&self.plugins.read(), ceiling)
    }

    fn above(plugins: &HashMap<PluginId, LoadedRecord>, ceiling: Tier) -> Vec<LoadedPluginInfo> {
        let mut v: Vec<LoadedPluginInfo> = plugins
            .iter()
            .filter(|(_, r)| r.effective_tier > ceiling)
            .map(|(id, r)| LoadedPluginInfo {
                plugin: id.clone(),
                tier: r.effective_tier,
                native: matches!(r.plugin, PluginImpl::Native(_)),
                uptime: r.loaded_at.elapsed(),
                draining: false,
            })
            .collect();
        v.sort_by_key(|i| i.plugin.to_string());
        v
    }

    /// What a change of the ceiling to `new` would affect: the loaded
    /// plugins it unloads, then the versions that are not loaded any more but
    /// still run calls, which it stops at the drain deadline. Empty when the
    /// ceiling is raised or kept.
    pub fn affected_by(&self, new: Tier) -> Vec<LoadedPluginInfo> {
        let old = self.max_tier_allowed();
        if new >= old {
            return Vec::new();
        }
        // Both under the map's lock: a plugin moves from one set to the
        // other under it.
        let plugins = self.plugins.read();
        let mut affected = Self::above(&plugins, new);
        let mut draining: Vec<LoadedPluginInfo> = self
            .draining
            .lock()
            .iter()
            .filter(|(_, d)| d.newly_above(old, new) && !d.inflight.is_idle())
            .map(|(id, d)| LoadedPluginInfo {
                plugin: id.clone(),
                tier: d.tier,
                native: d.native,
                uptime: d.loaded_at.elapsed(),
                draining: true,
            })
            .collect();
        draining.sort_by_key(|i| i.plugin.to_string());
        affected.append(&mut draining);
        affected
    }

    /// Apply a new tier ceiling at runtime without saving it anywhere:
    /// [`Kernel::change_max_tier`] with the default drain time.
    pub async fn apply_max_tier(
        &self,
        new: Tier,
        unload: bool,
        confirmed: Option<&[PluginId]>,
    ) -> Result<MaxTierOutcome, MaxTierRefusal> {
        let change = MaxTierChange {
            unload,
            confirmed,
            ..MaxTierChange::to(new)
        };
        self.change_max_tier(change, |_| async { Ok(()) }).await
    }

    /// Save and apply a new tier ceiling at runtime (spec §9.4.1).
    ///
    /// Raising (or keeping) the ceiling unloads nothing. Lowering it unloads
    /// every plugin above the new ceiling, and stops calls still running on
    /// replaced or leaving versions above it, **only if `change.unload` is
    /// true**; otherwise, when the delta set ([`Kernel::affected_by`]) is
    /// non-empty, nothing changes and it is returned in
    /// [`MaxTierRefusal::NeedsUnload`] so the caller can prompt. With
    /// `change.confirmed` (the list the operator was shown and agreed to), a
    /// delta set containing any other plugin is refused with
    /// [`MaxTierRefusal::Unconfirmed`] and nothing changes.
    ///
    /// `save` is called with the plugins that will be unloaded before
    /// anything changes. If it fails, nothing changes
    /// ([`MaxTierRefusal::NotSaved`]); so a crash can leave the new ceiling
    /// saved and not applied, never the reverse. Calls and streams keep
    /// starting while it runs; loads wait for it.
    ///
    /// Then, in one step, the new ceiling is set and every affected plugin
    /// is taken out: new invocations and streams are refused
    /// (`NotLoaded`), and its capabilities stop exactly as on a revocation
    /// (`Kernel::revoke_capability`) — `capability.fetch` is refused
    /// (`ENTANGLE-E0127`), new sockets and name lookups are refused, and an
    /// invocation or stream running on a network grant is stopped
    /// (`ENTANGLE-E0511`); an open storage directory stays open until the
    /// invocation ends. Invocations still running are drained as by
    /// [`Kernel::unload_within`], all plugins at the same time and with the
    /// same deadline. As each plugin is drained its broker grants are
    /// released (audited) and its `ENTANGLE-W0214` audit event is recorded;
    /// an `ENTANGLE-I0215` summary follows. Calls still running on a version
    /// above the new ceiling that a hot reload replaced earlier, or that is
    /// being unloaded, are stopped at the same deadline. A version that was
    /// above the old ceiling already is draining because of an earlier
    /// lowering and keeps the deadline of that one
    /// ([`Kernel::unload_within`] can shorten it).
    ///
    /// Afterwards loads above the ceiling fail with `ENTANGLE-E0043`. Raising
    /// records `ENTANGLE-I0217`; applying the ceiling already in force
    /// records nothing.
    ///
    /// Time bound: [`MaxTierRefusal::ReloadInProgress`] after 10 s if a hot
    /// reload does not finish, else the time `save` takes, plus
    /// `change.drain`, plus [`crate::STOP_GRACE`].
    pub async fn change_max_tier<S, F>(
        &self,
        change: MaxTierChange<'_>,
        save: S,
    ) -> Result<MaxTierOutcome, MaxTierRefusal>
    where
        S: FnOnce(Vec<PluginId>) -> F,
        F: std::future::Future<Output = Result<(), String>>,
    {
        let new = change.new;
        // Exclusive: no load enters the map and no hot reload is between its
        // last ceiling check and its swap (see `reload_gate`). A load in
        // flight either landed before (it is in the delta set) or lands after
        // (it is refused with ENTANGLE-E0043). Concurrent calls serialise
        // here. Released before the drain.
        let gate = tokio::time::timeout(RELOAD_WAIT, self.reload_gate.write())
            .await
            .map_err(|_| MaxTierRefusal::ReloadInProgress)?;
        let old = self.max_tier_allowed();
        let mut affected = self.affected_by(new);
        if !affected.is_empty() && !change.unload {
            return Err(MaxTierRefusal::NeedsUnload(affected));
        }
        if let Some(confirmed) = change.confirmed {
            let unseen: Vec<LoadedPluginInfo> = affected
                .iter()
                .filter(|a| !confirmed.contains(&a.plugin))
                .cloned()
                .collect();
            if !unseen.is_empty() {
                return Err(MaxTierRefusal::Unconfirmed(unseen));
            }
        }
        // The versions still draining are read again below: only loaded
        // plugins are taken out and disabled.
        affected.retain(|a| !a.draining);
        save(affected.iter().map(|a| a.plugin.clone()).collect())
            .await
            .map_err(MaxTierRefusal::NotSaved)?;

        let (leaving, superseded) = {
            let mut plugins = self.plugins.write();
            self.broker.set_max_tier_allowed(new);
            // Versions already on their way out: not in the map, but their
            // calls run above the new ceiling all the same.
            let superseded: Vec<(PluginId, DrainingVersion)> = self
                .draining
                .lock()
                .iter()
                .filter(|(_, d)| d.newly_above(old, new))
                .map(|(id, d)| (id.clone(), d.clone()))
                .collect();
            // `None`: the operator unloaded it while the ceiling was saved.
            // It is gone either way, and still reported as affected.
            let leaving: Vec<(LoadedPluginInfo, Option<Leaving>)> = affected
                .into_iter()
                .map(|info| {
                    let leaving = self.take_out(&mut plugins, &info.plugin);
                    (info, leaving)
                })
                .collect();
            (leaving, superseded)
        };
        drop(gate);

        let deadline = deadline_in(change.drain);
        let unloaded: Vec<PluginId> = leaving.iter().map(|(i, _)| i.plugin.clone()).collect();
        if new != old {
            // The audit events below follow the drain, which can take long.
            let plugins: Vec<String> = unloaded.iter().map(ToString::to_string).collect();
            tracing::info!(target: "entangle::audit", old = old as u8, new = new as u8, unloading = ?plugins, drain = ?change.drain, "tier ceiling changed");
        }
        let mut tasks: tokio::task::JoinSet<Option<DrainReport>> = tokio::task::JoinSet::new();
        for (info, leaving) in leaving {
            let broker = Arc::clone(&self.broker);
            let finish = leaving.map(|l| l.finish(self, deadline));
            tasks.spawn(async move {
                let report = match finish {
                    Some(finish) => Some(finish.await.0),
                    None => None,
                };
                broker
                    .audit_log()
                    .record(entangle_broker::AuditEvent::PluginDisabledByCeiling {
                        plugin: info.plugin,
                        tier: info.tier,
                        old_ceiling: old,
                        new_ceiling: new,
                        at: std::time::SystemTime::now(),
                    });
                report
            });
        }
        for (id, version) in superseded {
            tasks.spawn(async move { Some(version.stop_by(id, deadline).await) });
        }
        let audit = Arc::clone(&self.broker);
        let count = unloaded.len() as u32;
        // In a task of its own, so that every plugin taken out above is
        // unregistered and audited even if this future is dropped.
        let mut drains = joined(async move {
            let mut drains = Vec::new();
            while let Some(done) = tasks.join_next().await {
                match done {
                    Ok(report) => drains.extend(report),
                    Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
                    Err(_) => {}
                }
            }
            let at = std::time::SystemTime::now();
            if new < old {
                audit
                    .audit_log()
                    .record(entangle_broker::AuditEvent::CeilingLowered {
                        old_ceiling: old,
                        new_ceiling: new,
                        unloaded: count,
                        at,
                    });
            } else if new > old {
                audit
                    .audit_log()
                    .record(entangle_broker::AuditEvent::CeilingRaised {
                        old_ceiling: old,
                        new_ceiling: new,
                        at,
                    });
            }
            drains
        })
        .await;
        drains.sort_by_key(|d| d.plugin.to_string());
        Ok(MaxTierOutcome {
            old,
            new,
            unloaded,
            drains,
        })
    }

    /// Record that the operator cancelled a ceiling lowering
    /// (`ENTANGLE-I0216`); the ceiling is unchanged.
    pub fn record_lowering_cancelled(&self, requested: Tier) {
        self.broker
            .audit_log()
            .record(entangle_broker::AuditEvent::CeilingLoweringCancelled {
                current: self.max_tier_allowed(),
                requested,
                at: std::time::SystemTime::now(),
            });
    }

    /// Return the ids of all currently loaded plugins, sorted by their
    /// string form.
    ///
    /// Deterministic ordering matters for `entangle plugins list --json`
    /// (avoid spurious diffs in operator scripts) and for the daemon's
    /// audit-log replay.
    pub fn list_plugins(&self) -> Vec<PluginId> {
        let mut v: Vec<PluginId> = self.plugins.read().keys().cloned().collect();
        v.sort_by_key(|a| a.to_string());
        v
    }

    // ── private ──────────────────────────────────────────────────────────────

    fn emit(&self, plugin: &PluginId, effective_tier: Tier, phase: LifecyclePhase) {
        // Lifecycle events are best-effort: with nobody subscribed, `publish`
        // can only fail with `NoSubscribers` and drop the envelope — after
        // having cloned the `PluginId`, read the clock and minted a UUID.
        // `invoke` emits twice per call, so that is pure waste on the hottest
        // path in the kernel. Checking first is safe precisely because the
        // event is best-effort *and* because a subscriber that attaches after
        // this check would not have received the envelope anyway:
        // `Bus::subscribe` only yields envelopes published after it returns.
        self.events.emit(plugin, effective_tier, phase);
    }
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// Run file reads on the blocking pool: a package can hold hundreds of
/// megabytes, and an async worker thread must not wait for the disk.
async fn blocking<T: Send + 'static>(
    read: impl FnOnce() -> Result<T, RuntimeError> + Send + 'static,
) -> Result<T, RuntimeError> {
    tokio::task::spawn_blocking(read)
        .await
        .map_err(|e| RuntimeError::Io(std::io::Error::other(e)))?
}

/// A plugin taken out of the kernel's map (see [`Kernel::take_out`]).
struct Leaving {
    id: PluginId,
    record: LoadedRecord,
    mark: DrainingMark,
}

impl Leaving {
    /// Drain the running calls until `deadline`, then release the plugin's
    /// grants and publish `Unloaded`. The future owns all it needs, so it can
    /// run in a task of its own.
    fn finish(
        self,
        kernel: &Kernel,
        deadline: tokio::time::Instant,
    ) -> impl std::future::Future<Output = (DrainReport, Result<(), BrokerError>)> + Send + 'static
    {
        let broker = Arc::clone(&kernel.broker);
        let events = kernel.events.clone();
        async move {
            let Self { id, record, mark } = self;
            let report = record.inflight.drain(&id, deadline, STOP_GRACE).await;
            log_drain(&report);
            let unregistered = broker.unregister_plugin(&id);
            events.emit(&id, record.effective_tier, LifecyclePhase::Unloaded);
            if report.still_running == 0 {
                mark.finish();
            } else {
                // The same version must not run beside a call that is still
                // in it: loads of it are refused until that call is gone.
                tokio::spawn(async move {
                    record.inflight.idle().await;
                    mark.finish();
                });
            }
            (report, unregistered)
        }
    }
}

/// Calls that were cut short are worth a line in the daemon's log.
fn log_drain(report: &DrainReport) {
    let DrainReport {
        plugin,
        finished,
        cancelled,
        still_running,
    } = report;
    if *still_running > 0 {
        tracing::warn!(%plugin, finished, cancelled, still_running, "plugin unloaded while host code still runs for some of its calls; they end when that code returns");
    } else if *cancelled > 0 {
        tracing::warn!(%plugin, finished, cancelled, "calls stopped: the drain time was over or the publisher was revoked");
    }
}

/// The deadline `wait` from now; about 30 years when that overflows.
fn deadline_in(wait: std::time::Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(wait)
        .unwrap_or_else(|| now + std::time::Duration::from_secs(86_400 * 365 * 30))
}

/// Run `work` in a task of its own, which completes even if the caller is
/// dropped, and return its result.
async fn joined<T: Send + 'static>(
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> T {
    match tokio::spawn(work).await {
        Ok(result) => result,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // Never aborted: the runtime is shutting down and drops the caller
        // too.
        Err(_) => std::future::pending().await,
    }
}

/// Every signature check of a load, for [`Kernel::plan_precompile`]:
/// [`verify_publisher`], and [`verify_cosign`] with a `cosign` policy
/// (`[trust] require_cosign`), which runs a program and can take a minute.
fn verify_package(
    pkg: &PluginPackage,
    manifest: &ValidatedManifest,
    keyring: &Keyring,
    cosign: Option<&CosignPolicy>,
) -> Result<(), RuntimeError> {
    // The cosign signature is over the very bytes of the signature file that
    // the publisher signature is taken from.
    let (signature_file, bundle) = read_signature(&pkg.signature_path)?;
    verify_publisher(pkg, manifest, &bundle, keyring)?;
    match cosign {
        Some(policy) => verify_cosign(pkg, &signature_file, policy),
        None => Ok(()),
    }
}

/// `bundle` must verify over the artifact and manifest bytes against
/// `keyring`, and the verifying key must be the publisher the manifest names.
fn verify_publisher(
    pkg: &PluginPackage,
    manifest: &ValidatedManifest,
    bundle: &SignatureBundle,
    keyring: &Keyring,
) -> Result<(), RuntimeError> {
    let signer = verify_artifact(&pkg.bytes, &pkg.manifest_bytes, bundle, keyring)?;

    // ── Step 2b: Publisher binding ───────────────────────────────────────
    let declared = manifest.raw.signature.as_ref();
    verify_publisher_binding(
        &manifest.plugin_id.publisher,
        declared.map(|s| (s.publisher.as_str(), s.algorithm.as_str())),
        signer,
        bundle,
    )?;
    Ok(())
}

/// The bundle beside the package's signature file must be an acceptable
/// cosign signature of `signature_file`, the content of that file.
fn verify_cosign(
    pkg: &PluginPackage,
    signature_file: &[u8],
    policy: &CosignPolicy,
) -> Result<(), RuntimeError> {
    let bundle = read_cosign_bundle(&pkg.cosign_path)?;
    Ok(policy.verify(signature_file, bundle.as_deref())?)
}

/// Parse and validate an `entangle.toml` manifest from raw bytes.
///
/// The kernel deliberately parses the same in-memory bytes whose hash is
/// checked against the signature bundle, instead of re-reading the file.
fn parse_manifest(
    bytes: &[u8],
) -> Result<(ValidatedManifest, Lifecycle, PluginLimits), RuntimeError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        RuntimeError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "manifest is not valid UTF-8",
        ))
    })?;
    let raw: entangle_manifest::schema::Manifest =
        toml::from_str(text).map_err(|e| RuntimeError::Manifest(LoadError::Parse(e)))?;
    let manifest = validate(raw)?;
    let lifecycle = entangle_manifest::lifecycle::parse(text, manifest.runtime)?;
    let limits = entangle_manifest::limits::parse(text, manifest.runtime)?;
    Ok((manifest, lifecycle, limits))
}

/// Records one one-shot invocation's metrics exactly once: from
/// [`InvocationRecorder::finish`] when it returns, or as `cancelled` when its
/// future is dropped first.
struct InvocationRecorder<'a> {
    kernel: &'a Kernel,
    plugin_id: &'a PluginId,
    started: Instant,
    done: bool,
}

impl InvocationRecorder<'_> {
    fn finish<T>(&mut self, result: &Result<T, RuntimeError>) {
        self.done = true;
        let Some(m) = &self.kernel.metrics else {
            return;
        };
        // A call for an id that is not loaded must not mint a label value:
        // it is filed under `unknown`.
        let label = match result {
            Err(RuntimeError::NotLoaded(_)) => "unknown".to_owned(),
            _ => m.labels.label(&self.plugin_id.to_string()),
        };
        let error = result.as_ref().err().map(ToString::to_string);
        catalog::plugin_invocation(
            &m.registry,
            &label,
            error.as_deref(),
            self.started.elapsed().as_secs_f64(),
        );
    }
}

impl Drop for InvocationRecorder<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        if let Some(m) = &self.kernel.metrics {
            catalog::plugin_invocation_cancelled(
                &m.registry,
                &m.labels.label(&self.plugin_id.to_string()),
                self.started.elapsed().as_secs_f64(),
            );
        }
    }
}

/// Records one stream-plugin invocation's metrics exactly once: from
/// [`StreamRecorder::finish`] when the invocation returns, or as `cancelled`
/// when its future is dropped first.
struct StreamRecorder<'a> {
    kernel: &'a Kernel,
    plugin_id: &'a PluginId,
    started: Instant,
    done: bool,
}

impl StreamRecorder<'_> {
    /// `torn_down`: the guest saw its stream closed under it (see
    /// [`entangle_host::TeardownSignal`]). A failure after that — like the
    /// stream's wall-clock timeout — is `cancelled`, not a plugin error.
    fn finish(&mut self, result: &Result<StreamRunResult, RuntimeError>, torn_down: bool) {
        self.done = true;
        let Some(m) = &self.kernel.metrics else {
            return;
        };
        // An id that is not loaded must not mint a label value.
        let label = match result {
            Err(RuntimeError::NotLoaded(_)) => "unknown".to_owned(),
            _ => m.labels.label(&self.plugin_id.to_string()),
        };
        let message = match result {
            Ok(_) => None,
            Err(RuntimeError::Host(entangle_host::HostError::Timeout(_)))
            | Err(RuntimeError::Stopped(_) | RuntimeError::PublisherRevoked(_)) => None,
            Err(_) if torn_down => None,
            Err(e) => Some(e.to_string()),
        };
        let end = match (&message, result) {
            (None, Ok(_)) => catalog::StreamEnd::Ok,
            (None, Err(_)) => catalog::StreamEnd::Cancelled,
            (Some(message), _) => catalog::StreamEnd::Err(message),
        };
        catalog::plugin_stream(
            &m.registry,
            &label,
            end,
            self.started.elapsed().as_secs_f64(),
        );
    }
}

impl Drop for StreamRecorder<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        if let Some(m) = &self.kernel.metrics {
            catalog::plugin_stream(
                &m.registry,
                &m.labels.label(&self.plugin_id.to_string()),
                catalog::StreamEnd::Cancelled,
                self.started.elapsed().as_secs_f64(),
            );
        }
    }
}

/// Publishes [`LifecyclePhase::Idled`] when dropped, so an invocation whose
/// future is dropped mid-run still balances its `Activated`.
struct IdleOnDrop<'a> {
    kernel: &'a Kernel,
    plugin_id: &'a PluginId,
    effective_tier: Tier,
}

impl Drop for IdleOnDrop<'_> {
    fn drop(&mut self) {
        self.kernel
            .emit(self.plugin_id, self.effective_tier, LifecyclePhase::Idled);
    }
}
