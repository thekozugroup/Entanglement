use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The `data` of a JSON-RPC error object: what a caller can branch on
/// without reading the message. Absent when the error carries neither field,
/// and from daemons that predate it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorData {
    /// The `ENTANGLE-Exxxx` code of the error, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// `compute/dispatch` only: the reason the other node gave for refusing
    /// or failing the task, as its stable label (`not-authorized`,
    /// `plugin-not-loaded`, …; `entangle_scheduler::RemoteErrorCode`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_code: Option<String>,
}

/// Version information returned by the `version` RPC method.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionResult {
    /// `entangled` daemon version string.
    pub entangled: String,
    /// Underlying Wasm runtime version string (e.g. `wasmtime-36`).
    pub runtime: String,
    /// `entangle-types` crate version string.
    pub types: String,
    /// What the daemon knows besides the methods and fields of the first
    /// version ([`FEATURE_DISPATCH_POLICY`]). Empty for a daemon that
    /// predates the field. A daemon ignores fields it does not know, so a
    /// client asks here before it sends one that must not be ignored.
    #[serde(default)]
    pub features: Vec<String>,
}

/// The daemon knows the fields for which
/// [`ComputeDispatchParams::needs_dispatch_policy`] is true.
pub const FEATURE_DISPATCH_POLICY: &str = "dispatch-policy";

/// Result of the `time` RPC method (used by `entangle doctor` for clock-skew).
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeResult {
    /// Daemon's view of UNIX epoch time in milliseconds.
    pub unix_millis: u64,
}

/// Result of the `plugins/list` RPC method.
#[derive(Debug, Serialize, Deserialize)]
pub struct PluginsListResult {
    /// Ids of currently loaded plugins.
    pub plugins: Vec<String>,
}

/// Parameters for the `plugins/load` RPC method.
#[derive(Debug, Serialize, Deserialize)]
pub struct PluginsLoadParams {
    /// Path to the directory containing the plugin artefact.
    pub dir: String,
    /// Hot reload: accept a new version that declares capabilities the
    /// loaded version does not, or a higher tier (`--accept-new-capabilities`).
    /// Absent (older clients): `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_new_capabilities: bool,
    /// Hot reload: accept a version lower than the loaded one
    /// (`--allow-downgrade`). Absent: `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_downgrade: bool,
}

/// Result of the `plugins/load` RPC method.
#[derive(Debug, Serialize, Deserialize)]
pub struct PluginsLoadResult {
    /// Id assigned to the newly loaded plugin.
    pub plugin_id: String,
    /// When the load hot-reloaded another version of the plugin: that
    /// version's id (it drains in the background).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<String>,
    /// Whether the new version's `migrate` hook ran (only with `replaced`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub migrated: bool,
}

/// Parameters for the `plugins/unload` RPC method.
#[derive(Debug, Serialize, Deserialize)]
pub struct PluginsUnloadParams {
    /// Id of the plugin to unload.
    pub plugin_id: String,
    /// How long running calls and streams may finish before they are
    /// stopped, in milliseconds; at most [`MAX_DRAIN_MS`]. Absent: the
    /// daemon's default (10 s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_ms: Option<u64>,
}

/// The longest drain time the daemon honours, in milliseconds. A larger
/// `drain_ms` is clamped to this.
pub const MAX_DRAIN_MS: u64 = 3_600_000;

/// What became of the calls and streams that ran on a plugin when it was
/// unloaded. Result of `plugins/unload`, and part of
/// [`MaxTierApplied`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDrain {
    /// Plugin id.
    pub plugin_id: String,
    /// Calls that ended by themselves within the drain time.
    pub finished: u32,
    /// Calls stopped when it was over (`ENTANGLE-E0874`), or before that
    /// because the publisher was revoked (`ENTANGLE-E0951`).
    pub cancelled: u32,
    /// Calls in host code that could not be interrupted; they end when that
    /// code returns.
    pub still_running: u32,
}

/// Parameters for the `plugins/invoke` RPC method.
///
/// Note: `plugins/invoke` is planned for the daemon.
#[derive(Debug, Serialize, Deserialize)]
pub struct PluginsInvokeParams {
    /// Id of the plugin to invoke.
    pub plugin_id: String,
    /// Raw input bytes; serialised as a JSON array of numbers.
    pub input: Vec<u8>,
    /// Maximum time the invocation may take, in milliseconds.
    pub timeout_ms: u64,
}

/// Result of the `plugins/invoke` RPC method.
#[derive(Debug, Serialize, Deserialize)]
pub struct PluginsInvokeResult {
    /// Raw output bytes returned by the plugin.
    pub output: Vec<u8>,
}

// ── mesh/peers + mesh/status types ──────────────────────────────────────────

/// A single peer entry returned by `mesh/peers`.
#[derive(Debug, Serialize, Deserialize)]
pub struct MeshPeer {
    /// Peer id as a hex string derived from the peer's Ed25519 public key.
    pub peer_id: String,
    /// Human-readable display name advertised by the peer.
    pub display_name: String,
    /// Network addresses at which the peer was last seen (e.g. `"192.168.1.5:7001"`).
    pub addresses: Vec<String>,
    /// Primary port the peer listens on.
    pub port: u16,
    /// Peer's self-reported version string.
    pub version: String,
    /// Seconds since the peer was last observed on the mesh.
    pub last_seen_secs_ago: u64,
    /// `true` when the local PeerStore trusts the peer to run work.
    pub trusted: bool,
    /// `true` when the peer is paired as an observer: it may connect and be
    /// queried, but not submit or run work.
    #[serde(default)]
    pub observer: bool,
    /// What the local PeerStore says about the peer: `trusted`, `observer`,
    /// `revoked`, `unpaired` (no record), or `unknown` while the store cannot
    /// be read. Empty from a daemon that does not report it.
    #[serde(default)]
    pub trust: String,
}

/// Result of the `mesh/peers` RPC method.
#[derive(Debug, Serialize, Deserialize)]
pub struct MeshPeersResult {
    /// Peers currently known to the daemon.
    pub peers: Vec<MeshPeer>,
}

/// Result of the `mesh/status` RPC method.
#[derive(Debug, Serialize, Deserialize)]
pub struct MeshStatusResult {
    /// This node's own peer id in hex.
    pub local_peer_id: String,
    /// This node's display name.
    pub local_display_name: String,
    /// The transports that are running: any of `local`, `iroh`, `tailscale`.
    pub transports_active: Vec<String>,
    /// The UDP addresses the QUIC endpoint of `local` and `iroh` is bound to.
    /// Empty while it does not run.
    #[serde(default)]
    pub endpoint: Vec<String>,
    /// Whether the endpoint asks the router for a public port (`[scheduler]
    /// port_mapping`, only while `iroh` is running). `None`: no endpoint
    /// runs, or the daemon does not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_mapping: Option<bool>,
    /// Number of peers seen via discovery (may include untrusted peers).
    pub seen_peer_count: usize,
    /// Number of peers in the local PeerStore that may run work (not
    /// observers, not revoked peers).
    pub trusted_peer_count: usize,
}

// ── compute/dispatch types ───────────────────────────────────────────────────

/// Integrity mode for a compute dispatch request.
///
/// Serialised as a tagged union with `kind` discriminant (kebab-case).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ComputeIntegrity {
    /// No integrity checking; accept the first response.
    #[default]
    None,
    /// Run N identical replicas; a strict majority must return byte-for-byte
    /// identical output.
    Deterministic {
        /// Number of independent execution replicas.
        replicas: u8,
    },
    /// Accept output only from explicitly allow-listed peers (hex peer ids).
    TrustedExecutor {
        /// Hex-encoded peer ids whose outputs are trusted without further
        /// verification. Empty: the nodes of `[compute.peers] trusted` in the
        /// config of the daemon that the daemon also trusts to run work.
        allowlist: Vec<String>,
    },
    /// Replicate on distinct peers and compare the outputs pairwise with a
    /// signed metric component that runs on the daemon (the submitter,
    /// spec §7.5).
    SemanticEquivalent {
        /// Number of replicas (at least 2).
        replicas: u8,
        /// Minimum number of agreeing replica pairs.
        quorum: u8,
        /// Metric plugin id, `<publisher>/<name>@<version>`.
        metric: String,
        /// Absolute path of the metric's signed package directory. The daemon
        /// loads and verifies it against its own keyring when given; when
        /// absent the metric must already be loaded on the daemon.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metric_dir: Option<String>,
        /// Pairwise distance strictly below which two outputs agree.
        threshold: f64,
    },
}

/// Parameters for the `compute/dispatch` RPC method.
///
/// The fields for which [`ComputeDispatchParams::needs_dispatch_policy`] is
/// true are unknown to an earlier daemon, which ignores them and runs the task
/// without them. A client that uses one first checks `features` in the result
/// of `version`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ComputeDispatchParams {
    /// Id of the plugin to invoke.
    pub plugin_id: String,
    /// Raw input bytes; serialised as a JSON array of numbers.
    pub input: Vec<u8>,
    /// Maximum wall-clock time for the invocation in milliseconds.
    pub timeout_ms: u64,
    /// Required CPU cores (fractional; 0.0 = no requirement).
    pub cpu_cores: f32,
    /// Required host memory in bytes (0 = no requirement).
    pub memory_bytes: u64,
    /// Whether a GPU is required (simplified for Phase 1).
    pub gpu_required: bool,
    /// Minimum GPU VRAM required in bytes (0 = no requirement).
    pub gpu_vram_min_bytes: u64,
    /// Integrity policy to enforce.
    pub integrity: ComputeIntegrity,
    /// The task's `max_output_bytes` (a workload preset sets it; spec §7.1).
    /// Absent: the 16 MiB default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u64>,
    /// The task's retry policy `max_attempts` (spec §7.6; absent: the
    /// default of 3, `1` never retries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u8>,
    /// Run a `deterministic` task although the component of the plugin
    /// imports functions whose results can differ (spec §7.5). It does not
    /// override what the manifest declares.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub assume_deterministic: bool,
    /// Hex BLAKE3 of the component that must run (spec §7.1). A node that
    /// has the plugin as another component does not run the task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    /// The GPU backend the task needs: `any`, `metal`, `cuda`, `vulkan` or
    /// `rocm`. Asks for a GPU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_backend: Option<String>,
    /// The vendor of the NPU the task needs, or `any`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub npu_vendor: Option<String>,
    /// Network bandwidth the task wants, in bits per second. It changes the
    /// order of the nodes and excludes none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub network_bandwidth_bps: u64,
    /// Custom resources: how much of each a node must offer.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_resources: BTreeMap<String, f32>,
    /// Hex ids of the nodes to use before others that can run the task, the
    /// best first; at most 64.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefer: Vec<String>,
    /// Run the task once more if the plugin fails, and report a success of
    /// the second run as `flaky` (spec §7.5, workload C).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rerun_failed: bool,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl ComputeDispatchParams {
    /// Whether these parameters use a field that a daemon without
    /// [`FEATURE_DISPATCH_POLICY`] would ignore.
    pub fn needs_dispatch_policy(&self) -> bool {
        self.assume_deterministic
            || self.component.is_some()
            || self.gpu_backend.is_some()
            || self.npu_vendor.is_some()
            || self.network_bandwidth_bps > 0
            || !self.custom_resources.is_empty()
            || !self.prefer.is_empty()
            || self.rerun_failed
    }
}

/// Result of the `compute/dispatch` RPC method.
#[derive(Debug, Serialize, Deserialize)]
pub struct ComputeDispatchResult {
    /// Hex peer id of the worker that executed the task.
    pub chosen_peer: String,
    /// Placement score assigned to the chosen worker.
    pub score: f32,
    /// Human-readable explanation of the placement decision.
    pub reason: String,
    /// Raw output bytes returned by the plugin.
    pub output: Vec<u8>,
    /// The task's id (a UUID): what `entangle trace task <id>` takes. Absent
    /// from daemons that predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Hex SHA-256 of the canonical integrity policy the task was dispatched
    /// under (INV-INT-1). Absent from daemons that predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    /// One audit record per replica, in dispatch order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replicas: Vec<ComputeReplica>,
    /// For semantic-equivalent: `[agreeing pairs, pairs compared]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_agreement: Option<(usize, usize)>,
    /// What the daemon decided about the Layer-2 spot-check of this result
    /// (spec §7.5): `scheduled` (re-running in the background; the verdict
    /// goes to the daemon's log and metrics, never back into this result),
    /// `not-sampled`, `skipped-saturated`, `skipped-no-checker`,
    /// `exempt-policy`, `exempt-reproduced-locally` or `disabled`. Absent
    /// from daemons that predate spot-checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spot_check: Option<String>,
    /// Every attempt the scheduler made, per replica: first attempts,
    /// retries after a lost worker, speculative backup copies (spec §7.6).
    /// Absent from daemons that predate failure handling.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<ComputeAttempt>,
    /// Hex BLAKE3 of the component that produced the output, when known
    /// (spec §7.5 `TrustedExecutor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_component: Option<String>,
    /// The plugin failed at first, and the output is that of a second run
    /// (see [`ComputeDispatchParams::rerun_failed`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub flaky: bool,
}

/// One attempt of a `compute/dispatch` task (see
/// [`ComputeDispatchResult::attempts`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComputeAttempt {
    /// The replica it belongs to, in dispatch order.
    pub replica: usize,
    /// Hex peer id of whoever ran it.
    pub peer: String,
    /// `false` when it ran on the daemon's own kernel.
    pub remote: bool,
    /// `first`, `retry`, `speculative` or `rerun`.
    pub kind: String,
    /// For a retry: why (`lost_after_send`, `unreachable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    /// `used`, `failed` or `cancelled`.
    pub outcome: String,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// How long it ran, in milliseconds.
    pub elapsed_ms: u64,
}

/// One replica of a `compute/dispatch` task, as audited by the submitter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComputeReplica {
    /// Hex peer id of the executor.
    pub peer: String,
    /// `false` when it ran on the daemon's own kernel.
    pub remote: bool,
    /// `canonical` (its output was returned), `agreed`, `disagreed` or
    /// `failed`.
    pub status: String,
    /// Why it failed, for `status = "failed"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Hex policy hash the executor reported observing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_policy_hash: Option<String>,
    /// Size of its output in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<u64>,
    /// Hex BLAKE3 of the component that it ran, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    /// Whether another node ran the component that the daemon has loaded for
    /// the plugin. Absent if the task names its component or the daemon does
    /// not have the plugin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_match: Option<bool>,
}

// ── metrics/export + diag/mesh types ─────────────────────────────────────────

/// Result of the `metrics/export` RPC method.
#[derive(Debug, Serialize, Deserialize)]
pub struct MetricsExportResult {
    /// The daemon's metrics in the Prometheus text format (version 0.0.4),
    /// exactly what `GET /metrics` serves.
    pub text: String,
}

/// Parameters for the `diag/mesh` RPC method.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DiagMeshParams {
    /// Measure a round trip to every trusted peer on every path that supports
    /// it.
    #[serde(default)]
    pub probe: bool,
    /// Per-peer probe timeout in milliseconds (clamped by the daemon).
    #[serde(default)]
    pub probe_timeout_ms: u64,
}

/// One address this node is reachable at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagEndpoint {
    /// Transport name: `mdns`, `iroh`, `tailscale` or `metrics`.
    pub transport: String,
    /// The `ip:port` (or long address) peers can use.
    pub address: String,
}

/// The `mesh.tailscale` liveness state, as the daemon last confirmed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagTailscale {
    /// `active`, `stopped`, `uninstalled` or `unknown` (not yet polled).
    pub state: String,
    /// Why the tailnet is stopped (e.g. `NeedsLogin`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Seconds since the last confirmed transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_secs: Option<u64>,
    /// When the daemon confirmed that transition, in seconds since the Unix
    /// epoch. For the state found at its start, when it first confirmed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_unix_secs: Option<u64>,
    /// Confirmed transitions so far.
    #[serde(default)]
    pub transitions: u64,
    /// Peers currently reachable through the tailnet.
    #[serde(default)]
    pub candidates: usize,
}

/// One way a peer can currently be reached.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagPath {
    /// `mdns` (sighting), `iroh` (address book) or `tailscale` (candidate).
    pub transport: String,
    /// Address, when the path has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Human-readable detail (`last seen 3s ago`, ...).
    #[serde(default)]
    pub detail: String,
    /// Measured round trip in milliseconds (only with `probe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// Why the probe failed (only with `probe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_error: Option<String>,
}

/// A trusted peer and every path it is reachable on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagPeer {
    /// Peer id (hex).
    pub peer_id: String,
    /// Display name from the peer store.
    pub display_name: String,
    /// Trust level label from the peer store.
    pub trust: String,
    /// Known paths; empty means no transport currently knows how to reach it.
    pub paths: Vec<DiagPath>,
    /// How remote dispatch would pick a transport for this peer, and which
    /// one it last used. Absent when this node dispatches nothing remotely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<DiagRoute>,
    /// What placement knows about it as a worker. Absent when it is none, and
    /// from an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<DiagWorker>,
}

/// A node as a place for tasks (spec §7.2, §7.3).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiagWorker {
    /// Where the hardware is known from: `report` (the node itself), `mdns`,
    /// `default` (nothing is known: one core) or `local` (this node).
    pub source: String,
    /// What the last question for a report came to: `current`, `unsupported`,
    /// `other-version`, `not-authorized`, `failed`, or `none` (not asked).
    pub report: String,
    /// The seconds since that question ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub question_age_secs: Option<u64>,
    /// The age of the last report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_age_secs: Option<u64>,
    /// CPU cores.
    pub cpu_cores: f32,
    /// Memory; 0 = unknown.
    pub memory_bytes: u64,
    /// The best GPU as text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu: Option<String>,
    /// Vendor of the NPU.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub npu: Option<String>,
    /// `[scheduler] cost` of the node.
    pub cost: f32,
    /// How many tasks it wants to run at once.
    pub task_slots: u32,
    /// How many it ran at the time of the report.
    pub running_tasks: u32,
    /// How many of this node's tasks run there now.
    pub reserved: u32,
    /// The plugins it can run.
    pub plugins: Vec<String>,
    /// Plugin ids that did not fit into the report.
    pub plugins_omitted: u32,
}

/// Transport selection for one peer (spec §6.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagRoute {
    /// Transports dispatch would try, in order (`local`, `tailscale`,
    /// `iroh`); the first that connects carries the request.
    #[serde(default)]
    pub order: Vec<String>,
    /// Transports that would not be tried, each as `transport: reason`.
    #[serde(default)]
    pub skipped: Vec<String>,
    /// The transport the last successful dispatch or stream to this peer
    /// used (the peer record's chosen transport).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<String>,
    /// Seconds since that happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_secs: Option<u64>,
    /// Whether a per-peer override (`[mesh.overrides]`) decides the order.
    #[serde(default)]
    pub overridden: bool,
    /// Transports whose last try for this peer got no answer: no connection,
    /// or nothing came back. Probes are not counted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unanswered: Vec<String>,
}

/// Result of the `diag/mesh` RPC method.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagMeshResult {
    /// This node's peer id (hex).
    pub local_peer_id: String,
    /// This node's display name.
    pub local_display_name: String,
    /// `[mesh] transports` as configured.
    pub transports_configured: Vec<String>,
    /// Transports that actually started.
    pub transports_active: Vec<String>,
    /// Local endpoint addresses.
    pub endpoints: Vec<DiagEndpoint>,
    /// Tailnet liveness; absent when `mesh.tailscale` is not running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale: Option<DiagTailscale>,
    /// Paired peers (trusted ones and observers, not revoked ones).
    pub peers: Vec<DiagPeer>,
    /// mDNS sightings of peers that are *not* trusted.
    #[serde(default)]
    pub untrusted_sightings: usize,
    /// Another host on the LAN holds this node's mDNS name, so no peer finds
    /// this node over `mesh.local`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mdns_name_contested: bool,
    /// Whether `probe` was requested.
    #[serde(default)]
    pub probed: bool,
    /// Why the peer allowlist (`peers.toml`) cannot be used; every peer is
    /// refused then, and `peers` is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_store_error: Option<String>,
    /// This node as a place for tasks. Absent from an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_worker: Option<DiagWorker>,
}

/// Parameters for the `perms/list` RPC method.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PermsListParams {
    /// Only this plugin (full id); every loaded plugin when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
}

/// Result of the `perms/list` RPC method: every loaded plugin's declared
/// capabilities and where each stands with the broker (spec §4.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermsListResult {
    /// One entry per plugin, sorted by id.
    pub plugins: Vec<PluginPerms>,
}

/// One plugin's capabilities, as `entangle perms list` shows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginPerms {
    /// Full plugin id.
    pub plugin_id: String,
    /// The plugin's effective tier (1..=5).
    pub effective_tier: u8,
    /// Every capability the manifest declares, in manifest order.
    pub capabilities: Vec<CapabilityGrantInfo>,
}

/// One declared capability and its broker state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityGrantInfo {
    /// Manifest key: `storage.local`, `net.wan`, `storage.share.photos`, ...
    pub capability: String,
    /// Declared parameters, e.g. `scope=plugin mode=rw` or
    /// `hosts=api.example.com:443`; empty when the capability takes none.
    #[serde(default)]
    pub params: String,
    /// `granted`, `denied` (operator policy or tier ceiling), `revoked`
    /// (`perms revoke`, until the plugin is reloaded) or `not-granted`.
    pub state: String,
    /// Outstanding broker grant ids (`granted` only).
    #[serde(default)]
    pub grant_ids: Vec<u64>,
    /// The same grants with the way each was given (`granted` only). Empty
    /// when the daemon is older than this field.
    #[serde(default)]
    pub grants: Vec<GrantDetail>,
    /// Why the capability is denied (`denied` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl CapabilityGrantInfo {
    /// Set the scope of every grant that the daemon left out because it is
    /// the same as [`params`](Self::params).
    pub fn fill_scopes(&mut self) {
        for g in &mut self.grants {
            if g.scope.is_none() {
                g.scope = Some(self.params.clone());
            }
        }
    }
}

/// One outstanding grant of a capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantDetail {
    /// Broker grant id, also in [`CapabilityGrantInfo::grant_ids`].
    pub grant_id: u64,
    /// How the grant was given: `load`, `fetch`, `capability-token` or
    /// `host`. A newer daemon may send other names.
    pub method: String,
    /// What the grant covers. Left out on the wire when it equals
    /// [`CapabilityGrantInfo::params`], because a plugin can hold many grants
    /// of one capability with a long list of hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// Parameters for the `perms/revoke` RPC method.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermsRevokeParams {
    /// Full plugin id.
    pub plugin_id: String,
    /// Manifest key of the capability to revoke (`net.wan`, ...).
    pub capability: String,
}

/// Result of the `perms/revoke` RPC method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermsRevokeResult {
    /// Broker grant ids withdrawn by this call (empty when it was already
    /// revoked).
    pub withdrawn: Vec<u64>,
    /// The plugin the capability was revoked from: the id requested, or —
    /// when that id was replaced by a hot reload — the version answering for
    /// it now. Absent from daemons that predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
}

/// Result of the `trust/apply-revocations` RPC method, which has no
/// parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustApplyRevocationsResult {
    /// Fingerprints (hex) of every publisher key revoked now, sorted.
    pub revoked: Vec<String>,
    /// Ids of the plugins this call unloaded.
    pub unloaded: Vec<String>,
    /// Ids of plugins of revoked keys that were unloaded or replaced before
    /// and still have running calls.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub draining: Vec<String>,
    /// How long calls still running on all of these may go on, at most,
    /// before they are stopped.
    pub grace_ms: u64,
}

/// Method name constants — kept in sync between client and server.
pub mod method {
    /// `version` — return daemon / runtime / types version strings.
    pub const VERSION: &str = "version";
    /// `time` — daemon's view of wall-clock UNIX epoch milliseconds.
    pub const TIME: &str = "time";
    /// `plugins/list` — list loaded plugin ids.
    pub const PLUGINS_LIST: &str = "plugins/list";
    /// `plugins/load` — load a plugin from a directory path.
    pub const PLUGINS_LOAD: &str = "plugins/load";
    /// `plugins/unload` — unload a plugin by id.
    pub const PLUGINS_UNLOAD: &str = "plugins/unload";
    /// `plugins/invoke` — invoke a plugin (daemon support planned).
    pub const PLUGINS_INVOKE: &str = "plugins/invoke";
    /// `mesh/peers` — list peers seen on the mesh.
    pub const MESH_PEERS: &str = "mesh/peers";
    /// `mesh/status` — local mesh state: own peer id, transports, counts.
    pub const MESH_STATUS: &str = "mesh/status";
    /// `compute/dispatch` — dispatch a one-shot task via the scheduler.
    pub const COMPUTE_DISPATCH: &str = "compute/dispatch";
    /// `security/plan-max-tier` — list the loaded plugins a new
    /// `[security] max_tier_allowed` would affect, changing nothing.
    pub const SECURITY_PLAN_MAX_TIER: &str = "security/plan-max-tier";
    /// `security/apply-max-tier` — apply a new tier ceiling at runtime,
    /// unloading plugins above it when asked to.
    pub const SECURITY_APPLY_MAX_TIER: &str = "security/apply-max-tier";
    /// `security/cancel-max-tier` — record that the operator cancelled a
    /// ceiling lowering (`ENTANGLE-I0216`).
    pub const SECURITY_CANCEL_MAX_TIER: &str = "security/cancel-max-tier";
    /// `metrics/export` — the Prometheus exposition of the daemon's registry.
    pub const METRICS_EXPORT: &str = "metrics/export";
    /// `diag/mesh` — mesh triage report (transports, endpoints, peer paths).
    pub const DIAG_MESH: &str = "diag/mesh";
    /// `perms/list` — declared capabilities and their grant state per plugin.
    pub const PERMS_LIST: &str = "perms/list";
    /// `perms/revoke` — revoke a loaded plugin's capability (spec §4.6).
    pub const PERMS_REVOKE: &str = "perms/revoke";
    /// `trust/apply-revocations` — read the set of revoked publisher keys
    /// again and unload their plugins.
    pub const TRUST_APPLY_REVOCATIONS: &str = "trust/apply-revocations";
    /// `logs/read` — read (and, with `wait_ms`, long-poll) a plugin's or
    /// subsystem's in-memory log buffer (spec §9.6).
    pub const LOGS_READ: &str = "logs/read";
    /// `trace/get` — the recorded spans of one task or trace (spec §9.6).
    pub const TRACE_GET: &str = "trace/get";

    /// Every method above: the set the daemon routes, and the set its
    /// `entangle_rpc_requests_total{method}` label may take (the
    /// observability catalogue's `RPC_METHODS` must list exactly these).
    pub const ALL: &[&str] = &[
        VERSION,
        TIME,
        PLUGINS_LIST,
        PLUGINS_LOAD,
        PLUGINS_UNLOAD,
        PLUGINS_INVOKE,
        MESH_PEERS,
        MESH_STATUS,
        COMPUTE_DISPATCH,
        SECURITY_PLAN_MAX_TIER,
        SECURITY_APPLY_MAX_TIER,
        SECURITY_CANCEL_MAX_TIER,
        METRICS_EXPORT,
        DIAG_MESH,
        PERMS_LIST,
        PERMS_REVOKE,
        TRUST_APPLY_REVOCATIONS,
        LOGS_READ,
        TRACE_GET,
    ];
}

/// Parameters of `security/plan-max-tier` and `security/cancel-max-tier`.
#[derive(Debug, Serialize, Deserialize)]
pub struct MaxTierParams {
    /// The requested ceiling (1..=5).
    pub max_tier: u8,
}

/// One plugin that a lowered ceiling affects: a loaded one it would unload,
/// or a version that is not loaded any more but still runs calls.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AffectedPlugin {
    /// Plugin id.
    pub plugin_id: String,
    /// Its effective tier (1..=5).
    pub tier: u8,
    /// True for a native subprocess, false for a Wasm component.
    pub native: bool,
    /// Seconds since it was loaded.
    pub uptime_secs: u64,
    /// True for a version that a hot reload replaced, or that is being
    /// unloaded, while calls still run on it: they would be stopped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
}

/// Result of `security/plan-max-tier`.
#[derive(Debug, Serialize, Deserialize)]
pub struct MaxTierPlan {
    /// The ceiling currently in force.
    pub current: u8,
    /// The requested ceiling.
    pub requested: u8,
    /// Loaded plugins above the requested ceiling, and versions above it
    /// that still run calls (empty when raising).
    pub affected: Vec<AffectedPlugin>,
    /// Whether the daemon saves a new ceiling in its `config.toml` before
    /// it applies it. Absent (`false`) in the answer of a daemon that leaves
    /// this to the client.
    #[serde(default)]
    pub saves: bool,
}

/// Parameters of `security/cancel-max-tier`.
#[derive(Debug, Serialize, Deserialize)]
pub struct MaxTierCancelParams {
    /// The ceiling that was requested and is now cancelled (1..=5).
    pub max_tier: u8,
    /// `config.toml` was edited by hand: if it holds `max_tier`, put the
    /// ceiling in force back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub revert: bool,
}

/// Result of `security/cancel-max-tier`.
#[derive(Debug, Serialize, Deserialize)]
pub struct MaxTierCancelled {
    /// Whether `config.toml` was changed back.
    pub reverted: bool,
}

/// Parameters of `security/apply-max-tier`.
#[derive(Debug, Serialize, Deserialize)]
pub struct MaxTierApplyParams {
    /// The new ceiling (1..=5).
    pub max_tier: u8,
    /// Unload plugins above the new ceiling, and stop calls still running on
    /// versions above it. When `false` and any exist, the call fails and
    /// changes nothing — the daemon never does this silently.
    pub unload: bool,
    /// The plugin ids the operator was shown and agreed to unload. When set,
    /// any other plugin above the new ceiling (e.g. loaded while the prompt
    /// waited) makes the call fail with `ENTANGLE-E0758`, changing nothing.
    /// Absent: every plugin above the ceiling may be unloaded
    /// (`--force-unload`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<Vec<String>>,
    /// How long running calls and streams of the unloaded plugins may finish
    /// before they are stopped, in milliseconds, for all of them together;
    /// at most [`MAX_DRAIN_MS`]. Absent: the daemon's default (10 s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_ms: Option<u64>,
}

/// Result of `security/apply-max-tier`.
#[derive(Debug, Serialize, Deserialize)]
pub struct MaxTierApplied {
    /// Ceiling before the call.
    pub old: u8,
    /// Ceiling now in force.
    pub new: u8,
    /// Ids of the plugins unloaded to honour it.
    pub unloaded: Vec<String>,
    /// What became of the calls running on them, and on versions above the
    /// new ceiling that a hot reload had replaced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drains: Vec<PluginDrain>,
    /// Whether the daemon recorded the change in the durable trail
    /// (`audit.log`), which it does before it waits for running calls. Absent
    /// (`false`): it could not, or it leaves this to the client.
    #[serde(default)]
    pub audited: bool,
}

// ── logs/read ───────────────────────────────────────────────────────────────

/// Longest long-poll the daemon honours, in milliseconds. A larger
/// `wait_ms` is clamped to this.
pub const LOGS_MAX_WAIT_MS: u64 = 30_000;

/// Parameters of `logs/read`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogsReadParams {
    /// A subsystem (`scheduler`, `mesh`, `gateway`, `daemon`), a full plugin
    /// id, or a plugin name that matches exactly one plugin.
    pub source: String,
    /// Absent: the newest matching lines (tail). Present: matching lines with
    /// a sequence number greater than this (the previous page's
    /// `next_cursor`), oldest first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<u64>,
    /// Minimum level: `trace`, `debug`, `info`, `warn` or `error`. Absent: all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    /// Keep lines whose event name equals this (`StalledEvent`) or whose
    /// message, target or a field value contains it (case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Keep lines at most this many milliseconds old.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<u64>,
    /// At most this many lines (default 200, at most 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// With `after`: when nothing newer matches, hold the request open up to
    /// this many milliseconds (at most [`LOGS_MAX_WAIT_MS`]) for a line that
    /// does. Zero or absent: answer at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

/// One log line on the wire.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogLineWire {
    /// Sequence number (the cursor unit).
    pub seq: u64,
    /// Milliseconds since the Unix epoch.
    pub unix_ms: u64,
    /// `trace`, `debug`, `info`, `warn` or `error`.
    pub level: String,
    /// The `tracing` target.
    pub target: String,
    /// The event name (`StalledEvent`), when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    /// The message (secrets redacted).
    pub message: String,
    /// Other fields, in order (secrets redacted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<(String, String)>,
}

/// Result of `logs/read`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsReadResult {
    /// The resolved source: a subsystem name or a full plugin id.
    pub source: String,
    /// Matching lines, oldest first.
    pub lines: Vec<LogLineWire>,
    /// Pass as `after` in the next call.
    pub next_cursor: u64,
    /// More matching lines are waiting than fit in this page.
    #[serde(default)]
    pub more: bool,
    /// Lines between the caller's cursor and the oldest line still buffered
    /// were evicted before they could be read.
    #[serde(default)]
    pub truncated: bool,
}

// ── trace/get ───────────────────────────────────────────────────────────────

/// Parameters of `trace/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceGetParams {
    /// A task id (UUID, any spelling) or a 32-hex-digit trace id.
    pub id: String,
}

/// An event recorded on a span.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SpanEventWire {
    /// Milliseconds since the Unix epoch.
    pub unix_ms: u64,
    /// The event message.
    pub name: String,
    /// The event's fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<(String, String)>,
}

/// One recorded span.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SpanWire {
    /// 16 hex digits.
    pub span_id: String,
    /// The parent's span id, when it has one (it may be on another node, or
    /// not finished yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    /// The span name (`task.dispatch`, `remote.dispatch`, `plugin.invoke`, ...).
    pub name: String,
    /// `internal`, `server` or `client`.
    pub kind: String,
    /// Start, in nanoseconds since the Unix epoch.
    pub start_unix_nanos: u64,
    /// Duration in microseconds.
    pub duration_us: u64,
    /// `unset`, `ok` or `error`.
    pub status: String,
    /// The error message when `status` is `error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_message: Option<String>,
    /// Recorded fields (secrets redacted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<(String, String)>,
    /// Warnings and errors recorded inside the span.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<SpanEventWire>,
}

/// One trace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceWire {
    /// 32 hex digits.
    pub trace_id: String,
    /// Spans, ordered by start time.
    pub spans: Vec<SpanWire>,
    /// Spans of this trace the store had no room for.
    #[serde(default)]
    pub dropped_spans: u64,
    /// Parts of this trace that live on other nodes, in words.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_hints: Vec<String>,
}

/// Result of `trace/get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceGetResult {
    /// The id as asked for.
    pub id: String,
    /// Every held trace that mentions it (a task can have more than one:
    /// its dispatch, and a later spot-check re-run), the fullest first.
    pub traces: Vec<TraceWire>,
}
