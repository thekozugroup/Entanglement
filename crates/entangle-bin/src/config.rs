//! Daemon configuration — mirrors the CLI's `~/.entangle/config.toml` schema.
//!
//! The `[mesh]` and `[security]` sections MUST stay field-for-field compatible
//! with `entangle-cli`'s `Config` (`crates/entangle-cli/src/config.rs`): the
//! CLI writes the file, the daemon reads it. The round-trip test at the bottom
//! of this file pins the shared shape so the two schemas cannot silently
//! drift. The `[runtime]` section is daemon-only tuning.
//!
//! Every section uses `deny_unknown_fields`, so a stale or typo'd key is a
//! loud startup error instead of a silently ignored setting.

use crate::native_limits::NativeSection;
use entangle_types::tier::Tier;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Top-level daemon configuration (deserialized from `~/.entangle/config.toml`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// `[node]` — this device (see [`NodeSection`]).
    pub node: NodeSection,
    /// Runtime-specific tuning knobs (daemon-only section).
    pub runtime: RuntimeConfig,
    /// Mesh transport configuration (shared with the CLI schema).
    pub mesh: MeshConfig,
    /// Security policy (shared with the CLI schema).
    pub security: SecurityConfig,
    /// Cross-node scheduler settings (daemon-only section).
    ///
    /// Inert unless `[mesh] transports` contains `"iroh"`, so a config
    /// written by an older CLI — which omits this section entirely — leaves
    /// the daemon single-machine, exactly as before.
    pub scheduler: SchedulerConfig,
    /// `[compute]` — trusted executors, refused metrics and custom resources
    /// (daemon-only section).
    pub compute: crate::compute_config::ComputeSection,
    /// `[wrappers]` — written by `entangle wrapper enable|disable`; the
    /// daemon ignores it (it is the shell shim's opt-in record).
    pub wrappers: WrappersSection,
    /// `[plugins]` — operator state about plugins (see [`PluginsSection`]).
    pub plugins: PluginsSection,
    /// `[agent]` — sessions of `entangle agent run`; the daemon ignores it.
    pub agent: AgentSection,
    /// `[native]` — limits of native plugins (shared with the CLI schema).
    #[serde(skip_serializing_if = "NativeSection::is_default")]
    pub native: NativeSection,
    /// Prometheus `/metrics` endpoint (daemon-only section; off by default).
    pub metrics: MetricsSection,
    /// Tracing export (daemon-only section; off by default).
    pub telemetry: TelemetrySection,
    /// In-memory log ring buffers behind `entangle logs` (daemon-only section).
    pub logs: LogsSection,
    /// Trust policy for remote requests and for plugins (daemon-only section).
    #[serde(deserialize_with = "de_trust")]
    pub trust: TrustSection,
}

/// `[node]` — this device (spec §9.4).
///
/// ```toml
/// [node]
/// label = "alice-laptop"   # shown to peers when pairing and in mDNS
/// ```
///
/// `label` is the human-readable device label `entangle init` asks for. The
/// daemon advertises it (mDNS, `entangle diag mesh`) and `entangle pair`
/// shows it to the other device (spec §6.3 step 2); absent, both fall back
/// to the host name. It is at most [`MAX_LABEL_LEN`] bytes, not blank and
/// without control characters, validated when the file is loaded.
///
/// *Deviation (spec §9.4):* the spec's `data_dir` and `identity` keys are
/// not supported — every command and the daemon resolve their files under
/// `~/.entangle` directly — and fail the load with a message saying so,
/// rather than as an unknown key.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct NodeSection {
    /// Human-readable device label.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "de_label")]
    pub label: Option<String>,
    /// Not supported (spec §9.4 deviation); present only to explain so.
    #[serde(
        skip_serializing,
        deserialize_with = "de_unsupported_data_dir",
        rename = "data_dir"
    )]
    pub data_dir: Option<()>,
    /// Not supported (spec §9.4 deviation); present only to explain so.
    #[serde(
        skip_serializing,
        deserialize_with = "de_unsupported_identity",
        rename = "identity"
    )]
    pub identity: Option<()>,
}

/// Longest accepted `[node] label`, in bytes (what pairing accepts from the
/// other device, too).
pub const MAX_LABEL_LEN: usize = 64;

/// Check a device label: not blank, at most [`MAX_LABEL_LEN`] bytes, no
/// control characters.
pub fn check_label(label: &str) -> Result<(), String> {
    if label.trim().is_empty() {
        return Err("[node] label must not be blank".into());
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(format!(
            "[node] label is {} bytes; at most {MAX_LABEL_LEN} are allowed",
            label.len()
        ));
    }
    if label.chars().any(char::is_control) {
        return Err("[node] label must not contain control characters".into());
    }
    Ok(())
}

fn de_label<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let s = String::deserialize(d)?;
    check_label(&s).map_err(serde::de::Error::custom)?;
    Ok(Some(s))
}

fn unsupported_node_key<'de, D: serde::Deserializer<'de>>(
    d: D,
    key: &str,
) -> Result<Option<()>, D::Error> {
    serde::de::IgnoredAny::deserialize(d)?;
    Err(serde::de::Error::custom(format!(
        "[node] {key} is not supported: Entanglement keeps its files in ~/.entangle \
         (set HOME to relocate them); remove the key"
    )))
}

fn de_unsupported_data_dir<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<()>, D::Error> {
    unsupported_node_key(d, "data_dir")
}

fn de_unsupported_identity<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<()>, D::Error> {
    unsupported_node_key(d, "identity")
}

impl Config {
    /// The configured device label, if any.
    pub fn node_label(&self) -> Option<&str> {
        self.node.label.as_deref()
    }

    /// The checks the daemon makes on a parsed file before it starts
    /// anything (beyond those `toml::from_str` already makes): the OTLP
    /// exporter settings, the log buffer settings, the metrics listen address
    /// (when enabled), the limits of native plugins, the inference server
    /// (when enabled), the transport routing policy, the `[compute]` values,
    /// the addresses in `[scheduler]`, and the `mesh.tailscale` settings.
    ///
    /// `entangle config set`, `config validate`, `doctor` and the daemon's own
    /// start all run this, so they accept the same files.
    pub fn validate(&self) -> anyhow::Result<()> {
        use anyhow::Context as _;
        self.telemetry
            .otel_config()
            .context("[telemetry.otlp] is invalid")?;
        self.logs
            .log_config()
            .map_err(anyhow::Error::msg)
            .context("[logs] is invalid")?;
        if self.metrics.enabled {
            crate::metrics_server::resolve_listen(&self.metrics).context("[metrics] is invalid")?;
        }
        self.native.check()?;
        self.runtime
            .inference
            .adapter()
            .context("[runtime.inference] is invalid")?;
        self.mesh
            .route_policy()
            .context("[mesh] preferred / [mesh.overrides]")?;
        self.compute.policy()?;
        self.scheduler.bind_addrs(false)?;
        for entry in &self.scheduler.peers {
            entangle_mesh_iroh::parse_node_addr(entry)
                .with_context(|| format!("[scheduler] peers: {entry:?}"))?;
        }
        crate::tailscale::build_config(&self.mesh, entangle_peers::PeerStore::new())?;
        Ok(())
    }
}

/// `[trust]` — how this node authorises work peers send it.
///
/// ```toml
/// [trust]
/// require_capability_tokens = true   # default; `false` only while migrating
/// ```
///
/// With `true` (the default, fail closed), every remote task frame and
/// stream `Open` must carry a valid per-request capability token (spec
/// §6.1.1, §6.3 step 4) on top of passing the peer allowlist; a request
/// without one is refused with `ENTANGLE-E0450`, which tells the sender to
/// re-pair. With `false`, a request **without** a token from an allowlisted
/// peer is accepted — the daemon warns at startup and counts each one
/// (`entangle_remote_capability_checks_total{outcome="tokenless_accepted"}`)
/// — so peers paired before tokens existed keep working until they re-pair;
/// a request that **does** carry a token is still fully verified.
///
/// The section also holds the optional cosign requirement for plugins
/// (spec §3.6):
///
/// ```toml
/// [trust]
/// require_cosign = true              # default false
/// cosign_identity = 'https://github\.com/alice/.*/release\.yml@refs/tags/v.*'
/// cosign_issuer = 'https://token\.actions\.githubusercontent\.com'
/// # cosign_program = "/usr/local/bin/cosign"   # default: `cosign` in PATH
/// ```
///
/// With it, a plugin is installed and loaded only if it carries a cosign
/// signature whose certificate identity and OIDC issuer match the two regular
/// expressions, each as a whole. A missing program, a missing signature and
/// one by somebody else all refuse the plugin. The Ed25519 publisher
/// signature is required with and without this setting. A section that turns
/// the requirement on without naming an identity and an issuer does not
/// parse (`ENTANGLE-E0233`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TrustSection {
    /// Refuse remote requests that carry no capability token.
    pub require_capability_tokens: bool,
    /// Refuse plugins without an acceptable cosign signature.
    pub require_cosign: bool,
    /// Regular expression for the whole certificate identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cosign_identity: Option<String>,
    /// Regular expression for the whole OIDC issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cosign_issuer: Option<String>,
    /// The `cosign` program: a name in `PATH`, or an absolute path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cosign_program: Option<PathBuf>,
}

impl Default for TrustSection {
    fn default() -> Self {
        Self {
            require_capability_tokens: true,
            require_cosign: false,
            cosign_identity: None,
            cosign_issuer: None,
            cosign_program: None,
        }
    }
}

impl TrustSection {
    /// The cosign requirement, `None` when it is off. Missing patterns stay
    /// empty, and such a policy refuses every plugin.
    pub fn cosign_policy(&self) -> Option<entangle_signing::CosignPolicy> {
        self.require_cosign.then(|| {
            let mut policy = entangle_signing::CosignPolicy::new(
                self.cosign_identity.clone().unwrap_or_default(),
                self.cosign_issuer.clone().unwrap_or_default(),
            );
            if let Some(program) = &self.cosign_program {
                policy.program = program.clone();
            }
            policy
        })
    }

    /// The `[trust]` section of the config file text `text`, checked as the
    /// daemon checks it. Other sections are not looked at. For the CLI, which
    /// applies the cosign requirement when it installs a plugin.
    pub fn from_config_text(text: &str) -> anyhow::Result<Self> {
        #[derive(Deserialize)]
        struct Only {
            #[serde(default, deserialize_with = "de_trust")]
            trust: TrustSection,
        }
        Ok(toml::from_str::<Only>(text)?.trust)
    }
}

fn de_trust<'de, D: serde::Deserializer<'de>>(d: D) -> Result<TrustSection, D::Error> {
    let section = TrustSection::deserialize(d)?;
    if let Some(policy) = section.cosign_policy() {
        policy.check().map_err(serde::de::Error::custom)?;
    }
    Ok(section)
}

/// `[wrappers]` section (CLI-owned; accepted so the daemon still starts).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WrappersSection {
    /// Opt-in record for the shell shim (spec §8.3 item 2).
    pub install: bool,
}

/// `[plugins]` section.
///
/// `disabled` is written by the max-tier lowering workflow (spec §9.4.1
/// step 4) and by `entangle plugins disable`. The kernel refuses to load a
/// listed id (`ENTANGLE-E0759`), and so does the submitter's metric registry
/// for a metric package; the daemon re-reads this list before each
/// `plugins/load` and metric load, so `entangle plugins enable <id>` takes
/// effect without a restart.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PluginsSection {
    /// Plugin ids unloaded and disabled by a tier-ceiling lowering.
    pub disabled: Vec<String>,
}

/// `[agent]` section (CLI-owned; accepted so the daemon still starts).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentSection {
    /// Hosts that agent sessions may reach. The CLI checks the entries.
    pub allow_hosts: Vec<String>,
    /// CPU time of a session in seconds. The CLI checks the range.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cpu_time_secs: Option<i64>,
    /// Processes and threads of a session. The CLI checks the range.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<i64>,
    /// Whether every session gets a control group.
    pub cgroup: bool,
}

/// `[metrics]` — the Prometheus scrape endpoint (spec §9.6).
///
/// ```toml
/// [metrics]
/// enabled = true
/// listen = "127.0.0.1:9464"
/// # allow_non_loopback = true   # required for any non-loopback address
/// ```
///
/// The endpoint is unauthenticated, so it is loopback-only unless the
/// operator explicitly opts in with `allow_non_loopback = true` (and then
/// should firewall it). `listen` must be an IP literal and port.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsSection {
    /// Serve `GET /metrics`. Off by default.
    pub enabled: bool,
    /// `ip:port` to listen on.
    pub listen: String,
    /// Permit a non-loopback `listen` address.
    pub allow_non_loopback: bool,
}

impl Default for MetricsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: crate::metrics_server::DEFAULT_LISTEN.to_owned(),
            allow_non_loopback: false,
        }
    }
}

/// `[telemetry]` — tracing export.
///
/// ```toml
/// [telemetry.otlp]
/// enabled = true
/// endpoint = "http://localhost:4318"   # OTLP/HTTP (JSON); 4317 is gRPC
/// service_name = "entangled"
/// # include_plugin_output = true     # also send what plugins print
/// ```
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetrySection {
    /// OTLP/HTTP trace exporter.
    pub otlp: OtlpSection,
    /// The in-memory span store behind `entangle trace task` (always on).
    pub trace_store: TraceStoreSection,
}

/// `[telemetry.trace_store]` — bounds of the in-memory span store.
///
/// ```toml
/// [telemetry.trace_store]
/// max_spans = 10000      # whole traces are evicted beyond either bound,
/// max_traces = 2000      # finished task-less ones (RPC calls) first
/// ```
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TraceStoreSection {
    /// Spans kept in total (clamped to 64..=1 000 000).
    pub max_spans: usize,
    /// Traces kept at once (clamped to 1..=1 000 000).
    pub max_traces: usize,
}

impl Default for TraceStoreSection {
    fn default() -> Self {
        Self {
            max_spans: entangle_observability::traces::TraceConfig::DEFAULT_SPANS,
            max_traces: entangle_observability::traces::TraceConfig::DEFAULT_TRACES,
        }
    }
}

impl TraceStoreSection {
    /// The store configuration.
    pub fn trace_config(&self) -> entangle_observability::traces::TraceConfig {
        entangle_observability::traces::TraceConfig {
            max_spans: self.max_spans,
            max_traces: self.max_traces,
        }
    }
}

/// `[logs]` — the per-plugin and per-subsystem ring buffers `entangle logs`
/// reads.
///
/// ```toml
/// [logs]
/// lines_per_source = 1000   # per plugin and per subsystem (16..=100000)
/// max_plugin_sources = 128  # plugins with their own buffer at once
/// capture_level = "info"    # trace | debug | info | warn | error
/// ```
///
/// The buffers are memory only: they start empty when the daemon starts and
/// are not written to disk.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct LogsSection {
    /// Lines kept per buffer.
    pub lines_per_source: usize,
    /// Plugin buffers kept at once; the one written to longest ago is
    /// dropped for a new plugin.
    pub max_plugin_sources: usize,
    /// Events below this level are not buffered.
    pub capture_level: String,
}

impl Default for LogsSection {
    fn default() -> Self {
        let d = entangle_observability::logs::LogConfig::default();
        Self {
            lines_per_source: d.lines_per_source,
            max_plugin_sources: d.max_plugin_sources,
            capture_level: d.capture_level.as_str().to_owned(),
        }
    }
}

impl LogsSection {
    /// The hub configuration; an unknown `capture_level` is an error so a
    /// typo stops the daemon at startup instead of silently capturing less.
    pub fn log_config(&self) -> Result<entangle_observability::logs::LogConfig, String> {
        let capture_level = entangle_observability::logs::LogLevel::parse(&self.capture_level)
            .ok_or_else(|| {
                format!(
                    "[logs] capture_level = {:?} is not one of trace, debug, info, warn, error",
                    self.capture_level
                )
            })?;
        Ok(entangle_observability::logs::LogConfig {
            lines_per_source: self.lines_per_source,
            max_plugin_sources: self.max_plugin_sources,
            capture_level,
        })
    }
}

/// `[telemetry.otlp]` — see [`TelemetrySection`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct OtlpSection {
    /// Export spans. Off by default.
    pub enabled: bool,
    /// OTLP/HTTP base endpoint; spans go to `<endpoint>/v1/traces`.
    pub endpoint: String,
    /// `service.name` resource attribute.
    pub service_name: String,
    /// Send the lines plugins print and the text of errors that can quote a
    /// plugin. Off by default (spec §9.4: telemetry never carries plugin
    /// payload).
    pub include_plugin_output: bool,
}

impl Default for OtlpSection {
    fn default() -> Self {
        let d = entangle_observability::OtelConfig::default();
        Self {
            enabled: false,
            endpoint: d.endpoint,
            service_name: d.service_name,
            include_plugin_output: false,
        }
    }
}

impl TelemetrySection {
    /// The exporter configuration, or `None` when export is off. Validates
    /// the endpoint and service name (`ENTANGLE-E0651`/`E0652`) so a typo
    /// stops the daemon at startup.
    pub fn otel_config(
        &self,
    ) -> Result<Option<entangle_observability::OtelConfig>, entangle_observability::OtelError> {
        if !self.otlp.enabled {
            return Ok(None);
        }
        let cfg = entangle_observability::OtelConfig {
            endpoint: self.otlp.endpoint.clone(),
            service_name: self.otlp.service_name.clone(),
            include_plugin_output: self.otlp.include_plugin_output,
            ..Default::default()
        };
        entangle_observability::otel::validate(&cfg)?;
        Ok(Some(cfg))
    }
}

/// Cross-node scheduler settings (daemon-only).
///
/// `bind`, `peers`, `relay`, `relay_urls` and `port_mapping` configure the QUIC
/// endpoint of the `"local"` and `"iroh"` transports ([`crate::mesh_iroh`]). It
/// serves work to peers in the allowlist and sends work to them. With only `"local"`
/// in `[mesh] transports`, all but `bind` have no effect: work goes to peers
/// on the LAN, never through a relay.
///
/// ```toml
/// [mesh]
/// transports = ["local", "iroh"]
///
/// [scheduler]
/// bind = "0.0.0.0:0"
/// peers = ["<pubkey-hex>@192.0.2.7:41641"]
/// spot_check_probability = 0.01     # Layer-2 spot-checks (spec §7.5); 0 disables
/// spot_check_max_concurrent = 4
/// speculation = "off"               # backup copies of stragglers (spec §7.6): off | fixed | median
/// speculation_delay_ms = 10000      # fixed: start a backup after this long
/// speculation_factor = 3.0          # median: ... after this multiple of the plugin's median
/// speculation_min_samples = 5       # median: durations needed first
/// speculation_floor_ms = 1000       # median: never earlier than this
/// rtt_probe_interval_secs = 60      # measured worker RTT for placement; 0 disables
/// task_slots = 0                    # tasks at once; 0 = one per CPU core
/// cost = 1.0                        # 0 to 1000: higher is chosen later
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SchedulerConfig {
    /// UDP address for the QUIC endpoint, or a list of one IPv4 and one IPv6
    /// address. Port 0 picks a free port each time the endpoint starts. See
    /// [`SchedulerConfig::bind_addrs`] for the default.
    #[serde(skip_serializing_if = "BindAddrs::is_default")]
    pub bind: BindAddrs,
    /// Long addresses (`<pubkey-hex>@host:port`, with `?relay=<url>` for a
    /// peer that is connected to a relay) of peers this node may dispatch
    /// work to.
    ///
    /// An entry is used only if that peer is *also* trusted in the peer
    /// store, so listing an address here does not by itself grant anything.
    pub peers: Vec<String>,
    /// Whether relay servers may be used for peers without a direct path.
    /// With `true` (the default) the endpoint keeps a connection to one
    /// relay, whose operator sees this node's IP address and public key, and
    /// the peer, time and size of what it relays, but not its content. With
    /// `false` no relay is contacted.
    pub relay: bool,
    /// The relays to use, as `https://` URLs. Empty (the default): the public
    /// relays of n0, the company behind iroh. Validated when the file is
    /// loaded.
    #[serde(deserialize_with = "de_relay_urls")]
    pub relay_urls: Vec<String>,
    /// Whether to ask the router of the local network (UPnP, PCP, NAT-PMP) to
    /// forward a public UDP port to the endpoint, so that peers elsewhere can
    /// reach it directly. Used only while the `iroh` transport is active; a
    /// node that uses the LAN only never asks. Default `true`.
    pub port_mapping: bool,
    /// Layer-2 spot-checks (spec §7.5): the probability, in `[0, 1]`, that an
    /// accepted `Deterministic` or `SemanticEquivalent` task is re-run on an
    /// executor that produced none of its replicas and compared with the
    /// accepted output. Default `0.01` (the spec's 1 %); `0` disables them,
    /// `1` checks every eligible task. Validated when the file is loaded.
    #[serde(deserialize_with = "de_probability")]
    pub spot_check_probability: f64,
    /// Most spot-checks running at once, from 1 to
    /// `entangle_scheduler::spot_check::MAX_CONCURRENT_LIMIT` (1024); a
    /// sampled task that finds them all busy is skipped and counted, never
    /// queued. Validated when the file is loaded.
    #[serde(deserialize_with = "de_concurrency")]
    pub spot_check_max_concurrent: usize,
    /// Speculative backup copies of slow remote attempts (spec §7.6):
    /// `off` (the default — a backup is a second execution of the task on
    /// another machine, which an operator should opt into), `fixed` (a
    /// backup once an attempt has run `speculation_delay_ms`) or `median`
    /// (once it has run `speculation_factor` times the median duration of
    /// that plugin's recent successful attempts on this node).
    pub speculation: SpeculationMode,
    /// `fixed`: how long an attempt runs before a backup starts (ms, ≥ 1).
    #[serde(deserialize_with = "de_positive_ms")]
    pub speculation_delay_ms: u64,
    /// `median`: the multiple of the median (finite, > 1).
    #[serde(deserialize_with = "de_factor")]
    pub speculation_factor: f64,
    /// `median`: successful durations needed before the median is used.
    pub speculation_min_samples: usize,
    /// `median`: the earliest a backup may start (ms).
    pub speculation_floor_ms: u64,
    /// Seconds between rounds of round-trip-time probes to the live workers
    /// (spec §7.3: placement's link quality is measured locally); at most 16
    /// workers per round, 4 at a time. `0` disables the probes: placement
    /// then uses the advertised constants (5 ms LAN, 20 ms tailnet).
    pub rtt_probe_interval_secs: u64,
    /// How many tasks this node wants to run at once, told to peers and used
    /// for its own placement: a node without a free slot is chosen last. `0`
    /// (the default): one per whole CPU core. At most 4096. It is advice; no
    /// task is refused because of it. Validated when the file is loaded.
    #[serde(deserialize_with = "de_task_slots")]
    pub task_slots: u32,
    /// The cost of running work on this node, from 0 to 1000 (default 1): a
    /// node with a higher cost is chosen later. Validated when the file is
    /// loaded.
    #[serde(deserialize_with = "de_cost")]
    pub cost: f32,
}

impl SchedulerConfig {
    /// The addresses in `bind`, IPv4 first. Without `bind`: every IPv4
    /// address of the machine and, with `iroh` (that transport is active),
    /// every IPv6 address on the same port, which is chosen when the endpoint
    /// starts.
    pub fn bind_addrs(&self, iroh: bool) -> anyhow::Result<Vec<std::net::SocketAddr>> {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        let entries = match &self.bind {
            BindAddrs::Default => {
                let mut both = vec![(Ipv4Addr::UNSPECIFIED, 0).into()];
                both.extend(iroh.then(|| SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))));
                return Ok(both);
            }
            BindAddrs::One(entry) => std::slice::from_ref(entry),
            BindAddrs::List(entries) => entries,
        };
        let mut addrs = entries
            .iter()
            .map(|entry| {
                entry.parse::<SocketAddr>().map_err(|e| {
                    anyhow::anyhow!(
                        "[scheduler] bind = {entry:?} is not an IP address and a port, such as \
                         \"0.0.0.0:41641\": {e}"
                    )
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        addrs.sort_by_key(SocketAddr::is_ipv6);
        match addrs.as_slice() {
            [_] => Ok(addrs),
            [first, second] if first.is_ipv4() && second.is_ipv6() => Ok(addrs),
            _ => anyhow::bail!(
                "[scheduler] bind = {entries:?}: a list has one IPv4 address, one IPv6 address, \
                 or one of each"
            ),
        }
    }

    /// `relay_urls`, parsed.
    pub fn relays(
        &self,
    ) -> Result<Vec<entangle_mesh_iroh::RelayUrl>, entangle_mesh_iroh::MeshIrohError> {
        self.relay_urls
            .iter()
            .map(|u| entangle_mesh_iroh::parse_relay_url(u))
            .collect()
    }
}

/// `[scheduler] bind` as it is written.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BindAddrs {
    /// Not set.
    #[default]
    #[serde(skip_deserializing)]
    Default,
    /// One address.
    One(String),
    /// A list of addresses.
    List(Vec<String>),
}

impl BindAddrs {
    fn is_default(&self) -> bool {
        *self == Self::Default
    }
}

impl From<&str> for BindAddrs {
    fn from(addr: &str) -> Self {
        Self::One(addr.to_owned())
    }
}

fn de_relay_urls<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let urls = Vec::<String>::deserialize(d)?;
    for url in &urls {
        entangle_mesh_iroh::parse_relay_url(url)
            .map_err(|e| serde::de::Error::custom(format!("[scheduler] relay_urls: {e}")))?;
    }
    Ok(urls)
}

/// `[scheduler] speculation`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpeculationMode {
    /// No backup copies.
    #[default]
    Off,
    /// After `speculation_delay_ms`.
    Fixed,
    /// After `speculation_factor` × the plugin's median duration.
    Median,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            bind: BindAddrs::default(),
            peers: Vec::new(),
            relay: true,
            relay_urls: Vec::new(),
            port_mapping: true,
            spot_check_probability: entangle_scheduler::spot_check::DEFAULT_PROBABILITY,
            spot_check_max_concurrent: entangle_scheduler::spot_check::DEFAULT_MAX_CONCURRENT,
            speculation: SpeculationMode::Off,
            speculation_delay_ms: 10_000,
            speculation_factor: 3.0,
            speculation_min_samples: 5,
            speculation_floor_ms: 1_000,
            rtt_probe_interval_secs: 60,
            task_slots: 0,
            cost: 1.0,
        }
    }
}

impl SchedulerConfig {
    /// The dispatcher's speculation settings.
    pub fn speculation(&self) -> entangle_scheduler::SpeculationConfig {
        use std::time::Duration;
        match self.speculation {
            SpeculationMode::Off => entangle_scheduler::SpeculationConfig::Off,
            SpeculationMode::Fixed => entangle_scheduler::SpeculationConfig::After(
                Duration::from_millis(self.speculation_delay_ms),
            ),
            SpeculationMode::Median => entangle_scheduler::SpeculationConfig::MedianMultiple {
                factor: self.speculation_factor,
                min_samples: self.speculation_min_samples.max(1),
                floor: Duration::from_millis(self.speculation_floor_ms),
            },
        }
    }

    /// The dispatcher's spot-check settings.
    pub fn spot_checks(&self) -> entangle_scheduler::SpotCheckConfig {
        entangle_scheduler::SpotCheckConfig {
            probability: self.spot_check_probability,
            max_concurrent: self.spot_check_max_concurrent,
        }
    }
}

fn de_task_slots<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let n = u32::deserialize(d)?;
    if n > 4096 {
        return Err(serde::de::Error::custom(format!(
            "[scheduler] task_slots must be from 0 to 4096, got {n}"
        )));
    }
    Ok(n)
}

fn de_cost<'de, D: serde::Deserializer<'de>>(d: D) -> Result<f32, D::Error> {
    let cost = f32::deserialize(d)?;
    if !(0.0..=1000.0).contains(&cost) {
        return Err(serde::de::Error::custom(format!(
            "[scheduler] cost must be a number from 0 to 1000, got {cost}"
        )));
    }
    Ok(cost)
}

fn de_probability<'de, D: serde::Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    let p = f64::deserialize(d)?;
    if !(0.0..=1.0).contains(&p) {
        return Err(serde::de::Error::custom(format!(
            "[scheduler] spot_check_probability must be between 0 and 1, got {p}"
        )));
    }
    Ok(p)
}

fn de_positive_ms<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let ms = u64::deserialize(d)?;
    if ms == 0 {
        return Err(serde::de::Error::custom(
            "[scheduler] speculation_delay_ms must be at least 1 (set speculation = \"off\" to \
             disable backup copies)",
        ));
    }
    Ok(ms)
}

fn de_factor<'de, D: serde::Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    let f = f64::deserialize(d)?;
    if !f.is_finite() || f <= 1.0 {
        return Err(serde::de::Error::custom(format!(
            "[scheduler] speculation_factor must be a finite number above 1, got {f} (a backup \
             before the median attempt is done would double most work)"
        )));
    }
    Ok(f)
}

fn de_concurrency<'de, D: serde::Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
    let n = usize::deserialize(d)?;
    if n == 0 {
        return Err(serde::de::Error::custom(
            "[scheduler] spot_check_max_concurrent must be at least 1 (set \
             spot_check_probability = 0 to disable spot-checks)",
        ));
    }
    let limit = entangle_scheduler::spot_check::MAX_CONCURRENT_LIMIT;
    if n > limit {
        return Err(serde::de::Error::custom(format!(
            "[scheduler] spot_check_max_concurrent must be at most {limit}, got {n} (each \
             running spot-check holds a re-run and, for semantic-equivalent, the accepted \
             output)"
        )));
    }
    Ok(n)
}

/// Mesh-layer configuration.
///
/// `transports` and `multi_node` mirror `entangle-cli`'s `MeshConfig`
/// exactly; `preferred`, `[mesh.overrides]` and `[mesh.tailscale]` are
/// daemon-only (the CLI ignores them when it reads the file and keeps them
/// when it edits it).
///
/// ```toml
/// [mesh]
/// transports = ["local", "tailscale", "iroh"]
/// preferred = "tailscale"        # tried first for every peer (spec §6.1)
///
/// [mesh.overrides]               # per peer (peer id hex): exactly these, in order
/// "7a21c0de7a21c0de7a21c0de7a21c0de" = "iroh"
/// "0b5e55ed0b5e55ed0b5e55ed0b5e55ed" = ["tailscale", "iroh"]
/// ```
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MeshConfig {
    /// Active transports: `"local"` (the LAN), `"iroh"`, `"tailscale"`. Their
    /// order is the order they are tried in.
    /// Example in `config.toml`: `transports = ["local"]`
    pub transports: Vec<String>,
    /// When `true` the daemon requires at least one trusted peer before
    /// starting (spec §11 #16, enforced via ENTANGLE-E0050 at startup).
    pub multi_node: bool,
    /// `[mesh] preferred` — the transport tried first for every peer
    /// without an override (`"local"`, `"tailscale"` or `"iroh"`); the
    /// others stay as fallbacks in the order of `transports`. Validated when the
    /// file is loaded (`ENTANGLE-E0434`).
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_preferred"
    )]
    pub preferred: Option<String>,
    /// `[mesh.overrides]` — per-peer transport choice, keyed by peer id
    /// (hex): one transport forces it, a list gives the exact order. Peers
    /// listed here do not fall back to transports their entry omits.
    /// Validated when the file is loaded (`ENTANGLE-E0434`/`E0435`).
    #[serde(
        skip_serializing_if = "std::collections::BTreeMap::is_empty",
        deserialize_with = "de_overrides"
    )]
    pub overrides: std::collections::BTreeMap<String, TransportOverride>,
    /// `[mesh.tailscale]` — daemon-side settings for the `mesh.tailscale`
    /// transport (spec §6.1.1). Inert unless `enabled = true` **and**
    /// `transports` contains `"tailscale"`.
    pub tailscale: TailscaleSection,
}

/// One `[mesh.overrides]` entry: a transport, or an ordered list of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TransportOverride {
    /// `"<peer>" = "iroh"`: only this transport.
    One(String),
    /// `"<peer>" = ["tailscale", "iroh"]`: these, in this order.
    Order(Vec<String>),
}

impl TransportOverride {
    /// The transport names, in order.
    pub fn names(&self) -> Vec<&str> {
        match self {
            Self::One(s) => vec![s.as_str()],
            Self::Order(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

fn de_preferred<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let s = String::deserialize(d)?;
    s.parse::<entangle_scheduler::TransportKind>()
        .map_err(|e| serde::de::Error::custom(format!("[mesh] preferred: {e}")))?;
    Ok(Some(s))
}

fn de_overrides<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<std::collections::BTreeMap<String, TransportOverride>, D::Error> {
    let map = std::collections::BTreeMap::<String, TransportOverride>::deserialize(d)?;
    for (key, value) in &map {
        parse_override(key, value)
            .map_err(|e| serde::de::Error::custom(format!("[mesh.overrides]: {e}")))?;
    }
    Ok(map)
}

/// Parse one `[mesh.overrides]` entry (the scheduler library's validation,
/// shared with `entangle compute stream`).
fn parse_override(
    key: &str,
    value: &TransportOverride,
) -> Result<
    (
        entangle_types::peer_id::PeerId,
        Vec<entangle_scheduler::TransportKind>,
    ),
    entangle_scheduler::RouteError,
> {
    entangle_scheduler::RoutePolicy::parse_override(key, &value.names())
}

impl MeshConfig {
    /// The routing policy that the order of `transports`, `preferred` and
    /// `[mesh.overrides]` describe.
    pub fn route_policy(
        &self,
    ) -> Result<entangle_scheduler::RoutePolicy, entangle_scheduler::RouteError> {
        let preferred = self
            .preferred
            .as_deref()
            .map(str::parse::<entangle_scheduler::TransportKind>)
            .transpose()?;
        let mut policy = entangle_scheduler::RoutePolicy::new()
            .with_transports(self.transports.iter().map(String::as_str))
            .with_preferred(preferred);
        for (key, value) in &self.overrides {
            let (peer, kinds) = parse_override(key, value)?;
            policy = policy.with_override(peer, kinds);
        }
        Ok(policy)
    }
}

/// `[mesh.tailscale]` section.
///
/// ```toml
/// [mesh]
/// transports = ["tailscale"]
///
/// [mesh.tailscale]
/// enabled = true
/// port = 41643
/// acl-mode = "entangle-on-top"   # or "trust-tailnet"
/// tailscale-cli = ""             # empty = look up `tailscale` on $PATH
/// # bind-ip = "100.101.102.103"  # omitted = all interfaces
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct TailscaleSection {
    /// Opt-in switch: the daemon never joins or uses a tailnet unasked.
    pub enabled: bool,
    /// TCP port for Entanglement traffic over the tailnet.
    pub port: u16,
    /// `"entangle-on-top"` (default) or `"trust-tailnet"` (alias
    /// `"tailscale-only"`). Validated when the file is loaded.
    #[serde(deserialize_with = "de_acl_mode")]
    pub acl_mode: String,
    /// Path to the `tailscale` CLI; empty = `$PATH`.
    pub tailscale_cli: String,
    /// Local address for the listener (e.g. this node's tailnet IP). Omitted
    /// = all interfaces. Either way only tailnet source addresses
    /// (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) are served.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind_ip: Option<std::net::IpAddr>,
}

/// Accept only spellings `entangle_mesh_tailscale::AclMode` understands, so a
/// typo fails the load (as an unknown key does) instead of surfacing later as
/// a transport that silently never started.
fn de_acl_mode<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    s.parse::<entangle_mesh_tailscale::AclMode>()
        .map_err(|e| serde::de::Error::custom(format!("acl-mode: {e}")))?;
    Ok(s)
}

impl Default for TailscaleSection {
    fn default() -> Self {
        Self {
            enabled: false,
            port: entangle_mesh_tailscale::DEFAULT_PORT,
            acl_mode: "entangle-on-top".to_owned(),
            tailscale_cli: String::new(),
            bind_ip: None,
        }
    }
}

/// Security policy configuration.
///
/// Mirrors `entangle-cli`'s `SecurityConfig` exactly. The CLI stores the tier
/// as a bare `u8`; [`Tier`] serializes to/from the same integer wire form
/// (1..=5), so the two representations are interchangeable on disk while the
/// daemon gets range validation for free at parse time.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// Maximum tier plugins may declare (1..=5). Defaults to tier 5 (native),
    /// matching the CLI default.
    ///
    /// This is the "one config line" that disables native plugins globally:
    /// `max_tier_allowed = 4` refuses every tier-5 plugin, `3` refuses every
    /// native (tier 4–5) plugin (spec §9.4.1).
    pub max_tier_allowed: Tier,
    /// Run native (tier 4–5) plugins even where the host cannot isolate them
    /// as they need: **no** OS sandbox primitive (else `ENTANGLE-E0700`), no
    /// way to take the network away (else `ENTANGLE-E0701`), or none to limit
    /// it to the granted destinations (else `ENTANGLE-E0672`). Default
    /// `false`. The layers that the host has are engaged in any case.
    pub allow_unsandboxed_native: bool,
    /// Capabilities the broker never grants to any plugin, whatever its
    /// manifest declares (spec §4.5): exact keys (`net.wan`,
    /// `storage.share.photos`), family prefixes (`net.*`, `storage.share.*`)
    /// or `*`. A plugin that declares a denied capability still loads,
    /// without it; the denial is audited and shown by `entangle perms list`.
    /// An invalid pattern is a startup error (`ENTANGLE-E0126`).
    pub deny_capabilities: Vec<entangle_broker::CapabilityPattern>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_tier_allowed: Tier::Native,
            allow_unsandboxed_native: false,
            deny_capabilities: Vec::new(),
        }
    }
}

/// Runtime-related configuration knobs (daemon-only).
///
/// Note: `multi_node` and `max_tier` used to live here but were never the
/// operator-facing knobs — the CLI writes `[mesh] multi_node` and
/// `[security] max_tier_allowed`. Those sections are now authoritative; a
/// leftover key here fails loudly thanks to `deny_unknown_fields`.
///
/// ```toml
/// [runtime]
/// aot_cache = true                 # default; false compiles every load
/// aot_cache_max_mb = 512           # GC evicts least recently used above this
/// aot_cache_max_unused_days = 30   # GC removes entries unused this long
/// precompile_idle = true           # default; compile installed packages early
/// # [runtime.inference]            # see [`InferenceSection`]
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeConfig {
    /// Lifecycle event bus capacity (number of buffered envelopes), from 1 to
    /// [`MAX_BUS_CAPACITY`]. Validated when the file is loaded
    /// (`ENTANGLE-E0872`).
    #[serde(deserialize_with = "de_bus_capacity")]
    pub bus_capacity: usize,
    /// Keep compiled wasm components in `~/.entangle/aot` (spec §3.3
    /// "pre-compile"; see `entangle_aot`). Default `true`.
    pub aot_cache: bool,
    /// Size cap of the AOT cache in MiB (default 512).
    pub aot_cache_max_mb: u64,
    /// The maintenance loop removes AOT cache entries not used for this
    /// many days (default 30).
    pub aot_cache_max_unused_days: u64,
    /// While no plugin call is running, compile the packages installed under
    /// `~/.entangle/plugins` into the AOT cache (spec §9.5). Default `true`;
    /// without effect when `aot_cache` is off.
    pub precompile_idle: bool,
    /// `[runtime.inference]` — a local inference server (see
    /// [`InferenceSection`]).
    pub inference: InferenceSection,
}

/// The largest `[runtime] bus_capacity`. The bus allocates its whole buffer
/// when the daemon starts.
pub const MAX_BUS_CAPACITY: usize = 1 << 20;

/// The channel behind the bus panics on a capacity of 0.
fn de_bus_capacity<'de, D: serde::Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
    let n = usize::deserialize(d)?;
    if (1..=MAX_BUS_CAPACITY).contains(&n) {
        return Ok(n);
    }
    Err(serde::de::Error::custom(format!(
        "ENTANGLE-E0872: [runtime] bus_capacity must be from 1 to {MAX_BUS_CAPACITY}, not {n}"
    )))
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            bus_capacity: 1024,
            aot_cache: true,
            aot_cache_max_mb: 512,
            aot_cache_max_unused_days: 30,
            precompile_idle: true,
            inference: InferenceSection::default(),
        }
    }
}

/// `[runtime.inference]` — an OpenAI-compatible inference server on this
/// machine (spec §7.0, workload A).
///
/// ```toml
/// [runtime.inference]
/// enabled = true                        # default false
/// endpoint = "http://127.0.0.1:8080"    # loopback IP addresses only
/// models = ["llama-3.3-70b"]            # names the server knows; required
/// max_concurrent = 2                    # requests at once; more are refused
/// max_request_bytes = 1048576
/// max_response_bytes = 16777216         # as sent by the server, per request
/// max_tokens = 4096                     # most tokens one request may ask for
/// timeout_secs = 600                    # longest time for one request
/// server_uid = 998                      # user that runs the server, if it is
///                                       # neither root nor the daemon's user
/// ```
///
/// The daemon checks the section at startup when it is enabled
/// (`ENTANGLE-E0580`–`E0583`). It does not offer the models to peers yet: the
/// stream server runs only `stream-plugin` components.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct InferenceSection {
    /// Use the inference server. Off by default.
    pub enabled: bool,
    /// Base address of the server.
    pub endpoint: String,
    /// Names of the models to offer.
    pub models: Vec<String>,
    /// Requests that may run at once.
    pub max_concurrent: usize,
    /// Largest accepted request.
    pub max_request_bytes: usize,
    /// Most bytes read from the server per request.
    pub max_response_bytes: usize,
    /// Most tokens one request may ask for.
    pub max_tokens: u32,
    /// Longest time one request may take, in seconds.
    pub timeout_secs: u64,
    /// User id that runs the server. Unset: root or the user of the daemon.
    /// A server of another user gets no request (`ENTANGLE-E0594`, Linux
    /// only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_uid: Option<u32>,
}

impl Default for InferenceSection {
    fn default() -> Self {
        let d = entangle_inference::InferenceConfig::default();
        Self {
            enabled: false,
            endpoint: d.endpoint,
            models: d.models,
            max_concurrent: d.max_concurrent,
            max_request_bytes: d.max_request_bytes,
            max_response_bytes: d.max_response_bytes,
            max_tokens: d.max_tokens,
            timeout_secs: d.timeout.as_secs(),
            server_uid: d.server_uid,
        }
    }
}

impl InferenceSection {
    /// The adapter this section describes, or `None` when it is off (the
    /// other keys are then not checked). Does not contact the server.
    pub fn adapter(
        &self,
    ) -> Result<Option<entangle_inference::InferenceAdapter>, entangle_inference::InferenceError>
    {
        if !self.enabled {
            return Ok(None);
        }
        entangle_inference::InferenceAdapter::new(entangle_inference::InferenceConfig {
            endpoint: self.endpoint.clone(),
            models: self.models.clone(),
            max_concurrent: self.max_concurrent,
            max_request_bytes: self.max_request_bytes,
            max_response_bytes: self.max_response_bytes,
            max_tokens: self.max_tokens,
            timeout: std::time::Duration::from_secs(self.timeout_secs),
            server_uid: self.server_uid,
        })
        .map(Some)
    }
}

impl RuntimeConfig {
    /// The AOT cache settings for a daemon whose config directory is
    /// `config_dir` (the cache lives in `<config_dir>/aot`), or `None` when
    /// `aot_cache = false`.
    pub fn aot_cache_config(
        &self,
        config_dir: &std::path::Path,
    ) -> Option<entangle_runtime::AotCacheConfig> {
        self.aot_cache.then(|| entangle_runtime::AotCacheConfig {
            dir: config_dir.join("aot"),
            max_bytes: self.aot_cache_max_mb.saturating_mul(1024 * 1024),
            max_unused: std::time::Duration::from_secs(
                self.aot_cache_max_unused_days.saturating_mul(24 * 3600),
            ),
        })
    }
}

/// Build the runtime [`KernelConfig`](entangle_runtime::KernelConfig) the
/// daemon uses from a parsed config and the config directory (`~/.entangle`).
///
/// Native plugins store their scopes under `<config_dir>/data` and are staged
/// for execution under `<config_dir>/native` (both created on demand, 0700).
pub fn kernel_config(cfg: &Config, config_dir: &std::path::Path) -> entangle_runtime::KernelConfig {
    let mut native = entangle_runtime::NativeConfig {
        allow_unsandboxed: cfg.security.allow_unsandboxed_native,
        data_dir: Some(config_dir.join("data")),
        staging_dir: Some(config_dir.join("native")),
        ..entangle_runtime::NativeConfig::default()
    };
    cfg.native.apply(&mut native);
    entangle_runtime::KernelConfig {
        max_tier_allowed: cfg.security.max_tier_allowed,
        multi_node: cfg.mesh.multi_node,
        bus_capacity: cfg.runtime.bus_capacity,
        denied_capabilities: cfg.security.deny_capabilities.clone(),
        disabled_plugins: cfg.plugins.disabled.clone(),
        cosign: cfg.trust.cosign_policy(),
        aot_cache: cfg.runtime.aot_cache_config(config_dir),
        native,
        revocation_grace: entangle_runtime::DEFAULT_REVOCATION_GRACE,
    }
}

/// The largest `config.toml` that is read.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// The text of the `config.toml` at `path`, `None` if there is none. A file
/// that cannot be read, also a symlink whose target is missing, is an error:
/// going on with the defaults would drop the operator's restrictions. Whatever
/// applies a restriction or runs a program named in the file reads it with this
/// function. Code that only shows or suggests something may take a file that
/// cannot be read as one without settings.
pub fn read_config_text(path: &std::path::Path) -> std::io::Result<Option<String>> {
    let Some(contents) = entangle_fsutil::read_state_file(path, MAX_CONFIG_BYTES)? else {
        return Ok(None);
    };
    String::from_utf8(contents.bytes)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Load configuration from a TOML file, or return defaults if the file does
/// not exist. Returns an error if it cannot be read ([`read_config_text`]) or
/// parsed.
pub fn load_config(path: &std::path::Path) -> anyhow::Result<Config> {
    let Some(raw) = read_config_text(path)? else {
        return Ok(Config::default());
    };
    let cfg: Config = toml::from_str(&raw)?;
    Ok(cfg)
}

/// The default socket path, `~/.entangle/sock` (spec §9.1), where the CLI
/// looks for it too.
pub fn default_socket_path() -> anyhow::Result<PathBuf> {
    Ok(default_config_dir()?.join("sock"))
}

/// The default config directory, `~/.entangle/` ([`entangle_fsutil::state_dir`]).
///
/// It is an error if the home directory is not known: the directory holds the
/// identity private key, so falling back to a predictable world-writable path
/// such as `/tmp` is never acceptable.
pub fn default_config_dir() -> anyhow::Result<PathBuf> {
    Ok(entangle_fsutil::state_dir()?)
}

/// Refuse a socket path that is too long for the operating system, before
/// anything is started for it.
pub fn check_socket_path(path: &std::path::Path) -> anyhow::Result<()> {
    const LIMIT: usize = if cfg!(target_os = "linux") { 107 } else { 103 };
    let len = path.as_os_str().len();
    anyhow::ensure!(
        len <= LIMIT,
        "the socket path {} is {len} bytes long, and this system allows at most {LIMIT}: use a \
         shorter HOME, or `entangled run --socket <path>` with a shorter path",
        path.display()
    );
    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Byte-for-byte what `entangle-cli`'s `config::save` writes
    /// (`toml::to_string_pretty` of its `Config`). If this fixture stops
    /// parsing, the CLI and daemon schemas have drifted.
    const CLI_WRITTEN_CONFIG: &str = r#"[mesh]
transports = ["local"]
multi_node = true

[security]
max_tier_allowed = 2
"#;

    #[test]
    fn cli_written_config_round_trips_with_all_fields_preserved() {
        let cfg: Config = toml::from_str(CLI_WRITTEN_CONFIG).expect("CLI-written config parses");
        assert_eq!(cfg.mesh.transports, vec!["local".to_owned()]);
        assert!(cfg.mesh.multi_node);
        assert_eq!(cfg.security.max_tier_allowed, Tier::Sandboxed);

        // Daemon-side serialize → reparse: every field survives the round trip.
        let out = toml::to_string_pretty(&cfg).expect("serialize");
        let reparsed: Config = toml::from_str(&out).expect("reparse");
        assert_eq!(reparsed.mesh.transports, cfg.mesh.transports);
        assert_eq!(reparsed.mesh.multi_node, cfg.mesh.multi_node);
        assert_eq!(
            reparsed.security.max_tier_allowed,
            cfg.security.max_tier_allowed
        );
        assert_eq!(reparsed.runtime.bus_capacity, cfg.runtime.bus_capacity);
    }

    #[test]
    fn unsandboxed_native_opt_out_is_off_unless_set() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(!cfg.security.allow_unsandboxed_native);
        let cfg: Config = toml::from_str("[security]\nallow_unsandboxed_native = true\n").unwrap();
        assert!(cfg.security.allow_unsandboxed_native);
        let k = kernel_config(&cfg, std::path::Path::new("/home/u/.entangle"));
        assert!(k.native.allow_unsandboxed);
        assert_eq!(
            k.native.data_dir.as_deref(),
            Some(std::path::Path::new("/home/u/.entangle/data"))
        );
    }

    /// README: tier-5 "can be disabled globally with one config line".
    #[test]
    fn one_line_disables_tier_five() {
        let cfg: Config = toml::from_str("[security]\nmax_tier_allowed = 4\n").unwrap();
        let k = kernel_config(&cfg, std::path::Path::new("/x"));
        assert_eq!(k.max_tier_allowed, Tier::Privileged);
    }

    #[test]
    fn empty_config_uses_defaults() {
        let cfg: Config = toml::from_str("").expect("empty config parses");
        assert_eq!(cfg.security.max_tier_allowed, Tier::Native);
        assert!(!cfg.mesh.multi_node);
        assert!(cfg.mesh.transports.is_empty());
        assert_eq!(cfg.runtime.bus_capacity, 1024);
    }

    #[test]
    fn out_of_range_tier_is_rejected_at_parse_time() {
        assert!(toml::from_str::<Config>("[security]\nmax_tier_allowed = 6\n").is_err());
        assert!(toml::from_str::<Config>("[security]\nmax_tier_allowed = 0\n").is_err());
    }

    #[test]
    fn unknown_field_is_a_hard_error() {
        // deny_unknown_fields: a typo'd key fails loudly instead of being
        // silently dropped (which would leave the permissive default active).
        assert!(toml::from_str::<Config>("[security]\nmax_teir_allowed = 2\n").is_err());
        // The old (pre-WP5) daemon-only knob locations also fail loudly.
        assert!(toml::from_str::<Config>("[runtime]\nmulti_node = true\n").is_err());
        assert!(toml::from_str::<Config>("[runtime]\nmax_tier = \"native\"\n").is_err());
    }

    #[test]
    fn speculation_is_off_by_default_and_validated() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(
            cfg.scheduler.speculation(),
            entangle_scheduler::SpeculationConfig::Off
        );
        let fixed: Config =
            toml::from_str("[scheduler]\nspeculation = \"fixed\"\nspeculation_delay_ms = 250\n")
                .unwrap();
        assert_eq!(
            fixed.scheduler.speculation(),
            entangle_scheduler::SpeculationConfig::After(std::time::Duration::from_millis(250))
        );
        let median: Config = toml::from_str(
            "[scheduler]\nspeculation = \"median\"\nspeculation_factor = 2.5\n\
             speculation_min_samples = 0\n",
        )
        .unwrap();
        assert_eq!(
            median.scheduler.speculation(),
            entangle_scheduler::SpeculationConfig::MedianMultiple {
                factor: 2.5,
                min_samples: 1,
                floor: std::time::Duration::from_millis(1_000),
            }
        );
        for bad in [
            "speculation = \"sometimes\"",
            "speculation_delay_ms = 0",
            "speculation_factor = 0.5",
            "speculation_factor = nan",
        ] {
            assert!(
                toml::from_str::<Config>(&format!("[scheduler]\n{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn spot_check_settings_default_to_the_spec_rate_and_are_validated() {
        let cfg: Config = toml::from_str("").unwrap();
        let spot = cfg.scheduler.spot_checks();
        assert_eq!(spot.probability, 0.01, "spec §7.5: 1 % of accepted tasks");
        assert_eq!(
            spot.max_concurrent,
            entangle_scheduler::spot_check::DEFAULT_MAX_CONCURRENT
        );
        let cfg: Config = toml::from_str(
            "[scheduler]\nspot_check_probability = 1\nspot_check_max_concurrent = 2\n",
        )
        .unwrap();
        assert_eq!(
            (
                cfg.scheduler.spot_check_probability,
                cfg.scheduler.spot_check_max_concurrent
            ),
            (1.0, 2)
        );
        let off: Config = toml::from_str("[scheduler]\nspot_check_probability = 0.0\n").unwrap();
        assert_eq!(off.scheduler.spot_checks().probability, 0.0);
        for bad in [
            "spot_check_probability = 1.5",
            "spot_check_probability = -0.1",
            "spot_check_probability = nan",
            "spot_check_max_concurrent = 0",
        ] {
            let err = toml::from_str::<Config>(&format!("[scheduler]\n{bad}\n")).expect_err(bad);
            assert!(err.to_string().contains("spot_check"), "{bad}: {err}");
        }
        // A round trip keeps the settings.
        let again: Config = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
        assert_eq!(again.scheduler.spot_check_max_concurrent, 2);
    }

    #[test]
    fn slots_and_cost_have_a_default_and_a_range() {
        let default = SchedulerConfig::default();
        assert_eq!((default.task_slots, default.cost), (0, 1.0));
        let cfg: Config = toml::from_str("[scheduler]\ntask_slots = 3\ncost = 0\n").unwrap();
        assert_eq!((cfg.scheduler.task_slots, cfg.scheduler.cost), (3, 0.0));
        for (key, bad) in [
            ("cost", "nan"),
            ("cost", "inf"),
            ("cost", "-1.0"),
            ("cost", "1001.0"),
            ("task_slots", "4097"),
            ("task_slots", "-1"),
        ] {
            let text = format!("[scheduler]\n{key} = {bad}\n");
            let err = toml::from_str::<Config>(&text).expect_err(bad);
            assert!(err.to_string().contains(key), "{key} = {bad}: {err}");
        }
    }

    /// A concurrency the dispatcher cannot build (tokio's semaphore panics
    /// above `usize::MAX >> 3` permits) is refused when the file is loaded,
    /// not by a panic at daemon start-up; the documented bound is accepted.
    #[test]
    fn spot_check_concurrency_above_the_bound_fails_the_load() {
        let limit = entangle_scheduler::spot_check::MAX_CONCURRENT_LIMIT;
        for too_many in [
            (limit + 1).to_string(),
            (1u64 << 61).to_string(),
            i64::MAX.to_string(),
        ] {
            let text = format!("[scheduler]\nspot_check_max_concurrent = {too_many}\n");
            let err = toml::from_str::<Config>(&text).expect_err(&too_many);
            assert!(
                err.to_string().contains("spot_check_max_concurrent"),
                "{too_many}: {err}"
            );
        }
        let cfg: Config = toml::from_str(&format!(
            "[scheduler]\nspot_check_max_concurrent = {limit}\n"
        ))
        .unwrap();
        assert_eq!(cfg.scheduler.spot_check_max_concurrent, limit);
    }

    #[test]
    fn tailscale_section_parses_with_kebab_keys_and_defaults_off() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(!cfg.mesh.tailscale.enabled);
        assert_eq!(cfg.mesh.tailscale.acl_mode, "entangle-on-top");
        let cfg: Config = toml::from_str(
            "[mesh]\ntransports=[\"tailscale\"]\n[mesh.tailscale]\nenabled=true\nport=9\nacl-mode=\"trust-tailnet\"\ntailscale-cli=\"/x/ts\"\n",
        )
        .unwrap();
        assert!(cfg.mesh.tailscale.enabled);
        assert_eq!(cfg.mesh.tailscale.port, 9);
        assert_eq!(cfg.mesh.tailscale.tailscale_cli, "/x/ts");
        assert!(toml::from_str::<Config>("[mesh.tailscale]\nbogus=1\n").is_err());
    }

    #[test]
    fn tailscale_acl_mode_is_validated_when_the_file_is_loaded() {
        // A typo must stop the daemon at load time (like every other key),
        // not leave it running without the transport the operator enabled.
        for bad in ["entangle_on_top", "trust-tailnet ", "open", ""] {
            let raw = format!("[mesh.tailscale]\nenabled = true\nacl-mode = {bad:?}\n");
            let err = toml::from_str::<Config>(&raw).expect_err(bad);
            assert!(err.to_string().contains("acl-mode"), "{bad:?}: {err}");
        }
        for good in ["entangle-on-top", "trust-tailnet", "tailscale-only"] {
            let raw = format!("[mesh.tailscale]\nacl-mode = {good:?}\n");
            assert!(toml::from_str::<Config>(&raw).is_ok(), "{good}");
        }
    }

    #[test]
    fn tailscale_bind_ip_is_configurable_and_validated() {
        let cfg: Config =
            toml::from_str("[mesh.tailscale]\nbind-ip = \"100.101.102.103\"\n").unwrap();
        let built =
            crate::tailscale::build_config(&cfg.mesh, entangle_peers::PeerStore::new()).unwrap();
        assert_eq!(
            built.bind_ip,
            "100.101.102.103".parse::<std::net::IpAddr>().unwrap()
        );
        // Not an address: refused when the file is loaded, not at runtime.
        assert!(toml::from_str::<Config>("[mesh.tailscale]\nbind-ip = \"tailnet\"\n").is_err());
        // Omitted: all interfaces (inbound sources are still filtered).
        let cfg: Config = toml::from_str("").unwrap();
        let built =
            crate::tailscale::build_config(&cfg.mesh, entangle_peers::PeerStore::new()).unwrap();
        assert!(built.bind_ip.is_unspecified());
    }

    #[test]
    fn relay_urls_are_checked_when_the_file_is_loaded() {
        let load =
            |urls: &str| toml::from_str::<Config>(&format!("[scheduler]\nrelay_urls = [{urls}]\n"));
        let cfg = load("\"https://relay.example\"").unwrap();
        assert_eq!(cfg.scheduler.relays().unwrap().len(), 1);
        assert!(Config::default().scheduler.relays().unwrap().is_empty());
        for bad in ["\"relay.example\"", "\"ftp://relay.example\"", "\"\""] {
            let err = load(bad).unwrap_err().to_string();
            assert!(err.contains("[scheduler] relay_urls"), "{bad}: {err}");
        }
    }

    #[test]
    fn the_endpoint_is_bound_to_one_address_or_one_of_each_family() {
        let bound = |bind: &str, iroh| {
            let cfg: Config = toml::from_str(&format!("[scheduler]\n{bind}\n")).unwrap();
            let addrs = cfg.scheduler.bind_addrs(iroh)?;
            cfg.validate()?;
            let again: Config = toml::from_str(&toml::to_string(&cfg)?)?;
            assert_eq!(again.scheduler.bind, cfg.scheduler.bind);
            Ok::<_, anyhow::Error>(addrs.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(bound("", false).unwrap(), ["0.0.0.0:0"]);
        assert_eq!(bound("", true).unwrap(), ["0.0.0.0:0", "[::]:0"]);
        for iroh in [false, true] {
            let one = bound("bind = \"0.0.0.0:41641\"", iroh).unwrap();
            assert_eq!(one, ["0.0.0.0:41641"], "one address means only that one");
            let both = bound("bind = [\"[::]:41641\", \"192.0.2.1:7\"]", iroh).unwrap();
            assert_eq!(both, ["192.0.2.1:7", "[::]:41641"]);
        }
        for bad in [
            "bind = \"localhost:1\"",
            "bind = []",
            "bind = [\"0.0.0.0:1\", \"192.0.2.1:1\"]",
            "bind = [\"0.0.0.0:1\", \"[::]:1\", \"[::1]:1\"]",
        ] {
            let err = bound(bad, true).unwrap_err().to_string();
            assert!(err.contains("[scheduler] bind"), "{bad}: {err}");
        }
    }

    #[test]
    fn preferred_and_per_peer_overrides_parse_into_a_route_policy() {
        use entangle_scheduler::TransportKind as K;
        let a = "7a21c0de7a21c0de7a21c0de7a21c0de";
        let b = "0b5e55ed0b5e55ed0b5e55ed0b5e55ed";
        let raw = format!(
            "[mesh]\ntransports = [\"local\", \"tailscale\", \"iroh\"]\npreferred = \"iroh\"\n\
             [mesh.overrides]\n\"{a}\" = \"tailscale\"\n\"{b}\" = [\"tailscale\", \"local\"]\n"
        );
        let cfg: Config = toml::from_str(&raw).unwrap();
        let policy = cfg.mesh.route_policy().unwrap();
        let id = |h: &str| entangle_types::peer_id::PeerId::from_hex(h).unwrap();
        assert_eq!(policy.order_for(&id(a)), [K::Tailscale]);
        assert_eq!(policy.order_for(&id(b)), [K::Tailscale, K::Local]);
        let other = entangle_types::peer_id::PeerId::from_public_key_bytes(&[1; 32]);
        assert_eq!(policy.order_for(&other), [K::Iroh, K::Local, K::Tailscale]);
        // Round trip keeps both.
        let again: Config = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
        assert_eq!(again.mesh.preferred.as_deref(), Some("iroh"));
        assert_eq!(again.mesh.overrides, cfg.mesh.overrides);
        // Absent: the order of the list, and nothing new in what the daemon
        // writes.
        let plain: Config = toml::from_str("[mesh]\ntransports = [\"iroh\"]\n").unwrap();
        assert_eq!(
            plain.mesh.route_policy().unwrap().order_for(&other),
            [K::Iroh, K::Local, K::Tailscale]
        );
        let written = toml::to_string_pretty(&plain).unwrap();
        assert!(
            !written.contains("preferred") && !written.contains("overrides"),
            "{written}"
        );
    }

    #[test]
    fn bad_transport_choices_fail_when_the_file_is_loaded() {
        let peer = "7a21c0de7a21c0de7a21c0de7a21c0de";
        for (bad, needle) in [
            (
                "[mesh]\npreferred = \"wifi\"\n".to_owned(),
                "ENTANGLE-E0434",
            ),
            (
                format!("[mesh.overrides]\n\"{peer}\" = \"udp\"\n"),
                "ENTANGLE-E0434",
            ),
            (
                format!("[mesh.overrides]\n\"{peer}\" = []\n"),
                "ENTANGLE-E0435",
            ),
            (
                format!("[mesh.overrides]\n\"{peer}\" = [\"iroh\", \"iroh\"]\n"),
                "ENTANGLE-E0435",
            ),
            (
                "[mesh.overrides]\n\"bob\" = \"iroh\"\n".to_owned(),
                "ENTANGLE-E0435",
            ),
        ] {
            let err = toml::from_str::<Config>(&bad).expect_err(&bad);
            assert!(err.to_string().contains(needle), "{bad}: {err}");
        }
    }

    #[test]
    fn cli_owned_wrappers_and_plugins_sections_are_accepted() {
        // `entangle wrapper enable` and the max-tier lowering workflow write
        // these; a daemon that rejected them would refuse to start.
        let cfg: Config =
            toml::from_str("[wrappers]\ninstall = true\n[plugins]\ndisabled = [\"ab/x@0.1.0\"]\n")
                .unwrap();
        assert!(cfg.wrappers.install);
        assert_eq!(cfg.plugins.disabled, vec!["ab/x@0.1.0".to_owned()]);
        let cfg: Config = toml::from_str("[agent]\nallow_hosts = [\"a.org:443\"]\n").unwrap();
        assert_eq!(cfg.agent.allow_hosts, ["a.org:443"]);
        let cfg: Config = toml::from_str("").unwrap();
        assert!(!cfg.wrappers.install && cfg.plugins.disabled.is_empty());
        assert!(toml::from_str::<Config>("[wrappers]\nbogus = 1\n").is_err());
    }

    #[test]
    fn metrics_and_telemetry_default_off_and_existing_configs_stay_valid() {
        // The CLI-written fixture has neither section.
        let cfg: Config = toml::from_str(CLI_WRITTEN_CONFIG).unwrap();
        assert!(!cfg.metrics.enabled);
        assert_eq!(cfg.metrics.listen, "127.0.0.1:9464");
        assert!(!cfg.metrics.allow_non_loopback);
        assert!(!cfg.telemetry.otlp.enabled);
        assert!(!cfg.telemetry.otlp.include_plugin_output);
        assert!(cfg.runtime.precompile_idle, "on unless turned off");
        let off: Config = toml::from_str("[runtime]\nprecompile_idle = false\n").unwrap();
        assert!(!off.runtime.precompile_idle);
        assert_eq!(cfg.telemetry.otlp.endpoint, "http://localhost:4318");
        assert_eq!(cfg.telemetry.otlp.service_name, "entangled");
        assert!(cfg.telemetry.otel_config().unwrap().is_none());
    }

    #[test]
    fn metrics_and_otlp_sections_parse_and_reject_unknown_keys() {
        let cfg: Config = toml::from_str(
            "[metrics]\nenabled = true\nlisten = \"0.0.0.0:9\"\nallow_non_loopback = true\n\
             [telemetry.otlp]\nenabled = true\nendpoint = \"http://c:4318\"\nservice_name = \"n\"\n\
             include_plugin_output = true\n",
        )
        .unwrap();
        assert!(cfg.metrics.enabled && cfg.metrics.allow_non_loopback);
        let otel = cfg.telemetry.otel_config().unwrap().unwrap();
        assert_eq!(
            (otel.endpoint.as_str(), otel.service_name.as_str()),
            ("http://c:4318", "n")
        );
        assert!(otel.include_plugin_output);
        assert!(toml::from_str::<Config>("[metrics]\nbogus = 1\n").is_err());
        assert!(toml::from_str::<Config>("[telemetry.otlp]\nbogus = 1\n").is_err());
        // Round trip keeps both sections.
        let again: Config = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
        assert_eq!(again.metrics, cfg.metrics);
        assert_eq!(again.telemetry, cfg.telemetry);
    }

    #[test]
    fn logs_and_trace_store_sections_default_parse_and_reject_unknown_keys() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.logs.lines_per_source, 1000);
        assert_eq!(
            cfg.logs.log_config().unwrap().capture_level.as_str(),
            "info"
        );
        assert_eq!(cfg.telemetry.trace_store.max_spans, 10_000);
        let cfg: Config = toml::from_str(
            "[logs]\nlines_per_source = 50\ncapture_level = \"debug\"\n\
             [telemetry.trace_store]\nmax_spans = 500\n",
        )
        .unwrap();
        let lc = cfg.logs.log_config().unwrap();
        assert_eq!(
            (lc.lines_per_source, lc.capture_level.as_str()),
            (50, "debug")
        );
        assert_eq!(cfg.telemetry.trace_store.trace_config().max_spans, 500);
        assert!(toml::from_str::<Config>("[logs]\nbogus = 1\n").is_err());
        let bad: Config = toml::from_str("[logs]\ncapture_level = \"loud\"\n").unwrap();
        assert!(bad.logs.log_config().unwrap_err().contains("capture_level"));
    }

    #[test]
    fn trace_store_max_traces_is_configurable() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(
            cfg.telemetry.trace_store.trace_config().max_traces,
            entangle_observability::traces::TraceConfig::DEFAULT_TRACES
        );
        let cfg: Config =
            toml::from_str("[telemetry.trace_store]\nmax_spans = 500\nmax_traces = 50\n").unwrap();
        let tc = cfg.telemetry.trace_store.trace_config();
        assert_eq!((tc.max_spans, tc.max_traces), (500, 50));
    }

    #[test]
    fn enabled_otlp_with_a_bad_endpoint_is_an_error_but_disabled_is_not() {
        let bad: Config =
            toml::from_str("[telemetry.otlp]\nenabled = true\nendpoint = \"localhost:4317\"\n")
                .unwrap();
        let err = bad.telemetry.otel_config().unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0651"), "{err}");
        let off: Config =
            toml::from_str("[telemetry.otlp]\nenabled = false\nendpoint = \"nonsense\"\n").unwrap();
        assert!(off.telemetry.otel_config().unwrap().is_none());
    }

    #[test]
    fn a_link_to_a_missing_file_does_not_yield_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::os::unix::fs::symlink(dir.path().join("gone"), &path).unwrap();
        load_config(&path).unwrap_err();
        crate::configedit::ConfigDoc::load(&path).err().unwrap();
        std::fs::write(
            dir.path().join("gone"),
            "[security]\nmax_tier_allowed = 3\n",
        )
        .unwrap();
        assert_eq!(
            load_config(&path).unwrap().security.max_tier_allowed as u8,
            3
        );
    }

    #[test]
    fn load_config_missing_file_yields_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = load_config(&dir.path().join("config.toml")).unwrap();
        assert_eq!(cfg.security.max_tier_allowed, Tier::Native);
        assert!(!cfg.mesh.multi_node);
    }
    #[test]
    fn node_label_is_optional_validated_and_round_trips() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.node_label(), None);
        let cfg: Config = toml::from_str("[node]\nlabel = \"alice-laptop\"\n").unwrap();
        assert_eq!(cfg.node_label(), Some("alice-laptop"));
        let again: Config = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
        assert_eq!(again.node, cfg.node);
        let long = "x".repeat(MAX_LABEL_LEN + 1);
        for bad in [
            "\"  \"".to_owned(),
            format!("{long:?}"),
            "\"a\\nb\"".to_owned(),
        ] {
            let err =
                toml::from_str::<Config>(&format!("[node]\nlabel = {bad}\n")).expect_err(&bad);
            assert!(err.to_string().contains("[node] label"), "{bad}: {err}");
        }
        assert!(toml::from_str::<Config>("[node]\nbogus = 1\n").is_err());
    }

    /// Spec §9.4 deviation: `data_dir` / `identity` are refused with a
    /// message that says why, not as an anonymous unknown key.
    #[test]
    fn node_data_dir_and_identity_are_refused_with_an_explanation() {
        for key in ["data_dir", "identity"] {
            let err = toml::from_str::<Config>(&format!("[node]\n{key} = \"/var/lib/entangle\"\n"))
                .expect_err(key);
            let text = err.to_string();
            assert!(
                text.contains(&format!("[node] {key} is not supported")),
                "{text}"
            );
        }
    }

    #[test]
    fn validate_runs_the_daemon_startup_checks() {
        let ok: Config = toml::from_str("[metrics]\nenabled = true\n").unwrap();
        ok.validate().unwrap();
        let bad_listen: Config =
            toml::from_str("[metrics]\nenabled = true\nlisten = \"0.0.0.0:9\"\n").unwrap();
        assert!(format!("{:#}", bad_listen.validate().unwrap_err()).contains("E0656"));
        let bad_otlp: Config =
            toml::from_str("[telemetry.otlp]\nenabled = true\nendpoint = \"localhost:4317\"\n")
                .unwrap();
        assert!(format!("{:#}", bad_otlp.validate().unwrap_err()).contains("E0651"));
        // A disabled section is not checked, as at startup.
        let off: Config =
            toml::from_str("[metrics]\nenabled = false\nlisten = \"nonsense\"\n").unwrap();
        off.validate().unwrap();
    }

    #[test]
    fn a_bus_capacity_the_bus_cannot_have_is_refused() {
        let parse = |n: usize| toml::from_str::<Config>(&format!("[runtime]\nbus_capacity = {n}"));
        for n in [0, MAX_BUS_CAPACITY + 1] {
            let err = parse(n).unwrap_err().to_string();
            assert!(err.contains("ENTANGLE-E0872"), "{n}: {err}");
        }
        for n in [1, MAX_BUS_CAPACITY] {
            assert_eq!(parse(n).unwrap().runtime.bus_capacity, n);
        }
    }

    #[test]
    fn inference_is_off_by_default_and_checked_when_enabled() {
        let parse = |body: &str| -> Config {
            toml::from_str(&format!("[runtime.inference]\n{body}")).expect("parses")
        };
        assert!(Config::default()
            .runtime
            .inference
            .adapter()
            .unwrap()
            .is_none());
        parse("endpoint = \"http://192.0.2.1:1\"\n")
            .validate()
            .expect("a disabled section is not checked");

        let on = parse("enabled = true\nmodels = [\"a\", \"b\"]\n");
        on.validate().unwrap();
        let adapter = on.runtime.inference.adapter().unwrap().expect("enabled");
        assert_eq!(adapter.models(), ["a", "b"]);
        let other_user = parse("enabled = true\nmodels = [\"a\"]\nserver_uid = 998\n");
        let adapter = other_user.runtime.inference.adapter().unwrap();
        assert!(
            format!("{adapter:?}").contains("server_uid: Some(998)"),
            "{adapter:?}"
        );

        for (body, code) in [
            ("", "E0582"),
            (
                "models = [\"a\"]\nendpoint = \"http://localhost:1\"\n",
                "E0580",
            ),
            (
                "models = [\"a\"]\nendpoint = \"http://192.0.2.1:1\"\n",
                "E0581",
            ),
            ("models = [\"a\"]\nmax_concurrent = 0\n", "E0583"),
            ("models = [\"a\"]\nmax_request_bytes = 0\n", "E0583"),
            ("models = [\"a\"]\nmax_response_bytes = 0\n", "E0583"),
            ("models = [\"a\"]\nmax_tokens = 0\n", "E0583"),
            ("models = [\"a\"]\ntimeout_secs = 0\n", "E0583"),
        ] {
            let err = parse(&format!("enabled = true\n{body}"))
                .validate()
                .unwrap_err();
            assert!(format!("{err:#}").contains(code), "{body}: {err:#}");
        }
        assert!(
            toml::from_str::<Config>("[runtime.inference]\napi_key = \"x\"\n").is_err(),
            "an unknown key is refused"
        );
    }

    #[test]
    fn trust_requires_capability_tokens_unless_told_otherwise() {
        let cfg: Config = toml::from_str("").expect("empty config");
        assert!(
            cfg.trust.require_capability_tokens,
            "fail closed by default"
        );
        let cfg: Config = toml::from_str("[trust]\nrequire_capability_tokens = false\n")
            .expect("migration setting");
        assert!(!cfg.trust.require_capability_tokens);
        assert!(
            toml::from_str::<Config>("[trust]\nrequire_tokens = false\n").is_err(),
            "a typo is a startup error, not a silently ignored setting"
        );
    }

    #[test]
    fn a_cosign_requirement_must_say_whom_to_accept() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.trust.cosign_policy(), None, "off by default");
        for bad in [
            "require_cosign = true",
            "require_cosign = true\ncosign_identity = 'a'",
            "require_cosign = true\ncosign_issuer = 'a'",
            "require_cosign = true\ncosign_identity = 'a('\ncosign_issuer = 'a'",
        ] {
            let text = format!("[trust]\n{bad}\n");
            let e = toml::from_str::<Config>(&text).expect_err(bad).to_string();
            assert!(e.contains("ENTANGLE-E0233"), "{e}");
            assert!(TrustSection::from_config_text(&text).is_err());
        }
        // A section built in code without the check: the kernel gets a policy
        // that refuses everything, not no policy.
        let mut cfg = Config::default();
        cfg.trust.require_cosign = true;
        let policy = kernel_config(&cfg, std::path::Path::new("/x")).cosign;
        assert!(policy.expect("a policy").check().is_err());

        let text = "[trust]\nrequire_cosign = true\ncosign_identity = 'a'\n\
                    cosign_issuer = 'b'\ncosign_program = '/opt/cosign'\n[other]\nx = 1\n";
        let policy = TrustSection::from_config_text(text)
            .unwrap()
            .cosign_policy();
        let policy = policy.unwrap();
        assert_eq!(policy.program, std::path::Path::new("/opt/cosign"));
        assert_eq!((&*policy.identity, &*policy.issuer), ("a", "b"));
    }
}
