//! `entangle config set|get|unset` — schema-checked, format-preserving edits
//! of `~/.entangle/config.toml` (spec §6.1.1, §6.4, §9.2).
//!
//! Keys are dotted paths onto the daemon's schema
//! (`crates/entangle-bin/src/config.rs`, every section `deny_unknown_fields`):
//! `mesh.tailscale.port` is `[mesh.tailscale] port`. The [`KEYS`] registry
//! names every settable key with its value type and when a change takes
//! effect; a unit test pins it against the daemon's own schema so the two
//! cannot drift.
//!
//! The spec's transport switches are spelled as keys too, although they are
//! not tables in the file: `mesh.local.enabled` and `mesh.iroh.enabled` add
//! or remove `"local"` / `"iroh"` in `[mesh] transports`, and
//! `mesh.tailscale.enabled` sets `[mesh.tailscale] enabled` **and** adds or
//! removes `"tailscale"` in `transports` (the daemon runs the transport only
//! with both).
//!
//! Every write is checked before anything touches the disk: the value
//! against the key's type, then the whole edited file exactly as the daemon
//! loads it (its parser and [`entangle_bin::config::Config::validate`]), and
//! the multi-node start-up rule (`[mesh] multi_node = true` needs a paired
//! peer, `ENTANGLE-E0050`). Only then is it written, atomically, keeping the
//! file's mode, comments and key order ([`crate::configedit`]).

use anyhow::{bail, Context as _, Result};
use toml_edit::{Array, Item, Value};

use crate::config;
use crate::configedit::ConfigDoc;

/// When a change of a key takes effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applies {
    /// `entangle config reload` applies it to the running daemon.
    Reload,
    /// The daemon reads it at start: restart it.
    Restart,
    /// Read by the CLI when a command runs, and by the daemon at start.
    CliNowDaemonRestart,
    /// Read when `entangle agent run` starts a session.
    NextAgentRun,
}

impl Applies {
    /// One line for the operator.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Reload => "applies to a running daemon with `entangle config reload`",
            Self::Restart => "takes effect when the daemon (re)starts",
            Self::CliNowDaemonRestart => {
                "used by `entangle` commands at once; the daemon picks it up when it (re)starts"
            }
            Self::NextAgentRun => "read by the next `entangle agent run`",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Reload => "reload",
            Self::Restart => "restart",
            Self::CliNowDaemonRestart => "now (cli) / restart (daemon)",
            Self::NextAgentRun => "next agent run",
        }
    }
}

/// The type a key's value must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `true` / `false`.
    Bool,
    /// An integer in `min..=max`.
    Int {
        /// Smallest accepted value.
        min: i64,
        /// Largest accepted value.
        max: i64,
    },
    /// A floating-point number.
    Float,
    /// Any string.
    Str,
    /// One of these strings.
    Enum(&'static [&'static str]),
    /// A list of strings (`a,b` or a TOML array).
    StrList,
    /// A list of transport names.
    TransportList,
    /// One transport name.
    Transport,
    /// An IP address.
    Ip,
    /// An `ip:port` socket address.
    SocketAddr,
    /// One `ip:port` socket address, or a list of them.
    SocketAddrs,
}

impl Kind {
    fn describe(self) -> String {
        match self {
            Self::Bool => "true or false".into(),
            Self::Int { min, max } => format!("an integer from {min} to {max}"),
            Self::Float => "a number".into(),
            Self::Str => "a string".into(),
            Self::Enum(v) => format!("one of {}", v.join(", ")),
            Self::StrList => "a comma-separated list or a TOML array of strings".into(),
            Self::TransportList => {
                format!("a list of transports ({})", TRANSPORTS.join(", "))
            }
            Self::Transport => format!("one of {}", TRANSPORTS.join(", ")),
            Self::Ip => "an IP address".into(),
            Self::SocketAddr => "an ip:port address".into(),
            Self::SocketAddrs => {
                "an ip:port address, or a comma-separated list or a TOML array of them".into()
            }
        }
    }
}

/// Transport names `[mesh] transports` understands.
pub const TRANSPORTS: [&str; 3] = ["local", "iroh", "tailscale"];

/// How a key maps onto the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// `[path] name`.
    Plain {
        /// Table path.
        path: &'static [&'static str],
        /// Key in that table.
        name: &'static str,
    },
    /// `mesh.local.enabled` / `mesh.iroh.enabled`: membership of this
    /// transport in `[mesh] transports`.
    TransportMember(&'static str),
    /// `mesh.tailscale.enabled`: `[mesh.tailscale] enabled` and membership
    /// of `"tailscale"` in `[mesh] transports`.
    Tailscale,
}

/// One settable key.
#[derive(Clone, Copy, Debug)]
pub struct KeySpec {
    /// Dotted key, as typed on the command line.
    pub key: &'static str,
    /// Where it lives in the file.
    pub target: Target,
    /// Value type.
    pub kind: Kind,
    /// When a change takes effect.
    pub applies: Applies,
    /// When set, `config set` refuses the key and names this command, which
    /// keeps more state than the key in step.
    pub managed_by: Option<&'static str>,
    /// One-line description.
    pub help: &'static str,
}

const fn plain(
    key: &'static str,
    path: &'static [&'static str],
    name: &'static str,
    kind: Kind,
    applies: Applies,
    help: &'static str,
) -> KeySpec {
    KeySpec {
        key,
        target: Target::Plain { path, name },
        kind,
        applies,
        managed_by: None,
        help,
    }
}

/// A limit of `[native]`, which the CLI's own kernel reads too.
const fn native_limit(
    key: &'static str,
    name: &'static str,
    (min, max): (u64, u64),
    help: &'static str,
) -> KeySpec {
    let kind = Kind::Int {
        min: min as i64,
        max: max as i64,
    };
    plain(
        key,
        &["native"],
        name,
        kind,
        Applies::CliNowDaemonRestart,
        help,
    )
}

const R: Applies = Applies::Restart;
const INFERENCE: &[&str] = &["runtime", "inference"];

/// Every key `config set|get|unset` knows. The keys of [`PREFIXES`] are
/// accepted in addition.
pub const KEYS: &[KeySpec] = &[
    plain(
        "node.label",
        &["node"],
        "label",
        Kind::Str,
        Applies::CliNowDaemonRestart,
        "human-readable device label shown when pairing and in mDNS (default: host name)",
    ),
    plain(
        "runtime.bus_capacity",
        &["runtime"],
        "bus_capacity",
        Kind::Int {
            min: 1,
            max: entangle_bin::config::MAX_BUS_CAPACITY as i64,
        },
        R,
        "lifecycle event bus capacity",
    ),
    plain(
        "runtime.aot_cache",
        &["runtime"],
        "aot_cache",
        Kind::Bool,
        Applies::CliNowDaemonRestart,
        "keep compiled wasm components in ~/.entangle/aot (default true)",
    ),
    plain(
        "runtime.aot_cache_max_mb",
        &["runtime"],
        "aot_cache_max_mb",
        Kind::Int {
            min: 0,
            max: 1 << 30,
        },
        R,
        "AOT cache size cap in MiB; the maintenance loop evicts least recently used entries above it (default 512)",
    ),
    plain(
        "runtime.aot_cache_max_unused_days",
        &["runtime"],
        "aot_cache_max_unused_days",
        Kind::Int {
            min: 0,
            max: 36_500,
        },
        R,
        "AOT cache entries unused this many days are removed (default 30)",
    ),
    plain(
        "runtime.inference.enabled",
        INFERENCE,
        "enabled",
        Kind::Bool,
        R,
        "use an OpenAI-compatible inference server on this machine (set models first)",
    ),
    plain(
        "runtime.inference.endpoint",
        INFERENCE,
        "endpoint",
        Kind::Str,
        R,
        "address of the inference server, loopback only (default http://127.0.0.1:8080)",
    ),
    plain(
        "runtime.inference.models",
        INFERENCE,
        "models",
        Kind::StrList,
        R,
        "models to offer, as the inference server names them",
    ),
    plain(
        "runtime.inference.max_concurrent",
        INFERENCE,
        "max_concurrent",
        Kind::Int { min: 1, max: 64 },
        R,
        "inference requests at once; further ones are refused (default 2)",
    ),
    plain(
        "runtime.inference.max_request_bytes",
        INFERENCE,
        "max_request_bytes",
        Kind::Int {
            min: 1024,
            max: 16 << 20,
        },
        R,
        "largest inference request (default 1048576)",
    ),
    plain(
        "runtime.inference.max_response_bytes",
        INFERENCE,
        "max_response_bytes",
        Kind::Int {
            min: 1024,
            max: 256 << 20,
        },
        R,
        "most bytes read from the inference server per request (default 16777216)",
    ),
    plain(
        "runtime.inference.max_tokens",
        INFERENCE,
        "max_tokens",
        Kind::Int {
            min: 1,
            max: 1_000_000,
        },
        R,
        "most tokens one inference request may ask for (default 4096)",
    ),
    plain(
        "runtime.inference.timeout_secs",
        INFERENCE,
        "timeout_secs",
        Kind::Int { min: 1, max: 3600 },
        R,
        "longest time for one inference request (default 600)",
    ),
    plain(
        "runtime.inference.server_uid",
        INFERENCE,
        "server_uid",
        Kind::Int {
            min: 0,
            max: u32::MAX as i64,
        },
        R,
        "user id that runs the inference server, if it is neither root nor the daemon's user",
    ),
    plain(
        "runtime.precompile_idle",
        &["runtime"],
        "precompile_idle",
        Kind::Bool,
        R,
        "compile installed packages while the daemon is idle (default true)",
    ),
    plain(
        "mesh.transports",
        &["mesh"],
        "transports",
        Kind::TransportList,
        R,
        "transports this node participates in",
    ),
    plain(
        "mesh.multi_node",
        &["mesh"],
        "multi_node",
        Kind::Bool,
        R,
        "require at least one paired peer before the daemon starts (ENTANGLE-E0050)",
    ),
    plain(
        "mesh.preferred",
        &["mesh"],
        "preferred",
        Kind::Transport,
        R,
        "transport tried first for every peer without an override",
    ),
    KeySpec {
        key: "mesh.local.enabled",
        target: Target::TransportMember("local"),
        kind: Kind::Bool,
        applies: R,
        managed_by: None,
        help: "mesh.local (LAN mDNS discovery): \"local\" in [mesh] transports",
    },
    KeySpec {
        key: "mesh.iroh.enabled",
        target: Target::TransportMember("iroh"),
        kind: Kind::Bool,
        applies: R,
        managed_by: None,
        help: "mesh.iroh (QUIC over the internet): \"iroh\" in [mesh] transports",
    },
    KeySpec {
        key: "mesh.tailscale.enabled",
        target: Target::Tailscale,
        kind: Kind::Bool,
        applies: R,
        managed_by: None,
        help: "mesh.tailscale: [mesh.tailscale] enabled and \"tailscale\" in [mesh] transports",
    },
    plain(
        "mesh.tailscale.port",
        &["mesh", "tailscale"],
        "port",
        Kind::Int { min: 0, max: 65535 },
        R,
        "TCP port for Entanglement traffic over the tailnet",
    ),
    plain(
        "mesh.tailscale.acl-mode",
        &["mesh", "tailscale"],
        "acl-mode",
        Kind::Enum(&["entangle-on-top", "trust-tailnet", "tailscale-only"]),
        R,
        "entangle-on-top (default: peer allowlist on top of tailnet ACLs) or trust-tailnet",
    ),
    plain(
        "mesh.tailscale.tailscale-cli",
        &["mesh", "tailscale"],
        "tailscale-cli",
        Kind::Str,
        R,
        "path to the tailscale CLI (empty: look it up on $PATH)",
    ),
    plain(
        "mesh.tailscale.bind-ip",
        &["mesh", "tailscale"],
        "bind-ip",
        Kind::Ip,
        R,
        "local address for the tailnet listener (unset: all interfaces)",
    ),
    plain(
        "security.max_tier_allowed",
        &["security"],
        "max_tier_allowed",
        Kind::Int { min: 1, max: 5 },
        Applies::Reload,
        "ceiling on plugin tiers (lowering over loaded plugins: `entangle security set-max-tier`)",
    ),
    plain(
        "security.allow_unsandboxed_native",
        &["security"],
        "allow_unsandboxed_native",
        Kind::Bool,
        R,
        "run native plugins on a host that cannot isolate them fully, or not at all",
    ),
    plain(
        "security.deny_capabilities",
        &["security"],
        "deny_capabilities",
        Kind::StrList,
        R,
        "capabilities never granted to any plugin, e.g. net.wan,storage.share.*",
    ),
    plain(
        "compute.refuse_metrics",
        &["compute"],
        "refuse_metrics",
        Kind::StrList,
        R,
        "metrics whose semantic-equivalent tasks this node refuses: <publisher>/<name>[@<version>]",
    ),
    plain(
        "compute.peers.trusted",
        &["compute", "peers"],
        "trusted",
        Kind::StrList,
        R,
        "peer ids of your own nodes, for trusted-executor tasks that name none",
    ),
    plain(
        "scheduler.bind",
        &["scheduler"],
        "bind",
        Kind::SocketAddrs,
        R,
        "UDP address of the endpoint of mesh.local and mesh.iroh, or one IPv4 and one IPv6 \
         address (:0 picks a port; default: every IPv4 address and, with mesh.iroh, every IPv6 \
         address)",
    ),
    plain(
        "scheduler.peers",
        &["scheduler"],
        "peers",
        Kind::StrList,
        R,
        "<pubkey-hex>@host:port[?relay=<url>] addresses of peers to dispatch work to over mesh.iroh",
    ),
    plain(
        "scheduler.relay",
        &["scheduler"],
        "relay",
        Kind::Bool,
        R,
        "allow relay servers for peers without a direct path (mesh.iroh only)",
    ),
    plain(
        "scheduler.relay_urls",
        &["scheduler"],
        "relay_urls",
        Kind::StrList,
        R,
        "relay servers to use (https:// URLs); empty: the public relays of n0",
    ),
    plain(
        "scheduler.port_mapping",
        &["scheduler"],
        "port_mapping",
        Kind::Bool,
        R,
        "ask the router (UPnP, PCP, NAT-PMP) for a public port (mesh.iroh only)",
    ),
    plain(
        "scheduler.spot_check_probability",
        &["scheduler"],
        "spot_check_probability",
        Kind::Float,
        R,
        "Layer-2 spot-check rate, 0..=1",
    ),
    plain(
        "scheduler.spot_check_max_concurrent",
        &["scheduler"],
        "spot_check_max_concurrent",
        Kind::Int { min: 1, max: 1024 },
        R,
        "most spot-checks at once",
    ),
    plain(
        "scheduler.speculation",
        &["scheduler"],
        "speculation",
        Kind::Enum(&["off", "fixed", "median"]),
        R,
        "speculative backup copies of slow remote attempts (spec §7.6)",
    ),
    plain(
        "scheduler.speculation_delay_ms",
        &["scheduler"],
        "speculation_delay_ms",
        Kind::Int {
            min: 1,
            max: 86_400_000,
        },
        R,
        "fixed: start a backup after this many ms",
    ),
    plain(
        "scheduler.speculation_factor",
        &["scheduler"],
        "speculation_factor",
        Kind::Float,
        R,
        "median: start a backup after this multiple (> 1) of the plugin's median",
    ),
    plain(
        "scheduler.speculation_min_samples",
        &["scheduler"],
        "speculation_min_samples",
        Kind::Int {
            min: 1,
            max: 1024,
        },
        R,
        "median: successful durations needed first",
    ),
    plain(
        "scheduler.speculation_floor_ms",
        &["scheduler"],
        "speculation_floor_ms",
        Kind::Int {
            min: 0,
            max: 86_400_000,
        },
        R,
        "median: never start a backup earlier than this many ms",
    ),
    plain(
        "scheduler.rtt_probe_interval_secs",
        &["scheduler"],
        "rtt_probe_interval_secs",
        Kind::Int {
            min: 0,
            max: 86_400,
        },
        R,
        "seconds between worker RTT probe rounds for placement; 0 disables",
    ),
    plain(
        "scheduler.task_slots",
        &["scheduler"],
        "task_slots",
        Kind::Int { min: 0, max: 4096 },
        R,
        "how many tasks this node wants to run at once (0: one per CPU core)",
    ),
    plain(
        "scheduler.cost",
        &["scheduler"],
        "cost",
        Kind::Float,
        R,
        "cost of running work on this node, 0..=1000: a higher one is chosen later",
    ),
    KeySpec {
        key: "wrappers.install",
        target: Target::Plain {
            path: &["wrappers"],
            name: "install",
        },
        kind: Kind::Bool,
        applies: Applies::CliNowDaemonRestart,
        managed_by: Some("entangle wrapper enable|disable"),
        help: "the opt-in shell shim (spec §8.3)",
    },
    KeySpec {
        key: "plugins.disabled",
        target: Target::Plain {
            path: &["plugins"],
            name: "disabled",
        },
        kind: Kind::StrList,
        applies: R,
        managed_by: Some("entangle plugins disable|enable <id>"),
        help: "plugin ids that are not loaded",
    },
    plain(
        "agent.allow_hosts",
        &["agent"],
        "allow_hosts",
        Kind::StrList,
        Applies::NextAgentRun,
        "hosts (host[:port]) that agent sessions may reach, e.g. registry.npmjs.org:443",
    ),
    plain(
        "agent.max_cpu_time_secs",
        &["agent"],
        "max_cpu_time_secs",
        Kind::Int {
            min: *super::agent_limits::CPU_SECS.start(),
            max: *super::agent_limits::CPU_SECS.end(),
        },
        Applies::NextAgentRun,
        "CPU time of an agent session in seconds (--sandbox-max-cpu-secs; unset: no limit)",
    ),
    plain(
        "agent.max_processes",
        &["agent"],
        "max_processes",
        Kind::Int {
            min: *super::agent_limits::PROCESSES.start(),
            max: *super::agent_limits::PROCESSES.end(),
        },
        Applies::NextAgentRun,
        "processes and threads of an agent session (--sandbox-max-processes; unset: no limit)",
    ),
    plain(
        "agent.cgroup",
        &["agent"],
        "cgroup",
        Kind::Bool,
        Applies::NextAgentRun,
        "limit the agent and all it starts together, in a control group (--sandbox-cgroup)",
    ),
    native_limit(
        "native.memory_mb",
        "memory_mb",
        entangle_bin::native_limits::MEMORY_MB,
        "memory of a native plugin, in MiB (default 2048)",
    ),
    native_limit(
        "native.max_processes",
        "max_processes",
        entangle_bin::native_limits::MAX_PROCESSES,
        "processes and threads of a call of a native plugin (default 512)",
    ),
    native_limit(
        "native.max_file_mb",
        "max_file_mb",
        entangle_bin::native_limits::MAX_FILE_MB,
        "size of each file that a native plugin writes, in MiB (default 4096)",
    ),
    plain(
        "metrics.enabled",
        &["metrics"],
        "enabled",
        Kind::Bool,
        R,
        "serve GET /metrics",
    ),
    plain(
        "metrics.listen",
        &["metrics"],
        "listen",
        Kind::SocketAddr,
        R,
        "ip:port of /metrics",
    ),
    plain(
        "metrics.allow_non_loopback",
        &["metrics"],
        "allow_non_loopback",
        Kind::Bool,
        R,
        "permit a non-loopback metrics address",
    ),
    plain(
        "telemetry.otlp.enabled",
        &["telemetry", "otlp"],
        "enabled",
        Kind::Bool,
        R,
        "export traces over OTLP/HTTP",
    ),
    plain(
        "telemetry.otlp.endpoint",
        &["telemetry", "otlp"],
        "endpoint",
        Kind::Str,
        R,
        "OTLP/HTTP base endpoint",
    ),
    plain(
        "telemetry.otlp.service_name",
        &["telemetry", "otlp"],
        "service_name",
        Kind::Str,
        R,
        "service.name resource attribute",
    ),
    plain(
        "telemetry.otlp.include_plugin_output",
        &["telemetry", "otlp"],
        "include_plugin_output",
        Kind::Bool,
        R,
        "also export what plugins print and errors quoting them",
    ),
    plain(
        "telemetry.trace_store.max_spans",
        &["telemetry", "trace_store"],
        "max_spans",
        Kind::Int {
            min: 64,
            max: 1_000_000,
        },
        R,
        "spans kept in the in-memory store behind `entangle trace task`",
    ),
    plain(
        "telemetry.trace_store.max_traces",
        &["telemetry", "trace_store"],
        "max_traces",
        Kind::Int {
            min: 1,
            max: 1_000_000,
        },
        R,
        "traces kept at once in that store",
    ),
    plain(
        "logs.lines_per_source",
        &["logs"],
        "lines_per_source",
        Kind::Int {
            min: 16,
            max: 100_000,
        },
        R,
        "lines kept per plugin and per subsystem for `entangle logs`",
    ),
    plain(
        "logs.max_plugin_sources",
        &["logs"],
        "max_plugin_sources",
        Kind::Int { min: 1, max: 4096 },
        R,
        "plugins with their own log buffer at once",
    ),
    plain(
        "logs.capture_level",
        &["logs"],
        "capture_level",
        Kind::Enum(&["trace", "debug", "info", "warn", "error"]),
        R,
        "events below this level are not buffered",
    ),
    plain(
        "trust.require_capability_tokens",
        &["trust"],
        "require_capability_tokens",
        Kind::Bool,
        R,
        "refuse remote requests without a capability token",
    ),
    plain(
        "trust.require_cosign",
        &["trust"],
        "require_cosign",
        Kind::Bool,
        Applies::CliNowDaemonRestart,
        "refuse plugins without a cosign signature by cosign_identity (set that and cosign_issuer first)",
    ),
    plain(
        "trust.cosign_identity",
        &["trust"],
        "cosign_identity",
        Kind::Str,
        Applies::CliNowDaemonRestart,
        "regular expression for the whole certificate identity to accept",
    ),
    plain(
        "trust.cosign_issuer",
        &["trust"],
        "cosign_issuer",
        Kind::Str,
        Applies::CliNowDaemonRestart,
        "regular expression for the whole OIDC issuer to accept",
    ),
    plain(
        "trust.cosign_program",
        &["trust"],
        "cosign_program",
        Kind::Str,
        Applies::CliNowDaemonRestart,
        "the cosign program: a name in PATH or an absolute path (default cosign)",
    ),
];

/// Keys whose last part the user chooses.
struct PrefixSpec {
    /// The part before the name, with its dot.
    prefix: &'static str,
    /// The key as the help shows it.
    spec: KeySpec,
    /// Whether the text after the prefix can be a name.
    is_name: fn(&str) -> bool,
}

const PREFIXES: &[PrefixSpec] = &[
    PrefixSpec {
        prefix: "mesh.overrides.",
        spec: plain(
            "mesh.overrides.<peer-id>",
            &["mesh", "overrides"],
            "",
            Kind::TransportList,
            R,
            "transports for one peer, in order (no fallback outside them)",
        ),
        is_name: |name| !name.is_empty() && !name.contains('.'),
    },
    PrefixSpec {
        prefix: "compute.resources.",
        spec: plain(
            "compute.resources.<name>",
            &["compute", "resources"],
            "",
            Kind::Float,
            R,
            "how much of a custom resource this node offers to tasks",
        ),
        is_name: entangle_types::resource::is_custom_name,
    },
];

/// A key resolved against the registry.
#[derive(Clone, Debug)]
pub struct Resolved {
    /// The key as typed (trimmed).
    pub key: String,
    /// The registry entry.
    pub spec: KeySpec,
    /// For a key of [`PREFIXES`], the part after the prefix.
    pub name: Option<String>,
}

/// Look up `key`. Unknown keys fail with `ENTANGLE-E0880`, naming the keys
/// of the same section.
pub fn resolve(key: &str) -> Result<Resolved> {
    let key = key.trim();
    if let Some(spec) = KEYS.iter().find(|k| k.key == key) {
        return Ok(Resolved {
            key: key.to_owned(),
            spec: *spec,
            name: None,
        });
    }
    for p in PREFIXES {
        let Some(name) = key.strip_prefix(p.prefix) else {
            continue;
        };
        if !(p.is_name)(name) {
            bail!("ENTANGLE-E0880: `{key}`: expected {}", p.spec.key);
        }
        return Ok(Resolved {
            key: key.to_owned(),
            spec: p.spec,
            name: Some(name.to_owned()),
        });
    }
    let section = key.split('.').next().unwrap_or("");
    let near: Vec<&str> = KEYS
        .iter()
        .map(|k| k.key)
        .filter(|k| k.split('.').next() == Some(section))
        .collect();
    let hint = if near.is_empty() {
        "run `entangle config get` to list every key".to_owned()
    } else {
        format!("keys in [{section}]: {}", near.join(", "))
    };
    bail!("ENTANGLE-E0880: unknown config key `{key}`; {hint}")
}

impl Resolved {
    fn path_and_name(&self) -> Option<(&'static [&'static str], String)> {
        match (self.spec.target, &self.name) {
            (Target::Plain { path, .. }, Some(name)) => Some((path, name.clone())),
            (Target::Plain { path, name }, None) => Some((path, name.to_owned())),
            _ => None,
        }
    }
}

fn bad_value(key: &str, raw: &str, kind: Kind, why: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!(
        "ENTANGLE-E0881: `{raw}` is not a valid value for {key}: {why} (expected {})",
        kind.describe()
    )
}

fn split_list(raw: &str) -> Result<Vec<String>, String> {
    let t = raw.trim();
    if t.starts_with('[') {
        let parsed: toml::Value =
            toml::from_str(&format!("v = {t}")).map_err(|e| format!("not a TOML array: {e}"))?;
        let arr = parsed
            .get("v")
            .and_then(toml::Value::as_array)
            .ok_or("not a TOML array")?;
        return arr
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("array element {v} is not a string"))
            })
            .collect();
    }
    Ok(t.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

fn check_transport(name: &str) -> Result<(), String> {
    if TRANSPORTS.contains(&name) {
        Ok(())
    } else {
        Err(format!("unknown transport `{name}`"))
    }
}

/// Parse `raw` as a value of `kind`.
pub fn parse_value(key: &str, kind: Kind, raw: &str) -> Result<Value> {
    let bad = |why: &dyn std::fmt::Display| bad_value(key, raw, kind, why);
    let t = raw.trim();
    Ok(match kind {
        Kind::Bool => match t {
            "true" => Value::from(true),
            "false" => Value::from(false),
            _ => return Err(bad(&"not a boolean")),
        },
        Kind::Int { min, max } => {
            let n: i64 = t.parse().map_err(|e| bad(&e))?;
            if !(min..=max).contains(&n) {
                return Err(bad(&"out of range"));
            }
            Value::from(n)
        }
        Kind::Float => {
            let x: f64 = t.parse().map_err(|e| bad(&e))?;
            if !x.is_finite() {
                return Err(bad(&"not a finite number"));
            }
            Value::from(x)
        }
        Kind::Str => Value::from(raw),
        Kind::Enum(options) => {
            if !options.contains(&t) {
                return Err(bad(&"not one of the accepted values"));
            }
            Value::from(t)
        }
        Kind::StrList | Kind::TransportList => {
            let items = split_list(raw).map_err(|e| bad(&e))?;
            if kind == Kind::TransportList {
                for i in &items {
                    check_transport(i).map_err(|e| bad(&e))?;
                }
                let mut seen = std::collections::HashSet::new();
                if let Some(d) = items.iter().find(|i| !seen.insert(i.as_str())) {
                    return Err(bad(&format!("`{d}` is listed twice")));
                }
            }
            let mut arr = Array::new();
            for i in items {
                arr.push(i);
            }
            Value::Array(arr)
        }
        Kind::Transport => {
            check_transport(t).map_err(|e| bad(&e))?;
            Value::from(t)
        }
        Kind::Ip => {
            t.parse::<std::net::IpAddr>().map_err(|e| bad(&e))?;
            Value::from(t)
        }
        Kind::SocketAddr => {
            t.parse::<std::net::SocketAddr>().map_err(|e| bad(&e))?;
            Value::from(t)
        }
        Kind::SocketAddrs => {
            // An IPv6 address begins with '[', as a TOML array does, but it
            // ends with a port.
            let list = raw.trim();
            let items = if list.starts_with('[') && !list.ends_with(']') {
                list.split(',').map(|s| s.trim().to_owned()).collect()
            } else {
                split_list(raw).map_err(|e| bad(&e))?
            };
            for i in &items {
                i.parse::<std::net::SocketAddr>().map_err(|e| bad(&e))?;
            }
            match items.as_slice() {
                [one] => Value::from(one.as_str()),
                _ => Value::Array(items.into_iter().collect()),
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Reading values
// ---------------------------------------------------------------------------

/// A key's value and where it came from.
#[derive(Clone, Debug, PartialEq)]
pub struct Shown {
    /// Value as TOML (strings unquoted when printed alone).
    pub value: toml::Value,
    /// Set in the file (`false`: the daemon default).
    pub explicit: bool,
}

fn default_table() -> Result<toml::Table> {
    let text = toml::to_string(&entangle_bin::config::Config::default())
        .context("serialising the default config")?;
    Ok(text.parse::<toml::Table>()?)
}

fn lookup<'a>(table: &'a toml::Table, path: &[&str], name: &str) -> Option<&'a toml::Value> {
    let mut cur = table;
    for p in path {
        cur = cur.get(*p)?.as_table()?;
    }
    cur.get(name)
}

fn transports_of(table: &toml::Table) -> Vec<String> {
    lookup(table, &["mesh"], "transports")
        .and_then(toml::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// The value of `key` in `file` (a parsed config.toml), or the daemon
/// default. `None` for an optional key that is unset and has no default.
pub fn current(file: &toml::Table, r: &Resolved) -> Result<Option<Shown>> {
    let listed = |t: &str| transports_of(file).iter().any(|x| x == t);
    match r.spec.target {
        Target::TransportMember(t) => Ok(Some(Shown {
            value: toml::Value::Boolean(listed(t)),
            explicit: lookup(file, &["mesh"], "transports").is_some(),
        })),
        Target::Tailscale => {
            let enabled = lookup(file, &["mesh", "tailscale"], "enabled")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            Ok(Some(Shown {
                value: toml::Value::Boolean(enabled && listed("tailscale")),
                explicit: lookup(file, &["mesh", "tailscale"], "enabled").is_some()
                    || lookup(file, &["mesh"], "transports").is_some(),
            }))
        }
        Target::Plain { .. } => {
            let (path, name) = r
                .path_and_name()
                .context("a plain key always has a path and a name")?;
            if let Some(v) = lookup(file, path, &name) {
                return Ok(Some(Shown {
                    value: v.clone(),
                    explicit: true,
                }));
            }
            let defaults = default_table()?;
            Ok(lookup(&defaults, path, &name).map(|v| Shown {
                value: v.clone(),
                explicit: false,
            }))
        }
    }
}

/// Print a value the way `config get <key>` does: strings bare, the rest as
/// TOML.
pub fn render(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Editing
// ---------------------------------------------------------------------------

/// What a set/unset did to the document.
#[derive(Debug, Default)]
pub struct Edit {
    /// Human-readable notes about related state (printed after the change).
    pub notes: Vec<String>,
}

/// Apply `key = raw` to `doc`.
pub fn apply_set(doc: &mut ConfigDoc, r: &Resolved, raw: &str) -> Result<Edit> {
    let mut edit = Edit::default();
    if let Some(cmd) = r.spec.managed_by {
        bail!(
            "ENTANGLE-E0880: {} is managed by `{cmd}`, which keeps the rest of its state in \
             step; use that instead",
            r.key
        );
    }
    if r.spec.key == "node.label" {
        entangle_bin::config::check_label(raw)
            .map_err(|e| bad_value(&r.key, raw, r.spec.kind, e))?;
    }
    if r.spec.key == "agent.allow_hosts" {
        for entry in split_list(raw).map_err(|e| bad_value(&r.key, raw, r.spec.kind, e))? {
            entangle_sandbox::egress::EgressHost::for_user(&entry)
                .map_err(|e| bad_value(&r.key, raw, r.spec.kind, e))?;
        }
    }
    match r.spec.target {
        Target::TransportMember(t) => {
            let on = parse_value(&r.key, Kind::Bool, raw)?.as_bool() == Some(true);
            set_member(doc, t, on)?;
        }
        Target::Tailscale => {
            let on = parse_value(&r.key, Kind::Bool, raw)?.as_bool() == Some(true);
            doc.set_at(&["mesh", "tailscale"], "enabled", Value::from(on))?;
            set_member(doc, "tailscale", on)?;
        }
        Target::Plain { .. } => {
            let (path, name) = r
                .path_and_name()
                .context("a plain key always has a path and a name")?;
            let v = if r.name.is_some() && r.spec.kind == Kind::TransportList {
                let v = parse_value(&r.key, Kind::TransportList, raw)?;
                // One transport is written as a string, as the docs show it.
                match v.as_array().map(|a| a.len()) {
                    Some(1) => {
                        let one = v
                            .as_array()
                            .and_then(|a| a.get(0))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        Value::from(one)
                    }
                    _ => v,
                }
            } else {
                parse_value(&r.key, r.spec.kind, raw)?
            };
            doc.set_at(path, &name, v)?;
            if r.spec.key == "mesh.transports" {
                let listed = doc
                    .get_str_array_at(&["mesh"], "transports")
                    .iter()
                    .any(|t| t == "tailscale");
                let enabled = doc
                    .get_at(&["mesh", "tailscale"], "enabled")
                    .and_then(Item::as_bool)
                    .unwrap_or(false);
                if listed && !enabled {
                    edit.notes.push(
                        "\"tailscale\" is listed but [mesh.tailscale] enabled is not true, so \
                         the daemon will not run it; use `entangle config set \
                         mesh.tailscale.enabled true`"
                            .into(),
                    );
                }
            }
        }
    }
    Ok(edit)
}

/// Put `transport` in `[mesh] transports` or take it out. The list is a
/// preference order (spec §9.4), so a new entry goes to its place in the
/// default order; a list that is in another order was arranged by its owner,
/// and the entry goes to the end.
fn set_member(doc: &mut ConfigDoc, transport: &str, on: bool) -> Result<()> {
    if on {
        let rank = |t: &str| t.parse::<entangle_scheduler::TransportKind>().ok();
        let mut list = doc.get_str_array_at(&["mesh"], "transports");
        let place = list.iter().position(|t| rank(t) > rank(transport));
        if let Some(place) = place {
            if list.is_sorted_by_key(|t| rank(t)) && !list.iter().any(|t| t == transport) {
                list.insert(place, transport.to_owned());
                return doc.set_at(
                    &["mesh"],
                    "transports",
                    Value::Array(list.into_iter().collect()),
                );
            }
        }
        doc.add_to_str_array_at(&["mesh"], "transports", transport)?;
    } else {
        doc.remove_from_str_array_at(&["mesh"], "transports", transport)?;
    }
    Ok(())
}

/// Remove `key` from `doc` (it falls back to the daemon default).
pub fn apply_unset(doc: &mut ConfigDoc, r: &Resolved) -> Result<Edit> {
    if let Some(cmd) = r.spec.managed_by {
        bail!(
            "ENTANGLE-E0880: {} is managed by `{cmd}`; use that instead",
            r.key
        );
    }
    match r.spec.target {
        Target::TransportMember(t) => set_member(doc, t, false)?,
        Target::Tailscale => {
            doc.remove_at(&["mesh", "tailscale"], "enabled")?;
            set_member(doc, "tailscale", false)?;
        }
        Target::Plain { .. } => {
            let (path, name) = r
                .path_and_name()
                .context("a plain key always has a path and a name")?;
            doc.remove_at(path, &name)?;
        }
    }
    Ok(Edit::default())
}

/// Check `text` exactly as the daemon loads it, plus the multi-node rule
/// against the peer store at `peers`. Returns the parsed config.
pub fn validate_as_daemon(
    text: &str,
    peers: &std::path::Path,
) -> Result<entangle_bin::config::Config> {
    let cfg: entangle_bin::config::Config = toml::from_str(text).map_err(|e| {
        anyhow::anyhow!(
            "ENTANGLE-E0882: the daemon would refuse this config.toml: {}",
            e.to_string().trim_end()
        )
    })?;
    cfg.validate().map_err(|e| {
        anyhow::anyhow!("ENTANGLE-E0882: the daemon would refuse this config.toml: {e:#}")
    })?;
    if cfg.mesh.multi_node && !has_trusted_peer(peers) {
        bail!(
            "ENTANGLE-E0882: [mesh] multi_node = true needs at least one trusted peer, and \
             {} has none: the daemon would refuse to start (ENTANGLE-E0050). Pair a device \
             first (`entangle pair --print-code` here, `entangle pair <code>` there), then set it",
            peers.display()
        );
    }
    Ok(cfg)
}

fn has_trusted_peer(peers: &std::path::Path) -> bool {
    entangle_peers::PeerStore::open(peers)
        .map(|s| s.trusted_count() > 0)
        .unwrap_or(false)
}

fn peers_path() -> std::path::PathBuf {
    config::entangle_dir().join("peers.toml")
}

/// Edit, validate and write config.toml. `None` for `raw` unsets the key.
fn write(key: &str, raw: Option<&str>) -> Result<i32> {
    let r = resolve(key)?;
    let path = config::config_path();
    let ((edit, text, cfg), changed) = ConfigDoc::update(&path, |doc| {
        let edit = match raw {
            Some(raw) => apply_set(doc, &r, raw)?,
            None => apply_unset(doc, &r)?,
        };
        let text = doc.to_text();
        let cfg = validate_as_daemon(&text, &peers_path())?;
        Ok((edit, text, cfg))
    })?;
    let file: toml::Table = text.parse().context("re-reading the edited config")?;
    let shown = current(&file, &r)?;
    let display = shown
        .as_ref()
        .map(|s| render(&s.value))
        .unwrap_or_else(|| "(unset)".into());
    if !changed {
        println!(
            "{key} = {display} (already so; {} unchanged)",
            path.display()
        );
        return Ok(0);
    }
    match raw {
        Some(_) => println!("set {key} = {display} in {}", path.display()),
        None => println!(
            "unset {key} in {} (now {display}{})",
            path.display(),
            if shown.as_ref().is_some_and(|s| !s.explicit) {
                ", the default"
            } else {
                ""
            }
        ),
    }
    println!("  {}", r.spec.applies.describe());
    for note in edit.notes {
        println!("note: {note}");
    }
    follow_up_hints(&r, raw, &cfg);
    Ok(0)
}

/// After enabling a multi-node transport, say how to pair (spec §9.2 step 4:
/// "re-runs the wizard's pairing prompt").
fn follow_up_hints(r: &Resolved, raw: Option<&str>, cfg: &entangle_bin::config::Config) {
    let switched_on = matches!(
        r.spec.target,
        Target::TransportMember(_) | Target::Tailscale
    ) && raw.map(str::trim) == Some("true");
    let enabling = switched_on || (r.spec.key == "mesh.transports" && raw.is_some());
    if !enabling || cfg.mesh.transports.is_empty() || has_trusted_peer(&peers_path()) {
        return;
    }
    println!(
        "No device is paired yet. Pair one: `entangle pair --print-code` on this device, \
         `entangle pair <code>` on the other."
    );
}

/// `entangle config set <key> <value>`.
pub fn set(key: &str, raw: &str) -> Result<i32> {
    write(key, Some(raw))
}

/// `entangle config unset <key>`.
pub fn unset(key: &str) -> Result<i32> {
    write(key, None)
}

/// `entangle config get [<key>]`.
pub fn get(key: Option<&str>, json: bool) -> Result<i32> {
    let path = config::config_path();
    let text = entangle_bin::config::read_config_text(&path)
        .with_context(|| format!("reading {}", path.display()))?;
    let file: toml::Table = text.unwrap_or_default().parse().map_err(|e| {
        anyhow::anyhow!("ENTANGLE-E0754: {} is not valid TOML: {e}", path.display())
    })?;
    if let Some(key) = key {
        let r = resolve(key)?;
        let shown = current(&file, &r)?;
        if json {
            let v = serde_json::json!({
                "key": key,
                "value": shown.as_ref().map(|s| &s.value),
                "explicit": shown.as_ref().is_some_and(|s| s.explicit),
                "applies": r.spec.applies.label(),
            });
            println!("{v}");
        } else {
            match shown {
                Some(s) => println!("{}", render(&s.value)),
                None => println!("(unset)"),
            }
        }
        return Ok(0);
    }
    let mut rows = Vec::new();
    for spec in KEYS {
        let r = Resolved {
            key: spec.key.to_owned(),
            spec: *spec,
            name: None,
        };
        let shown = current(&file, &r)?;
        rows.push((spec, shown));
    }
    if json {
        let v: Vec<_> = rows
            .iter()
            .map(|(spec, shown)| {
                serde_json::json!({
                    "key": spec.key,
                    "value": shown.as_ref().map(|s| &s.value),
                    "explicit": shown.as_ref().is_some_and(|s| s.explicit),
                    "applies": spec.applies.label(),
                    "managed_by": spec.managed_by,
                    "help": spec.help,
                })
            })
            .collect();
        println!("{}", serde_json::json!({ "path": path, "keys": v }));
        return Ok(0);
    }
    println!("{} (keys marked * are set in the file)", path.display());
    let w = KEYS.iter().map(|k| k.key.len()).max().unwrap_or(0);
    for (spec, shown) in rows {
        let (mark, value) = match &shown {
            Some(s) => (if s.explicit { "*" } else { " " }, render(&s.value)),
            None => (" ", "(unset)".to_owned()),
        };
        let applies = match spec.managed_by {
            Some(cmd) => format!("via `{cmd}`"),
            None => spec.applies.label().to_owned(),
        };
        println!("{mark} {:<w$}  {value}   [{applies}]", spec.key);
    }
    println!(
        "\nAlso: {}. Change a key with `entangle config set <key> <value>`, drop it with \
         `entangle config unset <key>`.",
        PREFIXES
            .iter()
            .map(|p| format!("{} ({})", p.spec.key, p.spec.help))
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_text(text: &str, key: &str, raw: &str) -> Result<String> {
        let mut doc = ConfigDoc::parse(text)?;
        apply_set(&mut doc, &resolve(key)?, raw)?;
        Ok(doc.to_text())
    }

    /// Every leaf key of the daemon's default config is in the registry, so
    /// a new daemon setting cannot ship without `config set` support.
    #[test]
    fn registry_covers_every_key_of_the_daemon_schema() {
        fn leaves(prefix: &str, t: &toml::Table, out: &mut Vec<String>) {
            for (k, v) in t {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match v {
                    toml::Value::Table(sub) => leaves(&key, sub, out),
                    _ => out.push(key),
                }
            }
        }
        let mut found = Vec::new();
        leaves("", &default_table().unwrap(), &mut found);
        assert!(found.len() > 20, "{found:?}");
        for k in found {
            assert!(KEYS.iter().any(|s| s.key == k), "{k} is not in KEYS");
        }
    }

    /// Every registry key, set to a sample value, yields a file the daemon
    /// loads with that value in place (so each maps onto a real schema key).
    #[test]
    fn every_registry_key_round_trips_through_the_daemon_parser() {
        let sample = |k: &KeySpec| -> &str {
            match (k.key, k.kind) {
                ("node.label", _) => "alice-laptop",
                ("mesh.transports", _) => "local,iroh",
                ("scheduler.relay_urls", _) => "https://relay.example",
                ("security.deny_capabilities", _) => "net.wan",
                ("scheduler.peers", _) => "[]",
                ("compute.refuse_metrics", _) => "0123456789abcdef0123456789abcdef/m",
                ("compute.peers.trusted", _) => "0123456789abcdef0123456789abcdef",
                ("telemetry.otlp.endpoint", _) => "http://localhost:4318",
                ("scheduler.speculation_factor", _) => "2.5",
                ("telemetry.trace_store.max_spans", _) => "64",
                ("logs.lines_per_source", _) => "16",
                ("runtime.inference.max_request_bytes", _) => "1024",
                ("runtime.inference.max_response_bytes", _) => "1024",
                (_, Kind::Bool) => "true",
                (_, Kind::Int { min: 16, .. }) => "16",
                (_, Kind::Int { min, .. }) if min > 0 => "1",
                (_, Kind::Int { .. }) => "7",
                (_, Kind::Float) => "0.5",
                (_, Kind::Enum(v)) => v[0],
                (_, Kind::Transport) => "iroh",
                (_, Kind::Ip) => "100.64.0.1",
                (_, Kind::SocketAddr) => "127.0.0.1:9464",
                (_, Kind::SocketAddrs) => "0.0.0.0:41641,[::]:41641",
                (_, Kind::StrList | Kind::TransportList) => "a,b",
                (_, Kind::Str) => "x",
            }
        };
        for k in KEYS.iter().filter(|k| k.managed_by.is_none()) {
            let raw = sample(k);
            // The one key that is valid only next to others.
            let base = if k.key == "trust.require_cosign" {
                let alone = set_text("", k.key, raw).unwrap();
                let e = toml::from_str::<entangle_bin::config::Config>(&alone).unwrap_err();
                assert!(e.to_string().contains("ENTANGLE-E0233"), "{e}");
                "[trust]\ncosign_identity = \"x\"\ncosign_issuer = \"x\"\n"
            } else {
                ""
            };
            let text = set_text(base, k.key, raw).unwrap_or_else(|e| panic!("{}: {e:#}", k.key));
            let parsed: entangle_bin::config::Config = toml::from_str(&text)
                .unwrap_or_else(|e| panic!("{} = {raw}: daemon refused:\n{text}\n{e}", k.key));
            let file: toml::Table = text.parse().unwrap();
            let shown = current(&file, &resolve(k.key).unwrap()).unwrap().unwrap();
            assert!(shown.explicit, "{}", k.key);
            drop(parsed);
        }
    }

    /// The ranges here and the ones the daemon checks are the same, so
    /// `config set` neither refuses a value the daemon takes nor writes one
    /// that stops it.
    #[test]
    fn inference_ranges_are_those_of_the_daemon() {
        let mut checked = 0;
        for k in KEYS.iter().filter(|k| k.key.starts_with("runtime.inf")) {
            let Kind::Int { min, max } = k.kind else {
                continue;
            };
            checked += 1;
            let name = k.key.rsplit('.').next().unwrap();
            for (value, ok) in [(min - 1, false), (min, true), (max, true), (max + 1, false)] {
                let text = format!(
                    "[runtime.inference]\nenabled = true\nmodels = [\"m\"]\n{name} = {value}\n"
                );
                let accepted = toml::from_str::<entangle_bin::config::Config>(&text)
                    .is_ok_and(|cfg| cfg.validate().is_ok());
                assert_eq!(accepted, ok, "{text}");
                assert_eq!(parse_value(k.key, k.kind, &value.to_string()).is_ok(), ok);
            }
        }
        assert_eq!(checked, 6);
    }

    #[test]
    fn transport_switches_edit_the_transports_list_and_the_tailscale_table() {
        let base = "# keep\n[mesh]\ntransports = [\"local\"] # lan\n";
        let on = set_text(base, "mesh.tailscale.enabled", "true").unwrap();
        assert!(
            on.starts_with("# keep\n[mesh]\ntransports = [\"local\", \"tailscale\"] # lan\n"),
            "{on}"
        );
        assert!(on.contains("[mesh.tailscale]\nenabled = true\n"), "{on}");
        let cfg: entangle_bin::config::Config = toml::from_str(&on).unwrap();
        assert!(entangle_bin::tailscale::enabled(&cfg.mesh));

        let off = set_text(&on, "mesh.tailscale.enabled", "false").unwrap();
        let cfg: entangle_bin::config::Config = toml::from_str(&off).unwrap();
        assert_eq!(cfg.mesh.transports, ["local"]);
        assert!(!cfg.mesh.tailscale.enabled);

        let iroh = set_text(base, "mesh.iroh.enabled", "true").unwrap();
        let no_local = set_text(&iroh, "mesh.local.enabled", "false").unwrap();
        let cfg: entangle_bin::config::Config = toml::from_str(&no_local).unwrap();
        assert_eq!(cfg.mesh.transports, ["iroh"]);
        let file: toml::Table = no_local.parse().unwrap();
        let shown = current(&file, &resolve("mesh.local.enabled").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(shown.value, toml::Value::Boolean(false));
    }

    /// The list is a preference order: a transport that is switched on goes
    /// to its place in the default order, and an order the operator chose is
    /// left as it is.
    #[test]
    fn a_transport_that_is_switched_on_keeps_the_preference_order() {
        let added = |list: &str, key: &str| {
            let text = format!("[mesh]\ntransports = {list} # mine\n");
            let text = set_text(&text, key, "true").unwrap();
            assert!(text.contains("# mine"), "{text}");
            let cfg: entangle_bin::config::Config = toml::from_str(&text).unwrap();
            cfg.mesh.transports
        };
        assert_eq!(added("[\"iroh\"]", "mesh.local.enabled"), ["local", "iroh"]);
        assert_eq!(
            added("[\"local\", \"iroh\"]", "mesh.tailscale.enabled"),
            ["local", "tailscale", "iroh"]
        );
        assert_eq!(
            added("[\"iroh\", \"local\"]", "mesh.tailscale.enabled"),
            ["iroh", "local", "tailscale"]
        );
        assert_eq!(
            added("[\"local\", \"iroh\"]", "mesh.iroh.enabled"),
            ["local", "iroh"]
        );
    }

    #[test]
    fn an_ipv6_address_is_not_taken_for_an_array() {
        for (raw, want) in [
            ("[::]:41641", "bind = \"[::]:41641\"\n"),
            (
                "[::]:41641, 0.0.0.0:41641",
                "bind = [\"[::]:41641\", \"0.0.0.0:41641\"]\n",
            ),
            (
                "[\"[::]:41641\", \"0.0.0.0:41641\"]",
                "bind = [\"[::]:41641\", \"0.0.0.0:41641\"]\n",
            ),
        ] {
            let text = set_text("", "scheduler.bind", raw).unwrap();
            assert!(text.contains(want), "{raw}: {text}");
        }
        for raw in ["[::]", "[::]:41641,localhost:1", "[\"[::]:41641\""] {
            let err = set_text("", "scheduler.bind", raw).unwrap_err().to_string();
            assert!(err.contains("ENTANGLE-E0881"), "{raw}: {err}");
        }
    }

    #[test]
    fn values_are_type_checked_against_the_key() {
        for (key, raw) in [
            ("mesh.tailscale.port", "70000"),
            ("mesh.tailscale.port", "abc"),
            ("security.max_tier_allowed", "6"),
            ("mesh.multi_node", "yes"),
            ("mesh.transports", "local,wifi"),
            ("mesh.transports", "local,local"),
            ("mesh.preferred", "udp"),
            ("mesh.tailscale.acl-mode", "open"),
            ("mesh.tailscale.bind-ip", "tailnet"),
            ("scheduler.bind", "0.0.0.0:41641,localhost:41641"),
            ("scheduler.spot_check_probability", "nan"),
            ("scheduler.cost", "inf"),
            ("scheduler.task_slots", "4097"),
            ("node.label", "  "),
        ] {
            let err = set_text("", key, raw).unwrap_err().to_string();
            assert!(err.contains("ENTANGLE-E0881"), "{key}={raw}: {err}");
        }
        let err = resolve("mesh.tailscale.prot").unwrap_err().to_string();
        assert!(
            err.contains("ENTANGLE-E0880") && err.contains("mesh.tailscale.port"),
            "{err}"
        );
        let err = set_text("", "wrappers.install", "true")
            .unwrap_err()
            .to_string();
        assert!(err.contains("entangle wrapper enable|disable"), "{err}");
    }

    #[test]
    fn overrides_take_one_transport_or_an_ordered_list() {
        let peer = "7a21c0de7a21c0de7a21c0de7a21c0de";
        let one = set_text("", &format!("mesh.overrides.{peer}"), "iroh").unwrap();
        assert!(one.contains(&format!("{peer} = \"iroh\"")), "{one}");
        let cfg: entangle_bin::config::Config = toml::from_str(&one).unwrap();
        assert_eq!(
            cfg.mesh.overrides.get(peer),
            Some(&entangle_bin::config::TransportOverride::One("iroh".into()))
        );
        let two = set_text(&one, &format!("mesh.overrides.{peer}"), "tailscale,iroh").unwrap();
        let cfg: entangle_bin::config::Config = toml::from_str(&two).unwrap();
        assert_eq!(cfg.mesh.overrides.len(), 1);
        // A bad peer id is refused by the daemon's own validation.
        let bad = set_text("", "mesh.overrides.bob", "iroh").unwrap();
        let err = validate_as_daemon(&bad, std::path::Path::new("/nonexistent/peers.toml"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("ENTANGLE-E0882") && err.contains("E0435"),
            "{err}"
        );
    }

    #[test]
    fn a_custom_resource_is_a_number_under_a_name() {
        let one = set_text("", "compute.resources.scanner", "2").unwrap();
        let both = set_text(&one, "compute.resources.lab.licence", "0.5").unwrap();
        let cfg: entangle_bin::config::Config = toml::from_str(&both).unwrap();
        assert_eq!(cfg.compute.resources["scanner"], 2.0);
        assert_eq!(cfg.compute.resources["lab.licence"], 0.5);
        let file: toml::Table = both.parse().unwrap();
        let r = resolve("compute.resources.lab.licence").unwrap();
        assert_eq!(
            current(&file, &r).unwrap().unwrap().value.as_float(),
            Some(0.5)
        );
        for bad in ["compute.resources.", "compute.resources.A B"] {
            let err = resolve(bad).unwrap_err().to_string();
            assert!(err.contains("compute.resources.<name>"), "{err}");
        }
        let err = set_text("", "compute.resources.x", "many").unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0881"), "{err}");
    }

    #[test]
    fn multi_node_without_a_peer_is_refused_like_the_daemon_start() {
        let text = set_text("", "mesh.multi_node", "true").unwrap();
        let err = validate_as_daemon(&text, std::path::Path::new("/nonexistent/peers.toml"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("E0050") && err.contains("entangle pair --print-code"),
            "{err}"
        );
    }

    #[test]
    fn unset_falls_back_to_the_default() {
        let mut doc =
            ConfigDoc::parse("[mesh.tailscale]\nport = 9 # mine\nenabled = true\n").unwrap();
        apply_unset(&mut doc, &resolve("mesh.tailscale.port").unwrap()).unwrap();
        let file: toml::Table = doc.to_text().parse().unwrap();
        let shown = current(&file, &resolve("mesh.tailscale.port").unwrap())
            .unwrap()
            .unwrap();
        assert!(!shown.explicit);
        assert_eq!(
            shown.value,
            toml::Value::Integer(i64::from(entangle_mesh_tailscale::DEFAULT_PORT))
        );
        assert!(doc.to_text().contains("enabled = true"));
    }
}
