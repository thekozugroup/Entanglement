//! `~/.entangle/config.toml` schema, load, and save helpers.
//!
//! The files are in `~/.entangle/` (spec §9.1).

use std::path::{Path, PathBuf};

use entangle_bin::native_limits::NativeSection;
use entangle_signing::{Keyring, KeyringError, RevocationError, RevocationSet};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    /// `[node]` — this device (spec §9.4).
    #[serde(default, skip_serializing_if = "NodeConfig::is_default")]
    pub node: NodeConfig,
    #[serde(default)]
    pub mesh: MeshConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    /// `[wrappers]` — the opt-in shell shim (spec §8.3).
    #[serde(default, skip_serializing_if = "WrappersConfig::is_default")]
    pub wrappers: WrappersConfig,
    /// `[plugins]` — operator state about plugins.
    #[serde(default, skip_serializing_if = "PluginsConfig::is_default")]
    pub plugins: PluginsConfig,
    /// `[agent]` — sessions of `entangle agent run`.
    #[serde(default, skip_serializing_if = "AgentConfig::is_default")]
    pub agent: AgentConfig,
    /// `[native]` — limits of native plugins, the same type as the daemon's.
    #[serde(default, skip_serializing_if = "NativeSection::is_default")]
    pub native: NativeSection,
}

/// `[node]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Human-readable device label (`entangle init` asks for it); shown to
    /// the other device when pairing. Absent: the host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl NodeConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The `[node] label` from config.toml, if set (an unreadable file reads as
/// unset: callers fall back to the host name).
pub fn node_label() -> Option<String> {
    load(&config_path())
        .ok()
        .and_then(|c| c.node.label)
        .filter(|l| !l.trim().is_empty())
}

/// This machine's host name: `/etc/hostname`, else `$HOSTNAME` /
/// `$COMPUTERNAME`, else `my-device`.
pub fn host_name() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("COMPUTERNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "my-device".to_string())
}

/// The label this device shows to others: `[node] label`, else the host
/// name (spec §6.3 step 2, §9.4).
pub fn device_label() -> String {
    node_label().unwrap_or_else(host_name)
}

/// `[runtime] aot_cache` from the config file at `path` (default `true`).
///
/// `[runtime]` is the daemon's section and deliberately not part of the
/// CLI's [`Config`] (the CLI never writes it); the `--allow-local` kernel
/// only reads this one key, so it shares the daemon's AOT cache unless the
/// operator turned it off.
pub fn runtime_aot_cache(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
        .and_then(|t| t.get("runtime")?.get("aot_cache")?.as_bool())
        .unwrap_or(true)
}

/// `[wrappers]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappersConfig {
    /// `true` once the operator ran `entangle wrapper enable`; `false` or
    /// absent means not opted in (also what `entangle wrapper disable` records).
    #[serde(default)]
    pub install: bool,
}

impl WrappersConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `[plugins]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginsConfig {
    /// Plugin ids unloaded by a `max_tier_allowed` lowering (spec §9.4.1
    /// step 4) and not to be loaded again until removed from this list.
    #[serde(default)]
    pub disabled: Vec<String>,
}

impl PluginsConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `[agent]` section. A key that is not known is refused, because a limit with a
/// misspelled name would be missing without a word.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Hosts (`host[:port]`) that every agent session may reach besides the
    /// gateway and the API hosts of the agent.
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// CPU time of a session in seconds, for `--sandbox-max-cpu-secs`. The
    /// range is checked when a session starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_time_secs: Option<i64>,
    /// Processes and threads of a session, for `--sandbox-max-processes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<i64>,
    /// Give every session a control group, as `--sandbox-cgroup` does.
    #[serde(default)]
    pub cgroup: bool,
}

impl AgentConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MeshConfig {
    /// Active transport backends. Phase 1 only supports "local".
    #[serde(default)]
    pub transports: Vec<String>,
    /// When `true` the daemon requires at least one trusted peer before starting
    /// (spec §11 #16).  Relevant to `doctor` check #5.
    #[serde(default)]
    pub multi_node: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Maximum plugin tier accepted at runtime (1..=5). `4` disables tier-5
    /// native plugins globally; `3` disables every native plugin.
    #[serde(default = "default_max_tier")]
    pub max_tier_allowed: u8,
    /// Run native plugins with the isolation the host has where that is less
    /// than they need, down to none. Default `false` (refused with
    /// ENTANGLE-E0700, ENTANGLE-E0701 or ENTANGLE-E0672).
    #[serde(default)]
    pub allow_unsandboxed_native: bool,
    /// Capabilities never granted to any plugin (spec §4.5), e.g.
    /// `["net.wan", "storage.share.*"]`. A plugin declaring one loads
    /// without it. Validated when a kernel is built (`ENTANGLE-E0126`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_capabilities: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_tier_allowed: default_max_tier(),
            allow_unsandboxed_native: false,
            deny_capabilities: Vec::new(),
        }
    }
}

fn default_max_tier() -> u8 {
    5
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// `~/.entangle/` (spec §9.1), the directory the daemon uses too.
///
/// Ends the process with an error message if the home directory is not known.
/// Every command that keeps files needs it first of all, so nothing has been
/// changed by then.
pub fn entangle_dir() -> PathBuf {
    entangle_fsutil::state_dir().unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(1)
    })
}

pub fn config_path() -> PathBuf {
    entangle_dir().join("config.toml")
}

pub fn identity_path() -> PathBuf {
    entangle_dir().join("identity.key")
}

pub fn keyring_path() -> PathBuf {
    entangle_dir().join("keyring.toml")
}

/// Release-key keyring: a distinct trust class from the plugin-publisher
/// keyring, so a publisher key can never vouch for an `entangle` release.
pub fn release_keyring_path() -> PathBuf {
    entangle_dir().join("release-keyring.toml")
}

/// The set of revoked publisher keys. It applies to every key this CLI
/// trusts: publishers, release keys and mirror keys, from whatever file or
/// argument they come.
pub fn publisher_revocations_path() -> PathBuf {
    entangle_dir().join(entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE)
}

// ---------------------------------------------------------------------------
// I/O
// ---------------------------------------------------------------------------

/// The revoked publisher keys of this node (`ENTANGLE-E0950` if the file
/// exists and cannot be used).
pub fn load_revocations() -> Result<RevocationSet, RevocationError> {
    RevocationSet::load(&publisher_revocations_path())
}

/// Load the keyring at `path`, without the keys that are revoked on this node.
/// Every command that checks a signature gets its keys here.
pub fn load_keyring(path: &Path) -> Result<Keyring, KeyringError> {
    Keyring::load(path, &load_revocations()?)
}

/// Load config from `path`. Returns `Ok(Default::default())` if file is absent.
pub fn load(path: &Path) -> anyhow::Result<Config> {
    let Some(raw) = entangle_bin::config::read_config_text(path)? else {
        return Ok(Config::default());
    };
    let cfg: Config = toml::from_str(&raw)?;
    Ok(cfg)
}

/// The `[security] max_tier_allowed` ceiling from `~/.entangle/config.toml`.
pub fn max_tier_allowed() -> anyhow::Result<entangle_types::tier::Tier> {
    let cfg = load(&config_path())?;
    entangle_types::tier::Tier::try_from(cfg.security.max_tier_allowed).map_err(|e| {
        anyhow::anyhow!(
            "invalid [security] max_tier_allowed in {}: {e}",
            config_path().display()
        )
    })
}

/// `[trust] require_cosign` from `~/.entangle/config.toml`: `None` when it is
/// off or there is no file. Settings the daemon would refuse are an error
/// here too, so a broken section never reads as "off".
pub fn cosign_policy() -> anyhow::Result<Option<entangle_signing::CosignPolicy>> {
    use anyhow::Context as _;
    let path = config_path();
    let Some(text) = entangle_bin::config::read_config_text(&path)
        .with_context(|| format!("reading {}", path.display()))?
    else {
        return Ok(None);
    };
    Ok(entangle_bin::config::TrustSection::from_config_text(&text)
        .with_context(|| format!("[trust] in {}", path.display()))?
        .cosign_policy())
}

/// Kernel settings for the CLI's in-process (`--allow-local`) kernel.
///
/// Honours the same `[security]` keys as the daemon — the tier ceiling
/// (`max_tier_allowed = 4` disables tier-5 plugins) and the native-plugin
/// sandbox opt-out, and the `deny_capabilities` list — its `[native]` limits
/// and its `[trust]` cosign requirement, so a local load is
/// never more permissive than the daemon would be. It does not look for a
/// control group. Native plugin storage lives in `~/.entangle/data`, staged
/// binaries in `~/.entangle/native`.
pub fn kernel_config() -> anyhow::Result<entangle_runtime::KernelConfig> {
    let cfg = load(&config_path())?;
    let dir = entangle_dir();
    let denied_capabilities = cfg
        .security
        .deny_capabilities
        .iter()
        .map(|p| p.parse::<entangle_runtime::CapabilityPattern>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            anyhow::anyhow!(
                "[security] deny_capabilities in {}: {e}",
                config_path().display()
            )
        })?;
    Ok(entangle_runtime::KernelConfig {
        max_tier_allowed: max_tier_allowed()?,
        denied_capabilities,
        disabled_plugins: cfg.plugins.disabled.clone(),
        cosign: cosign_policy()?,
        aot_cache: runtime_aot_cache(&config_path())
            .then(|| entangle_runtime::AotCacheConfig::new(dir.join("aot"))),
        native: native_config(&cfg, &dir)?,
        ..entangle_runtime::KernelConfig::default()
    })
}

fn native_config(cfg: &Config, dir: &Path) -> anyhow::Result<entangle_runtime::NativeConfig> {
    cfg.native.check()?;
    let mut native = entangle_runtime::NativeConfig {
        allow_unsandboxed: cfg.security.allow_unsandboxed_native,
        data_dir: Some(dir.join("data")),
        staging_dir: Some(dir.join("native")),
        ..entangle_runtime::NativeConfig::default()
    };
    cfg.native.apply(&mut native);
    Ok(native)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_local_kernel_has_the_limits_of_the_daemon() {
        let parse = |text: &str| -> Config { toml::from_str(text).unwrap() };
        let cfg = parse("[native]\nmemory_mb = 100\nmax_processes = 7\nmax_file_mb = 3\n");
        let native = native_config(&cfg, Path::new("/x")).unwrap();
        assert_eq!(native.memory_limit_bytes, Some(100 << 20));
        assert_eq!(native.max_processes, Some(7));
        assert_eq!(native.max_file_bytes, Some(3 << 20));
        assert!(matches!(native.groups, entangle_sandbox::CgroupState::Off));
        let err = native_config(&parse("[native]\nmax_processes = 0\n"), Path::new("/x"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("ENTANGLE-E0990"), "{err}");
        // A command that rewrites the file keeps the section.
        assert!(toml::to_string_pretty(&cfg).unwrap().contains("[native]"));
        assert!(!toml::to_string_pretty(&Config::default())
            .unwrap()
            .contains("[native]"));
    }

    #[test]
    fn the_local_kernel_reads_only_runtime_aot_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert!(runtime_aot_cache(&path), "absent file: on");
        std::fs::write(&path, "[runtime]\nbus_capacity = 64\n").unwrap();
        assert!(runtime_aot_cache(&path), "absent key: on");
        std::fs::write(&path, "[runtime]\naot_cache = false\n").unwrap();
        assert!(!runtime_aot_cache(&path));
        // The CLI's own schema ignores the daemon's section.
        assert!(load(&path).is_ok());
    }
}
