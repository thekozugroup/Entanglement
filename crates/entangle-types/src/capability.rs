//! Capability kinds and their minimum required tier.
//!
//! Each variant maps to a surface in the Entanglement capability namespace:
//! `compute.cpu`, `compute.gpu`, `compute.npu`, `storage.local`,
//! `storage.share.<name>`, `net.lan`, `net.wan`, `mesh.peer`,
//! `agent.invoke`, `host.docker-socket`, plus an open-ended `Custom` variant.
//!
//! # §4.3 Tier ↔ capability binding
//! Every capability implies a minimum tier. A plugin manifest that declares a
//! capability but a tier lower than the implied minimum is rejected with
//! `ENTANGLE-E0042`.

use crate::tier::Tier;

/// Scope of a local-storage capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageScope {
    /// Isolated to the plugin's own data directory.
    Plugin,
    /// Shared across plugins that declare the same scope.
    Shared,
}

/// Access mode for plugin-local storage (`storage.local { mode = "ro" | "rw" }`).
///
/// Defaults to [`StorageMode::Rw`]: a plugin's own data directory is
/// writable unless the manifest narrows it.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum StorageMode {
    /// Read-only access.
    Ro,
    /// Read-write access.
    #[default]
    Rw,
}

/// Access mode for a shared-storage capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShareMode {
    /// Read-only access.
    Ro,
    /// Read-write access.
    Rw,
    /// Read-write access scoped to the requesting plugin's namespace.
    RwScoped,
}

/// Returns `true` if `s` is a valid `storage.share.<name>` name:
/// `^[a-z0-9][a-z0-9_-]{0,62}$`.
///
/// A share name becomes exactly one directory under the daemon's
/// `<data>/shares` (and the suffix of `ENTANGLE_SHARE_<NAME>`), so it must be
/// a single plain path component: no separator, no `.`/`..`, never empty or
/// absolute. Otherwise `"storage.share./"` would name the filesystem root and
/// `"storage.share.../.."` the daemon's own configuration directory.
pub fn is_valid_share_name(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    s.len() <= 63
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// One entry of a `net.wan` allowlist: `host[:port]`.
///
/// `host` is a DNS name (lowercased; labels of `[a-z0-9-]`), an IPv4
/// literal, an IPv6 literal (bracketed when a port follows:
/// `[2001:db8::1]:443`), or a wildcard: `*` (any host) or `*.<dns name>`
/// (any subdomain). Without a port, every port of that host is allowed.
/// Wildcards are a tier-4 authority (§4.2) — see
/// [`CapabilityKind::min_tier`].
///
/// Serialises as its `host[:port]` string.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NetHost {
    host: String,
    port: Option<u16>,
}

/// A `net.wan` allowlist entry that is not `host[:port]`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid host entry {input:?}: {reason}")]
pub struct NetHostError {
    /// The rejected entry.
    pub input: String,
    /// Why it was rejected.
    pub reason: String,
}

impl NetHost {
    /// The wildcard entry `*`: any host, any port.
    pub fn any() -> Self {
        Self {
            host: "*".to_owned(),
            port: None,
        }
    }

    /// The host part: a lowercase DNS name, an IP literal (IPv6 without
    /// brackets), `*` or `*.<dns name>`.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, or `None` for every port.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// `true` for `*` and `*.<dns name>` entries.
    pub fn is_wildcard(&self) -> bool {
        self.host.starts_with('*')
    }

    /// The host as an IP address, when it is an IP literal.
    pub fn ip(&self) -> Option<std::net::IpAddr> {
        self.host.parse().ok()
    }

    /// `true` when this entry allows `port`.
    pub fn allows_port(&self, port: u16) -> bool {
        self.port.is_none_or(|p| p == port)
    }

    /// `true` when every destination that `other` allows is allowed by this
    /// entry too. `*` covers every host, `*.x` covers `a.x` and `*.a.x` but
    /// neither `x` nor an address. Addresses are equal when they are written
    /// the same: the IPv4-mapped form of an address is not covered by it.
    fn covers(&self, other: &Self) -> bool {
        let port = self.port.is_none() || self.port == other.port;
        let host = self.host == other.host
            || match self.host.strip_prefix('*') {
                Some("") => true,
                Some(suffix) => {
                    other.ip().is_none()
                        && other
                            .host
                            .strip_suffix(suffix)
                            .is_some_and(|before| !before.is_empty())
                }
                None => false,
            };
        port && host
    }
}

/// `true` for a DNS name of LDH labels (`[a-z0-9-]`, 1–63 characters, no
/// leading or trailing `-`), at most 253 characters, no empty label.
fn is_dns_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

impl std::str::FromStr for NetHost {
    type Err = NetHostError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let err = |reason: &str| NetHostError {
            input: input.to_owned(),
            reason: reason.to_owned(),
        };
        let parse_port = |p: &str| -> Result<u16, NetHostError> {
            match p.parse::<u16>() {
                Ok(0) | Err(_) => Err(err("port must be a number in 1..=65535")),
                Ok(n) => Ok(n),
            }
        };
        // `[v6]` or `[v6]:port`.
        if let Some(rest) = input.strip_prefix('[') {
            let (addr, after) = rest
                .split_once(']')
                .ok_or_else(|| err("unterminated `[` in IPv6 literal"))?;
            let v6: std::net::Ipv6Addr = addr
                .parse()
                .map_err(|_| err("bracketed host must be an IPv6 address"))?;
            let port = match after {
                "" => None,
                p => Some(parse_port(
                    p.strip_prefix(':')
                        .ok_or_else(|| err("expected `:port` after `]`"))?,
                )?),
            };
            return Ok(Self {
                host: v6.to_string(),
                port,
            });
        }
        // A bare IPv6 address (several `:`) carries no port.
        if let Ok(v6) = input.parse::<std::net::Ipv6Addr>() {
            return Ok(Self {
                host: v6.to_string(),
                port: None,
            });
        }
        let (host, port) = match input.split_once(':') {
            Some((h, p)) => (h, Some(parse_port(p)?)),
            None => (input, None),
        };
        if host.is_empty() {
            return Err(err("empty host"));
        }
        if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
            return Ok(Self {
                host: v4.to_string(),
                port,
            });
        }
        let lower = host.to_ascii_lowercase();
        let valid = match lower.strip_prefix('*') {
            Some("") => true,
            Some(rest) => rest.strip_prefix('.').is_some_and(is_dns_name),
            None => is_dns_name(&lower),
        };
        if !valid {
            return Err(err(
                "host must be a DNS name, an IP address, `*`, or `*.<dns name>`",
            ));
        }
        Ok(Self { host: lower, port })
    }
}

impl std::fmt::Display for NetHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.host.contains(':'), self.port) {
            (true, Some(p)) => write!(f, "[{}]:{p}", self.host),
            (true, None) => write!(f, "[{}]", self.host),
            (false, Some(p)) => write!(f, "{}:{p}", self.host),
            (false, None) => f.write_str(&self.host),
        }
    }
}

impl serde::Serialize for NetHost {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for NetHost {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// All capability surfaces available in the Entanglement architecture.
///
/// # §4.3 Tier ↔ capability binding
/// Call [`CapabilityKind::min_tier`] to retrieve the minimum tier a plugin
/// must declare in order to be granted this capability.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum CapabilityKind {
    /// `compute.cpu` — use host CPU cores.
    ComputeCpu,
    /// `compute.gpu` — use a host GPU via Metal, CUDA, Vulkan, or ROCm.
    ComputeGpu,
    /// `compute.npu` — use a dedicated neural processing unit.
    ComputeNpu,
    /// `storage.local` — access the local filesystem within a defined scope.
    StorageLocal {
        /// Whether access is plugin-private or shared.
        scope: StorageScope,
        /// Read-only or read-write.
        #[serde(default)]
        mode: StorageMode,
    },
    /// `storage.share.<name>` — access a named shared volume.
    StorageShare {
        /// The volume name; see [`is_valid_share_name`] (enforced when a
        /// manifest is validated and again before a native scope is derived).
        name: String,
        /// Read/write mode.
        mode: ShareMode,
    },
    /// `net.lan` — open connections to LAN hosts.
    NetLan,
    /// `net.wan` — open connections to the WAN/internet hosts in `hosts`.
    ///
    /// A [wildcard](NetHost::is_wildcard) entry (or a manifest that lists no
    /// hosts at all, which validation turns into `*`) raises the minimum tier
    /// to [`Tier::Privileged`] (§4.2: "WAN egress wildcards" are tier 4).
    NetWan {
        /// The allowlist; see [`NetHost`].
        hosts: Vec<NetHost>,
    },
    /// `mesh.peer` — send messages to other peers in the Entanglement mesh.
    MeshPeer,
    /// `agent.invoke` — invoke another agent or plugin.
    AgentInvoke,
    /// `host.docker-socket` — bind-mount and use `/var/run/docker.sock`.
    HostDockerSocket,
    /// An open-ended capability not covered by the standard set.
    Custom(String),
}

impl CapabilityKind {
    /// Returns the minimum [`Tier`] a plugin must declare to be granted this capability.
    ///
    /// # §4.3 Tier ↔ capability binding
    /// | Capability            | Min tier       |
    /// |-----------------------|----------------|
    /// | `ComputeCpu`          | `Sandboxed` (2)|
    /// | `ComputeGpu`          | `Networked` (3)|
    /// | `ComputeNpu`          | `Networked` (3)|
    /// | `StorageLocal(Plugin)`| `Pure` (1)     |
    /// | `StorageLocal(Shared)`| `Sandboxed` (2)|
    /// | `StorageShare`        | `Privileged` (4)|
    /// | `NetLan`              | `Networked` (3)|
    /// | `NetWan` (named hosts)| `Networked` (3)|
    /// | `NetWan` (wildcard)   | `Privileged` (4)|
    /// | `MeshPeer`            | `Privileged` (4)|
    /// | `AgentInvoke`         | `Sandboxed` (2)|
    /// | `HostDockerSocket`    | `Native` (5)   |
    /// | `Custom`              | `Pure` (1)     |
    pub fn min_tier(&self) -> Tier {
        match self {
            CapabilityKind::ComputeCpu => Tier::Sandboxed,
            CapabilityKind::ComputeGpu => Tier::Networked,
            CapabilityKind::ComputeNpu => Tier::Networked,
            CapabilityKind::StorageLocal { scope, .. } => match scope {
                StorageScope::Plugin => Tier::Pure,
                StorageScope::Shared => Tier::Sandboxed,
            },
            CapabilityKind::StorageShare { .. } => Tier::Privileged,
            CapabilityKind::NetLan => Tier::Networked,
            CapabilityKind::NetWan { hosts } => {
                if hosts.iter().any(NetHost::is_wildcard) {
                    Tier::Privileged
                } else {
                    Tier::Networked
                }
            }
            CapabilityKind::MeshPeer => Tier::Privileged,
            CapabilityKind::AgentInvoke => Tier::Sandboxed,
            CapabilityKind::HostDockerSocket => Tier::Native,
            CapabilityKind::Custom(_) => Tier::Pure,
        }
    }

    /// The manifest key that declares this capability: `compute.cpu`,
    /// `storage.local`, `storage.share.<name>`, `net.wan`, `custom.<x>`, ...
    ///
    /// Parameters (scope, mode, hosts) are not part of the key; a manifest
    /// declares each key at most once, so the key names exactly one declared
    /// capability. This is what `capability.fetch(kind, name)` resolves to and
    /// what operator policy patterns (`[security] deny_capabilities`) match.
    pub fn key(&self) -> std::borrow::Cow<'static, str> {
        use std::borrow::Cow;
        match self {
            CapabilityKind::StorageShare { name, .. } => {
                Cow::Owned(format!("storage.share.{name}"))
            }
            CapabilityKind::Custom(s) if s.starts_with("custom.") => Cow::Owned(s.clone()),
            CapabilityKind::Custom(s) => Cow::Owned(format!("custom.{s}")),
            other => Cow::Borrowed(other.family()),
        }
    }

    /// The fixed-cardinality family name: [`CapabilityKind::key`] without
    /// the share name or custom suffix (`storage.share`, `custom`). Used as a
    /// metric label, where a plugin must not be able to mint new values.
    pub fn family(&self) -> &'static str {
        match self {
            CapabilityKind::ComputeCpu => "compute.cpu",
            CapabilityKind::ComputeGpu => "compute.gpu",
            CapabilityKind::ComputeNpu => "compute.npu",
            CapabilityKind::StorageLocal { .. } => "storage.local",
            CapabilityKind::StorageShare { .. } => "storage.share",
            CapabilityKind::NetLan => "net.lan",
            CapabilityKind::NetWan { .. } => "net.wan",
            CapabilityKind::MeshPeer => "mesh.peer",
            CapabilityKind::AgentInvoke => "agent.invoke",
            CapabilityKind::HostDockerSocket => "host.docker-socket",
            CapabilityKind::Custom(_) => "custom",
        }
    }

    /// Human-readable parameters, e.g. `scope=plugin mode=ro` or
    /// `hosts=api.example.com:443`; empty for parameterless capabilities.
    pub fn params(&self) -> String {
        match self {
            CapabilityKind::StorageLocal { scope, mode } => {
                let scope = match scope {
                    StorageScope::Plugin => "plugin",
                    StorageScope::Shared => "shared",
                };
                let mode = match mode {
                    StorageMode::Ro => "ro",
                    StorageMode::Rw => "rw",
                };
                format!("scope={scope} mode={mode}")
            }
            CapabilityKind::StorageShare { mode, .. } => {
                let mode = match mode {
                    ShareMode::Ro => "ro",
                    ShareMode::Rw => "rw",
                    ShareMode::RwScoped => "rw-scoped",
                };
                format!("mode={mode}")
            }
            CapabilityKind::NetWan { hosts } => {
                let hosts: Vec<String> = hosts.iter().map(ToString::to_string).collect();
                format!("hosts={}", hosts.join(","))
            }
            _ => String::new(),
        }
    }

    /// `true` when everything that `other` permits is permitted by `self`
    /// too: same key, and no wider parameters.
    ///
    /// - `storage.local`: the same scope, and `rw` covers `ro`.
    /// - `storage.share.<name>`: `rw` covers `ro`. `rw-scoped` covers only
    ///   itself, because it is another directory.
    /// - `net.wan`: each host of `other` is covered by one host of `self`:
    ///   the same name or address, `*` for every host, or `*.x` for `a.x` and
    ///   `*.a.x` (not `x`, and no address); and in each case the same port,
    ///   or no port in `self`. A list without hosts is never covered.
    /// - Every other capability: equality.
    ///
    /// Whatever is not proven to be covered is not covered, so `false` can
    /// also mean that nobody has decided it.
    pub fn covers(&self, other: &Self) -> bool {
        // Every variant with every field, without `_` or `..`: a new variant
        // or field must not compile until somebody decides its order.
        match self {
            CapabilityKind::StorageLocal { scope, mode } => {
                let CapabilityKind::StorageLocal {
                    scope: other_scope,
                    mode: other_mode,
                } = other
                else {
                    return false;
                };
                scope == other_scope
                    && match mode {
                        StorageMode::Rw => true,
                        StorageMode::Ro => *other_mode == StorageMode::Ro,
                    }
            }
            CapabilityKind::StorageShare { name, mode } => {
                let CapabilityKind::StorageShare {
                    name: other_name,
                    mode: other_mode,
                } = other
                else {
                    return false;
                };
                name == other_name
                    && match mode {
                        ShareMode::Rw => matches!(other_mode, ShareMode::Rw | ShareMode::Ro),
                        ShareMode::Ro => *other_mode == ShareMode::Ro,
                        ShareMode::RwScoped => *other_mode == ShareMode::RwScoped,
                    }
            }
            CapabilityKind::NetWan { hosts } => {
                let CapabilityKind::NetWan { hosts: other_hosts } = other else {
                    return false;
                };
                !other_hosts.is_empty()
                    && other_hosts
                        .iter()
                        .all(|asked| hosts.iter().any(|host| host.covers(asked)))
            }
            CapabilityKind::ComputeCpu
            | CapabilityKind::ComputeGpu
            | CapabilityKind::ComputeNpu
            | CapabilityKind::NetLan
            | CapabilityKind::MeshPeer
            | CapabilityKind::AgentInvoke
            | CapabilityKind::HostDockerSocket
            | CapabilityKind::Custom(_) => self == other,
        }
    }

    /// Standard capability-surface variants in canonical order.
    ///
    /// Useful for `entangle perms list` and documentation pages that enumerate
    /// every well-known capability. Does **not** include the `Custom(_)`
    /// variant or parameterised variants (`StorageLocal`, `StorageShare`,
    /// `NetWan`).
    pub fn standard_variants() -> &'static [CapabilityKind] {
        const VARIANTS: &[CapabilityKind] = &[
            CapabilityKind::ComputeCpu,
            CapabilityKind::ComputeGpu,
            CapabilityKind::ComputeNpu,
            CapabilityKind::NetLan,
            CapabilityKind::MeshPeer,
            CapabilityKind::AgentInvoke,
            CapabilityKind::HostDockerSocket,
        ];
        VARIANTS
    }
}

/// One difference between two sets of capabilities; see
/// [`capability_changes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityChange {
    /// The manifest key ([`CapabilityKind::key`]).
    pub key: String,
    /// The capability in the old set; `None` when it was added.
    pub old: Option<CapabilityKind>,
    /// The capability in the new set; `None` when it was removed.
    pub new: Option<CapabilityKind>,
}

impl CapabilityChange {
    /// `true` when the new set permits something here that the old one does
    /// not: the capability is new, or the old one does not
    /// [cover](CapabilityKind::covers) it.
    pub fn is_increase(&self) -> bool {
        match (&self.old, &self.new) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(old), Some(new)) => !old.covers(new),
        }
    }
}

/// The differences between two sets of capabilities, sorted by key. Equal
/// capabilities are left out.
///
/// A manifest declares each key at most once, and the two capabilities of
/// one key are compared with each other. This function takes any slices: a
/// key that occurs more than once on either side is not paired, so that no
/// capability is lost. Each of its capabilities is then listed as removed
/// (first) or added, even when both sides are the same.
pub fn capability_changes(old: &[CapabilityKind], new: &[CapabilityKind]) -> Vec<CapabilityChange> {
    type Sides<'a> = (Vec<&'a CapabilityKind>, Vec<&'a CapabilityKind>);
    let mut by_key: std::collections::BTreeMap<String, Sides<'_>> = Default::default();
    for cap in old {
        by_key
            .entry(cap.key().into_owned())
            .or_default()
            .0
            .push(cap);
    }
    for cap in new {
        by_key
            .entry(cap.key().into_owned())
            .or_default()
            .1
            .push(cap);
    }
    let mut changes = Vec::new();
    for (key, (old, new)) in by_key {
        let change =
            |old: Option<&CapabilityKind>, new: Option<&CapabilityKind>| CapabilityChange {
                key: key.clone(),
                old: old.cloned(),
                new: new.cloned(),
            };
        if let ([old], [new]) = (old.as_slice(), new.as_slice()) {
            if old != new {
                changes.push(change(Some(old), Some(new)));
            }
            continue;
        }
        changes.extend(old.iter().map(|cap| change(Some(cap), None)));
        changes.extend(new.iter().map(|cap| change(None, Some(cap))));
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_variants_round_trips_min_tier() {
        let all = CapabilityKind::standard_variants();
        assert!(all.len() >= 7, "missing standard variants: {all:?}");
        for v in all {
            // every variant has a known min_tier
            let _ = v.min_tier();
        }
    }

    #[test]
    fn standard_variants_includes_docker_socket_native_tier() {
        let docker = CapabilityKind::standard_variants()
            .iter()
            .find(|v| matches!(v, CapabilityKind::HostDockerSocket))
            .expect("HostDockerSocket must be in standard_variants");
        assert_eq!(docker.min_tier(), Tier::Native);
    }

    #[test]
    fn share_names_are_one_plain_path_component() {
        for ok in [
            "photos",
            "a",
            "0",
            "my-share",
            "my_share",
            "s3",
            &"a".repeat(63),
        ] {
            assert!(is_valid_share_name(ok), "{ok:?}");
        }
        for bad in [
            "",
            "/",
            "/etc",
            ".",
            "..",
            "../..",
            "a/b",
            "a\\b",
            "-a",
            "_a",
            "Photos",
            "a b",
            "a.b",
            "é",
            &"a".repeat(64),
        ] {
            assert!(!is_valid_share_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn host_docker_socket_requires_native() {
        assert_eq!(CapabilityKind::HostDockerSocket.min_tier(), Tier::Native);
    }

    #[test]
    fn compute_cpu_requires_sandboxed() {
        assert_eq!(CapabilityKind::ComputeCpu.min_tier(), Tier::Sandboxed);
    }

    #[test]
    fn compute_gpu_requires_networked() {
        assert_eq!(CapabilityKind::ComputeGpu.min_tier(), Tier::Networked);
    }

    #[test]
    fn storage_local_plugin_requires_pure() {
        assert_eq!(
            CapabilityKind::StorageLocal {
                scope: StorageScope::Plugin,
                mode: StorageMode::Ro,
            }
            .min_tier(),
            Tier::Pure
        );
    }

    #[test]
    fn storage_local_shared_requires_sandboxed() {
        assert_eq!(
            CapabilityKind::StorageLocal {
                scope: StorageScope::Shared,
                mode: StorageMode::Rw,
            }
            .min_tier(),
            Tier::Sandboxed
        );
    }

    #[test]
    fn net_wan_requires_networked() {
        let named = CapabilityKind::NetWan {
            hosts: vec!["api.example.com:443".parse().unwrap()],
        };
        assert_eq!(named.min_tier(), Tier::Networked);
    }

    /// §4.2: WAN egress wildcards are a tier-4 authority, so a wildcard
    /// anywhere in the allowlist raises the implied tier.
    #[test]
    fn net_wan_wildcard_requires_privileged() {
        for wild in ["*", "*.example.com", "*:443"] {
            let cap = CapabilityKind::NetWan {
                hosts: vec![
                    "api.example.com:443".parse().unwrap(),
                    wild.parse().unwrap(),
                ],
            };
            assert_eq!(cap.min_tier(), Tier::Privileged, "{wild}");
        }
    }

    #[test]
    fn keys_and_families() {
        let share = CapabilityKind::StorageShare {
            name: "photos".into(),
            mode: ShareMode::Ro,
        };
        assert_eq!(share.key(), "storage.share.photos");
        assert_eq!(share.family(), "storage.share");
        assert_eq!(CapabilityKind::Custom("custom.x".into()).key(), "custom.x");
        assert_eq!(CapabilityKind::Custom("x".into()).key(), "custom.x");
        assert_eq!(CapabilityKind::Custom("x".into()).family(), "custom");
        assert_eq!(CapabilityKind::NetWan { hosts: vec![] }.key(), "net.wan");
        let local = CapabilityKind::StorageLocal {
            scope: StorageScope::Plugin,
            mode: StorageMode::Ro,
        };
        assert_eq!(local.key(), "storage.local");
        assert_eq!(local.params(), "scope=plugin mode=ro");
    }

    #[test]
    fn net_host_parses_host_port_forms() {
        let ok: &[(&str, &str, Option<u16>)] = &[
            ("api.example.com:443", "api.example.com", Some(443)),
            ("API.Example.COM", "api.example.com", None),
            ("example.org", "example.org", None),
            ("localhost:8080", "localhost", Some(8080)),
            ("203.0.113.7:80", "203.0.113.7", Some(80)),
            ("203.0.113.7", "203.0.113.7", None),
            ("[2001:db8::1]:443", "2001:db8::1", Some(443)),
            ("[2001:db8::1]", "2001:db8::1", None),
            ("2001:db8::1", "2001:db8::1", None),
            ("*", "*", None),
            ("*.example.com:443", "*.example.com", Some(443)),
            ("*:443", "*", Some(443)),
            ("xn--bcher-kva.example", "xn--bcher-kva.example", None),
        ];
        for (input, host, port) in ok {
            let h: NetHost = input.parse().unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(h.host(), *host, "{input}");
            assert_eq!(h.port(), *port, "{input}");
            // Display round-trips.
            let again: NetHost = h.to_string().parse().unwrap();
            assert_eq!(again, h, "{input}");
        }
        assert!("*".parse::<NetHost>().unwrap().is_wildcard());
        assert!("*.example.com".parse::<NetHost>().unwrap().is_wildcard());
        assert!(!"example.com".parse::<NetHost>().unwrap().is_wildcard());
        assert_eq!(
            "[2001:db8::1]:443".parse::<NetHost>().unwrap().ip(),
            Some("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn net_host_rejects_malformed_entries() {
        for bad in [
            "",
            ":443",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "example.com:http",
            "http://example.com",
            "example.com/path",
            "user@example.com",
            "exa mple.com",
            "-example.com",
            "example-.com",
            "example..com",
            ".example.com",
            "example.com.",
            "a*.example.com",
            "*example.com",
            "ex*ample.com",
            "**",
            "*.*.example.com",
            "[2001:db8::1",
            "[not-an-ip]:80",
            "[203.0.113.7]:80",
            "under_score.example",
            &format!("{}.com", "a".repeat(64)),
        ] {
            assert!(bad.parse::<NetHost>().is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn mesh_peer_requires_privileged() {
        assert_eq!(CapabilityKind::MeshPeer.min_tier(), Tier::Privileged);
    }

    #[test]
    fn custom_requires_pure() {
        assert_eq!(CapabilityKind::Custom("x".into()).min_tier(), Tier::Pure);
    }

    fn wan(hosts: &[&str]) -> CapabilityKind {
        CapabilityKind::NetWan {
            hosts: hosts.iter().map(|h| h.parse().unwrap()).collect(),
        }
    }

    fn local(scope: StorageScope, mode: StorageMode) -> CapabilityKind {
        CapabilityKind::StorageLocal { scope, mode }
    }

    fn share(name: &str, mode: ShareMode) -> CapabilityKind {
        CapabilityKind::StorageShare {
            name: name.into(),
            mode,
        }
    }

    fn custom(name: &str) -> CapabilityKind {
        CapabilityKind::Custom(name.into())
    }

    #[test]
    fn covers_storage() {
        use StorageScope::{Plugin, Shared};
        for (a, b, want) in [
            ((Plugin, StorageMode::Rw), (Plugin, StorageMode::Ro), true),
            ((Plugin, StorageMode::Rw), (Plugin, StorageMode::Rw), true),
            ((Plugin, StorageMode::Ro), (Plugin, StorageMode::Ro), true),
            ((Plugin, StorageMode::Ro), (Plugin, StorageMode::Rw), false),
            ((Shared, StorageMode::Rw), (Plugin, StorageMode::Ro), false),
            ((Plugin, StorageMode::Rw), (Shared, StorageMode::Ro), false),
        ] {
            assert_eq!(
                local(a.0, a.1).covers(&local(b.0, b.1)),
                want,
                "{a:?} {b:?}"
            );
        }
        use ShareMode::{Ro, Rw, RwScoped};
        for (a, b, want) in [
            (Rw, Rw, true),
            (Rw, Ro, true),
            (Rw, RwScoped, false),
            (Ro, Rw, false),
            (Ro, Ro, true),
            (Ro, RwScoped, false),
            (RwScoped, Rw, false),
            (RwScoped, Ro, false),
            (RwScoped, RwScoped, true),
        ] {
            assert_eq!(share("a", a).covers(&share("a", b)), want, "{a:?} {b:?}");
            assert!(!share("a", a).covers(&share("b", b)), "{a:?} {b:?}");
        }
    }

    #[test]
    fn covers_net_wan() {
        let cases: &[(&[&str], &[&str], bool)] = &[
            (&["x.com"], &["x.com"], true),
            (&["x.com"], &["X.COM"], true),
            (&["x.com"], &["y.com"], false),
            (&["x.com"], &["a.x.com"], false),
            (&["a.x.com"], &["x.com"], false),
            // Ports.
            (&["x.com"], &["x.com:443"], true),
            (&["x.com:443"], &["x.com:443"], true),
            (&["x.com:443"], &["x.com"], false),
            (&["x.com:443"], &["x.com:80"], false),
            // `*`.
            (
                &["*"],
                &["x.com:443", "10.0.0.1", "::1", "*.x.com", "*"],
                true,
            ),
            (&["*:443"], &["x.com:443", "[::1]:443", "*.x.com:443"], true),
            (&["*:443"], &["*"], false),
            (&["*:443"], &["x.com"], false),
            (&["*:443"], &["x.com:80"], false),
            (&["x.com"], &["*"], false),
            // `*.x`.
            (&["*.x.com"], &["a.x.com"], true),
            (&["*.x.com"], &["a.b.x.com:443"], true),
            (&["*.x.com"], &["*.a.x.com"], true),
            (&["*.x.com"], &["*.x.com:443"], true),
            (&["*.x.com:443"], &["a.x.com:443"], true),
            (&["*.x.com:443"], &["a.x.com"], false),
            (&["*.x.com"], &["x.com"], false),
            (&["*.x.com"], &["evilx.com"], false),
            (&["*.x.com"], &["x.com.evil.org"], false),
            (&["*.x.com"], &["*.com"], false),
            (&["*.x.com"], &["*"], false),
            (&["*.a.x.com"], &["*.x.com"], false),
            (&["x.com"], &["*.x.com"], false),
            // A suffix of numbers does not reach into addresses.
            (&["*.0.0.1"], &["10.0.0.1"], false),
            (&["*.0.0.1"], &["*.0.0.0.1"], true),
            // Addresses.
            (&["10.0.0.1"], &["10.0.0.1:80"], true),
            (&["10.0.0.1"], &["10.0.0.2"], false),
            (&["2001:db8::1"], &["[2001:DB8:0::1]:443"], true),
            (&["10.0.0.1"], &["::ffff:10.0.0.1"], false),
            // Lists: order and repetition do not matter, each asked host
            // needs one host that covers it alone.
            (&["a.com", "b.com"], &["b.com", "a.com", "a.com:1"], true),
            (&["a.com", "b.com"], &["a.com"], true),
            (&["a.com"], &["a.com", "b.com"], false),
            (&["x.com:80", "x.com:443"], &["x.com"], false),
            // No hosts.
            (&["*"], &[], false),
            (&[], &["x.com"], false),
            (&[], &[], false),
        ];
        for (a, b, want) in cases {
            assert_eq!(wan(a).covers(&wan(b)), *want, "{a:?} {b:?}");
        }
    }

    /// Capabilities of different keys never cover each other, and those
    /// without parameters cover exactly themselves.
    #[test]
    fn covers_needs_the_same_key() {
        let mut all = CapabilityKind::standard_variants().to_vec();
        all.extend([
            local(StorageScope::Plugin, StorageMode::Rw),
            share("a", ShareMode::Rw),
            wan(&["*"]),
            custom("a"),
            custom("b"),
        ]);
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert_eq!(a.covers(b), i == j, "{a:?} {b:?}");
            }
        }
        // One key in two spellings is not proven to be the same.
        assert_eq!(custom("a").key(), custom("custom.a").key());
        assert!(!custom("a").covers(&custom("custom.a")));
    }

    /// Every kind with every mode, and every `net.wan` list of one or two
    /// hosts from a set in which each entry nearly matches another one.
    fn many_kinds() -> Vec<CapabilityKind> {
        const HOSTS: &[&str] = &[
            "*",
            "*:443",
            "*.x.com",
            "*.x.com:443",
            "*.a.x.com",
            "x.com",
            "x.com:443",
            "x.com:80",
            "a.x.com",
            "a.x.com:443",
            "evilx.com",
            "*.0.1",
            "10.0.0.1",
            "10.0.0.1:443",
            "::1",
        ];
        let mut kinds = CapabilityKind::standard_variants().to_vec();
        for mode in [StorageMode::Ro, StorageMode::Rw] {
            kinds.push(local(StorageScope::Plugin, mode));
            kinds.push(local(StorageScope::Shared, mode));
        }
        for mode in [ShareMode::Ro, ShareMode::Rw, ShareMode::RwScoped] {
            kinds.push(share("a", mode));
            kinds.push(share("b", mode));
        }
        kinds.extend([custom("a"), custom("custom.a"), wan(&[])]);
        for (i, a) in HOSTS.iter().enumerate() {
            kinds.push(wan(&[a]));
            kinds.extend(HOSTS[i + 1..].iter().map(|b| wan(&[a, b])));
        }
        kinds
    }

    /// The destinations of a fixed set that a `net.wan` list reaches,
    /// computed one by one and without `covers`.
    fn reached(cap: &CapabilityKind) -> Vec<(&'static str, u16)> {
        let CapabilityKind::NetWan { hosts } = cap else {
            return Vec::new();
        };
        let mut reached = Vec::new();
        for name in [
            "x.com",
            "a.x.com",
            "b.x.com",
            "a.a.x.com",
            "evilx.com",
            "y.org",
            "0.1",
            "a.0.1",
            "10.0.0.1",
            "10.0.0.2",
            "::1",
        ] {
            let ip = name.parse::<std::net::IpAddr>().is_ok();
            for port in [80, 443, 1] {
                let allowed = hosts.iter().any(|h| {
                    h.allows_port(port)
                        && match h.host().split_once("*.") {
                            Some((_, parent)) => {
                                !ip && name.split_once('.').is_some_and(|(_, rest)| {
                                    rest == parent || rest.ends_with(&format!(".{parent}"))
                                })
                            }
                            None => h.host() == "*" || h.host() == name,
                        }
                });
                if allowed {
                    reached.push((name, port));
                }
            }
        }
        reached
    }

    /// What `covers` accepts is no wider: the tier does not rise, and no
    /// destination is reached that was not reached before.
    #[test]
    fn a_covered_capability_needs_no_higher_tier_and_reaches_nothing_new() {
        let kinds = many_kinds();
        let mut covered = 0;
        for a in &kinds {
            let reach = reached(a);
            for b in kinds.iter().filter(|b| a.covers(b)) {
                covered += 1;
                assert_eq!(a.key(), b.key());
                assert!(b.min_tier() <= a.min_tier(), "{a:?} {b:?}");
                assert!(reached(b).iter().all(|d| reach.contains(d)), "{a:?} {b:?}");
            }
        }
        assert!(covered > kinds.len(), "only {covered} pairs");
    }

    #[test]
    fn covers_is_transitive() {
        let kinds = many_kinds();
        for a in &kinds {
            for b in kinds.iter().filter(|b| a.covers(b)) {
                for c in kinds.iter().filter(|c| b.covers(c)) {
                    assert!(a.covers(c), "{a:?} {b:?} {c:?}");
                }
            }
        }
    }

    #[test]
    fn changes_are_paired_by_key_and_sorted() {
        let old = [
            wan(&["a.com", "b.com"]),
            CapabilityKind::MeshPeer,
            local(StorageScope::Plugin, StorageMode::Ro),
            CapabilityKind::ComputeCpu,
        ];
        let new = [
            CapabilityKind::ComputeCpu,
            local(StorageScope::Plugin, StorageMode::Rw),
            wan(&["b.com"]),
            CapabilityKind::AgentInvoke,
        ];
        let changes = capability_changes(&old, &new);
        let shown: Vec<_> = changes
            .iter()
            .map(|c| {
                (
                    c.key.as_str(),
                    c.old.as_ref(),
                    c.new.as_ref(),
                    c.is_increase(),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("agent.invoke", None, Some(&new[3]), true),
                ("mesh.peer", Some(&old[1]), None, false),
                ("net.wan", Some(&old[0]), Some(&new[2]), false),
                ("storage.local", Some(&old[2]), Some(&new[1]), true),
            ]
        );
        assert_eq!(capability_changes(&old, &old), []);
        assert_eq!(capability_changes(&[], &[]), []);
        // The same hosts in another order: a change, but no increase.
        let reordered =
            capability_changes(&[wan(&["a.com", "b.com"])], &[wan(&["b.com", "a.com"])]);
        assert_eq!(reordered.len(), 1);
        assert!(!reordered[0].is_increase());
    }

    /// A key that occurs twice on one side: every capability is listed, so a
    /// second, wider one cannot hide behind the first.
    #[test]
    fn repeated_keys_are_not_paired() {
        let (narrow, wide) = (wan(&["a.com"]), wan(&["*"]));
        for (old, new) in [
            (vec![narrow.clone()], vec![narrow.clone(), wide.clone()]),
            (vec![narrow.clone(), wide.clone()], vec![narrow.clone()]),
            (vec![narrow.clone(); 2], vec![narrow.clone(); 2]),
            (vec![], vec![custom("a"), custom("custom.a")]),
        ] {
            let changes = capability_changes(&old, &new);
            let (removed, added) = changes.split_at(old.len());
            let removed: Vec<_> = removed.iter().map(|c| (c.old.clone(), &c.new)).collect();
            let added: Vec<_> = added.iter().map(|c| (&c.old, c.new.clone())).collect();
            let want: Vec<_> = old.iter().map(|c| (Some(c.clone()), &None)).collect();
            assert_eq!(removed, want);
            let want: Vec<_> = new.iter().map(|c| (&None, Some(c.clone()))).collect();
            assert_eq!(added, want);
            assert!(changes[old.len()..]
                .iter()
                .all(CapabilityChange::is_increase));
        }
    }

    /// Without an increase, every new capability is covered by an old one;
    /// and nothing that differs is missing from the list.
    #[test]
    fn no_increase_means_everything_new_was_covered() {
        let kinds = many_kinds();
        // Pairs of neighbours give sets with equal and with different keys.
        let sets: Vec<&[CapabilityKind]> = (0..=2)
            .flat_map(|n| kinds.windows(n.max(1)).step_by(3).map(move |w| &w[..n]))
            .collect();
        for old in &sets {
            for new in &sets {
                let changes = capability_changes(old, new);
                assert!(changes.windows(2).all(|w| w[0].key <= w[1].key));
                for cap in new.iter() {
                    let listed = changes.iter().any(|c| c.new.as_ref() == Some(cap));
                    assert!(listed || old.contains(cap), "{old:?} {new:?}");
                }
                for cap in old.iter() {
                    let listed = changes.iter().any(|c| c.old.as_ref() == Some(cap));
                    assert!(listed || new.contains(cap), "{old:?} {new:?}");
                }
                if !changes.iter().any(CapabilityChange::is_increase) {
                    for cap in new.iter() {
                        let covered = old.iter().any(|o| o == cap || o.covers(cap));
                        assert!(covered, "{old:?} {new:?}");
                    }
                }
            }
        }
    }
}
