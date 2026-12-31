//! Mechanism selection: from a [`SandboxProfile`] and a [`HostSupport`] to a
//! [`Plan`], or a refusal.
//!
//! This module is pure (no I/O) so that every branch — including hosts this
//! test machine is not, such as Ubuntu with restricted user namespaces or a
//! pre-Landlock kernel — is covered by unit tests.

use std::path::PathBuf;

use crate::egress::EgressEnforcement;
use crate::error::SandboxError;
use crate::probe::{HostSupport, Platform};
use crate::profile::{Network, SandboxProfile};

/// Operator policy for native plugins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// `[security] allow_unsandboxed_native`: when `true`, a native plugin may
    /// run with less isolation than it needs, where the host cannot do
    /// better: *without* an OS sandbox on a host that has none (else
    /// `ENTANGLE-E0700`), with the network where nothing can take it away
    /// (else `ENTANGLE-E0701`), and with more of the network than it was
    /// granted where nothing limits it (else `ENTANGLE-E0672`). Default
    /// `false`. Whatever layers the host has are engaged in any case.
    pub allow_unsandboxed: bool,
}

/// The filesystem-confinement mechanism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mechanism {
    /// Linux Landlock at the given ABI version.
    Landlock {
        /// ABI version reported by the kernel.
        abi: u32,
    },
    /// Linux bubblewrap (bind-mount allowlist in fresh namespaces).
    Bubblewrap {
        /// The `bwrap` executable.
        path: PathBuf,
    },
    /// macOS Seatbelt via `sandbox-exec -p`.
    Seatbelt {
        /// The `sandbox-exec` executable.
        path: PathBuf,
    },
    /// No filesystem confinement — only under [`Policy::allow_unsandboxed`].
    /// rlimits, descriptor hygiene and (on Linux) `no_new_privs` and any
    /// available network layers still apply.
    Unsandboxed,
}

/// How completely the child is cut off from the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkIsolation {
    /// The profile grants all networking.
    Granted,
    /// The profile grants some destinations, through the egress proxy.
    Scoped(EgressEnforcement),
    /// No IP networking at all (network namespace and/or seccomp socket
    /// filter, or the Seatbelt / bubblewrap equivalent).
    Denied,
    /// Reduced: only Landlock's TCP `bind`/`connect` rules apply. UDP and
    /// other protocols remain reachable.
    TcpOnly,
    /// Not granted but not isolated either — only under the operator opt-out.
    NotIsolated,
}

/// Everything the spawn step needs to know about which layers to engage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Filesystem confinement.
    pub mechanism: Mechanism,
    /// Linux: unshare a user + network namespace in the child.
    pub net_namespace: bool,
    /// Linux: install the seccomp filter (with bubblewrap: let it do that).
    pub seccomp: bool,
    /// Linux/Landlock: handle (deny) TCP bind/connect (ABI ≥ 4).
    pub landlock_net: bool,
    /// Linux/Landlock: scope signals and abstract Unix sockets (ABI ≥ 6).
    pub landlock_scopes: bool,
    /// Linux: set `PR_SET_NO_NEW_PRIVS` in the child.
    pub no_new_privs: bool,
    /// Resulting network isolation.
    pub network: NetworkIsolation,
    /// Linux: `RLIMIT_NPROC` limits the processes and threads of the child.
    /// It needs a user namespace of its own and a kernel that counts for each
    /// namespace, and it never applies to root.
    pub nproc: bool,
}

/// What Landlock at `abi` leaves open, for the operator; empty from ABI 6 on.
pub(crate) fn landlock_gaps(abi: u32) -> Vec<&'static str> {
    let mut gaps = Vec::new();
    if abi < 3 {
        gaps.push("truncation NOT restricted (Landlock ABI < 3)");
    }
    if abi < 5 {
        gaps.push("device ioctls NOT restricted (Landlock ABI < 5)");
    }
    if abi < 6 {
        gaps.push(
            "signals and abstract Unix sockets NOT scoped (Landlock ABI < 6: other processes of \
             the same user can be signalled)",
        );
    }
    gaps
}

impl Plan {
    /// `true` when this plan isolates less than the profile asked for.
    ///
    /// Besides a missing filesystem or network layer this includes Landlock
    /// without the seccomp filter (Unix sockets unfiltered), and Landlock
    /// below ABI 6: without signal scoping (and with no PID namespace) the
    /// plugin, which runs under the daemon's uid, can signal the daemon and
    /// every other process of that user.
    pub fn is_degraded(&self) -> bool {
        matches!(self.mechanism, Mechanism::Unsandboxed)
            || match self.network {
                NetworkIsolation::TcpOnly | NetworkIsolation::NotIsolated => true,
                NetworkIsolation::Scoped(e) => !e.is_enforced(),
                NetworkIsolation::Granted | NetworkIsolation::Denied => false,
            }
            || self.signals_unscoped()
            || self.unfiltered()
    }

    /// Linux, with Landlock or without a filesystem sandbox, and no seccomp
    /// filter: path-named Unix sockets (the daemon's RPC socket included) are
    /// reachable — Landlock does not cover `connect()` on them and a network
    /// namespace does not isolate them — and the process-control calls
    /// (`prlimit`, `setsid`, keyrings, nested namespaces) are not filtered.
    fn unfiltered(&self) -> bool {
        match self.mechanism {
            Mechanism::Landlock { .. } => !self.seccomp,
            // Every plan for Linux without bubblewrap sets `no_new_privs`.
            Mechanism::Unsandboxed => self.no_new_privs && !self.seccomp,
            Mechanism::Bubblewrap { .. } | Mechanism::Seatbelt { .. } => false,
        }
    }

    /// Landlock without `LANDLOCK_SCOPE_SIGNAL` (ABI < 6): nothing stops the
    /// plugin from signalling processes outside its sandbox.
    fn signals_unscoped(&self) -> bool {
        matches!(self.mechanism, Mechanism::Landlock { .. }) && !self.landlock_scopes
    }

    /// Operator-facing summary, e.g. `Landlock ABI 7 + seccomp + user/net
    /// namespace; network denied`.
    pub fn describe(&self) -> String {
        let mut layers: Vec<String> = Vec::new();
        layers.push(match &self.mechanism {
            Mechanism::Landlock { abi } => format!("Landlock ABI {abi}"),
            Mechanism::Bubblewrap { .. } => "bubblewrap".to_owned(),
            Mechanism::Seatbelt { .. } => "Seatbelt".to_owned(),
            Mechanism::Unsandboxed => "NO filesystem sandbox (operator opt-out)".to_owned(),
        });
        if self.seccomp {
            layers.push("seccomp".to_owned());
        }
        if self.net_namespace {
            layers.push("user/net namespace".to_owned());
        }
        if self.landlock_net {
            layers.push("Landlock TCP rules".to_owned());
        }
        let net = match self.network {
            NetworkIsolation::Granted => "network granted",
            NetworkIsolation::Scoped(e) if e.is_enforced() => {
                "network limited to the granted destinations"
            }
            NetworkIsolation::Scoped(_) => {
                "network NOT limited to the granted destinations (operator opt-out)"
            }
            NetworkIsolation::Denied => "network denied",
            NetworkIsolation::TcpOnly => "network: TCP denied, UDP NOT isolated (reduced)",
            NetworkIsolation::NotIsolated => "network NOT isolated (operator opt-out)",
        };
        let mut out = format!("{}; {net}", layers.join(" + "));
        if let NetworkIsolation::Scoped(e) = self.network {
            for gap in e.gaps() {
                out.push_str("; ");
                out.push_str(gap);
            }
            if e.is_enforced() && self.mechanism == Mechanism::Unsandboxed {
                out.push_str(
                    "; which the plugin can go around, because it can write files that other \
                     programs run",
                );
            }
            if e.is_enforced() && self.unfiltered() {
                out.push_str("; which the plugin can go around through Unix sockets");
            }
        }
        if self.unfiltered() {
            out.push_str(
                "; NO seccomp: Unix sockets (the daemon's RPC socket included) and \
                 process-control calls are NOT filtered",
            );
        }
        if let Mechanism::Landlock { abi } = self.mechanism {
            for gap in landlock_gaps(abi) {
                out.push_str("; ");
                out.push_str(gap);
            }
        }
        out
    }
}

/// Choose the mechanisms for `profile` on `host`, or refuse.
///
/// Linux, in order of preference:
/// 1. **Landlock** (any ABI) when the network is granted, or when it can be
///    taken away by a user/net namespace, the seccomp socket filter, or (ABI
///    ≥ 4) Landlock TCP rules — the last alone yields
///    [`NetworkIsolation::TcpOnly`] and is reported as degraded.
/// 2. **bubblewrap** when Landlock is missing, or present but unable to
///    isolate the network, unless it was seen to fail
///    ([`HostSupport::bubblewrap_runs`]). Also when Landlock is below ABI 3 and
///    the plugin has neither network nor Unix sockets: it could then truncate
///    files it may only read, and with bubblewrap those files are read-only
///    mounts. This only where bubblewrap was seen to work, because Landlock
///    works in more places than the namespaces that it needs.
/// 3. With [`Policy::allow_unsandboxed`]: Landlock with the network
///    [`NetworkIsolation::NotIsolated`] when Landlock works but cannot take
///    the network away, else **Unsandboxed**. Otherwise
///    `ENTANGLE-E0700` (no primitive) or `ENTANGLE-E0701` (a primitive, but no
///    way to take the network away).
///
/// A profile with [`Network::Scoped`] needs Landlock, a network namespace of
/// its own and seccomp together: without Landlock a program can act through
/// files, without seccomp through Unix sockets. If one is missing it is
/// refused with `ENTANGLE-E0672`, or with [`Policy::allow_unsandboxed`]
/// started with the layers there are.
///
/// macOS: Seatbelt when `sandbox-exec` exists, else as step 3.
pub fn plan(
    profile: &SandboxProfile,
    host: &HostSupport,
    policy: Policy,
) -> Result<Plan, SandboxError> {
    let chosen = choose(profile, host, policy)?;
    Ok(Plan {
        nproc: chosen.net_namespace && host.nproc_per_namespace,
        ..chosen
    })
}

/// [`plan`] without [`Plan::nproc`], which follows from the rest.
fn choose(
    profile: &SandboxProfile,
    host: &HostSupport,
    policy: Policy,
) -> Result<Plan, SandboxError> {
    match &host.platform {
        Platform::Linux => plan_linux(profile, host, policy),
        Platform::MacOs => match &host.sandbox_exec {
            Some(path) => Ok(Plan {
                mechanism: Mechanism::Seatbelt { path: path.clone() },
                net_namespace: false,
                seccomp: false,
                landlock_net: false,
                landlock_scopes: false,
                no_new_privs: false,
                network: match profile.network {
                    Network::Scoped => NetworkIsolation::Scoped(EgressEnforcement::Seatbelt),
                    _ => granted_or(profile, NetworkIsolation::Denied),
                },
                nproc: false,
            }),
            None if policy.allow_unsandboxed => Ok(Plan {
                mechanism: Mechanism::Unsandboxed,
                net_namespace: false,
                seccomp: false,
                landlock_net: false,
                landlock_scopes: false,
                no_new_privs: false,
                network: granted_or(profile, NetworkIsolation::NotIsolated),
                nproc: false,
            }),
            None => Err(SandboxError::Unavailable {
                reason: "sandbox-exec not found — Seatbelt unavailable".into(),
            }),
        },
        Platform::Unsupported { reason } => Err(SandboxError::UnsupportedPlatform {
            reason: (*reason).to_owned(),
        }),
    }
}

/// The isolation where no layer limits a scoped network.
fn granted_or(profile: &SandboxProfile, otherwise: NetworkIsolation) -> NetworkIsolation {
    match profile.network {
        Network::None => otherwise,
        Network::Scoped => NetworkIsolation::Scoped(EgressEnforcement::Advisory),
        Network::Open => NetworkIsolation::Granted,
    }
}

pub(crate) fn bubblewrap(
    path: &std::path::Path,
    host: &HostSupport,
    network: NetworkIsolation,
) -> Plan {
    Plan {
        mechanism: Mechanism::Bubblewrap {
            path: path.to_path_buf(),
        },
        // bwrap makes the namespaces.
        net_namespace: false,
        // bwrap installs our filter in the plugin.
        seccomp: host.seccomp,
        landlock_net: false,
        landlock_scopes: false,
        // bwrap sets no_new_privs itself; setting it on a setuid-root bwrap
        // would stop it from working at all.
        no_new_privs: false,
        network,
        nproc: false,
    }
}

/// See [`plan`] about [`Network::Scoped`].
fn plan_scoped(host: &HostSupport, policy: Policy) -> Result<Plan, SandboxError> {
    let abi = host.landlock_abi.filter(|a| *a >= 1);
    let mut missing = Vec::new();
    if abi.is_none() {
        missing.push("Landlock");
    }
    if !host.net_namespace {
        missing.push(if host.user_namespaces {
            "a usable loopback interface in a network namespace"
        } else {
            "unprivileged user namespaces"
        });
    }
    if !host.seccomp {
        missing.push("seccomp filters");
    }
    if !missing.is_empty() && !policy.allow_unsandboxed {
        return Err(SandboxError::NetworkScopeUnavailable {
            missing: missing.join(", "),
        });
    }
    if let (None, Some(path)) = (abi, host.usable_bubblewrap(Network::Scoped)) {
        // It confines files, but its network is all or nothing.
        let network = NetworkIsolation::Scoped(EgressEnforcement::Advisory);
        return Ok(bubblewrap(path, host, network));
    }
    let has_tcp_rules = abi.is_some_and(|a| a >= 4);
    let egress = if host.net_namespace {
        EgressEnforcement::Namespace
    } else if has_tcp_rules && host.seccomp {
        EgressEnforcement::LandlockPort
    } else {
        EgressEnforcement::Advisory
    };
    Ok(Plan {
        mechanism: match abi {
            Some(abi) => Mechanism::Landlock { abi },
            None => Mechanism::Unsandboxed,
        },
        net_namespace: host.net_namespace,
        seccomp: host.seccomp,
        landlock_net: has_tcp_rules && egress != EgressEnforcement::Advisory,
        landlock_scopes: abi.is_some_and(|a| a >= 6),
        no_new_privs: true,
        network: NetworkIsolation::Scoped(egress),
        nproc: false,
    })
}

fn plan_linux(
    profile: &SandboxProfile,
    host: &HostSupport,
    policy: Policy,
) -> Result<Plan, SandboxError> {
    if profile.network == Network::Scoped {
        return plan_scoped(host, policy);
    }
    let mut network_blocker: Option<String> = None;
    // Landlock that works but cannot take the network away.
    let mut landlock_without_network: Option<u32> = None;

    if let Some(abi) = host.landlock_abi.filter(|a| *a >= 1) {
        let landlock_scopes = abi >= 6;
        if profile.network == Network::Open {
            return Ok(Plan {
                mechanism: Mechanism::Landlock { abi },
                net_namespace: false,
                // Still filter socket families: raw/packet sockets, AF_UNIX
                // (unless granted) and io_uring stay off.
                seccomp: host.seccomp,
                landlock_net: false,
                landlock_scopes,
                no_new_privs: true,
                network: NetworkIsolation::Granted,
                nproc: false,
            });
        }
        let net_namespace = host.user_namespaces;
        let seccomp = host.seccomp;
        // Not for a program that may use Unix sockets, such as the Docker
        // plugin: bubblewrap hides the socket's directory and the directories
        // it mounts, and the daemon behind such a socket can change files
        // without the program's own system calls.
        let prefer_bubblewrap =
            abi < 3 && !profile.allow_unix_sockets && host.bubblewrap_runs == Some(true);
        if let Some(path) = host.bubblewrap.as_ref().filter(|_| prefer_bubblewrap) {
            return Ok(bubblewrap(path, host, NetworkIsolation::Denied));
        }
        let landlock_net = abi >= 4;
        let network = if net_namespace || seccomp {
            Some(NetworkIsolation::Denied)
        } else if landlock_net {
            Some(NetworkIsolation::TcpOnly)
        } else {
            None
        };
        if let Some(network) = network {
            return Ok(Plan {
                mechanism: Mechanism::Landlock { abi },
                net_namespace,
                seccomp,
                landlock_net,
                landlock_scopes,
                no_new_privs: true,
                network,
                nproc: false,
            });
        }
        landlock_without_network = Some(abi);
        network_blocker = Some(format!(
            "Landlock ABI {abi} has no network rules (needs ABI 4), unprivileged user \
             namespaces are unavailable, and seccomp filters are unavailable"
        ));
    }

    if let Some(path) = host.usable_bubblewrap(profile.network) {
        let network = granted_or(profile, NetworkIsolation::Denied);
        return Ok(bubblewrap(path, host, network));
    }

    if policy.allow_unsandboxed {
        // The opt-out waives only what the host cannot do: Landlock without
        // a network layer still confines the filesystem.
        if let Some(abi) = landlock_without_network {
            return Ok(Plan {
                mechanism: Mechanism::Landlock { abi },
                net_namespace: false,
                seccomp: false,
                landlock_net: false,
                landlock_scopes: abi >= 6,
                no_new_privs: true,
                network: NetworkIsolation::NotIsolated,
                nproc: false,
            });
        }
        // No filesystem confinement, but keep whatever network layers exist.
        let (net_namespace, seccomp) = if profile.network == Network::Open {
            (false, host.seccomp)
        } else {
            (host.user_namespaces, host.seccomp)
        };
        let network = if profile.network == Network::Open {
            NetworkIsolation::Granted
        } else if net_namespace || seccomp {
            NetworkIsolation::Denied
        } else {
            NetworkIsolation::NotIsolated
        };
        return Ok(Plan {
            mechanism: Mechanism::Unsandboxed,
            net_namespace,
            seccomp,
            landlock_net: false,
            landlock_scopes: false,
            no_new_privs: true,
            network,
            nproc: false,
        });
    }

    let no_bwrap = match &host.bubblewrap {
        Some(path) => format!(
            "the bubblewrap at {} cannot run a program here",
            path.display()
        ),
        None => crate::probe::no_bubblewrap(),
    };
    match network_blocker {
        Some(reason) => Err(SandboxError::NetworkIsolationUnavailable {
            reason: format!("{reason}; {no_bwrap}"),
        }),
        None => Err(SandboxError::Unavailable {
            reason: format!(
                "neither Landlock (kernel ≥ 5.13, enabled) nor a bubblewrap that works is available; {no_bwrap}"
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linux(abi: Option<u32>, userns: bool, seccomp: bool, bwrap: bool) -> HostSupport {
        HostSupport {
            platform: Platform::Linux,
            landlock_abi: abi,
            user_namespaces: userns,
            net_namespace: userns,
            nproc_per_namespace: userns,
            seccomp,
            bubblewrap: bwrap.then(|| PathBuf::from("/usr/bin/bwrap")),
            // As `probe` does: not tried from ABI 3 on.
            bubblewrap_runs: (bwrap && abi.is_none_or(|a| a < 3)).then_some(userns),
            sandbox_exec: None,
        }
    }

    fn no_net() -> SandboxProfile {
        SandboxProfile::new("/plugin/bin")
    }

    fn net() -> SandboxProfile {
        SandboxProfile::new("/plugin/bin").allow_network(true)
    }

    const STRICT: Policy = Policy {
        allow_unsandboxed: false,
    };
    const OPT_OUT: Policy = Policy {
        allow_unsandboxed: true,
    };

    /// This container: Landlock 7, user namespaces, seccomp.
    #[test]
    fn full_linux_host_engages_every_layer() {
        let p = plan(&no_net(), &linux(Some(7), true, true, false), STRICT).unwrap();
        assert_eq!(p.mechanism, Mechanism::Landlock { abi: 7 });
        assert!(p.net_namespace && p.seccomp && p.landlock_net && p.landlock_scopes);
        assert!(p.no_new_privs);
        assert_eq!(p.network, NetworkIsolation::Denied);
        assert!(!p.is_degraded());
    }

    /// The process limit needs a namespace that Entangle makes itself, and a
    /// kernel that counts for each namespace. A missing limit is no missing
    /// isolation.
    #[test]
    fn the_process_limit_needs_a_namespace_and_a_count_for_each() {
        let host = linux(Some(7), true, true, true);
        let scoped = no_net().network(Network::Scoped);
        assert!(plan(&no_net(), &host, STRICT).unwrap().nproc);
        assert!(plan(&scoped, &host, STRICT).unwrap().nproc);
        // An open network has no namespace.
        assert!(!plan(&net(), &host, STRICT).unwrap().nproc);
        // Root, or an old kernel.
        let uncounted = HostSupport {
            nproc_per_namespace: false,
            ..host.clone()
        };
        let p = plan(&no_net(), &uncounted, STRICT).unwrap();
        assert!(p.net_namespace && !p.nproc && !p.is_degraded());
        // bubblewrap makes its namespace after the limits are set.
        for host in [
            linux(None, true, true, true),
            linux(Some(2), true, true, true),
        ] {
            let p = plan(&no_net(), &host, STRICT).unwrap();
            assert!(matches!(p.mechanism, Mechanism::Bubblewrap { .. }));
            assert!(!p.nproc);
        }
        assert!(
            !plan(&no_net(), &linux(Some(7), false, true, false), STRICT)
                .unwrap()
                .nproc
        );
        let mac = HostSupport {
            platform: Platform::MacOs,
            sandbox_exec: Some(PathBuf::from("/usr/bin/sandbox-exec")),
            ..linux(None, false, false, false)
        };
        assert!(!plan(&no_net(), &mac, STRICT).unwrap().nproc);
    }

    /// GitHub's ubuntu-24.04: Landlock 4, user namespaces restricted by
    /// AppArmor, seccomp available. Network denial must not depend on the
    /// namespace.
    #[test]
    fn ubuntu_with_restricted_userns_still_denies_network() {
        let p = plan(&no_net(), &linux(Some(4), false, true, false), STRICT).unwrap();
        assert!(!p.net_namespace);
        assert!(p.seccomp && p.landlock_net);
        assert!(!p.landlock_scopes, "scopes need ABI 6");
        assert_eq!(p.network, NetworkIsolation::Denied);
    }

    /// Only Landlock TCP rules left: allowed, but reported as reduced.
    #[test]
    fn landlock_tcp_rules_alone_are_reported_as_reduced() {
        let p = plan(&no_net(), &linux(Some(4), false, false, false), STRICT).unwrap();
        assert_eq!(p.network, NetworkIsolation::TcpOnly);
        assert!(p.is_degraded());
        assert!(
            p.describe().contains("UDP NOT isolated"),
            "{}",
            p.describe()
        );
    }

    /// Below Landlock ABI 6 signals are not scoped: with no PID namespace the
    /// plugin shares the daemon's uid and can `kill(getppid(), SIGKILL)` or
    /// `kill(-1, SIGKILL)`. That is reduced isolation and must say so.
    #[test]
    fn unscoped_signals_are_reported_as_reduced() {
        for profile in [no_net(), net()] {
            for abi in [1, 4, 5] {
                let p = plan(&profile, &linux(Some(abi), true, true, false), STRICT).unwrap();
                assert!(!p.landlock_scopes);
                assert!(p.is_degraded(), "ABI {abi}: {}", p.describe());
                assert!(p.describe().contains("NOT scoped"), "{}", p.describe());
            }
            let p = plan(&profile, &linux(Some(6), true, true, false), STRICT).unwrap();
            assert!(!p.is_degraded(), "{}", p.describe());
            assert!(!p.describe().contains("NOT scoped"), "{}", p.describe());
        }
    }

    /// Each right that an ABI lacks is named, for plugins and agents alike.
    #[test]
    fn what_an_old_landlock_leaves_open_is_named() {
        for abi in 1..=7 {
            let host = linux(Some(abi), true, true, false);
            let native = plan(&no_net(), &host, STRICT).unwrap().describe();
            let agent = crate::agent_plan(&host, Default::default()).describe();
            for text in [native, agent] {
                for (gap, closed_at) in [("truncation", 3), ("device ioctls", 5), ("signals", 6)] {
                    assert_eq!(text.contains(gap), abi < closed_at, "ABI {abi}: {text}");
                }
            }
        }
    }

    /// Without seccomp (an architecture this crate has no syscall table for,
    /// or a kernel without filters) Landlock does not cover `connect()` on a
    /// path-named socket and a network namespace does not isolate those, so
    /// the daemon's RPC socket is reachable; nor are the process-control
    /// calls filtered. Isolation is reduced and the plan must say so.
    #[test]
    fn landlock_without_seccomp_is_reported_as_reduced() {
        for profile in [no_net(), net()] {
            let p = plan(&profile, &linux(Some(7), true, false, false), STRICT).unwrap();
            assert!(matches!(p.mechanism, Mechanism::Landlock { .. }));
            assert!(!p.seccomp);
            assert!(p.is_degraded(), "{}", p.describe());
            assert!(p.describe().contains("Unix sockets"), "{}", p.describe());
        }
    }

    /// Landlock without any way to take the network: fall back to bwrap ...
    #[test]
    fn old_landlock_without_net_layers_falls_back_to_bwrap() {
        let p = plan(&no_net(), &linux(Some(3), false, false, true), STRICT).unwrap();
        assert!(matches!(p.mechanism, Mechanism::Bubblewrap { .. }));
        assert_eq!(p.network, NetworkIsolation::Denied);
    }

    /// ... or refuse with E0701 rather than silently allowing the network.
    #[test]
    fn old_landlock_without_net_layers_or_bwrap_refuses() {
        let err = plan(&no_net(), &linux(Some(3), false, false, false), STRICT).unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0701"), "{err}");
        // A plugin that *is* granted the network is fine on the same host.
        let p = plan(&net(), &linux(Some(3), false, false, false), STRICT).unwrap();
        assert_eq!(p.network, NetworkIsolation::Granted);
    }

    /// A `bwrap` installed somewhere else is not used, so both refusals say
    /// where it is looked for.
    #[test]
    fn a_refusal_names_the_places_searched_for_bwrap() {
        for host in [
            linux(None, true, true, false),
            linux(Some(3), false, false, false),
        ] {
            let err = plan(&no_net(), &host, STRICT).unwrap_err().to_string();
            for path in crate::probe::BWRAP_PATHS {
                assert!(err.contains(path), "{err}");
            }
            assert!(err.contains("PATH is not searched"), "{err}");
            assert!(host.describe().contains("PATH is not searched"));
        }
    }

    /// Below ABI 3 Landlock does not restrict truncation; bubblewrap does.
    #[test]
    fn bubblewrap_is_preferred_below_landlock_abi_3() {
        let uses_bwrap = |profile: &SandboxProfile, host: &HostSupport| {
            let p = plan(profile, host, STRICT).unwrap();
            matches!(p.mechanism, Mechanism::Bubblewrap { .. })
        };
        for abi in 1..=7 {
            let host = linux(Some(abi), true, true, true);
            assert_eq!(uses_bwrap(&no_net(), &host), abi < 3, "ABI {abi}");
            // Its network is all or nothing.
            assert!(!uses_bwrap(&net(), &host));
            assert!(!uses_bwrap(&no_net().network(Network::Scoped), &host));
            // It hides what a program with a Unix socket needs.
            assert!(!uses_bwrap(&no_net().allow_unix_sockets(true), &host));
            // Where it does not run, Landlock still works: without user
            // namespaces, and where only user and network namespaces are
            // allowed, as in packaging/entangled.service.
            assert!(!uses_bwrap(&no_net(), &linux(Some(abi), false, true, true)));
            for runs in [Some(false), None] {
                let host = HostSupport {
                    bubblewrap_runs: runs,
                    ..host.clone()
                };
                assert!(host.user_namespaces && host.net_namespace);
                assert!(!uses_bwrap(&no_net(), &host), "ABI {abi}");
            }
            assert!(!uses_bwrap(&no_net(), &linux(Some(abi), true, true, false)));
        }
        let p = plan(&no_net(), &linux(Some(2), true, true, true), STRICT).unwrap();
        assert!(p.seccomp && !p.is_degraded(), "{}", p.describe());
        assert!(!p.describe().contains("truncation"), "{}", p.describe());
        // Without it the gap is named.
        let p = plan(&no_net(), &linux(Some(2), true, true, false), STRICT).unwrap();
        assert!(p.is_degraded() && p.describe().contains("truncation"));
    }

    #[test]
    fn granted_network_keeps_the_socket_filter_but_no_namespace() {
        let p = plan(&net(), &linux(Some(7), true, true, false), STRICT).unwrap();
        assert!(!p.net_namespace && !p.landlock_net);
        assert!(p.seccomp, "raw sockets / AF_UNIX / io_uring still filtered");
        assert_eq!(p.network, NetworkIsolation::Granted);
    }

    #[test]
    fn no_landlock_uses_bwrap() {
        let p = plan(&no_net(), &linux(None, true, true, true), STRICT).unwrap();
        assert_eq!(
            p.mechanism,
            Mechanism::Bubblewrap {
                path: PathBuf::from("/usr/bin/bwrap")
            }
        );
        assert!(!p.no_new_privs, "bwrap may be setuid; it sets NNP itself");
    }

    /// Without Landlock everything depends on bubblewrap, so one that cannot
    /// run a program without network is the same as none for such a program.
    /// It may still run one with network, so that one is not left unconfined.
    #[test]
    fn without_landlock_a_bwrap_that_does_not_run_is_not_used() {
        let host = |runs| HostSupport {
            bubblewrap_runs: runs,
            ..linux(None, true, true, true)
        };
        let scoped = no_net().network(Network::Scoped);
        for policy in [STRICT, OPT_OUT] {
            for runs in [Some(true), None] {
                assert!(host(runs).has_primitive());
                for profile in [no_net(), net()] {
                    let p = plan(&profile, &host(runs), policy).unwrap();
                    assert!(matches!(p.mechanism, Mechanism::Bubblewrap { .. }));
                }
            }
        }
        let broken = host(Some(false));
        assert!(!broken.has_primitive());
        let err = plan(&no_net(), &broken, STRICT).unwrap_err().to_string();
        assert!(err.contains("ENTANGLE-E0700"), "{err}");
        assert!(
            err.contains("/usr/bin/bwrap cannot run a program here"),
            "{err}"
        );
        let p = plan(&no_net(), &broken, OPT_OUT).unwrap();
        assert_eq!(p.mechanism, Mechanism::Unsandboxed);
        assert!(p.seccomp && p.is_degraded(), "{}", p.describe());

        for runs in [Some(true), Some(false), None] {
            for profile in [net(), scoped.clone()] {
                let p = plan(&profile, &host(runs), OPT_OUT).unwrap();
                assert!(matches!(p.mechanism, Mechanism::Bubblewrap { .. }));
            }
        }
    }

    #[test]
    fn nothing_available_refuses_with_e0700_by_default() {
        let err = plan(&no_net(), &linux(None, false, false, false), STRICT).unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0700"), "{err}");
        assert!(
            err.to_string().contains("allow_unsandboxed_native"),
            "{err}"
        );
    }

    #[test]
    fn opt_out_runs_unsandboxed_but_keeps_network_layers() {
        let p = plan(&no_net(), &linux(None, false, true, false), OPT_OUT).unwrap();
        assert_eq!(p.mechanism, Mechanism::Unsandboxed);
        assert_eq!(p.network, NetworkIsolation::Denied, "seccomp still applies");
        assert!(p.is_degraded());

        let p = plan(&no_net(), &linux(None, false, false, false), OPT_OUT).unwrap();
        assert_eq!(p.network, NetworkIsolation::NotIsolated);
        assert!(p.describe().contains("NOT isolated"));
    }

    /// Granted destinations need the namespace, Landlock and seccomp; if one
    /// is missing the plugin is refused, or runs with what there is.
    #[test]
    fn a_scoped_network_is_enforced_or_refused() {
        use EgressEnforcement::*;
        let scoped = no_net().network(Network::Scoped);
        let full = linux(Some(7), true, true, true);
        for policy in [STRICT, OPT_OUT] {
            let p = plan(&scoped, &full, policy).unwrap();
            assert_eq!(p.mechanism, Mechanism::Landlock { abi: 7 });
            assert!(p.net_namespace && p.seccomp && p.landlock_net && p.no_new_privs);
            assert_eq!(p.network, NetworkIsolation::Scoped(Namespace));
            assert!(!p.is_degraded(), "{}", p.describe());
            assert!(!p.describe().contains("go around"), "{}", p.describe());
        }

        let no_loopback = HostSupport {
            net_namespace: false,
            ..linux(Some(7), true, true, false)
        };
        // (host, what the refusal names, egress with the opt-out, a text
        // that the opt-out's plan contains)
        let cases = [
            (
                linux(Some(4), false, true, true),
                "unprivileged user namespaces",
                LandlockPort,
                "name ports, not hosts",
            ),
            (
                no_loopback,
                "loopback",
                LandlockPort,
                "random port of all interfaces",
            ),
            (
                linux(Some(3), false, true, false),
                "user namespaces",
                Advisory,
                "ignores the proxy variables",
            ),
            (
                linux(Some(7), true, false, false),
                "seccomp",
                Namespace,
                "go around through Unix sockets",
            ),
            (
                linux(Some(7), false, false, false),
                "seccomp",
                Advisory,
                "ignores the proxy variables",
            ),
            (
                linux(None, true, true, false),
                "Landlock",
                Namespace,
                "go around, because it can write files that other programs run",
            ),
            (
                linux(None, true, false, false),
                "seccomp",
                Namespace,
                "go around through Unix sockets; NO seccomp",
            ),
            (
                linux(None, true, true, true),
                "Landlock",
                Advisory,
                "bubblewrap",
            ),
        ];
        for (host, missing, egress, text) in cases {
            let err = plan(&scoped, &host, STRICT).unwrap_err().to_string();
            assert!(err.starts_with("ENTANGLE-E0672"), "{err}");
            assert!(err.contains(missing), "{err}");
            assert!(err.contains("allow_unsandboxed_native"), "{err}");
            let p = plan(&scoped, &host, OPT_OUT).unwrap();
            assert_eq!(p.network, NetworkIsolation::Scoped(egress), "{host:?}");
            assert_eq!(p.net_namespace, egress == Namespace);
            assert!(p.is_degraded(), "{}", p.describe());
            assert!(p.describe().contains(text), "{}", p.describe());
        }

        let mac = HostSupport {
            platform: Platform::MacOs,
            sandbox_exec: Some(PathBuf::from("/usr/bin/sandbox-exec")),
            ..linux(None, false, false, false)
        };
        let p = plan(&scoped, &mac, STRICT).unwrap();
        assert_eq!(p.network, NetworkIsolation::Scoped(Seatbelt));
        assert!(!p.is_degraded());
        let bare = HostSupport {
            sandbox_exec: None,
            ..mac
        };
        let p = plan(&scoped, &bare, OPT_OUT).unwrap();
        assert_eq!(p.network, NetworkIsolation::Scoped(Advisory));
    }

    /// The opt-out never weakens a host that has a primitive.
    #[test]
    fn opt_out_does_not_downgrade_an_available_sandbox() {
        let strict = plan(&no_net(), &linux(Some(7), true, true, false), STRICT).unwrap();
        let opted = plan(&no_net(), &linux(Some(7), true, true, false), OPT_OUT).unwrap();
        assert_eq!(strict, opted);
    }

    /// The opt-out only waives what the host cannot do: Landlock that cannot
    /// take the network away (ABI < 4, no user namespaces, no seccomp, no
    /// bwrap) still confines the filesystem, with the network reported as not
    /// isolated — never "no sandbox at all".
    #[test]
    fn opt_out_keeps_landlock_when_only_network_isolation_is_missing() {
        let host = linux(Some(3), false, false, false);
        let p = plan(&no_net(), &host, OPT_OUT).unwrap();
        assert_eq!(p.mechanism, Mechanism::Landlock { abi: 3 });
        assert_eq!(p.network, NetworkIsolation::NotIsolated);
        assert!(p.no_new_privs);
        assert!(p.is_degraded());
        assert!(p.describe().contains("NOT isolated"), "{}", p.describe());
        // bubblewrap, when present, still wins: it isolates the network too.
        let p = plan(&no_net(), &linux(Some(3), false, false, true), OPT_OUT).unwrap();
        assert!(matches!(p.mechanism, Mechanism::Bubblewrap { .. }));
    }

    #[test]
    fn macos_uses_seatbelt_or_refuses() {
        let host = HostSupport {
            platform: Platform::MacOs,
            landlock_abi: None,
            user_namespaces: false,
            net_namespace: false,
            nproc_per_namespace: false,
            seccomp: false,
            bubblewrap: None,
            bubblewrap_runs: None,
            sandbox_exec: Some(PathBuf::from("/usr/bin/sandbox-exec")),
        };
        let p = plan(&no_net(), &host, STRICT).unwrap();
        assert!(matches!(p.mechanism, Mechanism::Seatbelt { .. }));
        assert_eq!(p.network, NetworkIsolation::Denied);

        let bare = HostSupport {
            sandbox_exec: None,
            ..host
        };
        let err = plan(&no_net(), &bare, STRICT).unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0700"), "{err}");
        let p = plan(&no_net(), &bare, OPT_OUT).unwrap();
        assert_eq!(p.mechanism, Mechanism::Unsandboxed);
    }

    #[test]
    fn unsupported_platform_is_refused_even_with_opt_out() {
        let host = HostSupport {
            platform: Platform::Unsupported { reason: "windows" },
            landlock_abi: None,
            user_namespaces: false,
            net_namespace: false,
            nproc_per_namespace: false,
            seccomp: false,
            bubblewrap: None,
            bubblewrap_runs: None,
            sandbox_exec: None,
        };
        let err = plan(&no_net(), &host, OPT_OUT).unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0705"), "{err}");
    }
}
