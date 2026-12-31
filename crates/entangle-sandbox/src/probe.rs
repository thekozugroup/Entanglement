//! Host capability probes: what sandbox primitives this machine offers.
//!
//! [`probe`] performs the checks once per process and caches the result. It
//! never engages a sandbox on the calling process. On Linux the user-namespace
//! check forks a short-lived child that attempts `unshare` and writes its own
//! uid/gid maps, because a host can allow `unshare(CLONE_NEWUSER)` and still
//! deny the map writes (AppArmor's `apparmor_restrict_unprivileged_userns`):
//! only the full sequence tells the truth.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::profile::Network;

/// The operating-system family, as far as native plugins are concerned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Platform {
    /// Linux: Landlock + seccomp + namespaces, bubblewrap fallback.
    Linux,
    /// macOS: Seatbelt via `sandbox-exec`.
    MacOs,
    /// Anything else: native plugins are not supported.
    Unsupported {
        /// Operator-facing reason.
        reason: &'static str,
    },
}

/// What the host offers. Produced by [`probe`]; also constructible by hand so
/// [`crate::plan()`] can be tested against every host shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSupport {
    /// OS family.
    pub platform: Platform,
    /// Landlock ABI version (Linux), from the version query syscall. `None`
    /// when the kernel lacks Landlock or it is disabled at boot.
    pub landlock_abi: Option<u32>,
    /// Whether an unprivileged process can create a user + network namespace
    /// *and* map its own uid/gid in it (Linux).
    pub user_namespaces: bool,
    /// Whether the loopback interface of such a network namespace can be used,
    /// which the egress proxy needs (Linux).
    pub net_namespace: bool,
    /// Whether a process limit (`RLIMIT_NPROC`) set in such a namespace
    /// counts only the processes in it (Linux). Never for root.
    pub nproc_per_namespace: bool,
    /// Whether seccomp-bpf filters can be installed and this crate knows the
    /// syscall numbers for the running architecture (Linux).
    pub seccomp: bool,
    /// Path of the `bwrap` executable, if one of [`BWRAP_PATHS`] holds one
    /// (Linux).
    pub bubblewrap: Option<PathBuf>,
    /// Whether `bwrap` ran a program with every namespace and mount that a
    /// plugin without network gets (Linux). It needs more than
    /// `user_namespaces` says: a service manager or a container can allow only
    /// some kinds of namespace. `None` when it was not tried: without a `bwrap`
    /// or a program to run, and from Landlock ABI 3 on, where Landlock is used.
    pub bubblewrap_runs: Option<bool>,
    /// [`SANDBOX_EXEC_PATH`], if it is there (macOS).
    pub sandbox_exec: Option<PathBuf>,
}

impl HostSupport {
    /// Whether any primitive that can confine the filesystem is present.
    pub fn has_primitive(&self) -> bool {
        match self.platform {
            Platform::Linux => {
                self.landlock_abi.is_some() || self.usable_bubblewrap(Network::None).is_some()
            }
            Platform::MacOs => self.sandbox_exec.is_some(),
            Platform::Unsupported { .. } => false,
        }
    }

    /// The `bwrap` executable, unless it was seen to fail here. The trial
    /// takes the network away, and a host can refuse only that, so it says
    /// nothing about a program with network.
    pub(crate) fn usable_bubblewrap(&self, network: Network) -> Option<&PathBuf> {
        let failed = network == Network::None && self.bubblewrap_runs == Some(false);
        self.bubblewrap.as_ref().filter(|_| !failed)
    }

    /// One-line operator-facing summary, e.g. for `entangle doctor` and
    /// `entangle print-platform`.
    pub fn describe(&self) -> String {
        match &self.platform {
            Platform::Linux => {
                let mut parts = Vec::new();
                match self.landlock_abi {
                    Some(abi) => parts.push(format!("Landlock ABI {abi}")),
                    None => parts.push("no Landlock".to_owned()),
                }
                parts.push(if self.seccomp {
                    "seccomp-bpf".to_owned()
                } else {
                    "no seccomp".to_owned()
                });
                parts.push(if self.net_namespace {
                    "user+net namespaces".to_owned()
                } else if self.user_namespaces {
                    "user+net namespaces without a usable loopback interface".to_owned()
                } else {
                    "no unprivileged user namespaces".to_owned()
                });
                if self.user_namespaces {
                    parts.push(if self.nproc_per_namespace {
                        "process limit per namespace".to_owned()
                    } else {
                        "no process limit per namespace (not for root, and not before Linux 5.14)"
                            .to_owned()
                    });
                }
                parts.push(match &self.bubblewrap {
                    Some(b) => {
                        let state = match self.bubblewrap_runs {
                            Some(false) => " (it cannot run a program here)",
                            _ => "",
                        };
                        format!("bubblewrap at {}{state}", b.display())
                    }
                    None => no_bubblewrap(),
                });
                parts.join(", ")
            }
            Platform::MacOs => match &self.sandbox_exec {
                Some(p) => format!("macOS Seatbelt ({})", p.display()),
                None => "macOS without sandbox-exec".to_owned(),
            },
            Platform::Unsupported { reason } => (*reason).to_owned(),
        }
    }
}

/// Whether the plan is another one if `bwrap` runs: without Landlock, and with
/// one that does not restrict truncation.
#[cfg(any(target_os = "linux", test))]
fn depends_on_bubblewrap(landlock_abi: Option<u32>) -> bool {
    landlock_abi.is_none_or(|abi| abi < 3)
}

/// Probe the host once and cache the answer for the life of the process.
pub fn probe() -> &'static HostSupport {
    static CACHE: OnceLock<HostSupport> = OnceLock::new();
    CACHE.get_or_init(probe_uncached)
}

/// Probe the host without the cache (for diagnostics that want fresh data).
pub fn probe_uncached() -> HostSupport {
    #[cfg(target_os = "linux")]
    {
        let namespaces = crate::linux::userns::probe();
        let mut host = HostSupport {
            platform: Platform::Linux,
            landlock_abi: crate::linux::landlock::abi_version(),
            user_namespaces: namespaces.namespaces,
            net_namespace: namespaces.loopback,
            nproc_per_namespace: namespaces.namespaces && crate::linux::nproc::probe(),
            seccomp: crate::linux::seccomp::supported(),
            bubblewrap: first_executable(&BWRAP_PATHS),
            bubblewrap_runs: None,
            sandbox_exec: None,
        };
        if depends_on_bubblewrap(host.landlock_abi) {
            host.bubblewrap_runs = crate::trial::bubblewrap_runs(&host);
        }
        host
    }
    #[cfg(target_os = "macos")]
    {
        HostSupport {
            platform: Platform::MacOs,
            landlock_abi: None,
            user_namespaces: false,
            net_namespace: false,
            nproc_per_namespace: false,
            seccomp: false,
            bubblewrap: None,
            bubblewrap_runs: None,
            sandbox_exec: first_executable(&[SANDBOX_EXEC_PATH]),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        HostSupport {
            platform: Platform::Unsupported {
                reason: if cfg!(windows) {
                    "native Windows (AppContainer) support is Phase 5+; use WSL2"
                } else {
                    "no sandbox primitive is supported on this platform"
                },
            },
            landlock_abi: None,
            user_namespaces: false,
            net_namespace: false,
            nproc_per_namespace: false,
            seccomp: false,
            bubblewrap: None,
            bubblewrap_runs: None,
            sandbox_exec: None,
        }
    }
}

/// Where `bwrap` is looked for, first hit wins. `PATH` is not searched:
/// whoever can put a file named `bwrap` on it would choose the program that
/// is supposed to confine a plugin. A `bwrap` installed elsewhere is not used.
pub const BWRAP_PATHS: [&str; 4] = [
    "/usr/bin/bwrap",
    "/bin/bwrap",
    "/usr/local/bin/bwrap",
    // NixOS
    "/run/current-system/sw/bin/bwrap",
];

/// What to say when [`BWRAP_PATHS`] hold no `bwrap`: one installed elsewhere
/// is not used, which `which bwrap` does not show.
pub(crate) fn no_bubblewrap() -> String {
    format!(
        "no bubblewrap at {} (PATH is not searched)",
        BWRAP_PATHS.join(", ")
    )
}

/// The only `sandbox-exec` that is used. macOS ships it at this path, and
/// `PATH` is not searched, for the reason given at [`BWRAP_PATHS`].
pub const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn first_executable(paths: &[&str]) -> Option<PathBuf> {
    paths.iter().map(PathBuf::from).find(|p| is_executable(p))
}

/// Look `name` up on `PATH` without spawning anything.
///
/// For programs the user chooses, such as an agent. Not for a program that
/// confines another one: see [`BWRAP_PATHS`].
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bubblewrap_is_tried_without_landlock_and_below_abi_3() {
        for (abi, tried) in [
            (None, true),
            (Some(1), true),
            (Some(2), true),
            (Some(3), false),
        ] {
            assert_eq!(depends_on_bubblewrap(abi), tried, "{abi:?}");
        }
    }

    #[test]
    fn probe_is_cached_and_platform_consistent() {
        let a = probe();
        let b = probe();
        assert!(std::ptr::eq(a, b), "probe must be computed once");
        #[cfg(target_os = "linux")]
        assert_eq!(a.platform, Platform::Linux);
        #[cfg(target_os = "macos")]
        assert_eq!(a.platform, Platform::MacOs);
        assert!(!a.describe().is_empty());
    }

    /// The fix this module exists for: Landlock is detected through the ABI
    /// version syscall. If the kernel answers, the ABI is at least 1.
    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_abi_comes_from_the_syscall() {
        if let Some(abi) = crate::linux::landlock::abi_version() {
            assert!(abi >= 1);
            assert!(probe().describe().contains(&format!("Landlock ABI {abi}")));
        }
    }

    #[test]
    fn describe_names_every_linux_layer() {
        let h = HostSupport {
            platform: Platform::Linux,
            landlock_abi: Some(4),
            user_namespaces: false,
            net_namespace: false,
            nproc_per_namespace: false,
            seccomp: true,
            bubblewrap: Some(PathBuf::from("/usr/bin/bwrap")),
            bubblewrap_runs: Some(false),
            sandbox_exec: None,
        };
        let d = h.describe();
        assert!(d.contains("Landlock ABI 4"), "{d}");
        assert!(d.contains("seccomp-bpf"), "{d}");
        assert!(d.contains("no unprivileged user namespaces"), "{d}");
        assert!(d.contains("bubblewrap at /usr/bin/bwrap (it cannot"), "{d}");
        assert!(h.has_primitive());
    }

    #[test]
    fn find_in_path_misses_nonsense() {
        assert!(find_in_path("entangle-definitely-not-a-binary-xyz").is_none());
    }
}
