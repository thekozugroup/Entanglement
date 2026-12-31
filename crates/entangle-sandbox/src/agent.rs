//! The OS sandbox for an *agent session* (spec §8.2, §8.5): the profile
//! `entangle agent run` engages on the agent subprocess.
//!
//! An agent is not a tier-5 plugin. It is an interactive program the user
//! started in a project directory: it inherits the terminal, the user's
//! environment and the foreground process group, it runs shells, compilers
//! and test suites, and it talks to its model provider over the network. The
//! native-plugin profile (empty environment, own process group, `setsid`
//! refused, write-only-data scopes) would break all of that, so the
//! agent profile is a separate, deliberately different one built from the
//! same primitives:
//!
//! - **Landlock filesystem allowlist.** Readable and executable: the system
//!   trees (`/usr`, `/bin`, `/lib*`, `/etc`, `/opt`, …), `/proc`, `/sys`
//!   without the control groups (which no path may reach, see
//!   [`crate::cgroup::overlaps_mount`]),
//!   the directories on `PATH`, the agent's install tree, and whatever the
//!   caller lists in [`AgentProfile::read_only`]. Writable as well: the
//!   project directory, the temporary directories, and whatever the caller
//!   lists in [`AgentProfile::read_write`] (the agent's own state
//!   directories, the session directory when the agent writes there).
//!   Everything else — the rest of the home directory with its keys and
//!   tokens, other projects — can be neither read nor written. On ABI ≥ 6
//!   signals and abstract Unix sockets are scoped to the sandbox.
//! - **`no_new_privs`** (setuid programs such as `sudo` gain nothing) and
//!   **no capabilities** (an agent started by root holds none).
//! - **A user and network namespace** with a loopback interface of its own.
//!   Outside connections go through the egress proxy ([`crate::egress`]),
//!   which reaches the allowed hosts only; the gateway's port is forwarded.
//!   Programs in the sandbox can use loopback among themselves. Where there
//!   is no namespace, Landlock's TCP rules (ABI ≥ 4) allow connections to the
//!   port numbers of the proxy and the gateway only, and every IP socket has
//!   to be a TCP socket; [`EgressEnforcement::gaps`] names what that leaves
//!   open.
//! - **A seccomp socket filter**: `socket()` succeeds only for `AF_INET`,
//!   `AF_INET6` and `AF_NETLINK`, and never with `SOCK_RAW`/`SOCK_PACKET` on an
//!   IP family; packet sockets, Bluetooth, CAN, `AF_ALG` and every other
//!   family are refused. `AF_UNIX` is refused too: D-Bus, Docker, the
//!   ssh-agent, tmux and X11 listen on such sockets, and Landlock does not
//!   cover a connection to one that has a path. Connected pairs
//!   (`socketpair` of type `SOCK_STREAM` or `SOCK_SEQPACKET`), which runtimes
//!   use as pipes to their children, stay possible.
//!   `io_uring_setup` is refused (io_uring creates sockets without the
//!   `socket` syscall), as is creating or joining namespaces (a user namespace
//!   would hand the agent capabilities of its own).
//! - **rlimits**: core dumps off; address-space, CPU-time, open-file,
//!   process and file-size limits when the caller sets them. With a group of
//!   [`crate::cgroup`] the limits hold for the whole session.
//!
//! The user can open the network ([`AgentAccess::open_network`]) and Unix
//! sockets ([`AgentAccess::unix_sockets`]) again.
//!
//! # Degraded mode
//! Without Landlock (kernel < 5.13, or disabled at boot) there is no
//! filesystem allowlist. [`agent_plan`] then reports
//! [`AgentFilesystem::NotConfined`] with the reason; the remaining layers
//! (`no_new_privs`, capability drop, the network limits, the socket filter,
//! rlimits) still apply, and the caller decides whether to start the agent (`entangle agent
//! run` does, with a warning, unless `--require-sandbox` was given).

use std::path::{Component, Path, PathBuf};

use crate::cgroup::GroupEntry;
use crate::egress::{EgressChild, EgressEnforcement, EgressError};
use crate::plan::landlock_gaps;
use crate::probe::{HostSupport, Platform};
use crate::profile::ResourceLimits;

#[cfg(unix)]
pub(crate) mod paths;
#[cfg(unix)]
mod seatbelt;

/// Errors raised while preparing the agent sandbox.
#[derive(Debug, thiserror::Error)]
pub enum AgentSandboxError {
    /// ENTANGLE-E0681: the sandbox could not be prepared (Landlock ruleset,
    /// seccomp program). The agent is not started.
    #[error("ENTANGLE-E0681: cannot prepare the agent sandbox: {0}")]
    Setup(String),

    /// ENTANGLE-E0682: a path given to the sandbox is unusable (relative,
    /// missing, or not resolvable).
    #[error("ENTANGLE-E0682: agent sandbox path {path}: {reason}")]
    Path {
        /// The offending path.
        path: PathBuf,
        /// Why it cannot be used.
        reason: String,
    },

    /// The egress proxy does not fit the plan (`ENTANGLE-E0673`).
    #[error(transparent)]
    Egress(#[from] EgressError),
}

/// System trees an agent may read and execute from. Missing ones are skipped.
pub const AGENT_SYSTEM_READ_EXEC: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/opt",
    "/etc",
    "/nix",
    "/gnu",
    "/snap",
    "/run/current-system",
    "/home/linuxbrew/.linuxbrew",
    "/proc",
    // `/sys` without `/sys/fs`, where the control groups are: whoever can
    // write there can lift the limits of a session.
    "/sys/block",
    "/sys/bus",
    "/sys/class",
    "/sys/dev",
    "/sys/devices",
    "/sys/firmware",
    "/sys/hypervisor",
    "/sys/kernel",
    "/sys/module",
    "/sys/power",
    // Targets of the `/etc/resolv.conf` symbolic link on common distributions.
    "/run/systemd/resolve",
    "/run/resolvconf",
    "/run/NetworkManager/resolv.conf",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
];

/// System locations an agent may also write. Missing ones are skipped.
pub const AGENT_SYSTEM_READ_WRITE: &[&str] = &["/dev/null", "/dev/shm"];

/// Terminal devices an agent may open and issue ioctls on (pty allocation,
/// window size, raw mode). Missing ones are skipped.
pub const AGENT_SYSTEM_DEVICES: &[&str] = &["/dev/tty", "/dev/ptmx", "/dev/pts"];

/// Temporary directories that are always writable (plus `$TMPDIR`).
pub const AGENT_TEMP_DIRS: &[&str] = &["/tmp", "/var/tmp"];

/// What the user opens for an agent session. By default the agent reaches the
/// gateway and the allowed hosts, and no Unix socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentAccess {
    /// The network of this host, without the egress proxy.
    pub open_network: bool,
    /// Unix sockets that have a path. Through D-Bus or Docker the agent can
    /// then act outside the sandbox and around the list of hosts.
    pub unix_sockets: bool,
}

/// What the agent subprocess may touch. Paths are absolute; a listed path
/// that does not exist is skipped (an agent that was never run has no state
/// directory yet), except the program and the project directory.
#[derive(Clone, Debug)]
pub struct AgentProfile {
    /// The agent executable (absolute). Readable and executable.
    pub program: PathBuf,
    /// The project directory: readable, writable, executable.
    pub project_dir: PathBuf,
    /// Extra trees or files that are readable and executable (tool install
    /// paths, read-only configuration).
    pub read_only: Vec<PathBuf>,
    /// Extra trees or files that are readable, writable and executable (the
    /// agent's own config and cache directories).
    pub read_write: Vec<PathBuf>,
    /// Directories that the agents of other sessions could write. They are not
    /// granted, but a link in them is not followed to a grant, as in the
    /// directories that this session can write.
    pub agent_writable: Vec<PathBuf>,
    /// Resource limits. Core dumps are always disabled; the other limits
    /// apply when set.
    pub limits: ResourceLimits,
}

impl AgentProfile {
    /// A profile for `program` working in `project_dir`, with no extra
    /// paths and no resource limits beyond disabled core dumps.
    pub fn new(program: impl Into<PathBuf>, project_dir: impl Into<PathBuf>) -> Self {
        // Every limit is off for agents: V8 reserves a large address space,
        // sessions run for hours, language servers hold many descriptors, and
        // builds start many processes and write large files. All fields are
        // named, so that a limit added later needs a decision here.
        let limits = ResourceLimits {
            address_space_bytes: None,
            cpu_time_secs: None,
            open_files: None,
            max_processes: None,
            max_file_bytes: None,
        };
        Self {
            program: program.into(),
            project_dir: project_dir.into(),
            read_only: Vec::new(),
            read_write: Vec::new(),
            agent_writable: Vec::new(),
            limits,
        }
    }

    /// Grant read+execute on a tree or file.
    pub fn read_only(mut self, p: impl Into<PathBuf>) -> Self {
        self.read_only.push(p.into());
        self
    }

    /// Grant read+write+execute on a tree or file.
    pub fn read_write(mut self, p: impl Into<PathBuf>) -> Self {
        self.read_write.push(p.into());
        self
    }

    /// Replace the resource limits.
    pub fn limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The writable roots this profile resolves to on this host, for
    /// display: the project directory, the temporary directories and the
    /// existing entries of [`read_write`](Self::read_write).
    pub fn writable_roots(&self) -> Vec<PathBuf> {
        let mut out = vec![self.project_dir.clone()];
        out.extend(temp_dirs(&self.written_by_agents()));
        out.extend(self.read_write.iter().filter(|p| p.exists()).cloned());
        dedup(out)
    }

    /// Every directory in which a link can be an agent's work: those that this
    /// session can write, and [`agent_writable`](Self::agent_writable). For
    /// [`link_in`].
    pub fn link_roots(&self) -> Vec<PathBuf> {
        let mut out = self.written_by_agents();
        out.extend(temp_dirs(&out));
        dedup(out)
    }

    /// [`link_roots`](Self::link_roots) without `$TMPDIR`, which is granted
    /// only if it does not lead through a link in these.
    fn written_by_agents(&self) -> Vec<PathBuf> {
        let mut out = vec![self.project_dir.clone()];
        out.extend(AGENT_SYSTEM_READ_WRITE.iter().map(PathBuf::from));
        out.extend(self.read_write.iter().cloned());
        out.extend(self.agent_writable.iter().cloned());
        out
    }
}

/// How the agent's filesystem access is confined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentFilesystem {
    /// A Landlock allowlist at this ABI version.
    Landlock {
        /// ABI version reported by the kernel.
        abi: u32,
    },
    /// macOS: a Seatbelt profile that denies writing outside the writable
    /// directories and reading the rest of the home directory.
    Seatbelt {
        /// The `sandbox-exec` executable.
        path: PathBuf,
    },
    /// No filesystem confinement on this host.
    NotConfined {
        /// Operator-facing reason.
        reason: String,
    },
}

/// Which layers an agent session engages on this host. Produced by
/// [`agent_plan`] (pure, so every host shape is unit-tested).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPlan {
    /// Filesystem confinement.
    pub filesystem: AgentFilesystem,
    /// How outside connections are limited to the allowed hosts.
    pub egress: EgressEnforcement,
    /// The user allowed Unix sockets.
    pub unix_sockets: bool,
    /// Install the seccomp socket-family filter.
    pub seccomp: bool,
    /// Set `PR_SET_NO_NEW_PRIVS` and drop every capability.
    pub no_new_privs: bool,
    /// Landlock scopes signals and abstract Unix sockets (ABI ≥ 6).
    pub scopes: bool,
    /// `RLIMIT_NPROC` limits the processes and threads of the session (see
    /// [`Plan::nproc`](crate::Plan::nproc)).
    pub nproc: bool,
}

impl AgentPlan {
    /// Whether the filesystem allowlist is enforced.
    pub fn filesystem_confined(&self) -> bool {
        !matches!(self.filesystem, AgentFilesystem::NotConfined { .. })
    }

    fn uses_seatbelt(&self) -> bool {
        matches!(self.filesystem, AgentFilesystem::Seatbelt { .. })
    }

    /// Whether any layer at all is engaged.
    pub fn engages_anything(&self) -> bool {
        self.filesystem_confined()
            || self.seccomp
            || self.no_new_privs
            || self.egress != EgressEnforcement::Open
    }

    /// The Landlock ABI in force, if any.
    pub fn landlock_abi(&self) -> Option<u32> {
        match self.filesystem {
            AgentFilesystem::Landlock { abi } => Some(abi),
            AgentFilesystem::Seatbelt { .. } | AgentFilesystem::NotConfined { .. } => None,
        }
    }

    /// `true` when every layer `--require-sandbox` asks for is engaged: a
    /// Landlock allowlist at ABI ≥ 3 (below 3 truncation is not restricted,
    /// so a read-only file can still be emptied), the seccomp filter,
    /// `no_new_privs`, and a network that is limited to the allowed hosts. A
    /// network or Unix sockets that the user opened are the user's choice.
    ///
    /// On macOS the Seatbelt profile stands for these. It has gaps that the
    /// Linux layers do not have, which [`describe`](Self::describe) names: an
    /// agent can go around it with the help of a system service.
    pub fn enforces_every_layer(&self) -> bool {
        let linux = self
            .landlock_abi()
            .is_some_and(|abi| abi >= MIN_FULL_LANDLOCK_ABI)
            && self.seccomp
            && self.no_new_privs;
        (linux || self.uses_seatbelt())
            && (self.egress.is_enforced() || self.egress == EgressEnforcement::Open)
    }

    /// `true` when a layer of the full profile is missing on this host: no
    /// filesystem allowlist, Landlock below ABI 3, no socket filter, no
    /// signal scoping, or a network that is not limited as it should be.
    pub fn is_degraded(&self) -> bool {
        !self.enforces_every_layer() || !self.scopes
    }

    /// What Landlock in this plan does not restrict, for the operator. Empty
    /// when there is no Landlock. The last entry holds at every ABI.
    pub fn landlock_gaps(&self) -> Vec<&'static str> {
        let Some(abi) = self.landlock_abi() else {
            return Vec::new();
        };
        let mut gaps = landlock_gaps(abi);
        if abi < 2 {
            gaps.insert(
                0,
                "files cannot be renamed or linked across directories (Landlock ABI 1)",
            );
        }
        gaps.push("chmod, chown, timestamps and extended attributes NOT restricted by Landlock");
        gaps
    }

    /// Operator-facing summary. It ends with what the agent can reach over the
    /// network.
    pub fn describe(&self) -> String {
        let mut layers: Vec<String> = Vec::new();
        match &self.filesystem {
            AgentFilesystem::Landlock { abi } => {
                layers.push(format!("Landlock ABI {abi} filesystem allowlist"));
            }
            AgentFilesystem::Seatbelt { .. } => {
                layers.push("Seatbelt profile (not tried with real agents yet)".to_owned());
            }
            AgentFilesystem::NotConfined { reason } => {
                layers.push(format!("NO filesystem allowlist ({reason})"));
            }
        }
        if self.egress == EgressEnforcement::Namespace {
            layers.push("user/net namespace".to_owned());
        }
        if self.egress == EgressEnforcement::LandlockPort {
            layers.push("Landlock TCP rules".to_owned());
        }
        if self.seccomp {
            layers.push("seccomp socket filter".to_owned());
        }
        if self.no_new_privs {
            layers.push("no_new_privs".to_owned());
        }
        let mut out = layers.join(" + ");
        let mut add = |text: &str| {
            out.push_str("; ");
            out.push_str(text);
        };
        for gap in self.landlock_gaps() {
            add(gap);
        }
        if self.uses_seatbelt() {
            add(
                "signals, Mach services (the keychain) and reading outside your home directory \
                 NOT restricted",
            );
            add(
                "the agent can go around the file and network limits if a system service starts a \
                 program for it: the known ways are refused, which was not tried",
            );
        }
        if self.no_new_privs && !self.seccomp {
            add("NO seccomp: socket families are NOT filtered");
        }
        let unix_open = self.unix_sockets || !(self.seccomp || self.uses_seatbelt());
        if unix_open {
            add("local Unix sockets (D-Bus, ssh-agent, tmux, X11, Docker) are reachable");
        }
        match self.egress {
            EgressEnforcement::Open => add("network egress NOT restricted"),
            egress if egress.is_enforced() => {
                add("network limited to the gateway and the allowed hosts");
                if !self.filesystem_confined() {
                    add(
                        "which the agent can go around, because it can write files that other \
                         programs run",
                    );
                }
                if unix_open {
                    add("which the agent can go around through Unix sockets");
                }
            }
            egress => {
                add("network NOT fully limited to the gateway and the allowed hosts");
                for gap in egress.gaps() {
                    add(gap);
                }
                if egress == EgressEnforcement::LandlockPort {
                    add("servers that the agent starts cannot listen on a chosen port");
                }
            }
        }
        out
    }
}

/// The lowest Landlock ABI `--require-sandbox` accepts: ABI 3 adds
/// `LANDLOCK_ACCESS_FS_TRUNCATE`.
pub const MIN_FULL_LANDLOCK_ABI: u32 = 3;

/// Choose the layers for an agent session on `host`.
///
/// Linux: Landlock when the kernel has it (any ABI), the seccomp filter when
/// available, `no_new_privs` always, and for the network a namespace, else
/// Landlock's TCP rules. Other platforms: only the proxy variables are set;
/// see [`seatbelt_agent_plan`] for macOS.
pub fn agent_plan(host: &HostSupport, access: AgentAccess) -> AgentPlan {
    let unix_sockets = access.unix_sockets;
    let nproc = !access.open_network && host.net_namespace && host.nproc_per_namespace;
    let egress = match host.landlock_abi {
        _ if access.open_network => EgressEnforcement::Open,
        _ if host.net_namespace => EgressEnforcement::Namespace,
        // Without seccomp UDP and other protocols would stay open.
        Some(4..) if host.seccomp => EgressEnforcement::LandlockPort,
        _ => EgressEnforcement::Advisory,
    };
    match &host.platform {
        Platform::Linux => match host.landlock_abi.filter(|a| *a >= 1) {
            Some(abi) => AgentPlan {
                filesystem: AgentFilesystem::Landlock { abi },
                egress,
                unix_sockets,
                seccomp: host.seccomp,
                no_new_privs: true,
                scopes: abi >= 6,
                nproc,
            },
            None => AgentPlan {
                filesystem: AgentFilesystem::NotConfined {
                    reason: "Landlock is not available: kernel older than 5.13, or Landlock \
                             not enabled at boot"
                        .to_owned(),
                },
                egress,
                unix_sockets,
                seccomp: host.seccomp,
                no_new_privs: true,
                scopes: false,
                nproc,
            },
        },
        Platform::MacOs => unconfined(
            "on macOS an agent is started under a Seatbelt profile only with \
             --require-sandbox, because that profile was not tried with real agents yet",
            egress,
        ),
        Platform::Unsupported { reason } => unconfined(reason, egress),
    }
}

/// The plan for an agent under a Seatbelt profile, on macOS with
/// `sandbox-exec`. It is not the default of [`agent_plan`]: whether each agent
/// works under it is not known.
pub fn seatbelt_agent_plan(host: &HostSupport, access: AgentAccess) -> Option<AgentPlan> {
    let path = host.sandbox_exec.clone()?;
    (host.platform == Platform::MacOs).then_some(AgentPlan {
        filesystem: AgentFilesystem::Seatbelt { path },
        egress: if access.open_network {
            EgressEnforcement::Open
        } else {
            EgressEnforcement::Seatbelt
        },
        unix_sockets: access.unix_sockets,
        seccomp: false,
        no_new_privs: false,
        scopes: false,
        nproc: false,
    })
}

fn unconfined(reason: &str, egress: EgressEnforcement) -> AgentPlan {
    AgentPlan {
        filesystem: AgentFilesystem::NotConfined {
            reason: reason.to_owned(),
        },
        egress,
        unix_sockets: true,
        seccomp: false,
        no_new_privs: false,
        scopes: false,
        nproc: false,
    }
}

/// The temporary directories that exist here: [`AGENT_TEMP_DIRS`] plus an
/// absolute `$TMPDIR`. A `$TMPDIR` that leads through a link in another of
/// them or in one of `roots` is left out (see [`link_in`]), and so is one that
/// reaches a control group file system.
fn temp_dirs(roots: &[PathBuf]) -> Vec<PathBuf> {
    temp_dirs_with(roots, std::env::var_os("TMPDIR").map(PathBuf::from))
}

fn temp_dirs_with(roots: &[PathBuf], tmpdir: Option<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = AGENT_TEMP_DIRS.iter().map(PathBuf::from).collect();
    if let Some(t) = tmpdir.filter(|t| t.is_absolute()) {
        let roots = [out.as_slice(), roots].concat();
        let real = std::fs::canonicalize(&t).unwrap_or_else(|_| t.clone());
        if link_in(&t, &roots).is_none() && !crate::cgroup::overlaps_mount(&real) {
            out.push(t);
        }
    }
    dedup(out.into_iter().filter(|p| p.is_dir()).collect())
}

/// The first symbolic link on the way to `path` that lies in one of `roots`,
/// or `None`.
///
/// An agent can replace anything in a directory it may write. When a later
/// session grants a path there, or reads a file there, a link would lead to
/// whatever the agent chose. `roots` are directories that agents can write; a
/// link elsewhere is the user's own or the system's.
pub fn link_in(path: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    resolve_outside(path, roots).err()
}

/// The first symbolic link in one of `roots` on the way to `program`, with the
/// file that it leads to, when that file is not in the same directory of
/// `roots`; or `None`.
///
/// The directory of an agent's executable is readable for the agent, so a link
/// that an agent can make must not choose it. A link that stays inside, as those
/// that package managers make in a project, chooses nothing that an agent could
/// not write anyway.
pub fn program_link(program: &Path, roots: &[PathBuf]) -> Option<(PathBuf, PathBuf)> {
    let link = link_in(program, roots)?;
    let real = std::fs::canonicalize(program).ok()?;
    let inside = roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .any(|r| link.starts_with(&r) && real.starts_with(&r));
    (!inside).then_some((link, real))
}

/// `path` without symbolic links, or the first link that [`link_in`] tells. A
/// part that does not exist stays as it is.
pub(crate) fn resolve_outside(path: &Path, roots: &[PathBuf]) -> Result<PathBuf, PathBuf> {
    /// As the kernel's limit.
    const MAX_LINKS: usize = 40;
    let roots: Vec<PathBuf> = roots
        .iter()
        .map(|r| std::fs::canonicalize(r).unwrap_or_else(|_| r.clone()))
        .collect();
    // The part that is resolved, and the components still to come.
    let mut real = PathBuf::from("/");
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let push = |rest: &mut Vec<_>, p: &Path| {
        rest.extend(p.components().rev().filter_map(|c| match c {
            Component::Normal(_) | Component::ParentDir => Some(c.as_os_str().to_owned()),
            _ => None,
        }));
    };
    push(&mut rest, path);
    let mut links = 0;
    while let Some(name) = rest.pop() {
        if name == ".." {
            real.pop();
            continue;
        }
        let next = real.join(&name);
        let Ok(target) = std::fs::read_link(&next) else {
            real = next;
            continue;
        };
        links += 1;
        if links > MAX_LINKS || roots.iter().any(|r| real.starts_with(r)) {
            return Err(next);
        }
        if target.is_absolute() {
            real = PathBuf::from("/");
        }
        push(&mut rest, &target);
    }
    Ok(real)
}

fn dedup(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::with_capacity(paths.len());
    for p in paths {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// The trees that make up the install of `program`, for the read+execute
/// allowlist: an agent installed under the home directory (npm prefix,
/// `nvm`, `pipx`, a native installer) is usually a symbolic link in a `bin`
/// directory pointing into a package tree, and both must be readable.
///
/// Returned (existing paths only; a path can lead through a symbolic link, which
/// the caller has to check, see [`link_in`]):
/// - the directory holding `program`, and the directory holding the file it
///   resolves to;
/// - when the resolved file lies in a `node_modules` tree, the package
///   directory directly under the outermost `node_modules`, and the `bin`
///   directory next to `lib` in that prefix (where `node` itself lives);
/// - when the resolved file lies in `<root>/bin/`, `<root>/lib` and
///   `<root>/libexec` (a self-contained virtualenv or tool prefix).
///
/// Nothing above the program's own trees is granted: never the home
/// directory, never `~/.local` as a whole.
pub fn install_roots(program: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: &Path| {
        if std::fs::canonicalize(p).is_ok_and(|c| c.parent().is_some()) {
            out.push(p.to_path_buf());
        }
    };
    if let Some(dir) = program.parent() {
        add(dir);
    }
    let Ok(real) = std::fs::canonicalize(program) else {
        return dedup(out);
    };
    if let Some(dir) = real.parent() {
        add(dir);
        if dir.file_name().is_some_and(|n| n == "bin") {
            if let Some(root) = dir.parent() {
                add(&root.join("lib"));
                add(&root.join("libexec"));
            }
        }
    }
    // Outermost `node_modules` component of the resolved path.
    let comps: Vec<_> = real.components().collect();
    if let Some(i) = comps.iter().position(|c| c.as_os_str() == "node_modules") {
        let node_modules: PathBuf = comps[..=i].iter().collect();
        let mut pkg = node_modules.clone();
        if let Some(first) = comps.get(i + 1) {
            pkg.push(first);
            // Scoped package: `@scope/name`.
            if first.as_os_str().to_string_lossy().starts_with('@') {
                if let Some(second) = comps.get(i + 2) {
                    pkg.push(second);
                }
            }
            add(&pkg);
        }
        // `<prefix>/lib/node_modules` → `<prefix>/bin`.
        if let Some(prefix) = node_modules.parent().and_then(Path::parent) {
            add(&prefix.join("bin"));
        }
    }
    dedup(out)
}

/// Engage the agent sandbox on `cmd`'s child: adds a `pre_exec` hook that
/// applies the rlimits, enters the namespace and opens the listeners of the
/// egress proxy in it, drops capabilities, sets `no_new_privs`, restricts
/// the process with the Landlock ruleset built here from `profile`, and
/// installs the seccomp filter — whichever of those `plan` names.
///
/// `egress` is the child's part of a running [`crate::egress::EgressProxy`] in
/// the mode that the plan's [`AgentPlan::egress`] names, and `None` for an open
/// network. The proxy variables are set on the command, in place of the
/// user's.
///
/// With `group` the agent enters that group before it does anything else, and
/// is not started if it cannot. Linux only.
///
/// Unlike [`crate::sandboxed_command`] the rest of the command's environment,
/// its working directory, stdio and process group are left exactly as the
/// caller set them: the agent stays the terminal's foreground job with the
/// user's environment.
///
/// Fails closed: an error here (a ruleset that cannot be built, a proxy that
/// does not fit the plan) means the caller must not spawn, and a step that
/// fails in the child fails the spawn. On other platforms than Linux only the
/// variables are set (see [`agent_plan`]). A plan with
/// [`AgentFilesystem::Seatbelt`] replaces `cmd` by one that starts the agent
/// through `sandbox-exec`: set stdio after this call.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub fn confine_agent_command(
    cmd: &mut std::process::Command,
    profile: &AgentProfile,
    plan: &AgentPlan,
    egress: Option<EgressChild>,
    group: Option<GroupEntry>,
) -> Result<(), AgentSandboxError> {
    crate::egress::check(plan.egress.mode(), egress.as_ref())?;
    if let Some(egress) = &egress {
        cmd.envs(egress.env());
    }
    #[cfg(unix)]
    if let AgentFilesystem::Seatbelt { path } = &plan.filesystem {
        let access = AgentAccess {
            open_network: plan.egress == EgressEnforcement::Open,
            unix_sockets: plan.unix_sockets,
        };
        let ports: Vec<u16> = egress
            .iter()
            .flat_map(|e| std::iter::once(e.proxy_port).chain(e.gateway_port))
            .collect();
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|h| h.is_absolute())
            .and_then(|h| std::fs::canonicalize(h).ok())
            .ok_or_else(|| {
                AgentSandboxError::Setup("$HOME does not name a directory".to_owned())
            })?;
        let granted = paths::granted(profile)?;
        let sbpl = seatbelt::profile(&granted, &home, access, &ports)?;
        *cmd = seatbelt::wrap(cmd, path, &sbpl);
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    crate::unix::agent::confine(cmd, profile, plan, egress, group)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: AgentAccess = AgentAccess {
        open_network: false,
        unix_sockets: false,
    };

    /// A host with namespaces.
    fn linux(landlock: Option<u32>, seccomp: bool) -> HostSupport {
        HostSupport {
            platform: Platform::Linux,
            landlock_abi: landlock,
            user_namespaces: true,
            net_namespace: true,
            nproc_per_namespace: true,
            seccomp,
            bubblewrap: None,
            bubblewrap_runs: None,
            sandbox_exec: None,
        }
    }

    #[test]
    fn full_profile_on_a_current_kernel() {
        let p = agent_plan(&linux(Some(7), true), DEFAULT);
        assert_eq!(p.filesystem, AgentFilesystem::Landlock { abi: 7 });
        assert!(p.seccomp && p.no_new_privs && p.scopes);
        assert!(!p.is_degraded());
        let d = p.describe();
        assert!(d.contains("Landlock ABI 7 filesystem allowlist"), "{d}");
        assert!(d.contains("seccomp socket filter"), "{d}");
        assert!(d.contains("user/net namespace"), "{d}");
        assert!(
            d.ends_with("network limited to the gateway and the allowed hosts"),
            "{d}"
        );
        assert!(!d.contains("Unix sockets"), "{d}");
    }

    #[test]
    fn the_process_limit_needs_the_namespace() {
        let host = linux(Some(7), true);
        assert!(agent_plan(&host, DEFAULT).nproc);
        let open = AgentAccess {
            open_network: true,
            ..DEFAULT
        };
        assert!(!agent_plan(&host, open).nproc);
        for host in [
            HostSupport {
                nproc_per_namespace: false,
                ..host.clone()
            },
            HostSupport {
                net_namespace: false,
                ..host
            },
        ] {
            assert!(!agent_plan(&host, DEFAULT).nproc);
        }
    }

    #[test]
    fn landlock_unavailable_is_degraded_and_says_why() {
        let p = agent_plan(&linux(None, true), DEFAULT);
        assert!(!p.filesystem_confined());
        assert!(p.is_degraded());
        // The remaining layers still apply.
        assert!(p.seccomp && p.no_new_privs && p.engages_anything());
        let d = p.describe();
        assert!(d.contains("NO filesystem allowlist"), "{d}");
        assert!(d.contains("Landlock is not available"), "{d}");
        assert!(d.contains("kernel older than 5.13"), "{d}");
    }

    #[test]
    fn old_landlock_abi_reports_unscoped_signals() {
        let p = agent_plan(&linux(Some(3), true), DEFAULT);
        assert!(p.filesystem_confined() && !p.scopes && p.is_degraded());
        assert!(p
            .describe()
            .contains("signals and abstract Unix sockets NOT scoped"));
    }

    #[test]
    fn landlock_below_abi_3_is_degraded_and_names_the_gaps() {
        for abi in [1, 2] {
            let p = agent_plan(&linux(Some(abi), true), DEFAULT);
            assert!(p.filesystem_confined() && p.is_degraded());
            assert!(!p.enforces_every_layer(), "ABI {abi}");
            let d = p.describe();
            assert!(d.contains("truncation NOT restricted"), "{d}");
            assert!(d.contains("chmod, chown"), "{d}");
        }
        assert!(agent_plan(&linux(Some(1), true), DEFAULT)
            .describe()
            .contains("renamed or linked across directories"));
        let p = agent_plan(&linux(Some(3), true), DEFAULT);
        assert!(p.enforces_every_layer());
        assert!(!p.describe().contains("truncation"));
        let p = agent_plan(&linux(Some(7), true), DEFAULT);
        assert!(!p.describe().contains("NOT scoped"));
    }

    #[test]
    fn every_layer_needs_seccomp_too() {
        assert!(!agent_plan(&linux(Some(7), false), DEFAULT).enforces_every_layer());
        assert!(!agent_plan(&linux(None, true), DEFAULT).enforces_every_layer());
    }

    /// What limits the network on each host, and what the user is told.
    #[test]
    fn the_network_plan_names_what_is_not_enforced() {
        use EgressEnforcement::*;
        let host = |landlock_abi, net_namespace, seccomp| HostSupport {
            user_namespaces: net_namespace,
            net_namespace,
            ..linux(landlock_abi, seccomp)
        };
        // (host, egress, every layer, texts)
        let cases: [(HostSupport, EgressEnforcement, bool, &[&str]); 7] = [
            (host(Some(7), true, true), Namespace, true, &["limited to"]),
            (
                host(None, true, true),
                Namespace,
                false,
                &["limited to", "write files that other programs run"],
            ),
            (
                host(Some(7), true, false),
                Namespace,
                false,
                &["limited to", "go around through Unix sockets"],
            ),
            (
                host(Some(4), false, true),
                LandlockPort,
                false,
                &[
                    "NOT fully limited",
                    "name ports, not hosts",
                    "random port of all interfaces",
                    "cannot listen",
                ],
            ),
            (
                host(Some(3), false, true),
                Advisory,
                false,
                &["NOT fully limited", "ignores the proxy variables"],
            ),
            (
                host(None, false, true),
                Advisory,
                false,
                &["ignores the proxy variables"],
            ),
            (
                host(Some(7), false, false),
                Advisory,
                false,
                &["ignores the proxy variables", "Unix sockets"],
            ),
        ];
        for (host, egress, complete, texts) in cases {
            let p = agent_plan(&host, DEFAULT);
            let d = p.describe();
            assert_eq!(p.egress, egress, "{d}");
            assert_eq!(p.enforces_every_layer(), complete, "{d}");
            assert_eq!(p.is_degraded(), !complete, "{d}");
            for text in texts {
                assert!(d.contains(text), "{text:?}: {d}");
            }
            // The user's choice is no missing layer.
            let open = AgentAccess {
                open_network: true,
                unix_sockets: false,
            };
            let p = agent_plan(&host, open);
            let d = p.describe();
            assert_eq!(p.egress, Open);
            assert!(d.ends_with("network egress NOT restricted"), "{d}");
            assert_eq!(
                p.enforces_every_layer(),
                host.landlock_abi.is_some_and(|a| a >= 3) && host.seccomp
            );
        }
        let unix = AgentAccess {
            open_network: false,
            unix_sockets: true,
        };
        let p = agent_plan(&linux(Some(7), true), unix);
        assert!(p.enforces_every_layer());
        let d = p.describe();
        assert!(d.contains("local Unix sockets"), "{d}");
        assert!(d.contains("go around through Unix sockets"), "{d}");
    }

    #[test]
    fn missing_seccomp_is_reported() {
        let p = agent_plan(&linux(Some(7), false), DEFAULT);
        assert!(p.is_degraded());
        assert!(p.describe().contains("NO seccomp"));
    }

    #[test]
    fn other_platforms_engage_nothing_and_say_so() {
        let mac = HostSupport {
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
        let p = agent_plan(&mac, DEFAULT);
        assert!(!p.filesystem_confined() && p.is_degraded());
        let d = p.describe();
        assert!(d.contains("--require-sandbox"), "{d}");
        assert!(d.contains("ignores the proxy variables"), "{d}");

        // The profile for macOS, on request.
        let p = seatbelt_agent_plan(&mac, DEFAULT).unwrap();
        assert_eq!(p.egress, EgressEnforcement::Seatbelt);
        assert!(p.enforces_every_layer() && p.is_degraded());
        let d = p.describe();
        assert!(d.contains("not tried with real agents"), "{d}");
        assert!(d.contains("keychain") && !d.contains("Unix sockets"), "{d}");
        assert!(d.contains("go around the file and network limits"), "{d}");
        let none = HostSupport {
            sandbox_exec: None,
            ..mac
        };
        assert_eq!(seatbelt_agent_plan(&none, DEFAULT), None);
        assert_eq!(seatbelt_agent_plan(&linux(Some(7), true), DEFAULT), None);
    }

    #[test]
    fn profile_defaults_set_no_coarse_limits() {
        let p = AgentProfile::new("/usr/bin/agent", "/work/project");
        let ResourceLimits {
            address_space_bytes,
            cpu_time_secs,
            open_files,
            max_processes,
            max_file_bytes,
        } = p.limits;
        assert_eq!(
            [
                address_space_bytes,
                cpu_time_secs,
                open_files,
                max_processes,
                max_file_bytes
            ],
            [None; 5]
        );
        assert_eq!(p.writable_roots()[0], PathBuf::from("/work/project"));
    }

    /// Links in a directory the agent can write are the agent's; others are
    /// the user's.
    #[cfg(unix)]
    #[test]
    fn links_that_an_agent_can_make_are_found() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let (home, work) = (base.join("home"), base.join("work"));
        for d in ["home/secret/inner", "home/state/real", "work/sub"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        symlink(home.join("secret"), work.join("planted")).unwrap();
        symlink("sub/../planted", work.join("again")).unwrap();
        symlink("loop", work.join("loop")).unwrap();
        // The user's own link into a directory the agent can write.
        symlink(&work, home.join("link")).unwrap();
        symlink(home.join("state"), home.join("dotfiles")).unwrap();
        let roots = [work.clone(), home.join("state")];
        let planted = Some(work.join("planted"));
        for (path, want) in [
            (work.join("planted"), planted.clone()),
            (work.join("planted/inner"), planted.clone()),
            (work.join("sub/../planted"), planted.clone()),
            (home.join("link/planted/inner"), planted),
            (work.join("again"), Some(work.join("again"))),
            (work.join("loop"), Some(work.join("loop"))),
            (work.join("sub"), None),
            (home.join("link/sub"), None),
            (home.join("dotfiles/real"), None),
            (home.join("missing/x"), None),
        ] {
            assert_eq!(link_in(&path, &roots), want, "{}", path.display());
        }

        // `$TMPDIR` is granted unless it leads through such a link.
        let writable = [work.clone()];
        let tmp = |t: &Path| temp_dirs_with(&writable, Some(t.to_path_buf()));
        assert!(tmp(&work.join("sub")).contains(&work.join("sub")));
        assert!(!tmp(&work.join("planted")).contains(&work.join("planted")));
        // Nor if the control groups are below it.
        let root = Path::new("/");
        assert_eq!(
            tmp(root).contains(&root.to_path_buf()),
            !crate::cgroup::overlaps_mount(root)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_may_lead_to_a_program_in_the_same_directory_only() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let (work, own) = (base.join("work"), base.join("own"));
        for d in ["work/node_modules/.bin", "work/node_modules/agent", "own"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        let package = work.join("node_modules/agent/cli.js");
        let tool = own.join("tool");
        std::fs::write(&package, "").unwrap();
        std::fs::write(&tool, "").unwrap();
        let bin = work.join("node_modules/.bin/agent");
        symlink("../agent/cli.js", &bin).unwrap();
        let planted = work.join("agent");
        symlink(&tool, &planted).unwrap();
        let users = own.join("agent");
        symlink(&package, &users).unwrap();
        let roots = [work.clone(), base.join("missing")];
        for allowed in [&bin, &package, &tool, &users] {
            assert_eq!(program_link(allowed, &roots), None, "{allowed:?}");
        }
        let out = Some((planted.clone(), tool.clone()));
        assert_eq!(program_link(&planted, &roots), out);
        // Another directory that agents can write is not the same one.
        assert_eq!(program_link(&planted, &[work, own]), out);
    }

    /// A link next to the program is left for the caller to see.
    #[cfg(unix)]
    #[test]
    fn install_roots_do_not_hide_links() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        for d in ["venv/bin", "elsewhere"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("venv/bin/agent"), "").unwrap();
        std::os::unix::fs::symlink("../elsewhere", root.join("venv/lib")).unwrap();
        let roots = install_roots(&root.join("venv/bin/agent"));
        assert_eq!(roots, vec![root.join("venv/bin"), root.join("venv/lib")]);
    }

    #[test]
    fn install_roots_follow_a_bin_link_into_a_node_package() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let pkg = root.join("prefix/lib/node_modules/@scope/agent");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(root.join("prefix/bin")).unwrap();
        std::fs::write(pkg.join("cli.js"), "#!/usr/bin/env node\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(pkg.join("cli.js"), root.join("prefix/bin/agent")).unwrap();
            let roots = install_roots(&root.join("prefix/bin/agent"));
            assert!(roots.contains(&root.join("prefix/bin")), "{roots:?}");
            assert!(roots.contains(&pkg), "{roots:?}");
            // Never the prefix's parent, never a sibling package.
            assert!(!roots.contains(&root), "{roots:?}");
            assert!(roots.iter().all(|r| r.starts_with(root.join("prefix"))));
        }
    }

    #[test]
    fn install_roots_of_a_prefix_binary_include_its_lib() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("venv/bin")).unwrap();
        std::fs::create_dir_all(root.join("venv/lib")).unwrap();
        std::fs::write(root.join("venv/bin/agent"), "").unwrap();
        let roots = install_roots(&root.join("venv/bin/agent"));
        assert_eq!(roots, vec![root.join("venv/bin"), root.join("venv/lib")]);
    }
}
