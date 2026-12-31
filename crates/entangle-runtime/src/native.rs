//! Tier 4–5 native (subprocess) plugins: staging, sandbox profile, invocation
//! (spec §3.4, §3.5, §8.2).
//!
//! # Load
//! After the kernel has verified the signature over the artifact bytes and
//! the manifest, [`NativePlugin::prepare`]:
//! 1. derives a [`SandboxProfile`] from the capabilities the broker granted
//!    (see [`profile_for`]);
//! 2. plans the sandbox for this host — refusing the load when no primitive
//!    is available and the operator has not opted out
//!    (`[security] allow_unsandboxed_native`), *before* anything is written;
//! 3. stages the **verified in-memory bytes** into a fresh private directory
//!    (mode 0700, binary 0500). The plugin is executed from there, never from
//!    the package directory, so swapping the file after verification has no
//!    effect, and a package unpacked without the executable bit still runs.
//!
//! # Invoke
//! Every invocation spawns a fresh sandboxed process (one request, one
//! response; see `entangle_sandbox::frame`), so no state leaks between
//! calls and a timeout kill is always clean.
//!
//! # Capability → sandbox mapping
//! | capability | effect on the child |
//! |---|---|
//! | `storage.local { scope = "plugin" }` | `<data>/plugins/<publisher>/<name>` (rw, or ro with `mode = "ro"`); `ENTANGLE_DATA_DIR`, `HOME`, cwd |
//! | `storage.local { scope = "shared" }` | `<data>/shared` (rw, or ro with `mode = "ro"`); `ENTANGLE_SHARED_DIR` |
//! | `storage.share.<n> { mode = "ro" }` | ro `<data>/shares/<n>`; `ENTANGLE_SHARE_<N>` |
//! | `storage.share.<n> { mode = "rw" }` | rw `<data>/shares/<n>` |
//! | `storage.share.<n> { mode = "rw-scoped" }` | rw `<data>/shares/<n>/<publisher>/<name>` |
//! | `net.lan`, `net.wan { hosts }` | the granted destinations through the egress proxy, TCP only (see [`egress_scope`]); no other network |
//! | `host.docker-socket` | rw `/var/run/docker.sock` (looked up at each invocation, when it exists) + `AF_UNIX` sockets |
//! | `compute.gpu` | read, write and ioctl on the GPU device nodes present (`/dev/dri`, `/dev/nvidia*`, `/dev/kfd`) |
//! | `compute.cpu`, `compute.npu`, `mesh.peer`, `agent.invoke`, `custom.*` | none at the OS level |
//!
//! `<n>` is always one plain path component
//! ([`is_valid_share_name`]; anything else is `ENTANGLE-E0743`). The layout is
//! [`entangle_host::storage`]'s, so a storage grant names the same directory
//! for a wasm plugin (preopened as `/data`, `/shared`, `/shares/<n>`) and a
//! native one.
//!
//! Always: the staged binary (read+exec), the package directory (read-only,
//! for bundled assets), `ENTANGLE_PLUGIN_ID`, `ENTANGLE_PROTOCOL=frame-v1`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use entangle_broker::GrantedCapability;
use entangle_host::storage::{create_private_dir, resolve_trusted};
use entangle_manifest::limits::PluginLimits;
use entangle_sandbox::egress::{EgressHost, EgressOptions};
use entangle_sandbox::{
    CgroupState, EgressScope, GroupLimits, InvokeLimits, Mechanism, Network, NetworkIsolation,
    Plan, Policy, ResourceLimits, SandboxError, SandboxProfile, Supervisor, SupervisorError,
};
use entangle_types::capability::{
    is_valid_share_name, CapabilityKind, ShareMode, StorageMode, StorageScope,
};
use entangle_types::plugin_id::PluginId;

/// Daemon-wide settings for native plugins (part of `KernelConfig`).
#[derive(Clone, Debug)]
pub struct NativeConfig {
    /// `[security] allow_unsandboxed_native`. Default `false`: a native plugin
    /// is refused on a host with no sandbox primitive (`ENTANGLE-E0700`) or
    /// one that cannot limit its network (`ENTANGLE-E0701`, `ENTANGLE-E0672`).
    pub allow_unsandboxed: bool,
    /// Root of plugin storage scopes. `None` refuses any storage capability
    /// for native plugins (`ENTANGLE-E0741`).
    pub data_dir: Option<PathBuf>,
    /// Where verified binaries are staged. `None` uses the system temp dir.
    pub staging_dir: Option<PathBuf>,
    /// Address-space limit per plugin process (`RLIMIT_AS`).
    pub memory_limit_bytes: Option<u64>,
    /// Processes and threads of one invocation, where the host can count them
    /// ([`Plan::nproc`]).
    pub max_processes: Option<u64>,
    /// Size of each file that a plugin writes (`RLIMIT_FSIZE`).
    pub max_file_bytes: Option<u64>,
    /// Whether each invocation gets a control group of its own, which limits
    /// all its processes together. [`CgroupState::Off`] by default: only the
    /// daemon, and a session that asks for it, look for one.
    pub groups: CgroupState,
    /// Set once the limits of this kernel were logged.
    pub limits_logged: Arc<AtomicBool>,
    /// Largest request accepted.
    pub max_input_bytes: usize,
    /// Largest response accepted; larger ones kill the plugin.
    pub max_output_bytes: usize,
}

impl Default for NativeConfig {
    fn default() -> Self {
        let inv = InvokeLimits::default();
        let limits = ResourceLimits::default();
        Self {
            allow_unsandboxed: false,
            data_dir: None,
            staging_dir: None,
            memory_limit_bytes: limits.address_space_bytes,
            max_processes: limits.max_processes,
            max_file_bytes: limits.max_file_bytes,
            groups: CgroupState::Off,
            limits_logged: Arc::default(),
            max_input_bytes: inv.max_input_bytes,
            max_output_bytes: inv.max_output_bytes,
        }
    }
}

/// Errors specific to running native plugins.
#[derive(Debug, thiserror::Error)]
pub enum NativeError {
    /// ENTANGLE-E0740: the verified binary could not be staged for execution.
    #[error("ENTANGLE-E0740: cannot stage native plugin binary: {0}")]
    Staging(std::io::Error),

    /// ENTANGLE-E0741: a storage capability was granted but the daemon has no
    /// data directory configured to place it in.
    #[error(
        "ENTANGLE-E0741: plugin {plugin} was granted '{capability}' but no data directory \
         is configured for native plugin storage"
    )]
    NoDataDir {
        /// The plugin.
        plugin: String,
        /// The storage capability.
        capability: String,
    },

    /// ENTANGLE-E0742: a storage-scope directory could not be created.
    #[error("ENTANGLE-E0742: cannot prepare storage scope {path}: {source}")]
    StorageScope {
        /// The scope directory.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },

    /// ENTANGLE-E0743: a `storage.share.<name>` grant whose name is not one
    /// plain path component (see
    /// [`entangle_types::capability::is_valid_share_name`]); such a name
    /// could address a scope outside `<data>/shares`.
    #[error(
        "ENTANGLE-E0743: plugin {plugin} was granted share {name:?}, which is not a valid \
         share name (expected [a-z0-9][a-z0-9_-]*)"
    )]
    InvalidShareName {
        /// The plugin.
        plugin: String,
        /// The offending share name.
        name: String,
    },

    /// Planning or engaging the OS sandbox failed (`ENTANGLE-E07xx`).
    #[error(transparent)]
    Sandbox(#[from] SandboxError),

    /// The invocation failed (`ENTANGLE-E072x`).
    #[error(transparent)]
    Supervisor(#[from] SupervisorError),
}

/// Name prefix of every staging directory (see [`stage`]).
const STAGING_PREFIX: &str = "entangle-native-";

/// Lock file inside a staging directory, held by the process using it.
const STAGING_LOCK: &str = "lock";

/// A private directory holding one staged binary; removed on drop.
///
/// While it exists, the process that staged it holds an exclusive lock on
/// `<dir>/lock`. The OS releases that lock however the process ends, so
/// [`sweep_stale_staging`] can tell a copy left behind by a killed daemon
/// from one a live kernel is running — the daemon and the CLI's local
/// kernel share `~/.entangle/native`.
#[derive(Debug)]
struct StagingDir {
    dir: PathBuf,
    /// Held for the directory's lifetime; closed only after it is removed
    /// (fields drop after [`Drop::drop`]). `None` where the filesystem
    /// cannot lock: the copy is then never swept, only removed on drop.
    _lock: Option<std::fs::File>,
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            tracing::debug!(dir = %self.dir.display(), error = %e, "staging dir cleanup failed");
        }
    }
}

/// Create `<dir>/lock` already locked: the file is created and locked under
/// a temporary name, then renamed into place, so `lock` never exists
/// unlocked while its owner is alive — a sweep can never mistake a
/// directory still being staged for an abandoned one.
///
/// Where the filesystem refuses the lock, `None`: no `lock` appears, so the
/// directory is never swept (staging itself must not fail over this).
fn lock_staging_dir(dir: &Path) -> Option<std::fs::File> {
    let tmp = dir.join(".lock.tmp");
    let attempt = || -> std::io::Result<std::fs::File> {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.lock()?;
        std::fs::rename(&tmp, dir.join(STAGING_LOCK))?;
        Ok(f)
    };
    match attempt() {
        Ok(f) => Some(f),
        Err(e) => {
            tracing::debug!(dir = %dir.display(), error = %e, "cannot lock a staging copy; it will not be swept if this process dies");
            None
        }
    }
}

/// Remove the staging directories under `root` that their process left
/// behind — killed, OOM-killed or powered off before it could unload — and
/// return how many were removed.
///
/// A directory is removed only when its `lock` can be taken, i.e. no live
/// process holds it: copies this or another running kernel is using stay.
/// A directory with no `lock` yet is mid-creation (or its owner died within
/// the instant between `mkdir` and taking the lock) and is left alone. Best
/// effort: failures are logged, never fatal.
pub fn sweep_stale_staging(root: &Path) -> usize {
    use std::fs::TryLockError;
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(STAGING_PREFIX)
        {
            continue;
        }
        // Real directories only; never follow a link out of the root.
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let dir = entry.path();
        let Ok(lock) = std::fs::File::open(dir.join(STAGING_LOCK)) else {
            continue;
        };
        match lock.try_lock() {
            Ok(()) => match std::fs::remove_dir_all(&dir) {
                Ok(()) => {
                    tracing::info!(dir = %dir.display(), "removed a stale native-plugin staging copy");
                    removed += 1;
                }
                Err(e) => {
                    tracing::warn!(dir = %dir.display(), error = %e, "cannot remove a stale staging copy")
                }
            },
            Err(TryLockError::WouldBlock) => {} // a live kernel's copy
            Err(TryLockError::Error(e)) => {
                tracing::debug!(dir = %dir.display(), error = %e, "cannot check a staging copy's lock")
            }
        }
    }
    removed
}

static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Write `bytes` to a fresh `0700` directory under `root` as an `0500` file.
///
/// The directory name is unpredictable and created exclusively (`mkdir`
/// fails if it exists), so a shared `root` such as `/tmp` cannot be used to
/// pre-plant or swap the binary.
fn stage(root: &Path, name: &str, bytes: &[u8]) -> std::io::Result<(StagingDir, PathBuf)> {
    std::fs::create_dir_all(root)?;
    let mut last_err = None;
    for _ in 0..8 {
        let nonce = blake3::hash(
            format!(
                "{}-{}-{:?}",
                std::process::id(),
                STAGE_COUNTER.fetch_add(1, Ordering::Relaxed),
                std::time::SystemTime::now()
            )
            .as_bytes(),
        );
        let dir = root.join(format!(
            "{STAGING_PREFIX}{name}-{}",
            &nonce.to_hex().as_str()[..16]
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => {
                let guard = StagingDir {
                    dir: dir.clone(),
                    _lock: lock_staging_dir(&dir),
                };
                let bin = dir.join("plugin");
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o500);
                }
                {
                    use std::io::Write as _;
                    let mut f = opts.open(&bin)?;
                    f.write_all(bytes)?;
                    f.sync_all()?;
                }
                return Ok((guard, bin));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("could not create a staging directory")))
}

/// Layout inputs for [`profile_for`].
#[derive(Clone, Debug)]
pub struct ProfileInputs<'a> {
    /// The plugin.
    pub plugin_id: &'a PluginId,
    /// The staged executable.
    pub binary: &'a Path,
    /// The (read-only) package directory, for bundled assets.
    pub package_dir: Option<&'a Path>,
    /// Root of storage scopes.
    pub data_dir: Option<&'a Path>,
    /// Resource limits of every invocation. The deadline of each one can lower
    /// the CPU time further.
    pub limits: ResourceLimits,
}

/// Uppercase, `[A-Z0-9_]` form of a share name for an environment variable.
fn env_suffix(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Derive the sandbox profile from the capabilities the broker **granted**
/// (see the module table). Storage directories are returned for creation;
/// nothing is created here.
pub fn profile_for(
    inputs: &ProfileInputs<'_>,
    grants: &[GrantedCapability],
) -> Result<(SandboxProfile, Vec<PathBuf>), NativeError> {
    let id = inputs.plugin_id;
    let mut p = SandboxProfile::new(inputs.binary)
        .env("ENTANGLE_PLUGIN_ID", id.to_string())
        .env("ENTANGLE_PROTOCOL", "frame-v1")
        .limits(inputs.limits.clone());
    if let Some(dir) = inputs.package_dir {
        p = p.read_only(dir);
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut home: Option<PathBuf> = None;

    let data = |cap: &CapabilityKind| -> Result<&Path, NativeError> {
        inputs.data_dir.ok_or_else(|| NativeError::NoDataDir {
            plugin: id.to_string(),
            capability: format!("{cap:?}"),
        })
    };

    for g in grants {
        match &g.kind {
            CapabilityKind::StorageLocal { scope, mode } => {
                let root = data(&g.kind)?;
                let (dir, var) = match scope {
                    StorageScope::Plugin => (
                        entangle_host::storage::plugin_data_dir(root, id).map_err(|e| {
                            NativeError::StorageScope {
                                path: root.join("plugins"),
                                source: std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    e.to_string(),
                                ),
                            }
                        })?,
                        "ENTANGLE_DATA_DIR",
                    ),
                    StorageScope::Shared => (
                        entangle_host::storage::shared_dir(root),
                        "ENTANGLE_SHARED_DIR",
                    ),
                };
                if *scope == StorageScope::Plugin {
                    home = Some(dir.clone());
                }
                p = match mode {
                    StorageMode::Rw => p.read_write(&dir),
                    StorageMode::Ro => p.read_only(&dir),
                }
                .env(var, &dir);
                dirs.push(dir);
            }
            CapabilityKind::StorageShare { name, mode } => {
                // Manifest validation already refuses such names; re-check
                // here, where the name becomes a path, whatever produced the
                // grant. `Path::join` replaces the base for an absolute name
                // and keeps `..`, so `/` or `../..` would escape `shares`.
                if !is_valid_share_name(name) {
                    return Err(NativeError::InvalidShareName {
                        plugin: id.to_string(),
                        name: name.clone(),
                    });
                }
                let root = data(&g.kind)?;
                let share = root.join("shares").join(name);
                let var = format!("ENTANGLE_SHARE_{}", env_suffix(name));
                match mode {
                    ShareMode::Ro => p = p.read_only(&share),
                    ShareMode::Rw => p = p.read_write(&share),
                    ShareMode::RwScoped => {
                        let scoped = share.join(&id.publisher).join(&id.name);
                        p = p.read_write(&scoped).env(&var, &scoped);
                        dirs.push(scoped);
                        continue;
                    }
                }
                p = p.env(&var, &share);
                dirs.push(share);
            }
            CapabilityKind::NetLan | CapabilityKind::NetWan { .. } => {
                p = p.network(Network::Scoped);
            }
            CapabilityKind::HostDockerSocket => {
                // The socket itself is granted at each invocation, see
                // `grant_docker_socket`.
                p = p.allow_unix_sockets(true);
            }
            CapabilityKind::ComputeGpu => {
                // Device grants carry ioctl rights; GPU drivers work through
                // ioctls, so a plain read_write grant would be useless.
                for dev in gpu_device_nodes() {
                    p = p.device(dev);
                }
            }
            CapabilityKind::ComputeCpu
            | CapabilityKind::ComputeNpu
            | CapabilityKind::MeshPeer
            | CapabilityKind::AgentInvoke
            | CapabilityKind::Custom(_) => {}
        }
    }
    match &home {
        Some(h) => p = p.env("HOME", h).cwd(h),
        None => p = p.env("HOME", "/nonexistent"),
    }
    Ok((p, dirs))
}

/// The destinations that `net.lan` and `net.wan` grant, as for a wasm plugin
/// (`entangle_host::net`) with one difference: link-local addresses are not
/// part of `net.lan` here.
///
/// The hosts of a manifest never have an address in a private network: only
/// `net.lan` allows those.
pub fn egress_scope(grants: &[GrantedCapability]) -> EgressScope {
    let mut scope = EgressScope::default();
    for g in grants {
        match &g.kind {
            CapabilityKind::NetLan => scope.lan = true,
            CapabilityKind::NetWan { hosts } => scope
                .hosts
                .extend(hosts.iter().cloned().map(EgressHost::public)),
            _ => {}
        }
    }
    scope
}

/// The socket that `host.docker-socket` names.
#[cfg_attr(not(unix), allow(dead_code))]
const DOCKER_SOCKET: &str = "/var/run/docker.sock";

/// Grant the Docker socket that `link` leads to now, if there is one.
///
/// This is done for each invocation and not at load: the socket comes and
/// goes with the Docker daemon, `link` can lead to another socket later, and
/// the sandbox refuses to start with a grant it cannot open. A plugin that
/// finds no socket can say so, or use the one of a rootless daemon.
#[cfg_attr(not(unix), allow(dead_code))]
fn grant_docker_socket(profile: &mut SandboxProfile, link: &Path) {
    let socket = resolve_trusted(link);
    if !socket.exists() {
        return;
    }
    if socket != link {
        profile.aliases.push((socket.clone(), link.to_path_buf()));
    }
    profile.read_write.push(socket);
}

/// GPU device nodes present on this host.
fn gpu_device_nodes() -> Vec<PathBuf> {
    let mut v = Vec::new();
    for fixed in ["/dev/dri", "/dev/kfd"] {
        if Path::new(fixed).exists() {
            v.push(PathBuf::from(fixed));
        }
    }
    if let Ok(rd) = std::fs::read_dir("/dev") {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("nvidia") {
                v.push(e.path());
            }
        }
    }
    v
}

/// The lower of two limits; `None` is no limit.
fn tighter(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// The limits of the node.
fn node_limits(config: &NativeConfig) -> ResourceLimits {
    ResourceLimits {
        address_space_bytes: config.memory_limit_bytes,
        cpu_time_secs: None,
        open_files: ResourceLimits::default().open_files,
        max_processes: config.max_processes,
        max_file_bytes: config.max_file_bytes,
    }
}

/// `node`, made tighter where the manifest asks for less.
fn effective_limits(node: &ResourceLimits, manifest: &PluginLimits) -> ResourceLimits {
    // `PluginLimits` holds at most 2^20 MiB, so the shift loses nothing.
    let bytes = |mib: Option<u64>| mib.map(|m| m << 20);
    ResourceLimits {
        address_space_bytes: tighter(node.address_space_bytes, bytes(manifest.memory_mb)),
        cpu_time_secs: tighter(node.cpu_time_secs, manifest.cpu_time_secs),
        open_files: node.open_files,
        max_processes: tighter(node.max_processes, manifest.max_processes),
        max_file_bytes: tighter(node.max_file_bytes, bytes(manifest.max_file_mb)),
    }
}

/// The limits of the group of one invocation: the numbers that hold for each
/// process, for all of them together.
#[cfg_attr(not(unix), allow(dead_code))]
fn group_limits(limits: &ResourceLimits, mechanism: &Mechanism) -> GroupLimits {
    // bubblewrap stays in the group with two processes of its own.
    let own = match mechanism {
        Mechanism::Bubblewrap { .. } => 2,
        _ => 0,
    };
    GroupLimits {
        memory_bytes: limits.address_space_bytes,
        max_processes: limits.max_processes.map(|n| n.saturating_add(own)),
        cpu_time_secs: limits.cpu_time_secs,
        oom_kill_all: true,
    }
}

/// What `limits` mean for a plugin with `plan`, for the log. Nothing in it
/// differs between two plugins with the same plan and limits.
///
/// `true` when a group limits processes and memory, or nobody asked for one
/// and the processes are limited all the same. Only on `linux` is there a limit
/// of the address space.
fn describe_limits(
    limits: &ResourceLimits,
    plan: &Plan,
    groups: &CgroupState,
    linux: bool,
) -> (bool, String) {
    let on = groups.parent().map(|p| p.controllers()).unwrap_or_default();
    let mib = |bytes: Option<u64>| match bytes {
        Some(b) => format!("{} MiB", b >> 20),
        None => "NOT limited".to_owned(),
    };
    let processes = match limits.max_processes {
        Some(n) if on.pids => format!("{n} processes and threads"),
        Some(n) if plan.nproc => format!("{n} processes and threads (RLIMIT_NPROC)"),
        _ => "processes NOT limited".to_owned(),
    };
    let whole = if groups.parent().is_some() {
        "for all processes of a call together"
    } else {
        "for each process, NOT for all processes of a call together"
    };
    let memory = mib(limits.address_space_bytes);
    let mut out = if !linux {
        format!("{processes}; memory NOT limited; CPU time {whole}")
    } else if on.memory || groups.parent().is_none() {
        format!("{processes}; {memory} of memory and the CPU time {whole}")
    } else {
        format!("{processes}; {memory} of memory for each process; CPU time {whole}")
    };
    if on.memory && !on.swap {
        out.push_str("; swap NOT limited");
    }
    out.push_str(&format!(
        "; {} for each file, NOT for all files together",
        mib(limits.max_file_bytes)
    ));
    match groups {
        CgroupState::Off => {}
        CgroupState::Unavailable(reason) => out.push_str(&format!("; no cgroup: {reason}")),
        CgroupState::Ready(_) => {
            for (there, name) in [(on.pids, "pids"), (on.memory, "memory")] {
                if !there {
                    out.push_str(&format!("; the cgroup has no {name} controller"));
                }
            }
        }
    }
    let complete = match groups {
        CgroupState::Off => plan.nproc,
        _ => on.pids && on.memory,
    };
    (complete, out)
}

/// [`Plan::describe`] with what is missing in the limits of this plugin. The
/// text has no path, process id or count, so that it is the same each time.
fn describe_sandbox(plan: &Plan, groups: &CgroupState) -> String {
    let mut out = plan.describe();
    let on = groups.parent().map(|p| p.controllers()).unwrap_or_default();
    if !plan.nproc && !on.pids {
        out.push_str("; number of processes NOT limited");
    }
    if groups.parent().is_some() && plan.mechanism == Mechanism::Unsandboxed {
        out.push_str("; the plugin can lift the limits of its cgroup");
    }
    out
}

/// A loaded native plugin: verified binary staged, sandbox planned.
#[derive(Debug)]
pub struct NativePlugin {
    plugin_id: PluginId,
    profile: SandboxProfile,
    /// `host.docker-socket` was granted.
    #[cfg_attr(not(unix), allow(dead_code))]
    docker_socket: bool,
    plan: Plan,
    egress: EgressScope,
    groups: CgroupState,
    max_input_bytes: usize,
    max_output_bytes: usize,
    _staging: StagingDir,
}

impl NativePlugin {
    /// Plan the sandbox, then stage `bytes` (already signature-verified).
    ///
    /// Refuses — before writing anything — when the host cannot sandbox the
    /// plugin and the operator has not opted out.
    pub fn prepare(
        plugin_id: &PluginId,
        bytes: &[u8],
        package_dir: Option<&Path>,
        grants: &[GrantedCapability],
        limits: &PluginLimits,
        config: &NativeConfig,
    ) -> Result<Self, NativeError> {
        // Scopes are granted without following links, so resolve the trusted
        // roots they hang off first (see `resolve_trusted`).
        let package_dir = package_dir.map(resolve_trusted);
        let package_dir = package_dir.as_deref();
        let data_dir = config.data_dir.as_deref().map(resolve_trusted);

        let node = node_limits(config);
        let limits = effective_limits(&node, limits);

        // Plan against a placeholder binary path first: the decision depends
        // only on the capabilities and the host, and refusing must not leave
        // a staged copy behind.
        let placeholder = Path::new("/entangle-native-placeholder");
        let (probe_profile, _) = profile_for(
            &ProfileInputs {
                plugin_id,
                binary: placeholder,
                package_dir,
                data_dir: data_dir.as_deref(),
                limits: limits.clone(),
            },
            grants,
        )?;
        // A profile the sandbox would refuse at spawn (a relative path, a NUL)
        // refuses the load instead of every later invocation.
        probe_profile.validate()?;
        if let Some(path) = probe_profile.cgroup_grant() {
            return Err(SandboxError::InvalidProfile(format!(
                "{} is, contains or lies in the cgroup file system, where a plugin could lift \
                 its limits",
                path.display()
            ))
            .into());
        }
        let plan = entangle_sandbox::plan(
            &probe_profile,
            entangle_sandbox::probe(),
            Policy {
                allow_unsandboxed: config.allow_unsandboxed,
            },
        )?;

        // Absolute, so the staged binary's path is too (a relative staging
        // root would make every spawn fail with ENTANGLE-E0704).
        let root = resolve_trusted(
            &config
                .staging_dir
                .clone()
                .unwrap_or_else(std::env::temp_dir),
        );
        let (staging, binary) =
            stage(&root, &plugin_id.name, bytes).map_err(NativeError::Staging)?;

        let (profile, dirs) = profile_for(
            &ProfileInputs {
                plugin_id,
                binary: &binary,
                package_dir,
                data_dir: data_dir.as_deref(),
                limits: limits.clone(),
            },
            grants,
        )?;
        profile.validate()?;
        for d in dirs {
            create_private_dir(&d).map_err(|source| NativeError::StorageScope {
                path: d.clone(),
                source,
            })?;
        }

        if profile.devices.is_empty() && grants.iter().any(|g| g.kind == CapabilityKind::ComputeGpu)
        {
            tracing::warn!(
                plugin = %plugin_id,
                "compute.gpu is granted, but no GPU device node (/dev/dri, /dev/kfd, /dev/nvidia*) \
                 is visible to this process: the plugin runs without a GPU"
            );
        }
        if !config.limits_logged.swap(true, Ordering::Relaxed) {
            let (complete, text) =
                describe_limits(&node, &plan, &config.groups, cfg!(target_os = "linux"));
            if complete {
                tracing::info!("limits of native plugins: {text}");
            } else {
                tracing::warn!("limits of native plugins: {text}");
            }
        }
        let sandbox = describe_sandbox(&plan, &config.groups);
        if plan.is_degraded() {
            tracing::warn!(plugin = %plugin_id, %sandbox, "native plugin runs with REDUCED isolation");
        } else {
            tracing::info!(plugin = %plugin_id, %sandbox, "native plugin sandbox planned");
        }

        Ok(Self {
            plugin_id: plugin_id.clone(),
            profile,
            docker_socket: grants
                .iter()
                .any(|g| matches!(g.kind, CapabilityKind::HostDockerSocket)),
            plan,
            egress: egress_scope(grants),
            groups: config.groups.clone(),
            max_input_bytes: config.max_input_bytes,
            max_output_bytes: config.max_output_bytes,
            _staging: staging,
        })
    }

    /// The sandbox plan engaged for every invocation.
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// The sandbox profile, without the Docker socket, which is looked up at
    /// each invocation. Its CPU limit is the one of the manifest; each
    /// invocation has a second one from its deadline.
    pub fn profile(&self) -> &SandboxProfile {
        &self.profile
    }

    /// Run one invocation in a fresh sandboxed process.
    pub async fn invoke(&self, input: &[u8], timeout_ms: u64) -> Result<Vec<u8>, NativeError> {
        #[cfg(not(unix))]
        {
            let _ = (input, timeout_ms);
            Err(NativeError::Sandbox(SandboxError::UnsupportedPlatform {
                reason: "native plugins require a Unix host".into(),
            }))
        }
        #[cfg(unix)]
        {
            let mut profile = self.profile.clone();
            if self.docker_socket {
                grant_docker_socket(&mut profile, Path::new(DOCKER_SOCKET));
            }
            // CPU seconds track the wall-clock deadline (plus one second of
            // slack); the deadline itself is enforced by the supervisor.
            profile.limits.cpu_time_secs = tighter(
                profile.limits.cpu_time_secs,
                Some(timeout_ms.div_ceil(1000).saturating_add(1)),
            );
            // One proxy per invocation; it ends with the plugin.
            let (_proxy, child) = match self.plan.network {
                NetworkIsolation::Scoped(enforcement) => enforcement.mode(),
                _ => None,
            }
            .map(|mode| {
                let options = EgressOptions::new(self.plugin_id.to_string(), self.egress.clone());
                entangle_sandbox::egress::start(options, mode)
            })
            .transpose()
            .map_err(SandboxError::from)?
            .unzip();
            // Where groups are possible, a call without one is refused: it
            // would run with fewer limits than the operator was told.
            let group = match self.groups.parent() {
                Some(parent) => {
                    Some(parent.create(&group_limits(&profile.limits, &self.plan.mechanism))?)
                }
                None => None,
            };
            let entry = group.as_ref().map(|g| g.entry()).transpose()?;
            let cmd = entangle_sandbox::sandboxed_command_with(&profile, &self.plan, child, entry)?;
            let limits = InvokeLimits {
                timeout: Duration::from_millis(timeout_ms.max(1)),
                max_input_bytes: self.max_input_bytes,
                max_output_bytes: self.max_output_bytes,
                exit_grace: InvokeLimits::default().exit_grace,
            };
            Ok(Supervisor::new(self.plugin_id.to_string(), limits)
                .invoke_in(cmd, input, group)
                .await?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid() -> PluginId {
        "aabbccddeeff00112233445566778899/echo@0.1.0"
            .parse()
            .unwrap()
    }

    fn grant(kind: CapabilityKind) -> GrantedCapability {
        GrantedCapability {
            grant_id: 1,
            plugin: pid(),
            kind,
        }
    }

    fn inputs<'a>(id: &'a PluginId, data: Option<&'a Path>) -> ProfileInputs<'a> {
        ProfileInputs {
            plugin_id: id,
            binary: Path::new("/stage/plugin"),
            package_dir: Some(Path::new("/pkg")),
            data_dir: data,
            limits: ResourceLimits::default(),
        }
    }

    #[test]
    fn no_capabilities_means_no_storage_and_no_network() {
        let id = pid();
        let (p, dirs) = profile_for(&inputs(&id, Some(Path::new("/data"))), &[]).unwrap();
        assert!(p.network == Network::None && !p.allow_unix_sockets);
        assert!(p.read_write.is_empty());
        assert_eq!(p.read_only, vec![PathBuf::from("/pkg")]);
        assert!(dirs.is_empty());
        assert!(p
            .env
            .iter()
            .any(|(k, v)| k == "ENTANGLE_PLUGIN_ID" && v == id.to_string().as_str()));
        assert!(p
            .env
            .iter()
            .any(|(k, v)| k == "HOME" && v == "/nonexistent"));
    }

    #[test]
    fn storage_scopes_map_to_per_plugin_directories() {
        let id = pid();
        let grants = [
            grant(CapabilityKind::StorageLocal {
                scope: StorageScope::Plugin,
                mode: StorageMode::Rw,
            }),
            grant(CapabilityKind::StorageLocal {
                scope: StorageScope::Shared,
                mode: StorageMode::Rw,
            }),
            grant(CapabilityKind::StorageShare {
                name: "photos".into(),
                mode: ShareMode::Ro,
            }),
            grant(CapabilityKind::StorageShare {
                name: "inbox".into(),
                mode: ShareMode::RwScoped,
            }),
        ];
        let (p, dirs) = profile_for(&inputs(&id, Some(Path::new("/data"))), &grants).unwrap();
        let own = PathBuf::from("/data/plugins/aabbccddeeff00112233445566778899/echo");
        assert!(p.read_write.contains(&own));
        assert!(p.read_write.contains(&PathBuf::from("/data/shared")));
        assert!(p.read_only.contains(&PathBuf::from("/data/shares/photos")));
        assert!(p.read_write.contains(&PathBuf::from(
            "/data/shares/inbox/aabbccddeeff00112233445566778899/echo"
        )));
        assert!(!p.read_write.contains(&PathBuf::from("/data/shares/photos")));
        assert_eq!(p.cwd.as_deref(), Some(own.as_path()));
        assert!(dirs.contains(&own));
        assert!(p.env.iter().any(|(k, _)| k == "ENTANGLE_SHARE_PHOTOS"));
    }

    /// A plugin that can write to a control group file system can lift its own
    /// limits, so no grant may reach one, whether or not groups are used.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_grant_over_a_cgroup_file_system_refuses_the_load() {
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let Some(at) = mounts
            .lines()
            .find(|l| l.contains(" - cgroup"))
            .and_then(|l| l.split(' ').nth(4))
        else {
            eprintln!("skipping: no cgroup file system is mounted");
            return;
        };
        let staging = tempfile::tempdir().unwrap();
        let config = NativeConfig {
            staging_dir: Some(staging.path().to_path_buf()),
            ..NativeConfig::default()
        };
        for dir in [at, "/sys", "/"] {
            let err = NativePlugin::prepare(
                &pid(),
                b"\x7fELF",
                Some(Path::new(dir)),
                &[],
                &PluginLimits::default(),
                &config,
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("ENTANGLE-E0704"), "{dir}: {err}");
            assert!(err.contains("cgroup file system"), "{dir}: {err}");
        }
        assert_eq!(std::fs::read_dir(staging.path()).unwrap().count(), 0);
    }

    /// The lower limit holds, whoever set it, and a manifest that asks for more
    /// than the node gives gets what the node gives.
    #[test]
    fn a_manifest_only_makes_the_limits_tighter() {
        let node = node_limits(&NativeConfig {
            memory_limit_bytes: Some(1000 << 20),
            max_processes: Some(100),
            max_file_bytes: Some(50 << 20),
            ..NativeConfig::default()
        });
        assert_eq!(effective_limits(&node, &PluginLimits::default()), node);
        let limits = |memory_mb, cpu_time_secs, max_processes, max_file_mb| {
            let l = effective_limits(
                &node,
                &PluginLimits {
                    memory_mb: Some(memory_mb),
                    cpu_time_secs: Some(cpu_time_secs),
                    max_processes: Some(max_processes),
                    max_file_mb: Some(max_file_mb),
                },
            );
            (
                l.address_space_bytes.unwrap() >> 20,
                l.cpu_time_secs.unwrap(),
                l.max_processes.unwrap(),
                l.max_file_bytes.unwrap() >> 20,
            )
        };
        assert_eq!(limits(999, 5, 99, 49), (999, 5, 99, 49));
        assert_eq!(limits(1001, 5, 101, 51), (1000, 5, 100, 50));
        let free = ResourceLimits {
            max_processes: None,
            ..node
        };
        let some = PluginLimits {
            max_processes: Some(7),
            ..PluginLimits::default()
        };
        assert_eq!(effective_limits(&free, &some).max_processes, Some(7));
        // The CPU time is the lower one of the manifest and the deadline.
        assert_eq!(tighter(Some(20), Some(31)), Some(20));
        assert_eq!(tighter(Some(20), Some(6)), Some(6));
        assert_eq!(tighter(None, None), None);
    }

    #[test]
    fn the_group_gets_every_limit_of_the_call() {
        let limits = ResourceLimits {
            address_space_bytes: Some(700 << 20),
            cpu_time_secs: Some(3),
            open_files: Some(11),
            max_processes: Some(9),
            max_file_bytes: Some(13),
        };
        let want = GroupLimits {
            memory_bytes: Some(700 << 20),
            max_processes: Some(9),
            cpu_time_secs: Some(3),
            oom_kill_all: true,
        };
        assert_eq!(group_limits(&limits, &Mechanism::Landlock { abi: 7 }), want);
        let bubblewrap = Mechanism::Bubblewrap {
            path: "/usr/bin/bwrap".into(),
        };
        let more = GroupLimits {
            max_processes: Some(11),
            ..want
        };
        assert_eq!(group_limits(&limits, &bubblewrap), more);
    }

    #[test]
    fn the_text_of_the_limits_names_what_does_not_hold() {
        let plan = |nproc, mechanism| Plan {
            mechanism,
            net_namespace: nproc,
            seccomp: true,
            landlock_net: true,
            landlock_scopes: true,
            no_new_privs: true,
            network: NetworkIsolation::Denied,
            nproc,
        };
        let landlock = || Mechanism::Landlock { abi: 7 };
        let limits = ResourceLimits::default();
        // Without a request for groups the command line says nothing of them.
        let (complete, text) =
            describe_limits(&limits, &plan(true, landlock()), &CgroupState::Off, true);
        assert!(complete, "{text}");
        assert_eq!(
            text,
            "512 processes and threads (RLIMIT_NPROC); 2048 MiB of memory and the CPU time for \
             each process, NOT for all processes of a call together; 4096 MiB for each file, NOT \
             for all files together"
        );
        let (complete, text) =
            describe_limits(&limits, &plan(false, landlock()), &CgroupState::Off, true);
        assert!(
            !complete && text.starts_with("processes NOT limited"),
            "{text}"
        );
        let refused = CgroupState::Unavailable("why".into());
        let (complete, text) = describe_limits(&limits, &plan(true, landlock()), &refused, true);
        assert!(!complete && text.ends_with("; no cgroup: why"), "{text}");

        // macOS: no limit of the address space, no control group.
        let (complete, text) = describe_limits(&limits, &plan(false, landlock()), &refused, false);
        assert!(!complete, "{text}");
        assert_eq!(
            text,
            "processes NOT limited; memory NOT limited; CPU time for each process, NOT for all \
             processes of a call together; 4096 MiB for each file, NOT for all files together; no \
             cgroup: why"
        );

        let note = "number of processes NOT limited";
        assert!(!describe_sandbox(&plan(true, landlock()), &refused).contains(note));
        assert!(describe_sandbox(&plan(false, landlock()), &refused).contains(note));
    }

    /// The grant follows the socket as it is at the call: a link whose
    /// target appears, moves and disappears after the profile was made.
    #[cfg(unix)]
    #[test]
    fn the_docker_socket_is_granted_where_it_is_now() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (link, a, b) = (
            root.join("docker.sock"),
            root.join("a.sock"),
            root.join("b.sock"),
        );
        let granted = || {
            let mut p = SandboxProfile::new("/x").read_write("/scope");
            grant_docker_socket(&mut p, &link);
            assert_eq!(p.read_write.remove(0), Path::new("/scope"));
            (p.read_write, p.aliases)
        };
        let nothing = (Vec::new(), Vec::new());
        assert_eq!(granted(), nothing, "no socket");
        let point_to = |target: &Path| std::os::unix::fs::symlink(target, &link).unwrap();
        point_to(&a);
        assert_eq!(granted(), nothing, "a link to nothing");
        std::fs::write(&a, "").unwrap();
        assert_eq!(
            granted(),
            (vec![a.clone()], vec![(a.clone(), link.clone())])
        );
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&b, "").unwrap();
        point_to(&b);
        assert_eq!(
            granted(),
            (vec![b.clone()], vec![(b.clone(), link.clone())])
        );
        std::fs::remove_file(&b).unwrap();
        assert_eq!(granted(), nothing, "the target is gone");
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&link, "").unwrap();
        assert_eq!(granted(), (vec![link.clone()], Vec::new()), "not a link");
    }

    #[test]
    fn network_and_docker_socket_capabilities() {
        let id = pid();
        let (p, _) = profile_for(
            &inputs(&id, None),
            &[grant(CapabilityKind::NetWan {
                hosts: vec!["api.example.com:443".parse().unwrap()],
            })],
        )
        .unwrap();
        assert_eq!(p.network, Network::Scoped);
        let (p, _) = profile_for(
            &inputs(&id, None),
            &[grant(CapabilityKind::HostDockerSocket)],
        )
        .unwrap();
        assert!(p.allow_unix_sockets);
        // Granted per invocation, see `grant_docker_socket`.
        assert!(p.read_write.is_empty());
        assert_eq!(p.network, Network::None);
    }

    /// The hosts that the operator granted are the hosts of the proxy.
    #[test]
    fn network_grants_become_the_scope_of_the_proxy() {
        let wan = |hosts: &[&str]| {
            grant(CapabilityKind::NetWan {
                hosts: hosts.iter().map(|h| h.parse().unwrap()).collect(),
            })
        };
        let listed = |hosts: &[&str]| -> Vec<EgressHost> {
            hosts
                .iter()
                .map(|h| EgressHost::public(h.parse().unwrap()))
                .collect()
        };
        let lan = grant(CapabilityKind::NetLan);
        assert_eq!(egress_scope(&[]), EgressScope::default());
        let scope = egress_scope(std::slice::from_ref(&lan));
        assert_eq!((scope.lan, scope.hosts), (true, vec![]));
        let names = ["api.example.com:443", "*.example.org"];
        let scope = egress_scope(&[wan(&names)]);
        assert_eq!((scope.lan, scope.hosts), (false, listed(&names)));
        let scope = egress_scope(&[wan(&names), lan]);
        assert_eq!((scope.lan, scope.hosts), (true, listed(&names)));
        // `net.wan` without a host grants nothing.
        assert_eq!(egress_scope(&[wan(&[])]), EgressScope::default());
    }

    #[test]
    fn storage_without_a_data_dir_is_refused() {
        let id = pid();
        let err = profile_for(
            &inputs(&id, None),
            &[grant(CapabilityKind::StorageLocal {
                scope: StorageScope::Plugin,
                mode: StorageMode::Rw,
            })],
        )
        .unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0741"), "{err}");
    }

    /// Defence in depth behind manifest validation: whatever produced the
    /// grant, a share name that is not one plain component never yields a
    /// scope outside `<data>/shares` (`/` would grant the whole filesystem,
    /// `../..` the daemon's config directory, `.` or `` every share).
    #[test]
    fn share_names_cannot_leave_the_shares_directory() {
        let id = pid();
        for mode in [ShareMode::Ro, ShareMode::Rw, ShareMode::RwScoped] {
            for bad in ["/", "/etc", "..", "../..", "x/../..", ".", "", "a/b"] {
                let res = profile_for(
                    &inputs(&id, Some(Path::new("/data"))),
                    &[grant(CapabilityKind::StorageShare {
                        name: bad.into(),
                        mode,
                    })],
                );
                match res {
                    Err(e) => assert!(e.to_string().contains("ENTANGLE-E0743"), "{bad:?}: {e}"),
                    Ok((p, dirs)) => panic!(
                        "share {bad:?} ({mode:?}) was granted: ro {:?} rw {:?} dirs {dirs:?}",
                        p.read_only, p.read_write
                    ),
                }
            }
        }
    }

    /// A plugin with `rw` on a share can plant links beneath it; creating
    /// another plugin's scope directory must not follow them (it would
    /// create directories wherever the link points).
    #[cfg(unix)]
    #[test]
    fn scope_directories_are_created_without_following_links() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let share = tmp.path().join("share");
        std::fs::create_dir(&share).unwrap();
        std::os::unix::fs::symlink(&outside, share.join("publisher")).unwrap();
        let err = create_private_dir(&share.join("publisher/victim")).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(!outside.join("victim").exists());
        // Without links it is `mkdir -p` with private leaves.
        let ok = share.join("real/a/b");
        create_private_dir(&ok).unwrap();
        create_private_dir(&ok).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ok).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    /// Scopes are granted without following links (entangle-sandbox), so the
    /// trusted roots they hang off — the data directory, the package
    /// directory — are resolved first: an OS symlink above them (Fedora
    /// Silverblue's `/home` → `var/home`, `/var/run` → `/run`) must not make
    /// every grant fail.
    #[cfg(unix)]
    #[test]
    fn trusted_roots_are_resolved_before_scopes_are_derived() {
        let tmp = tempfile::tempdir().unwrap();
        let real_home = tmp.path().join("var-home");
        std::fs::create_dir_all(real_home.join("pkg")).unwrap();
        let link_home = tmp.path().join("home");
        std::os::unix::fs::symlink(&real_home, &link_home).unwrap();
        let canonical = std::fs::canonicalize(&real_home).unwrap();

        // The data directory need not exist yet.
        assert_eq!(
            resolve_trusted(&link_home.join("data/x")),
            canonical.join("data/x")
        );
        assert_eq!(
            resolve_trusted(&link_home.join("pkg")),
            canonical.join("pkg")
        );
        // A relative root comes back absolute even when none of it exists.
        let rel = resolve_trusted(Path::new("no-such-entangle-dir/data"));
        assert!(rel.is_absolute(), "{}", rel.display());
        assert!(rel.ends_with("no-such-entangle-dir/data"));

        let id = pid();
        let config = NativeConfig {
            data_dir: Some(link_home.join("data")),
            staging_dir: Some(tmp.path().join("stage")),
            allow_unsandboxed: true,
            ..NativeConfig::default()
        };
        let grants = [grant(CapabilityKind::StorageLocal {
            scope: StorageScope::Plugin,
            mode: StorageMode::Rw,
        })];
        let plugin = match NativePlugin::prepare(
            &id,
            b"\x7fELF",
            Some(&link_home.join("pkg")),
            &grants,
            &PluginLimits::default(),
            &config,
        ) {
            Ok(p) => p,
            Err(NativeError::Sandbox(e)) => {
                eprintln!("skipping: no sandbox plan on this host: {e}");
                return;
            }
            Err(e) => panic!("{e}"),
        };
        let prof = plugin.profile();
        assert_eq!(prof.read_only, vec![canonical.join("pkg")]);
        assert_eq!(
            prof.read_write,
            vec![canonical
                .join("data/plugins")
                .join(&id.publisher)
                .join(&id.name)]
        );
    }

    /// Only copies whose owner is gone are swept: a live owner's lock (in
    /// this process or another) keeps its copy, and anything that is not a
    /// locked staging directory is left alone.
    #[test]
    fn sweeping_removes_only_copies_no_live_process_holds() {
        let root = tempfile::tempdir().unwrap();
        let (_live, live_bin) = stage(root.path(), "live", b"live").unwrap();
        let (dead, dead_bin) = stage(root.path(), "dead", b"dead").unwrap();
        // The owner dies: the OS releases its lock, nothing removes the copy.
        dead._lock
            .as_ref()
            .expect("the temp filesystem supports locks")
            .unlock()
            .unwrap();
        std::mem::forget(dead);
        // Mid-creation (no lock yet), unrelated, and a link out of the root.
        let creating = root.path().join(format!("{STAGING_PREFIX}creating-0"));
        std::fs::create_dir(&creating).unwrap();
        let other = root.path().join("unrelated");
        std::fs::create_dir(&other).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join(STAGING_LOCK), b"").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            outside.path(),
            root.path().join(format!("{STAGING_PREFIX}link-0")),
        )
        .unwrap();

        assert_eq!(sweep_stale_staging(root.path()), 1);
        assert!(!dead_bin.parent().unwrap().exists(), "dead copy removed");
        assert_eq!(std::fs::read(&live_bin).unwrap(), b"live", "live copy kept");
        assert!(creating.exists() && other.exists());
        assert!(outside.path().join(STAGING_LOCK).exists());
        // Nothing left to remove; a missing root is not an error.
        assert_eq!(sweep_stale_staging(root.path()), 0);
        assert_eq!(sweep_stale_staging(&root.path().join("absent")), 0);
    }

    #[test]
    fn staging_is_private_and_removed_on_drop() {
        let root = tempfile::tempdir().unwrap();
        let (guard, bin) = stage(root.path(), "echo", b"\x7fELFbytes").unwrap();
        assert_eq!(std::fs::read(&bin).unwrap(), b"\x7fELFbytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(bin.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(dir_mode & 0o777, 0o700);
            let bin_mode = std::fs::metadata(&bin).unwrap().permissions().mode();
            assert_eq!(bin_mode & 0o777, 0o500);
        }
        let dir = bin.parent().unwrap().to_path_buf();
        drop(guard);
        assert!(!dir.exists());
        // Two stagings never share a directory.
        let (_a, a) = stage(root.path(), "echo", b"a").unwrap();
        let (_b, b) = stage(root.path(), "echo", b"b").unwrap();
        assert_ne!(a.parent(), b.parent());
    }
}
