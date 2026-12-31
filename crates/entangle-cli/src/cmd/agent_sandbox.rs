//! The OS sandbox of the agent subprocess (spec §8.2, §8.5): turns the
//! session's facts — project directory, session directory, the adapter's own
//! state paths, the user's `--sandbox-read` / `--sandbox-write` — into an
//! [`AgentProfile`] and engages it on the command `entangle agent run` is
//! about to spawn.
//!
//! What the agent reaches over the network is in [`super::agent_network`].

use super::agent_limits::SessionLimits;
use anyhow::{bail, Context as _, Result};
use entangle_agent_host::{printable, SandboxPaths};
use entangle_sandbox::egress::{self, EgressOptions, EgressProxy};
use entangle_sandbox::{
    agent::{install_roots, link_in, program_link},
    agent_plan,
    cgroup::overlaps_mount,
    confine_agent_command, seatbelt_agent_plan, AgentAccess, AgentPlan, AgentProfile, HostSupport,
    InvocationGroup,
};
use std::path::{Path, PathBuf};

/// Diagnostic override: `no-landlock` makes this process plan as if the
/// kernel had no Landlock, `no-netns` as if it had no network namespaces,
/// `no-scopes` as if its Landlock could not restrict signals, so the degraded
/// paths can be exercised (and tested) on a kernel that has them. It can only
/// remove a layer, and the degraded warning is printed as on a real such host.
/// Honoured in debug builds only: in a release build a project's `.envrc` could
/// otherwise switch the filesystem allowlist off.
#[cfg(debug_assertions)]
pub(crate) const PROBE_ENV: &str = "ENTANGLE_AGENT_SANDBOX_PROBE";

/// The user's sandbox choices for one session.
#[derive(Clone, Debug, Default)]
pub(crate) struct SandboxOptions {
    /// `--no-sandbox`.
    pub disabled: bool,
    /// `--require-sandbox`.
    pub required: bool,
    /// `--sandbox-read`.
    pub read: Vec<PathBuf>,
    /// `--sandbox-write`.
    pub write: Vec<PathBuf>,
    /// `--sandbox-max-memory-mb`.
    pub max_memory_mb: Option<u64>,
    /// `--sandbox-max-open-files`.
    pub max_open_files: Option<u64>,
    /// `--sandbox-max-cpu-secs`, `--sandbox-max-processes` and
    /// `--sandbox-cgroup`, with the keys of config.toml.
    pub limits: SessionLimits,
    /// `--net open` and `--allow-unix-sockets`.
    pub access: AgentAccess,
}

/// What this host offers an agent session, with `PROBE_ENV` applied.
pub(crate) fn host_support() -> HostSupport {
    #[allow(unused_mut)] // mutated in debug builds only
    let mut host = entangle_sandbox::probe().clone();
    #[cfg(debug_assertions)]
    match std::env::var(PROBE_ENV).as_deref() {
        Ok("no-landlock") => host.landlock_abi = None,
        Ok("no-netns") => host.net_namespace = false,
        Ok("no-scopes") => host.landlock_abi = host.landlock_abi.map(|abi| abi.min(5)),
        _ => {}
    }
    host
}

/// The plan an agent session would get on this host.
pub(crate) fn host_plan(access: AgentAccess) -> AgentPlan {
    agent_plan(&host_support(), access)
}

/// Resolve the agent executable to an absolute path the way a spawn would:
/// a name without a slash is looked up on `PATH`, anything else is taken
/// relative to the current directory. `None` when there is no such
/// executable.
pub(crate) fn resolve_program(bin: &Path) -> Option<PathBuf> {
    if bin.components().count() == 1 && !bin.is_absolute() {
        return entangle_sandbox::probe::find_in_path(&bin.to_string_lossy());
    }
    let abs = if bin.is_absolute() {
        bin.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(bin)
    };
    abs.is_file().then_some(abs)
}

/// The project directory of a session started in `cwd`: the enclosing git
/// work tree when there is one (an agent started in a subdirectory still
/// needs the repository), else `cwd` itself. Never widened to the
/// filesystem root, the home directory or a directory above it — a `.git`
/// there (a dotfiles repository) does not make everything the project.
pub(crate) fn project_dir(cwd: &Path, home: Option<&Path>) -> PathBuf {
    for dir in cwd.ancestors() {
        if dir.parent().is_none() || home.is_some_and(|h| h.starts_with(dir)) {
            break;
        }
        if dir.join(".git").exists() {
            return dir.to_path_buf();
        }
    }
    cwd.to_path_buf()
}

/// For a linked git work tree (`.git` is a file naming a directory under
/// the main repository's `.git/worktrees/`), the main repository's git
/// directory: `git` in the work tree reads and writes objects and refs
/// there. `None` for an ordinary repository or no repository.
///
/// The `.git` file and `commondir` are project files the agent of an earlier
/// session could have written, so the answer is trusted only when the
/// layout is the one `git worktree add` creates: `<gitdir>/gitdir` points
/// back to `<project>/.git`, `<gitdir>` lies directly under
/// `<common>/worktrees/`, and `<common>` holds `HEAD`, `objects/` and
/// `refs/`. A directory that equals or contains a [`sensitive_roots`] entry
/// is never returned.
pub(crate) fn linked_worktree_git_dir(project: &Path, home: Option<&Path>) -> Option<PathBuf> {
    // Files of the project: a FIFO or an endless device must not be read.
    let read = |file: PathBuf| {
        let contents = entangle_fsutil::read_state_file(&file, 64 * 1024).ok()??;
        String::from_utf8(contents.bytes).ok()
    };
    let text = read(project.join(".git"))?;
    let gitdir = text.lines().next()?.strip_prefix("gitdir:")?.trim();
    let gitdir = if Path::new(gitdir).is_absolute() {
        PathBuf::from(gitdir)
    } else {
        project.join(gitdir)
    };
    let gitdir = std::fs::canonicalize(gitdir).ok()?;
    // `<gitdir>/gitdir` names the work tree's `.git` file.
    let back = read(gitdir.join("gitdir"))?;
    let back = std::fs::canonicalize(back.trim()).ok()?;
    // A symbolic link to the `.git` file of a work tree does not make the
    // project one.
    if back != std::fs::canonicalize(project).ok()?.join(".git") {
        return None;
    }
    // `<gitdir>/commondir` holds the path of the shared git directory,
    // usually `../..`.
    let common = read(gitdir.join("commondir"))?;
    let common = common.trim();
    let common = if Path::new(common).is_absolute() {
        PathBuf::from(common)
    } else {
        gitdir.join(common)
    };
    let common = std::fs::canonicalize(common).ok()?;
    if gitdir.parent() != Some(common.join("worktrees").as_path()) {
        return None;
    }
    let looks_like_git = common.join("HEAD").is_file()
        && common.join("objects").is_dir()
        && common.join("refs").is_dir();
    if !looks_like_git || is_sensitive(&common, home) {
        return None;
    }
    Some(common)
}

/// The canonical home directory (symbolic links resolved), or `None` when it
/// is not known ([`entangle_fsutil::home_dir`]) or does not exist.
pub(crate) fn canonical_home() -> Option<PathBuf> {
    std::fs::canonicalize(entangle_fsutil::home_dir().ok()?).ok()
}

/// Where keys, tokens and passwords are kept, relative to the home
/// directory. The one list for every check in this module: a project must
/// not lie in, equal or contain one of these, and an implicit sandbox grant
/// must not equal or contain one. An agent's own state (`~/.claude`,
/// `~/.codex`) is not listed: that agent needs it.
const CREDENTIAL_PATHS: &[&str] = &[
    ".entangle",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
    ".vault-token",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".terraform.d",
    ".mozilla",
    ".cargo/credentials.toml",
    ".config/containers",
    ".config/gcloud",
    ".config/gh",
    ".config/git/credentials",
    ".config/google-chrome",
    ".config/chromium",
    ".config/op",
    ".config/rclone",
    ".config/sops",
    ".local/share/keyrings",
];

/// Locations an implicit grant must never equal or contain: the filesystem
/// root, the home directory, and the [`CREDENTIAL_PATHS`] in it. A location
/// that is a symbolic link is listed twice, as named and as resolved.
pub(crate) fn sensitive_roots(home: Option<&Path>) -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/")];
    if let Some(h) = home {
        out.push(h.to_path_buf());
        for d in CREDENTIAL_PATHS {
            let named = h.join(d);
            out.extend(std::fs::canonicalize(&named).ok().filter(|r| *r != named));
            out.push(named);
        }
    }
    out
}

/// Whether granting `path` would grant a [`sensitive_roots`] entry (the
/// path equals or contains one). Compared after canonicalisation when the
/// path exists.
pub(crate) fn is_sensitive(path: &Path, home: Option<&Path>) -> bool {
    let p = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    sensitive_roots(home).iter().any(|s| s.starts_with(&p))
}

/// Whether `path` (without symbolic links) lies in a place where credentials
/// are kept, or is one.
pub(crate) fn holds_credentials(path: &Path, home: Option<&Path>) -> bool {
    home.into_iter()
        .flat_map(|h| CREDENTIAL_PATHS.iter().map(move |d| h.join(d)))
        .any(|place| {
            path.starts_with(&place)
                || std::fs::canonicalize(&place).is_ok_and(|p| path.starts_with(p))
        })
}

/// Why the sandboxed agent must not get write access to `project` (an
/// existing directory, symbolic links resolved), or `None` when it may:
/// the project is writable, so it must not be, contain or lie in a place
/// that holds the user's credentials or Entanglement's own state
/// (`state_dir`, which holds the daemon's RPC token and the identity key).
fn unsafe_project(project: &Path, home: Option<&Path>, state_dir: &Path) -> Option<String> {
    if project.parent().is_none() {
        return Some("it is the filesystem root".to_owned());
    }
    if let Some(h) = home {
        if h == project {
            return Some("it is your home directory".to_owned());
        }
        if h.starts_with(project) {
            return Some(format!("it contains your home directory {}", h.display()));
        }
    }
    let state = std::fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    let credentials = home
        .into_iter()
        .flat_map(|h| CREDENTIAL_PATHS.iter().map(|d| h.join(d)))
        // One that does not exist holds nothing.
        .filter_map(|p| std::fs::canonicalize(p).ok());
    for (place, what) in std::iter::once((state, "Entanglement's state directory"))
        .chain(credentials.map(|p| (p, "a place where credentials are kept")))
    {
        let relation = if project == place {
            "is"
        } else if project.starts_with(&place) {
            "lies in"
        } else if place.starts_with(project) {
            "contains"
        } else {
            continue;
        };
        return Some(format!("it {relation} {}, {what}", place.display()));
    }
    None
}

/// The project directory of a session started in `cwd`, refused with
/// `ENTANGLE-E0683` where the agent's write access to it would expose the
/// home directory, credentials or Entanglement's state (see
/// [`unsafe_project`]). Symbolic links are resolved first.
pub(crate) fn checked_project_dir(
    cwd: &Path,
    home: Option<&Path>,
    state_dir: &Path,
) -> Result<PathBuf> {
    let cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let project = project_dir(&cwd, home);
    if let Some(why) = unsafe_project(&project, home, state_dir) {
        bail!(
            "ENTANGLE-E0683: the sandboxed agent would get write access to the project directory \
             {}, and {why}. Start the session in a project directory somewhere else (`cd` there \
             first; move or clone the project if it is in such a place), or pass --no-sandbox to \
             let the agent reach every file you can",
            printable(&project.display().to_string())
        );
    }
    Ok(project)
}

/// The project directory of a session without a sandbox, which may be in any
/// place.
pub(crate) fn current_project_dir() -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("resolving the current directory")?;
    Ok(project_dir(&cwd, canonical_home().as_deref()))
}

/// The directories in which a link can be the work of an agent: those that a
/// session in `project` can write, and `other` (see [`written_by_others`]).
pub(crate) fn link_roots(
    project: &Path,
    adapter: &SandboxPaths,
    other: &[PathBuf],
) -> Vec<PathBuf> {
    // The program is not looked at.
    let mut p = AgentProfile::new("/", project);
    p.read_write
        .extend(adapter.read_write.iter().map(|p| p.clone().into()));
    p.agent_writable = other.to_vec();
    p.link_roots()
}

/// The directories that the agents of other sessions could write: the state
/// directories of every known agent, and what earlier sessions recorded.
pub(crate) fn written_by_others() -> Result<Vec<PathBuf>> {
    let mut out = super::agent_state::writable_dirs()?;
    for adapter in entangle_agent_host::adapters::registry() {
        let state = adapter.sandbox_paths().read_write;
        out.extend(state.into_iter().map(PathBuf::from));
    }
    Ok(out)
}

/// The sandbox profile of one session, and the warnings to print about it
/// (implicit grants that were skipped, explicit grants of sensitive paths).
///
/// `others` are the directories of [`written_by_others`]. A path that the user
/// did not name is not granted when it leads through a link in one of them or in
/// a directory that this session can write.
///
/// Refuses (`ENTANGLE-E0683`) an unsafe project directory, see
/// [`checked_project_dir`], and (`ENTANGLE-E0682`) an executable to which such a
/// link leads.
pub(crate) fn build_profile(
    program: &Path,
    cwd: &Path,
    session_dir: &Path,
    adapter: &SandboxPaths,
    opts: &SandboxOptions,
    others: &[PathBuf],
) -> Result<(AgentProfile, Vec<String>)> {
    let home = canonical_home();
    let project = checked_project_dir(cwd, home.as_deref(), &crate::config::entangle_dir())?;
    let mut p = AgentProfile::new(program, &project);
    p.agent_writable = others.to_vec();
    let mut warnings = Vec::new();
    let named = |path: &PathBuf| std::path::absolute(path).unwrap_or_else(|_| path.clone());
    let git_dir = linked_worktree_git_dir(&project, home.as_deref());
    let session_writable = adapter.session_dir_writable.then_some(session_dir);
    // Everything that this session can write is in the list before the first
    // path is checked, so that the check here and the one of the sandbox agree.
    let mut own: Vec<PathBuf> = others.to_vec();
    own.extend(git_dir.iter().cloned());
    own.extend(session_writable.map(Path::to_path_buf));
    own.extend(opts.write.iter().map(named));
    let roots = link_roots(&project, adapter, &own);
    if let Some((link, real)) = program_link(program, &roots) {
        let [program, link, real] =
            [program, &link, &real].map(|p| printable(&p.display().to_string()));
        bail!(
            "ENTANGLE-E0682: the agent's executable {program}: {link} is a symbolic link in a \
             directory that agents can write, and it leads out of that directory to {real}. If \
             this is your agent, name it with --bin {real}"
        );
    }
    let mut implicit_read = |p: &mut AgentProfile, dir: PathBuf, why: &str| {
        if let Some(link) = link_in(&dir, &roots) {
            warnings.push(format!(
                "sandbox: not granting read access to {} ({why}): {} is a symbolic link in a \
                 directory that agents can write; use --sandbox-read with the directory it \
                 leads to",
                dir.display(),
                link.display()
            ));
        } else if is_sensitive(&dir, home.as_deref()) {
            warnings.push(format!(
                "sandbox: not granting read access to {} ({why}): it is or contains your home \
                 directory, the filesystem root or a place where credentials are kept; use --sandbox-read to grant \
                 it explicitly",
                dir.display()
            ));
        } else if reaches_cgroups(&dir) {
            warnings.push(format!(
                "sandbox: not granting read access to {} ({why}): it reaches the cgroup file \
                 system, where the agent could lift its limits",
                dir.display()
            ));
        } else {
            p.read_only.push(dir);
        }
    };

    // Tools: every directory on PATH, and the trees the agent itself is
    // installed in.
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path).filter(|d| d.is_absolute()) {
            implicit_read(&mut p, dir, "a PATH entry");
        }
    }
    for dir in install_roots(program) {
        implicit_read(&mut p, dir, "the agent's install tree");
    }
    // git reads the user's identity and settings; it never needs to write
    // them. Named one by one: `~/.config/git` can also hold `credentials`.
    if let Some(home) = &home {
        for file in [
            ".gitconfig",
            ".config/git/config",
            ".config/git/ignore",
            ".config/git/attributes",
        ] {
            implicit_read(&mut p, home.join(file), "your git settings");
        }
    }
    p.read_write.extend(git_dir);

    // The session directory holds the gateway-routed MCP config.
    if adapter.session_dir_writable {
        p.read_write.push(session_dir.to_path_buf());
    } else {
        p.read_only.push(session_dir.to_path_buf());
    }
    // The agent's own state. Its location can come from the environment
    // (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`), so it is checked like the others.
    for (list, paths) in [
        (&mut p.read_only, &adapter.read_only),
        (&mut p.read_write, &adapter.read_write),
    ] {
        for path in paths {
            if let Some(link) = link_in(path.as_std_path(), &roots) {
                warnings.push(format!(
                    "sandbox: not granting access to {path} (the agent's state directory): {} is \
                     a symbolic link in a directory that agents can write; use --sandbox-write \
                     with the directory it leads to",
                    link.display()
                ));
            } else if is_sensitive(path.as_std_path(), home.as_deref()) {
                warnings.push(format!(
                    "sandbox: not granting access to {path} (the agent's state directory): it is \
                     or contains your home directory, the filesystem root or a place where \
                     credentials are kept; use --sandbox-write to grant it explicitly"
                ));
            } else if reaches_cgroups(path.as_std_path()) {
                warnings.push(format!(
                    "sandbox: not granting access to {path} (the agent's state directory): it \
                     reaches the cgroup file system, where the agent could lift its limits"
                ));
            } else {
                list.push(path.clone().into_std_path_buf());
            }
        }
    }

    for (list, flag, given) in [
        (&mut p.read_only, "--sandbox-read", &opts.read),
        (&mut p.read_write, "--sandbox-write", &opts.write),
    ] {
        for path in given {
            // A path the user names must exist: a typo would otherwise
            // surface as an unexplained denial inside the agent.
            let named = named(path);
            if let Some(link) = link_in(&named, &roots) {
                bail!(
                    "ENTANGLE-E0682: agent sandbox path {}: {} is a symbolic link in a directory \
                     that agents can write. Look where it leads, and give {flag} that path",
                    path.display(),
                    link.display()
                );
            }
            let abs = std::fs::canonicalize(path).map_err(|e| {
                anyhow::anyhow!(
                    "ENTANGLE-E0682: agent sandbox path {}: {flag} needs an existing path: {e}",
                    path.display()
                )
            })?;
            if overlaps_mount(&abs) {
                bail!(
                    "ENTANGLE-E0682: agent sandbox path {}: {flag}: it is, contains or lies in \
                     the cgroup file system, where the agent could lift its limits",
                    path.display()
                );
            }
            if is_sensitive(&abs, home.as_deref()) {
                warnings.push(format!(
                    "warning: {flag} {}: this is or contains your home directory, the \
                     filesystem root or a key directory; the agent can reach it",
                    abs.display()
                ));
            }
            // Resolved again when the sandbox is built, without a link that
            // was made since the check above.
            list.push(named);
        }
    }

    // After everything else, because it names only what is not readable yet.
    let readable = [p.read_only.as_slice(), &p.writable_roots()].concat();
    let (certificates, unreadable) = super::agent_ca::grants(
        |name| std::env::var_os(name).filter(|v| !v.is_empty()),
        &readable,
        &roots,
        home.as_deref(),
    );
    p.read_only.extend(certificates);
    warnings.extend(unreadable);

    if let Some(mb) = opts.max_memory_mb {
        p.limits.address_space_bytes = Some(mb.saturating_mul(1024 * 1024));
    }
    if let Some(n) = opts.max_open_files {
        p.limits.open_files = Some(n);
    }
    p.limits.cpu_time_secs = opts.limits.cpu_secs;
    p.limits.max_processes = opts.limits.processes;
    Ok((p, warnings))
}

/// Whether `path` leads to a control group file system.
fn reaches_cgroups(path: &Path) -> bool {
    std::fs::canonicalize(path).is_ok_and(|p| overlaps_mount(&p))
}

/// The outcome of [`engage`], for the session-start report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Engaged {
    /// `--no-sandbox`.
    Disabled,
    /// The plan that was applied (possibly degraded).
    Plan {
        /// What the host offered.
        plan: AgentPlan,
        /// The writable roots, for display.
        writable: Vec<PathBuf>,
    },
}

/// Engage the sandbox on `cmd` according to `opts`, or refuse.
///
/// - `--no-sandbox`: nothing is engaged.
/// - `--require-sandbox` on a host that cannot engage every layer (a
///   Landlock allowlist at ABI ≥ 3, the seccomp filter, `no_new_privs`, a
///   network namespace unless the network is open): `ENTANGLE-E0680`, the
///   agent is not started.
/// - Otherwise whatever the host offers is engaged; the caller prints the
///   report, which names every missing layer.
///
/// The limits of the session are announced here, and one that cannot be
/// enforced is a warning, or refused like a missing layer.
///
/// `egress` is `None` for an open network. The returned proxy has to live
/// until the agent has ended, and so has the control group.
pub(crate) fn engage(
    cmd: &mut std::process::Command,
    profile: Option<&AgentProfile>,
    opts: &SandboxOptions,
    egress: Option<EgressOptions>,
) -> Result<(Engaged, Option<EgressProxy>, Option<InvocationGroup>)> {
    let Some(profile) = profile.filter(|_| !opts.disabled) else {
        return Ok((Engaged::Disabled, None, None));
    };
    let mut plan = host_plan(opts.access);
    if opts.required {
        // On macOS an agent runs in a sandbox only when the user insists.
        plan = seatbelt_agent_plan(&host_support(), opts.access).unwrap_or(plan);
    }
    if opts.required && !plan.enforces_every_layer() {
        bail!(
            "ENTANGLE-E0680: --require-sandbox: this host cannot engage every layer of the agent \
             sandbox (Landlock ABI >= 3, seccomp, no_new_privs, a network namespace): {}; the \
             agent was not started. See `entangle doctor`",
            plan.describe()
        );
    }
    let memory = profile.limits.address_space_bytes;
    let group = opts.limits.engage(&plan, memory, opts.required)?;
    let entry = group.as_ref().map(|g| g.entry()).transpose()?;
    let (proxy, child) = match (egress, plan.egress.mode()) {
        (Some(options), Some(mode)) => Some(egress::start(options, mode)?),
        _ => None,
    }
    .unzip();
    // Refuses a plan that needs a proxy and has none.
    confine_agent_command(cmd, profile, &plan, child, entry)?;
    let engaged = Engaged::Plan {
        writable: if plan.filesystem_confined() {
            profile.writable_roots()
        } else {
            Vec::new()
        },
        plan,
    };
    Ok((engaged, proxy, group))
}

/// After a sandboxed agent exited with a non-zero status: one hint that a
/// sandbox denial may be the cause. Claude Code, for one, rewrites
/// `~/.claude.json` through a temporary file in the home directory, which
/// the allowlist does not permit; real agent sessions are untested here.
pub(crate) fn exit_hint(engaged: &Engaged, code: i32) -> Option<String> {
    let confined = matches!(engaged, Engaged::Plan { plan, .. } if plan.filesystem_confined());
    (code != 0 && confined).then(|| {
        format!(
            "note: the agent exited with status {code} inside the OS sandbox. If it failed on a \
             file it may not write, grant that path with --sandbox-write <path>, or run it with \
             --no-sandbox."
        )
    })
}

/// Print the sandbox status of a starting session on stderr.
pub(crate) fn report(engaged: &Engaged) {
    match engaged {
        Engaged::Disabled => {
            eprintln!(
                "warning: --no-sandbox: the agent runs WITHOUT the OS sandbox. It can read and \
                 write every file you can (keys and tokens in your home directory included), \
                 not only this project, and reach every host. Tool calls are still routed through the gateway."
            );
        }
        Engaged::Plan { plan, writable } => {
            if !plan.filesystem_confined() {
                eprintln!(
                    "warning: the agent's filesystem access is NOT confined on this host: it can \
                     read and write every file you can. Sandbox: {}. Use --require-sandbox to \
                     refuse to start in this state; see `entangle doctor`.",
                    plan.describe()
                );
                return;
            }
            let shown: Vec<String> = writable
                .iter()
                .map(|p| printable(&p.display().to_string()))
                .collect();
            eprintln!(
                "sandbox: {}; writable: {}",
                plan.describe(),
                shown.join(", ")
            );
            if plan.is_degraded() {
                eprintln!(
                    "warning: the agent sandbox is engaged with reduced isolation on this host \
                     (see the line above and `entangle doctor`)"
                );
            }
            eprintln!(
                "note: the sandbox is not a containment boundary. The agent has the environment \
                 variables it inherits, and programs that you run later can use what it wrote. \
                 See docs/agents.md."
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_dir_is_the_git_work_tree_but_never_home_or_root() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let repo = home.join("work/repo");
        let sub = repo.join("crates/x");
        std::fs::create_dir_all(&sub).unwrap();
        // No repository: the directory itself.
        assert_eq!(project_dir(&sub, Some(&home)), sub);
        std::fs::create_dir(repo.join(".git")).unwrap();
        assert_eq!(project_dir(&sub, Some(&home)), repo);
        assert_eq!(project_dir(&repo, Some(&home)), repo);
        // A dotfiles repository in the home directory does not widen it.
        std::fs::create_dir(home.join(".git")).unwrap();
        let other = home.join("notes");
        std::fs::create_dir(&other).unwrap();
        assert_eq!(project_dir(&other, Some(&home)), other);
        assert_eq!(project_dir(&home, Some(&home)), home);
        // Nor does one in a directory above the home directory.
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        assert_eq!(project_dir(&shared, Some(&home)), shared);
    }

    /// The project directory is writable for the agent, so it must not
    /// give away the home directory, credentials or the daemon's token.
    #[test]
    fn unsafe_project_directories_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let home = root.join("users/me");
        let state = home.join(".entangle");
        for d in [
            ".entangle/plugins/x",
            ".ssh/keys",
            ".kube",
            ".config/gh",
            ".config/nvim",
            "work/repo",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let elsewhere = root.join("vault");
        std::fs::create_dir_all(elsewhere.join("inner")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join(".gnupg")).unwrap();
        std::os::unix::fs::symlink(home.join(".ssh"), root.join("innocent")).unwrap();
        for (cwd, why) in [
            (PathBuf::from("/"), "the filesystem root"),
            (home.clone(), "it is your home directory"),
            (root.join("users"), "contains your home directory"),
            (root.clone(), "contains your home directory"),
            (state.clone(), "it is "),
            (state.join("plugins/x"), "lies in "),
            (home.join(".ssh"), "it is "),
            (home.join(".ssh/keys"), "lies in "),
            (home.join(".kube"), "it is "),
            // Contains `gh`'s token.
            (home.join(".config"), "contains "),
            // Through symbolic links, in both directions.
            (root.join("innocent/keys"), "lies in "),
            (elsewhere.join("inner"), "lies in "),
        ] {
            let err = checked_project_dir(&cwd, Some(&home), &state)
                .expect_err(&cwd.display().to_string())
                .to_string();
            assert!(err.contains("ENTANGLE-E0683"), "{err}");
            assert!(err.contains(why), "{}: {err}", cwd.display());
            // The remedies that work; more writable paths are not one.
            assert!(err.contains("--no-sandbox"), "{err}");
            assert!(!err.contains("--sandbox-write"), "{err}");
        }
        for ok in [home.join("work/repo"), home.join(".config/nvim")] {
            assert_eq!(
                checked_project_dir(&ok, Some(&home), &state).unwrap(),
                ok,
                "an ordinary project"
            );
        }
        // Entanglement's state outside the home directory.
        let state = root.join("state");
        std::fs::create_dir_all(state.join("sub")).unwrap();
        for cwd in [&state, &state.join("sub")] {
            assert!(checked_project_dir(cwd, None, &state).is_err());
        }
    }

    /// `CODEX_HOME` or `CLAUDE_CONFIG_DIR` can name any directory.
    #[test]
    fn agent_state_that_is_the_home_directory_is_not_granted() {
        let Some(home) = canonical_home() else { return };
        let dir = tempfile::tempdir().unwrap();
        let (cwd, session) = (dir.path().join("proj"), dir.path().join("sess"));
        std::fs::create_dir(&cwd).unwrap();
        std::fs::create_dir(&session).unwrap();
        let adapter = SandboxPaths {
            read_write: vec![camino::Utf8PathBuf::from_path_buf(home.clone()).unwrap()],
            ..SandboxPaths::default()
        };
        let (p, warnings) = build_profile(
            Path::new("/bin/sh"),
            &cwd,
            &session,
            &adapter,
            &SandboxOptions::default(),
            &[],
        )
        .unwrap();
        assert!(!p.read_write.contains(&home));
        assert!(
            warnings.iter().any(|w| w.contains("state directory")),
            "{warnings:?}"
        );
    }

    /// A main repository with a linked work tree, laid out as
    /// `git worktree add` does. Returns (root, main .git, work tree).
    fn worktree_fixture(root: &Path) -> (PathBuf, PathBuf) {
        let main_git = root.join("main/.git");
        let wt_meta = main_git.join("worktrees/wt");
        std::fs::create_dir_all(&wt_meta).unwrap();
        std::fs::create_dir_all(main_git.join("objects")).unwrap();
        std::fs::create_dir_all(main_git.join("refs")).unwrap();
        std::fs::write(main_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(wt_meta.join("commondir"), "../..\n").unwrap();
        let wt = root.join("wt");
        std::fs::create_dir(&wt).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", wt_meta.display())).unwrap();
        std::fs::write(
            wt_meta.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        (main_git, wt)
    }

    #[test]
    fn linked_worktree_finds_the_main_git_dir() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let (main_git, wt) = worktree_fixture(&root);
        assert_eq!(linked_worktree_git_dir(&wt, None), Some(main_git));
        // Not a work tree, but a link to the file of one.
        let linked = root.join("linked");
        std::fs::create_dir(&linked).unwrap();
        std::os::unix::fs::symlink(wt.join(".git"), linked.join(".git")).unwrap();
        assert_eq!(linked_worktree_git_dir(&linked, None), None);
        // A FIFO is not waited for.
        let fifo = root.join("fifo");
        std::fs::create_dir(&fifo).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(fifo.join(".git"))
            .status();
        assert!(made.unwrap().success());
        assert_eq!(linked_worktree_git_dir(&fifo, None), None);
        // An ordinary repository (a `.git` directory) and no repository.
        assert_eq!(linked_worktree_git_dir(&root.join("main"), None), None);
        assert_eq!(linked_worktree_git_dir(&root, None), None);
    }

    /// Finding: a `.git` file written by an earlier session's agent named
    /// any directory as the "common dir" and the next session granted it
    /// read-write.
    #[test]
    fn a_crafted_git_file_grants_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();

        // 1. commondir pointing at the home directory.
        let evil = root.join("evil");
        std::fs::create_dir_all(&evil).unwrap();
        let proj = root.join("proj");
        std::fs::create_dir(&proj).unwrap();
        std::fs::write(evil.join("commondir"), format!("{}\n", home.display())).unwrap();
        std::fs::write(
            evil.join("gitdir"),
            format!("{}\n", proj.join(".git").display()),
        )
        .unwrap();
        std::fs::write(proj.join(".git"), format!("gitdir: {}\n", evil.display())).unwrap();
        assert_eq!(linked_worktree_git_dir(&proj, Some(&home)), None);

        // 2. Even a home directory that looks like a git dir (dotfiles repo)
        //    with a matching worktrees/ entry is never granted.
        for d in ["objects", "refs", "worktrees/x"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::write(home.join("HEAD"), "x").unwrap();
        let meta = home.join("worktrees/x");
        std::fs::write(meta.join("commondir"), "../..\n").unwrap();
        std::fs::write(
            meta.join("gitdir"),
            format!("{}\n", proj.join(".git").display()),
        )
        .unwrap();
        std::fs::write(proj.join(".git"), format!("gitdir: {}\n", meta.display())).unwrap();
        assert_eq!(linked_worktree_git_dir(&proj, Some(&home)), None);

        // 3. A real layout whose back-pointer names another work tree.
        let (_, wt) = worktree_fixture(&root);
        let meta = root.join("main/.git/worktrees/wt");
        std::fs::write(
            meta.join("gitdir"),
            format!("{}\n", proj.join(".git").display()),
        )
        .unwrap();
        assert_eq!(linked_worktree_git_dir(&wt, Some(&home)), None);

        // 4. A common dir that is not a git directory.
        let (main_git, wt2) = {
            let r2 = root.join("r2");
            std::fs::create_dir(&r2).unwrap();
            worktree_fixture(&r2)
        };
        std::fs::remove_dir(main_git.join("objects")).unwrap();
        assert_eq!(linked_worktree_git_dir(&wt2, Some(&home)), None);
    }

    #[test]
    fn sensitive_roots_cover_home_root_and_key_directories() {
        let home = Path::new("/nonexistent-home/u");
        for p in [
            "/",
            "/nonexistent-home",
            "/nonexistent-home/u",
            "/nonexistent-home/u/.ssh",
            "/nonexistent-home/u/.entangle",
            "/nonexistent-home/u/.aws",
            "/nonexistent-home/u/.gnupg",
            "/nonexistent-home/u/.kube",
            "/nonexistent-home/u/.docker",
            "/nonexistent-home/u/.config",
        ] {
            assert!(is_sensitive(Path::new(p), Some(home)), "{p}");
        }
        for p in [
            "/usr/bin",
            "/nonexistent-home/u/.local/bin",
            "/nonexistent-home/u/proj",
        ] {
            assert!(!is_sensitive(Path::new(p), Some(home)), "{p}");
        }
    }

    #[test]
    fn a_session_in_the_root_or_home_directory_is_refused() {
        let sess = tempfile::tempdir().unwrap();
        let adapter = SandboxPaths::default();
        let err = build_profile(
            Path::new("/bin/sh"),
            Path::new("/"),
            sess.path(),
            &adapter,
            &SandboxOptions::default(),
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0683"), "{err}");
        assert!(err.to_string().contains("--no-sandbox"), "{err}");
        if let Some(home) = canonical_home() {
            let err = build_profile(
                Path::new("/bin/sh"),
                &home,
                sess.path(),
                &adapter,
                &SandboxOptions::default(),
                &[],
            )
            .unwrap_err();
            assert!(err.to_string().contains("home directory"), "{err}");
        }
    }

    /// Nothing in the default profile reads or writes the home directory as
    /// a whole, the root, or a key directory.
    #[test]
    fn default_profile_grants_no_sensitive_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let (cwd, session) = (root.join("proj"), root.join("sess"));
        std::fs::create_dir(&cwd).unwrap();
        std::fs::create_dir(&session).unwrap();
        let (p, _) = build_profile(
            Path::new("/bin/sh"),
            &cwd,
            &session,
            &SandboxPaths::default(),
            &SandboxOptions::default(),
            &[],
        )
        .unwrap();
        let home = canonical_home();
        for g in p.read_only.iter().chain(&p.read_write) {
            assert!(!is_sensitive(g, home.as_deref()), "granted {}", g.display());
        }
    }

    #[test]
    fn profile_carries_session_adapter_and_user_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let (cwd, session, state, extra) = (
            root.join("proj"),
            root.join("sess"),
            root.join("state"),
            root.join("extra"),
        );
        for d in [&cwd, &session, &state, &extra] {
            std::fs::create_dir(d).unwrap();
        }
        let adapter = SandboxPaths {
            read_write: vec![camino::Utf8PathBuf::from_path_buf(state.clone()).unwrap()],
            ..SandboxPaths::default()
        };
        let opts = SandboxOptions {
            write: vec![extra.clone()],
            max_memory_mb: Some(8),
            ..SandboxOptions::default()
        };
        let (p, _) =
            build_profile(Path::new("/bin/sh"), &cwd, &session, &adapter, &opts, &[]).unwrap();
        assert_eq!(p.project_dir, cwd);
        assert!(p.read_write.contains(&state) && p.read_write.contains(&extra));
        // The session config is read-only unless the adapter writes there.
        assert!(p.read_only.contains(&session) && !p.read_write.contains(&session));
        assert_eq!(p.limits.address_space_bytes, Some(8 * 1024 * 1024));

        let codex = SandboxPaths {
            session_dir_writable: true,
            ..SandboxPaths::default()
        };
        let (p, _) = build_profile(
            Path::new("/bin/sh"),
            &cwd,
            &session,
            &codex,
            &Default::default(),
            &[],
        )
        .unwrap();
        assert!(p.read_write.contains(&session));

        let bad = SandboxOptions {
            read: vec![root.join("missing")],
            ..SandboxOptions::default()
        };
        let err =
            build_profile(Path::new("/bin/sh"), &cwd, &session, &adapter, &bad, &[]).unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0682"), "{err}");
        assert!(err.to_string().contains("--sandbox-read"), "{err}");
    }

    /// A directory with a project, an ordinary directory and a directory
    /// `tools` with the link `current` -> `v1`.
    fn linked_tools() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        for d in ["proj/.git", "sess", "own", "tools/v1/bin"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        std::os::unix::fs::symlink("v1", base.join("tools/current")).unwrap();
        (dir, base)
    }

    /// The state directory stands for every path that the user did not name.
    fn profile_with(
        base: &Path,
        state: &Path,
        opts: &SandboxOptions,
        others: &[PathBuf],
    ) -> (AgentProfile, Vec<String>) {
        let adapter = SandboxPaths {
            read_only: vec![camino::Utf8PathBuf::from_path_buf(state.to_owned()).unwrap()],
            ..SandboxPaths::default()
        };
        let program = Path::new("/bin/sh");
        let (cwd, session) = (base.join("proj"), base.join("sess"));
        build_profile(program, &cwd, &session, &adapter, opts, others).unwrap()
    }

    /// Links in a directory that this session or another one can write are not
    /// followed, and the session starts without what they lead to.
    #[test]
    fn a_link_that_any_agent_could_make_is_left_out() {
        let (_dir, base) = linked_tools();
        let tools = base.join("tools");
        let linked = tools.join("current/bin");
        let writes = |dir: &Path| SandboxOptions {
            write: vec![dir.to_owned()],
            ..SandboxOptions::default()
        };
        let none = SandboxOptions::default();
        for (opts, others, granted) in [
            (&none, vec![], true),
            (&none, vec![base.join("own")], true),
            (&writes(&base.join("own")), vec![], true),
            (&writes(&tools), vec![], false),
            (&none, vec![tools.clone()], false),
        ] {
            let (p, warnings) = profile_with(&base, &linked, opts, &others);
            assert_eq!(
                p.read_only.contains(&linked),
                granted,
                "{opts:?} {others:?}"
            );
            let named = "tools/current is a symbolic link";
            let warned = warnings.iter().any(|w| w.contains(named));
            assert_eq!(warned, !granted, "{warnings:?}");
            // The sandbox comes to the same answer.
            let plan = host_plan(AgentAccess {
                open_network: true,
                unix_sockets: false,
            });
            let mut cmd = std::process::Command::new("/bin/sh");
            confine_agent_command(&mut cmd, &p, &plan, None, None).unwrap();
        }
    }

    #[test]
    fn an_executable_behind_a_link_of_an_agent_is_refused() {
        let (_dir, base) = linked_tools();
        let tool = base.join("own/tool");
        std::fs::write(&tool, "").unwrap();
        let program = base.join("proj/agent");
        std::os::unix::fs::symlink(&tool, &program).unwrap();
        let build = |program: &Path, others: &[PathBuf]| {
            let (cwd, session) = (base.join("proj"), base.join("sess"));
            let adapter = SandboxPaths::default();
            build_profile(
                program,
                &cwd,
                &session,
                &adapter,
                &Default::default(),
                others,
            )
        };
        let err = build(&program, &[]).unwrap_err().to_string();
        assert!(err.contains("ENTANGLE-E0682"), "{err}");
        assert!(err.contains(&format!("--bin {}", tool.display())), "{err}");
        build(&tool, &[]).unwrap();
        let forged = base.join("own/v2\nnote: forged");
        std::fs::write(&forged, "").unwrap();
        let link = base.join("proj/forged");
        std::os::unix::fs::symlink(&forged, &link).unwrap();
        let err = build(&link, &[]).unwrap_err().to_string();
        assert!(err.contains(r"--bin ") && !err.contains('\n'), "{err}");
        // The user's own link, until an agent could have made it.
        let users = base.join("tools/agent");
        std::os::unix::fs::symlink(&tool, &users).unwrap();
        build(&users, &[]).unwrap();
        assert!(build(&users, &[base.join("tools")]).is_err());
    }

    #[test]
    fn resolve_program_matches_spawn_lookup() {
        assert!(resolve_program(Path::new("sh")).is_some_and(|p| p.is_absolute()));
        assert!(resolve_program(Path::new("/bin/sh")).is_some());
        assert!(resolve_program(Path::new("entangle-no-such-agent-binary")).is_none());
        assert!(resolve_program(Path::new("./no/such/file")).is_none());
    }
}
