//! Child-side engagement of the agent-session sandbox (see [`crate::agent`]).
//!
//! Same discipline as the native-plugin path in the parent module: every
//! allocation happens in [`confine`] (the parent); the `pre_exec` hook runs
//! [`AgentChildSetup::run`], which only issues raw syscalls on data prepared
//! there.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use super::{cloexec_inherited_fds, set_rlimit};
use crate::agent::{
    link_in, temp_dirs, AgentFilesystem, AgentPlan, AgentProfile, AgentSandboxError,
    AGENT_SYSTEM_DEVICES, AGENT_SYSTEM_READ_EXEC, AGENT_SYSTEM_READ_WRITE,
};
use crate::egress::{EgressChild, EgressEnforcement};
use crate::linux::listener::Listeners;
use crate::linux::{caps, landlock, seccomp, userns};
use crate::profile::{Network, ResourceLimits, SandboxProfile};

/// Pre-built state the forked child consumes.
struct AgentChildSetup {
    limits: ResourceLimits,
    no_new_privs: bool,
    userns: Option<userns::IdMaps>,
    /// The listeners of the egress proxy, to open inside the namespace.
    listeners: Option<Listeners>,
    landlock: Option<OwnedFd>,
    seccomp: Option<seccomp::Filter>,
}

impl AgentChildSetup {
    /// Engage the sandbox on the calling process.
    ///
    /// Runs in the forked child between `fork` and `exec`. Async-signal-safe:
    /// only raw syscalls on fields built by the parent; no allocation, no
    /// locks. The first failure aborts the spawn.
    fn run(&self) -> io::Result<()> {
        set_rlimit(libc::RLIMIT_CORE, 0, 0)?;
        if let Some(bytes) = self.limits.address_space_bytes {
            set_rlimit(libc::RLIMIT_AS, bytes, bytes)?;
        }
        if let Some(secs) = self.limits.cpu_time_secs {
            set_rlimit(libc::RLIMIT_CPU, secs, secs.saturating_add(1))?;
        }
        cloexec_inherited_fds()?;
        if let Some(n) = self.limits.open_files {
            set_rlimit(libc::RLIMIT_NOFILE, n, n)?;
        }
        if let Some(maps) = &self.userns {
            // SAFETY: we are the single-threaded forked child.
            unsafe { userns::enter(maps)? };
        }
        if let Some(listeners) = &self.listeners {
            // SAFETY: forked child, inside the namespace it just entered,
            // before it gives up the capabilities it has there.
            unsafe { listeners.open()? };
        }
        if self.no_new_privs {
            // SAFETY: forked child, before exec.
            unsafe { caps::drop_all()? };
            // SAFETY: integer-only prctl.
            let r = unsafe {
                libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            if r != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if let Some(ruleset) = &self.landlock {
            // SAFETY: forked child, after NO_NEW_PRIVS, Landlock ruleset fd.
            unsafe { landlock::restrict_self(ruleset.as_raw_fd())? };
        }
        if let Some(filter) = &self.seccomp {
            // SAFETY: forked child, after NO_NEW_PRIVS; the program lives in
            // `self`, which outlives the call.
            unsafe { filter.install()? };
        }
        Ok(())
    }
}

fn existing(p: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(p).ok()
}

fn required(p: &Path, what: &str) -> Result<PathBuf, AgentSandboxError> {
    if !p.is_absolute() {
        return Err(AgentSandboxError::Path {
            path: p.to_path_buf(),
            reason: format!("the {what} must be an absolute path"),
        });
    }
    std::fs::canonicalize(p).map_err(|e| AgentSandboxError::Path {
        path: p.to_path_buf(),
        reason: format!("the {what} cannot be resolved: {e}"),
    })
}

/// The Landlock allowlist for `profile`, expressed as a [`SandboxProfile`]
/// so the ruleset builder of the native path is reused unchanged. Every path
/// is canonical and exists (the builder treats profile paths as required).
pub(crate) fn landlock_profile(
    profile: &AgentProfile,
) -> Result<SandboxProfile, AgentSandboxError> {
    let program = required(&profile.program, "agent executable")?;
    let project = required(&profile.project_dir, "project directory")?;
    let mut p = SandboxProfile::new(program).network(Network::Open);
    let mut rx: Vec<PathBuf> = Vec::new();
    let mut rw: Vec<PathBuf> = vec![project.clone()];
    rx.extend(
        AGENT_SYSTEM_READ_EXEC
            .iter()
            .filter_map(|s| existing(Path::new(s))),
    );
    rw.extend(
        AGENT_SYSTEM_READ_WRITE
            .iter()
            .filter_map(|s| existing(Path::new(s))),
    );
    rw.extend(temp_dirs(&project).iter().filter_map(|t| existing(t)));
    // What the agent of an earlier session could write: a link there is not
    // followed to a grant.
    let mut roots = rw.clone();
    for path in &profile.read_write {
        roots.extend(existing(path));
    }
    for (list, paths) in [
        (&mut rx, &profile.read_only),
        (&mut rw, &profile.read_write),
    ] {
        for path in paths {
            let refuse = |reason: String| {
                Err(AgentSandboxError::Path {
                    path: path.clone(),
                    reason,
                })
            };
            if !path.is_absolute() {
                return refuse("sandbox paths must be absolute".into());
            }
            if let Some(link) = link_in(path, &roots) {
                return refuse(format!(
                    "{} is a symbolic link in a directory that agents can write; name the \
                     directory it leads to",
                    link.display()
                ));
            }
            list.extend(existing(path));
        }
    }
    // A writable tree is also readable and executable: the agent builds and
    // runs code in the project and in temporary directories. Rules on the
    // same path are unioned by the kernel.
    for path in &rw {
        p.read_exec.push(path.clone());
        p.read_write.push(path.clone());
    }
    p.read_exec.extend(rx);
    p.devices.extend(
        AGENT_SYSTEM_DEVICES
            .iter()
            .filter_map(|s| existing(Path::new(s))),
    );
    Ok(p)
}

/// See [`crate::agent::confine_agent_command`].
pub(crate) fn confine(
    cmd: &mut Command,
    profile: &AgentProfile,
    plan: &AgentPlan,
    egress: Option<EgressChild>,
) -> Result<(), AgentSandboxError> {
    if !plan.engages_anything() {
        return Ok(());
    }
    // Inside the namespace the agent may listen and connect as it likes.
    let tcp_only = plan.egress == EgressEnforcement::LandlockPort;
    let ports: Vec<u16> = egress
        .iter()
        .flat_map(|e| std::iter::once(e.proxy_port).chain(e.gateway_port))
        .collect();
    let landlock = match &plan.filesystem {
        AgentFilesystem::Landlock { abi } => {
            let lp = landlock_profile(profile)?;
            Some(
                landlock::build_ruleset(
                    &lp,
                    *abi,
                    tcp_only.then_some(ports.as_slice()),
                    plan.scopes,
                )
                .map_err(|e| AgentSandboxError::Setup(e.to_string()))?,
            )
        }
        AgentFilesystem::NotConfined { .. } => None,
    };
    let seccomp = if plan.seccomp {
        Some(
            seccomp::agent::filter(seccomp::agent::AgentSockets {
                unix: plan.unix_sockets,
                tcp_only,
            })
            .ok_or_else(|| {
                AgentSandboxError::Setup("no syscall table for this architecture".into())
            })?,
        )
    } else {
        None
    };
    let setup = Arc::new(AgentChildSetup {
        limits: profile.limits.clone(),
        no_new_privs: plan.no_new_privs,
        userns: (plan.egress == EgressEnforcement::Namespace).then(userns::IdMaps::identity),
        listeners: egress.and_then(|e| e.listeners),
        landlock,
        seccomp,
    });
    // SAFETY: `AgentChildSetup::run` is async-signal-safe (raw syscalls on
    // data prepared above; no allocation, no locks), which is the contract
    // `pre_exec` requires in a possibly multi-threaded parent.
    unsafe {
        cmd.pre_exec(move || setup.run());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_allowlist_makes_the_project_and_temp_dirs_writable_and_nothing_in_home() {
        let project = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let ap = AgentProfile::new("/bin/sh", project.path())
            .read_write(state.path())
            .read_write("/definitely/not/here/entangle")
            .read_only("/also/not/here");
        let lp = landlock_profile(&ap).unwrap();
        let project = std::fs::canonicalize(project.path()).unwrap();
        let state = std::fs::canonicalize(state.path()).unwrap();
        assert!(lp.read_write.contains(&project));
        assert!(lp.read_write.contains(&state));
        assert!(lp.read_write.contains(&PathBuf::from("/tmp")));
        // Writable trees are executable too.
        assert!(lp.read_exec.contains(&project));
        // Missing optional paths are skipped, not errors.
        assert!(lp
            .read_write
            .iter()
            .chain(&lp.read_exec)
            .all(|p| p.exists()));
        // The home directory is never granted as a whole.
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            if home != Path::new("/") {
                assert!(!lp.read_write.contains(&home) && !lp.read_exec.contains(&home));
            }
        }
        assert_eq!(
            lp.network,
            Network::Open,
            "name resolution files must be readable"
        );
    }

    /// A path in a directory that agents can write may have been replaced by
    /// a link since the user chose it.
    #[test]
    fn a_grant_does_not_follow_a_link_that_an_agent_can_make() {
        let project = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let outside = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        for dir in [project.path(), state.path()] {
            std::os::unix::fs::symlink(outside.path(), dir.join("link")).unwrap();
            let base = || AgentProfile::new("/bin/sh", project.path()).read_write(state.path());
            for profile in [
                base().read_write(dir.join("link")),
                base().read_only(dir.join("link")),
            ] {
                let err = landlock_profile(&profile).unwrap_err().to_string();
                assert!(err.starts_with("ENTANGLE-E0682"), "{err}");
                assert!(err.contains("symbolic link"), "{err}");
            }
        }
        // The user's own link to a state directory is followed.
        let link = outside.path().join("state");
        std::os::unix::fs::symlink(state.path(), &link).unwrap();
        let p = AgentProfile::new("/bin/sh", project.path()).read_write(&link);
        let real = std::fs::canonicalize(state.path()).unwrap();
        assert!(landlock_profile(&p).unwrap().read_write.contains(&real));
    }

    #[test]
    fn relative_and_missing_required_paths_are_e0682() {
        let err = landlock_profile(&AgentProfile::new("sh", "/tmp")).unwrap_err();
        assert!(err.to_string().starts_with("ENTANGLE-E0682"), "{err}");
        let err = landlock_profile(&AgentProfile::new("/bin/sh", "/no/such/project")).unwrap_err();
        assert!(err.to_string().contains("project directory"), "{err}");
        let err =
            landlock_profile(&AgentProfile::new("/bin/sh", "/tmp").read_only("rel")).unwrap_err();
        assert!(err.to_string().contains("absolute"), "{err}");
    }
}
