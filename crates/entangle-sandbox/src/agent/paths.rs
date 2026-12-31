//! The files and directories of an agent session, resolved on this host.

use std::path::{Path, PathBuf};

use super::{
    program_link, resolve_outside, temp_dirs, AgentProfile, AgentSandboxError,
    AGENT_SYSTEM_DEVICES, AGENT_SYSTEM_READ_EXEC, AGENT_SYSTEM_READ_WRITE,
};
use crate::profile::{Network, SandboxProfile};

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

/// The allowlist for `profile`, expressed as a [`SandboxProfile`] so that
/// the Landlock ruleset builder of the native path is reused unchanged. Every
/// path is canonical and exists (the builder treats profile paths as
/// required).
///
/// No path of it, not even a system directory, reaches a control group file
/// system: there the agent could lift the limits of its session, or leave its
/// group.
pub(crate) fn granted(profile: &AgentProfile) -> Result<SandboxProfile, AgentSandboxError> {
    granted_outside(profile, crate::cgroup::overlaps_mount)
}

/// `cgroups` tells whether a resolved path reaches the control groups.
fn granted_outside(
    profile: &AgentProfile,
    cgroups: impl Fn(&Path) -> bool,
) -> Result<SandboxProfile, AgentSandboxError> {
    let outside = |named: &Path, real: PathBuf| {
        if cgroups(&real) {
            return Err(AgentSandboxError::Path {
                path: named.to_path_buf(),
                reason: "it is, contains or lies in the cgroup file system, where the agent could \
                         lift its limits"
                    .into(),
            });
        }
        Ok(real)
    };
    // The entries that exist, resolved.
    let system = |paths: &[&str]| -> Result<Vec<PathBuf>, AgentSandboxError> {
        paths
            .iter()
            .map(Path::new)
            .filter_map(|path| Some((path, existing(path)?)))
            .map(|(path, real)| outside(path, real))
            .collect()
    };
    // What the agent of an earlier session could write: a link there is not
    // followed to a grant.
    let roots = profile.link_roots();
    if let Some((link, real)) = program_link(&profile.program, &roots) {
        return Err(AgentSandboxError::Path {
            path: profile.program.clone(),
            reason: format!(
                "{} is a symbolic link in a directory that agents can write, and it leads out of \
                 that directory to {}. If this is the agent's executable, name it with that path",
                link.display(),
                real.display()
            ),
        });
    }
    let program = required(&profile.program, "agent executable")?;
    let project = required(&profile.project_dir, "project directory")?;
    let project = outside(&profile.project_dir, project)?;
    let mut p = SandboxProfile::new(program).network(Network::Open);
    p.resolved = true;
    let mut rx = system(AGENT_SYSTEM_READ_EXEC)?;
    let mut rw: Vec<PathBuf> = vec![project.clone()];
    rw.extend(system(AGENT_SYSTEM_READ_WRITE)?);
    for path in temp_dirs(&roots) {
        if let Some(real) = existing(&path) {
            rw.push(outside(&path, real)?);
        }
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
            // Resolved once: between a check and a second look at the path, a
            // program of an earlier session could change it.
            match resolve_outside(path, &roots) {
                Ok(real) if real.exists() => list.push(outside(path, real)?),
                Ok(_) => {}
                Err(link) => {
                    return refuse(format!(
                        "{} is a symbolic link in a directory that agents can write; name the \
                         directory it leads to",
                        link.display()
                    ))
                }
            }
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
    p.devices.extend(system(AGENT_SYSTEM_DEVICES)?);
    Ok(p)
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
        let lp = granted(&ap).unwrap();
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

    /// Neither what the user named nor what every agent gets.
    #[test]
    fn no_entry_of_the_allowlist_reaches_a_control_group_mount() {
        let dir = || tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let (project, read, write) = (dir(), dir(), dir());
        let ap = AgentProfile::new("/bin/sh", project.path())
            .read_only(read.path())
            .read_write(write.path());
        granted_outside(&ap, |_| false).unwrap();
        for entry in ["/tmp", "/var/tmp", "/dev/shm", "/usr", "/dev/pts"]
            .iter()
            .map(Path::new)
            .chain([project.path(), read.path(), write.path()])
        {
            let Some(real) = existing(entry) else {
                continue;
            };
            let mount = real.join("groups");
            let err = granted_outside(&ap, |p| mount.starts_with(p))
                .unwrap_err()
                .to_string();
            let start = format!("ENTANGLE-E0682: agent sandbox path {}:", entry.display());
            assert!(err.starts_with(&start), "{err}");
            assert!(err.contains("cgroup file system"), "{err}");
        }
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
                let err = granted(&profile).unwrap_err().to_string();
                assert!(err.starts_with("ENTANGLE-E0682"), "{err}");
                assert!(err.contains("symbolic link"), "{err}");
            }
        }
        // Nor in a directory that another session could write.
        let mut profile =
            AgentProfile::new("/bin/sh", project.path()).read_only(state.path().join("link"));
        granted(&profile).unwrap();
        profile.agent_writable = vec![state.path().to_path_buf()];
        assert!(granted(&profile).is_err());
        assert!(
            granted(&AgentProfile {
                read_only: Vec::new(),
                ..profile.clone()
            })
            .unwrap()
            .read_exec
            .iter()
            .all(|p| !p.starts_with(state.path())),
            "it is not granted"
        );
        // Nor to the directory of a program.
        profile.read_only.clear();
        profile.program = state.path().join("sh");
        std::os::unix::fs::symlink("/bin/sh", &profile.program).unwrap();
        let err = granted(&profile).unwrap_err().to_string();
        assert!(err.starts_with("ENTANGLE-E0682"), "{err}");
        assert!(err.contains("leads out of"), "{err}");

        // Nor does the ruleset follow one that is made after that.
        #[cfg(target_os = "linux")]
        if let Some(abi) = crate::linux::landlock::abi_version() {
            let late = state.path().join("late");
            std::fs::create_dir(&late).unwrap();
            let p = AgentProfile::new("/bin/sh", project.path()).read_only(&late);
            let lp = granted(&p).unwrap();
            let build = || crate::linux::landlock::build_ruleset(&lp, abi, None, false);
            build().unwrap();
            std::fs::remove_dir(&late).unwrap();
            std::os::unix::fs::symlink(outside.path(), &late).unwrap();
            assert!(build().is_err());
        }
        // The user's own link to a state directory is followed.
        let link = outside.path().join("state");
        std::os::unix::fs::symlink(state.path(), &link).unwrap();
        let p = AgentProfile::new("/bin/sh", project.path()).read_write(&link);
        let real = std::fs::canonicalize(state.path()).unwrap();
        assert!(granted(&p).unwrap().read_write.contains(&real));
    }

    #[test]
    fn relative_and_missing_required_paths_are_e0682() {
        let err = granted(&AgentProfile::new("sh", "/tmp")).unwrap_err();
        assert!(err.to_string().starts_with("ENTANGLE-E0682"), "{err}");
        let err = granted(&AgentProfile::new("/bin/sh", "/no/such/project")).unwrap_err();
        assert!(err.to_string().contains("project directory"), "{err}");
        let err = granted(&AgentProfile::new("/bin/sh", "/tmp").read_only("rel")).unwrap_err();
        assert!(err.to_string().contains("absolute"), "{err}");
    }
}
