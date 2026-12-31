//! bubblewrap fallback: render a [`SandboxProfile`] as a `bwrap` argv.
//!
//! Used on Linux hosts without Landlock, and for plugins without network on
//! hosts whose Landlock does not restrict truncation (ABI < 3). bubblewrap confines by construction:
//! the child gets a fresh mount namespace in which only the bind-mounted
//! allowlist exists, plus fresh user/PID/IPC/UTS/cgroup namespaces and — unless
//! the network is granted — a fresh network namespace.
//!
//! The environment is not passed with `--setenv`: the `bwrap` process itself
//! is started with a cleared environment holding only the profile's entries,
//! which it hands to the child unchanged (works on every bwrap version, unlike
//! `--clearenv`).

use std::ffi::OsString;
use std::path::Path;

use crate::profile::{
    Network, SandboxProfile, LINUX_NETWORK_READ_ONLY, LINUX_SYSTEM_READ_EXEC,
    LINUX_SYSTEM_READ_ONLY,
};

/// Build the arguments that follow `bwrap` for `profile`.
///
/// `exists` decides which optional system paths are present on this host
/// (pass `|p| p.exists()`; tests pass a fixed set). Profile-named paths are
/// always bound — a missing one makes `bwrap` fail, which is the right
/// outcome for a storage scope that does not exist.
///
/// `seccomp_fd` is a descriptor from which `bwrap` reads a filter that it
/// installs right before it executes the program.
pub fn bwrap_args(
    profile: &SandboxProfile,
    exists: &dyn Fn(&Path) -> bool,
    seccomp_fd: Option<i32>,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = Vec::new();
    let mut push = |items: &[&str]| a.extend(items.iter().map(OsString::from));
    push(&["--die-with-parent", "--new-session", "--unshare-all"]);
    if profile.network != Network::None {
        push(&["--share-net"]);
    }
    push(&[
        "--cap-drop",
        "ALL",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]);
    if let Some(fd) = seccomp_fd {
        push(&["--seccomp", &fd.to_string()]);
    }

    let mut bind_at = |flag: &str, from: &Path, to: &Path| {
        a.push(flag.into());
        a.push(from.as_os_str().to_owned());
        a.push(to.as_os_str().to_owned());
    };
    let mut bind = |flag: &str, p: &Path| bind_at(flag, p, p);

    if profile.system_paths {
        // `--dev` already provides null/zero/random/urandom.
        let system = LINUX_SYSTEM_READ_EXEC
            .iter()
            .chain(LINUX_SYSTEM_READ_ONLY.iter())
            .chain(
                if profile.network != Network::None {
                    LINUX_NETWORK_READ_ONLY
                } else {
                    &[]
                }
                .iter(),
            )
            .map(Path::new)
            .filter(|p| !p.starts_with("/dev"));
        for p in system {
            if exists(p) {
                bind("--ro-bind", p);
            }
        }
    }
    for p in &profile.read_exec {
        bind("--ro-bind", p);
    }
    for p in &profile.read_only {
        bind("--ro-bind", p);
    }
    for p in &profile.read_write {
        bind("--bind", p);
    }
    // `--bind` mounts are nodev; device grants need `--dev-bind`.
    for p in &profile.devices {
        bind("--dev-bind", p);
    }
    bind("--ro-bind", &profile.program);
    for (granted, link) in &profile.aliases {
        if profile.read_write.contains(granted) {
            bind_at("--bind", granted, link);
        }
    }

    a.push("--chdir".into());
    a.push(
        profile
            .cwd
            .as_deref()
            .unwrap_or(Path::new("/"))
            .as_os_str()
            .to_owned(),
    );
    a.push("--".into());
    a.push(profile.program.as_os_str().to_owned());
    a.extend(profile.args.iter().cloned());
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strs(v: &[OsString]) -> Vec<&str> {
        v.iter().map(|s| s.to_str().unwrap()).collect()
    }

    fn present(p: &Path) -> bool {
        matches!(
            p.to_str(),
            Some("/usr/lib") | Some("/lib64") | Some("/etc/ld.so.cache") | Some("/etc/resolv.conf")
        )
    }

    /// Position of the `flag src dst` triple binding `path`, if any.
    fn bound(args: &[&str], flag: &str, path: &str) -> bool {
        args.windows(3)
            .any(|w| w[0] == flag && w[1] == path && w[2] == path)
    }

    #[test]
    fn no_network_profile_unshares_everything() {
        let p = SandboxProfile::new("/opt/p/plugin")
            .arg("--serve")
            .read_write("/var/lib/entangle/data/p")
            .read_only("/opt/p/assets");
        let args = bwrap_args(&p, &present, None);
        let s = strs(&args);
        assert_eq!(
            &s[..3],
            &["--die-with-parent", "--new-session", "--unshare-all"]
        );
        assert!(!s.contains(&"--share-net"), "{s:?}");
        assert!(s.windows(2).any(|w| w == ["--cap-drop", "ALL"]));
        assert!(bound(&s, "--bind", "/var/lib/entangle/data/p"));
        assert!(bound(&s, "--ro-bind", "/opt/p/assets"));
        assert!(bound(&s, "--ro-bind", "/opt/p/plugin"));
        assert!(bound(&s, "--ro-bind", "/usr/lib"));
        assert!(bound(&s, "--ro-bind", "/lib64"));
        assert!(bound(&s, "--ro-bind", "/etc/ld.so.cache"));
        // Absent optional paths are not bound (bwrap would fail on them).
        assert!(!s.contains(&"/lib32"));
        // Network-only files are not exposed without the network.
        assert!(!s.contains(&"/etc/resolv.conf"));
        // The program and its arguments come last, after `--`.
        let dd = s.iter().position(|x| *x == "--").unwrap();
        assert_eq!(&s[dd + 1..], &["/opt/p/plugin", "--serve"]);
        assert!(s.windows(2).any(|w| w == ["--chdir", "/"]));
    }

    #[test]
    fn granted_network_shares_it_and_exposes_resolver_files() {
        let p = SandboxProfile::new("/opt/p/plugin").allow_network(true);
        let s = bwrap_args(&p, &present, None);
        let s = strs(&s);
        assert!(s.contains(&"--share-net"));
        assert!(bound(&s, "--ro-bind", "/etc/resolv.conf"));
    }

    #[test]
    fn the_filter_is_an_option_of_bwrap_and_not_of_the_program() {
        let p = SandboxProfile::new("/opt/p/plugin").arg("--seccomp");
        let args = bwrap_args(&p, &present, Some(7));
        let s = strs(&args);
        let dd = s.iter().position(|x| *x == "--").unwrap();
        assert!(s[..dd].windows(2).any(|w| w == ["--seccomp", "7"]), "{s:?}");
        assert_eq!(&s[dd + 1..], &["/opt/p/plugin", "--seccomp"]);
    }

    #[test]
    fn device_grants_are_dev_binds() {
        let p = SandboxProfile::new("/opt/p/plugin")
            .read_write("/data")
            .device("/dev/dri");
        let s = bwrap_args(&p, &|_| false, None);
        let s = strs(&s);
        assert!(bound(&s, "--dev-bind", "/dev/dri"));
        assert!(!bound(&s, "--dev-bind", "/data"));
    }

    #[test]
    fn a_granted_path_is_bound_at_its_alias_too() {
        let p = SandboxProfile::new("/opt/p/plugin")
            .read_write("/run/docker.sock")
            .alias("/run/docker.sock", "/var/run/docker.sock")
            .alias("/etc/shadow", "/shadow");
        let s = bwrap_args(&p, &|_| false, None);
        let s = strs(&s);
        assert!(bound(&s, "--bind", "/run/docker.sock"));
        assert!(s
            .windows(3)
            .any(|w| w == ["--bind", "/run/docker.sock", "/var/run/docker.sock"]));
        // An alias of a path that is not granted grants nothing.
        assert!(!s.contains(&"/etc/shadow"), "{s:?}");
    }

    #[test]
    fn storage_scopes_are_never_executable_binds() {
        // bwrap has no noexec flag per bind; the guarantee is that rw scopes
        // are bound with --bind and nothing else is writable.
        let p = SandboxProfile::new("/opt/p/plugin").read_write("/data");
        let s = bwrap_args(&p, &|_| false, None);
        let s = strs(&s);
        let writable: Vec<_> = s
            .windows(3)
            .filter(|w| w[0] == "--bind")
            .map(|w| w[1])
            .collect();
        assert_eq!(writable, vec!["/data"]);
    }
}
