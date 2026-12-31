//! `bwrap` (Linux, without Landlock) and `sandbox-exec` (macOS) are the
//! programs that confine a native plugin, so the probe must not take
//! whichever one `PATH` names.
//!
//! A test program of its own: it changes `PATH` for the whole process.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use entangle_sandbox::probe::{find_in_path, probe_uncached, BWRAP_PATHS, SANDBOX_EXEC_PATH};

#[test]
fn a_confining_program_on_path_is_not_used() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["bwrap", "sandbox-exec"] {
        let fake = dir.path().join(name);
        // Never executed: the probe only looks at the file.
        std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::env::set_var("PATH", dir.path());
    assert_eq!(find_in_path("bwrap"), Some(dir.path().join("bwrap")));

    let host = probe_uncached();
    let (found, installed): (_, Vec<PathBuf>) = if cfg!(target_os = "macos") {
        (host.sandbox_exec, vec![SANDBOX_EXEC_PATH.into()])
    } else {
        assert_eq!(host.sandbox_exec, None);
        (
            host.bubblewrap,
            BWRAP_PATHS.iter().map(PathBuf::from).collect(),
        )
    };
    match found {
        Some(path) => assert!(installed.contains(&path), "{}", path.display()),
        None => assert!(
            installed.iter().all(|p| !p.exists()),
            "an installed program was missed"
        ),
    }
}
