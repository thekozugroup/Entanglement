//! `bwrap` is the program that confines a native plugin when Landlock is
//! missing, so the probe must not take whichever one `PATH` names.
//!
//! A test program of its own: it changes `PATH` for the whole process.

#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use entangle_sandbox::probe::{probe_uncached, BWRAP_PATHS};

#[test]
fn a_bwrap_on_path_is_not_used() {
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("bwrap");
    // Never executed: the probe only looks at the file.
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("PATH", dir.path());

    let found = probe_uncached().bubblewrap;
    let installed: Vec<PathBuf> = BWRAP_PATHS.iter().map(PathBuf::from).collect();
    match found {
        Some(path) => assert!(installed.contains(&path), "{}", path.display()),
        None => assert!(
            installed.iter().all(|p| !p.exists()),
            "an installed bwrap was missed"
        ),
    }
}
