//! The helper that the tests with fake command-line tools write them with.

#![cfg(unix)]

#[path = "../../../tests/support/fake_exe.rs"]
mod fake_exe;

/// Executables written while other threads keep spawning processes can be run
/// at once. Writing them from this process fails here with ETXTBSY.
#[test]
fn an_executable_can_be_run_while_other_threads_spawn() {
    let dir = tempfile::tempdir().unwrap();
    std::thread::scope(|scope| {
        for thread in 0..8 {
            let dir = dir.path();
            scope.spawn(move || {
                for i in 0..50 {
                    let script = dir.join(format!("tool-{thread}-{i}"));
                    fake_exe::write_executable(&script, "#!/bin/sh\nexit 0\n");
                    let status = std::process::Command::new(&script)
                        .status()
                        .unwrap_or_else(|e| panic!("running {}: {e}", script.display()));
                    assert!(status.success());
                }
            });
        }
    });
}
