//! A daemon whose output a service definition appends to a file rotates that
//! file (spec §9.5).
#![cfg(unix)]

use std::io::Read as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Daemon(std::process::Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_daemon_rotates_the_file_its_output_is_appended_to() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("service.log");
    let out = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(&log)
        .unwrap();
    // Sparse, and past the 100 MiB threshold.
    let size = 101 * 1024 * 1024;
    out.set_len(size).unwrap();

    let _daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_entangled"))
            .args(["run", "--socket"])
            .arg(home.path().join("sock"))
            .env("HOME", home.path())
            .env(entangle_bin::log_rotation::LOG_FILE_ENV, &log)
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap(),
    );

    // The archive is complete once the log has been truncated.
    let deadline = Instant::now() + Duration::from_secs(60);
    while std::fs::metadata(&log).unwrap().len() >= size {
        assert!(Instant::now() < deadline, "the log was not rotated");
        std::thread::sleep(Duration::from_millis(20));
    }
    let archive = std::fs::read_dir(home.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "gz"))
        .expect("an archive beside the log");
    let mut bytes = 0;
    let mut decoder = flate2::read::GzDecoder::new(std::fs::File::open(archive).unwrap());
    let mut chunk = vec![0; 64 * 1024];
    loop {
        match decoder.read(&mut chunk).unwrap() {
            0 => break,
            n => bytes += n as u64,
        }
    }
    assert!(bytes >= size, "{bytes}");
}

/// The size is checked on a short timer of its own, not once per hour.
#[test]
fn a_log_that_grows_between_the_hourly_tasks_is_rotated() {
    use entangle_bin::maintenance::{MaintenanceConfig, MaintenanceLoop};
    const LOG: &str = "ENTANGLE_TEST_ROTATED_LOG";
    const FILLED: &[u8] = &[b'x'; 64 * 1024];

    // The loop rotates only the output of its own process, so this test runs
    // itself again with its output in the file.
    if let Some(log) = std::env::var_os(LOG).map(std::path::PathBuf::from) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let (_shutdown, rx) = tokio::sync::watch::channel(false);
            let config = MaintenanceConfig {
                log_files: vec![log],
                log_rotate_threshold_bytes: FILLED.len() as u64,
                log_check_interval_secs: 1,
                identity_path: "/nonexistent/identity.key".into(),
                ..MaintenanceConfig::default()
            };
            tokio::spawn(MaintenanceLoop::new(config).run(rx));
            // After the first round of every timer.
            tokio::time::sleep(Duration::from_millis(500)).await;
            std::io::Write::write_all(&mut std::io::stdout(), FILLED).unwrap();
            tokio::time::sleep(Duration::from_secs(300)).await;
        });
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("service.log");
    let out = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(&log)
        .unwrap();
    let _child = Daemon(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_log_that_grows_between_the_hourly_tasks_is_rotated",
                "--nocapture",
            ])
            .env(LOG, &log)
            .stdin(Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap(),
    );
    let archived = || {
        std::fs::read_dir(dir.path())
            .unwrap()
            .any(|e| e.unwrap().path().extension().is_some_and(|x| x == "gz"))
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while !archived() {
        assert!(Instant::now() < deadline, "the log was not rotated");
        std::thread::sleep(Duration::from_millis(50));
    }
}
