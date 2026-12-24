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
