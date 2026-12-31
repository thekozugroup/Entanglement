//! Integration tests for `entangle version`.
//!
//! Each test sets HOME to a fresh tempdir so the real ~/.entangle/ is never touched.

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn entangle(tmp: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("entangle").expect("entangle binary built");
    cmd.env("HOME", tmp.path());
    cmd
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// `version` prints all crate section headers and a version string.
#[test]
fn version_prints_all_crate_versions() {
    let tmp = TempDir::new().unwrap();

    let assert = entangle(&tmp).arg("version").assert().success();

    let output = assert.get_output();
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Header line
    assert!(
        stdout.contains("entangle 0."),
        "Missing top-level version header: {stdout}"
    );

    // Crate table rows
    for name in &[
        "CLI",
        "Runtime",
        "Types",
        "Manifest",
        "Signing",
        "Wit",
        "RPC",
        "Pairing",
        "Biscuits",
        "Scheduler",
        "Mesh-local",
        "Peers",
    ] {
        assert!(
            stdout.contains(name),
            "Missing crate row '{name}': {stdout}"
        );
    }

    // Section headers
    for section in &["Daemon", "Build", "Identity"] {
        assert!(
            stdout.contains(section),
            "Missing section '{section}': {stdout}"
        );
    }
}

/// The compiler that built the program is recorded in every build.
#[test]
fn version_names_the_compiler() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .arg("version")
        .assert()
        .success()
        .stdout(predicate::str::is_match(r"(?m)^  Toolchain +rustc 1\.\d+\.\d+").unwrap());
}

/// Without a daemon socket, `version` still exits 0 and says "(not reachable)".
#[test]
fn version_with_no_daemon_says_not_reachable() {
    let tmp = TempDir::new().unwrap();
    // No daemon running; socket file will be absent.

    entangle(&tmp)
        .arg("version")
        .assert()
        .success()
        .stdout(predicate::str::contains("not reachable"));
}

/// Without identity.key, `version` says "(not configured)" for fingerprint.
#[test]
fn version_with_no_identity_says_not_configured() {
    let tmp = TempDir::new().unwrap();
    // Skip init — no identity.key present.

    entangle(&tmp)
        .arg("version")
        .assert()
        .success()
        .stdout(predicate::str::contains("not configured"));
}

/// The Wasmtime row names the exact release the workspace pins (the same
/// constant the AOT cache is keyed on).
#[test]
fn version_prints_the_pinned_wasmtime_release() {
    let tmp = TempDir::new().unwrap();
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"))
            .expect("workspace Cargo.toml");
    let manifest: toml::Table = manifest.parse().expect("workspace Cargo.toml parses");
    let pinned = manifest["workspace"]["dependencies"]["wasmtime"]["version"]
        .as_str()
        .expect("wasmtime version");

    let assert = entangle(&tmp).arg("version").assert().success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    let row = stdout
        .lines()
        .find(|l| l.split_whitespace().next() == Some("Wasmtime"))
        .unwrap_or_else(|| panic!("no Wasmtime row: {stdout}"));
    assert_eq!(
        row.split_whitespace().nth(1),
        Some(pinned.trim_start_matches('=')),
        "{row}"
    );
}
