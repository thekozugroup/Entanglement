//! The `entangled` process looks for its control group when it starts and
//! gives it to the native plugins that it runs.
#![cfg(target_os = "linux")]

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};

#[path = "../../../tests/support/cgroup.rs"]
mod support;
use support::{eventually, processes, Delegated};

struct Stop(Child);

impl Drop for Stop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A package that loads: the plugin never runs here.
fn package(dir: &Path, key: &IdentityKeyPair) {
    std::fs::create_dir(dir).unwrap();
    let bin = std::fs::read("/bin/true").unwrap();
    let manifest = format!(
        "[plugin]\nid = \"{}/grouped@0.1.0\"\nversion = \"0.1.0\"\ntier = 5\n\
         runtime = \"native\"\n\n[capabilities]\n",
        key.fingerprint_hex()
    );
    let bundle = sign_artifact(&bin, manifest.as_bytes(), key);
    std::fs::write(dir.join("entangle.toml"), manifest).unwrap();
    std::fs::write(dir.join("plugin.bin"), bin).unwrap();
    std::fs::write(
        dir.join("plugin.bin.sig"),
        toml::to_string(&bundle).unwrap(),
    )
    .unwrap();
}

#[test]
fn the_daemon_gives_its_delegated_group_to_native_plugins() {
    let Some(unit) = Delegated::new() else { return };
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join(".entangle");
    std::fs::create_dir(&state).unwrap();
    let key = IdentityKeyPair::generate();
    let mut keyring = Keyring::new();
    keyring.add(TrustEntry {
        fingerprint: key.fingerprint(),
        public_key: *key.public().as_bytes(),
        publisher_name: "groups".into(),
        added_at: 0,
        note: String::new(),
    });
    keyring.save(&state.join("keyring.toml")).unwrap();
    let pkg = home.path().join("pkg");
    package(&pkg, &key);

    let stderr = tempfile::NamedTempFile::new().unwrap();
    let socket = state.join("sock");
    let mut daemon = Stop(
        Command::new("/bin/sh")
            .arg("-c")
            .arg(unit.as_service("daemon"))
            .arg("sh")
            .arg(env!("CARGO_BIN_EXE_entangled"))
            .arg("run")
            .arg("--socket")
            .arg(&socket)
            .env("HOME", home.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr.reopen().unwrap())
            .spawn()
            .unwrap(),
    );
    let log = || std::fs::read_to_string(stderr.path()).unwrap();
    eventually("the daemon listens", || {
        assert_eq!(daemon.0.try_wait().unwrap(), None, "{}", log());
        UnixStream::connect(&socket).is_ok()
    });
    assert_eq!(
        processes(&unit.dir.join("daemon")),
        [daemon.0.id().to_string()]
    );

    let mut stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let token = entangle_rpc::auth::read_token(&socket).unwrap();
    writeln!(stream, "{}", entangle_rpc::auth::auth_line(&token)).unwrap();
    let load = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "plugins/load", "params": { "dir": pkg },
    });
    writeln!(stream, "{load}").unwrap();
    let mut answer = String::new();
    BufReader::new(stream).read_line(&mut answer).unwrap();
    assert!(answer.contains("grouped@0.1.0"), "{answer}\n{}", log());

    eventually("the daemon says which limits hold", || {
        log().contains("limits of native plugins:")
    });
    let log = log();
    let line = log
        .lines()
        .find(|l| l.contains("limits of native plugins:"))
        .unwrap();
    assert!(!line.contains("no cgroup"), "{line}");
    assert!(
        line.contains("CPU time for all processes of a call together"),
        "{line}"
    );
}
