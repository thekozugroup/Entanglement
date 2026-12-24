//! The real `entangled` process and `keyring.toml`: a publisher added or
//! removed while the daemon runs counts from the next load on, and a damaged
//! file refuses loads and the next start.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, KeyringError, TrustEntry};

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

/// Killed when dropped, so a failed test leaves no daemon behind.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn entangled(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_entangled"));
    cmd.arg("run")
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    cmd
}

#[tokio::test]
async fn the_running_daemon_follows_the_keyring_file() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let keyring = home.join(".entangle/keyring.toml");
    let kp = IdentityKeyPair::generate();
    let package = |name: &str| {
        let dir = home.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = format!(
            "[plugin]\nid = \"{}/{name}@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n",
            kp.fingerprint_hex()
        );
        let bundle = sign_artifact(HELLO, manifest.as_bytes(), &kp);
        std::fs::write(dir.join("entangle.toml"), manifest).unwrap();
        std::fs::write(dir.join("plugin.wasm"), HELLO).unwrap();
        std::fs::write(
            dir.join("plugin.wasm.sig"),
            toml::to_string(&bundle).unwrap(),
        )
        .unwrap();
        dir
    };
    let (one, two) = (package("one"), package("two"));

    // No keyring file at start.
    let log = home.join("stderr.log");
    let mut daemon = Daemon(
        entangled(home)
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let client = entangle_rpc::Client::new(home.join(".entangle/sock"));
    let deadline = Instant::now() + Duration::from_secs(30);
    while client.version().await.is_err() {
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(daemon.0.try_wait().unwrap().is_none(), "exited: {log}");
        assert!(Instant::now() < deadline, "never answered: {log}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let err = client.plugins_load(&one).await.unwrap_err().to_string();
    assert!(err.contains("ENTANGLE-E0101"), "{err}");

    let key = kp.public();
    Keyring::edit(&keyring, |kr| {
        kr.add(TrustEntry {
            fingerprint: key.fingerprint(),
            public_key: *key.as_bytes(),
            publisher_name: "t".into(),
            added_at: 0,
            note: String::new(),
        });
        Ok::<_, KeyringError>(())
    })
    .unwrap();
    client.plugins_load(&one).await.expect("trusted now");

    Keyring::edit(&keyring, |kr| {
        kr.remove(&key.fingerprint());
        Ok::<_, KeyringError>(())
    })
    .unwrap();
    let err = client.plugins_load(&two).await.unwrap_err().to_string();
    assert!(err.contains("ENTANGLE-E0101"), "{err}");
    let loaded = client.plugins_list().await.unwrap().plugins;
    assert_eq!(loaded.len(), 1, "the loaded plugin stays");

    std::fs::write(&keyring, "entries = [").unwrap();
    let err = client.plugins_load(&two).await.unwrap_err().to_string();
    assert!(err.contains("ENTANGLE-E0437"), "{err}");
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("publisher keyring unusable") && text.contains("ENTANGLE-E0437"),
        "{text}"
    );

    // The next start is refused while the file is damaged.
    drop(daemon);
    let out = entangled(home).stderr(Stdio::piped()).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("ENTANGLE-E0437"), "{err}");
}
