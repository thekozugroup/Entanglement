//! The real `entangled` process and revoked publishers: a running daemon
//! unloads their plugins when it is told, one that starts does not restore
//! them, and none runs without a usable set.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE;
use entangle_signing::{
    sign_artifact, IdentityKeyPair, Keyring, RevocationError, RevocationSet, TrustEntry,
};

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

/// Killed when dropped, so a failed test leaves no daemon behind.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Home(tempfile::TempDir);

impl Home {
    /// A home that trusts `keys`.
    fn new(keys: &[&IdentityKeyPair]) -> Self {
        let home = Self(tempfile::tempdir().unwrap());
        let mut keyring = Keyring::new();
        for key in keys {
            keyring.add(TrustEntry {
                fingerprint: key.fingerprint(),
                public_key: *key.public().as_bytes(),
                publisher_name: "t".into(),
                added_at: 0,
                note: String::new(),
            });
        }
        keyring.save(&home.path("keyring.toml")).unwrap();
        home
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(".entangle").join(name)
    }

    fn set(&self) -> PathBuf {
        self.path(PUBLISHER_REVOCATIONS_FILE)
    }

    fn revoke(&self, key: &IdentityKeyPair) {
        RevocationSet::edit(&self.set(), |set| {
            set.revoke(key.fingerprint(), "", 0, &IdentityKeyPair::generate())
        })
        .unwrap();
    }

    /// A signed package `<name>@0.1.0`: its directory and id.
    fn package(&self, key: &IdentityKeyPair, name: &str) -> (PathBuf, String) {
        let dir = self.0.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let id = format!("{}/{name}@0.1.0", key.fingerprint_hex());
        let manifest =
            format!("[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n");
        let bundle = sign_artifact(HELLO, manifest.as_bytes(), key);
        std::fs::write(dir.join("entangle.toml"), manifest).unwrap();
        std::fs::write(dir.join("plugin.wasm"), HELLO).unwrap();
        std::fs::write(
            dir.join("plugin.wasm.sig"),
            toml::to_string(&bundle).unwrap(),
        )
        .unwrap();
        (dir, id)
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_entangled"));
        cmd.arg("run")
            .env("HOME", self.0.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        cmd
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.0.path().join("stderr.log")).unwrap()
    }

    /// Start a daemon and wait until it answers.
    async fn start(&self) -> (Daemon, entangle_rpc::Client) {
        let log = std::fs::File::create(self.0.path().join("stderr.log")).unwrap();
        let mut daemon = Daemon(self.command().stderr(log).spawn().unwrap());
        let client = entangle_rpc::Client::new(self.path("sock"));
        let deadline = Instant::now() + Duration::from_secs(60);
        while client.version().await.is_err() {
            assert!(
                daemon.0.try_wait().unwrap().is_none(),
                "exited: {}",
                self.log()
            );
            assert!(Instant::now() < deadline, "never answered: {}", self.log());
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        (daemon, client)
    }
}

async fn loaded(client: &entangle_rpc::Client) -> Vec<String> {
    client.plugins_list().await.unwrap().plugins
}

async fn load(client: &entangle_rpc::Client, dir: &Path) -> Result<String, String> {
    match client.plugins_load(dir).await {
        Ok(result) => Ok(result.plugin_id),
        Err(e) => Err(e.to_string()),
    }
}

#[tokio::test]
async fn a_running_daemon_unloads_the_plugins_of_a_revoked_key() {
    let (key, other) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let home = Home::new(&[&key, &other]);
    let (one, one_id) = home.package(&key, "one");
    let (two, two_id) = home.package(&other, "two");
    let (daemon, client) = home.start().await;
    load(&client, &one).await.unwrap();
    load(&client, &two).await.unwrap();
    let nothing = client.trust_apply_revocations().await.unwrap();
    assert!(nothing.revoked.is_empty() && nothing.unloaded.is_empty());

    home.revoke(&key);
    let applied = client.trust_apply_revocations().await.unwrap();
    assert_eq!(applied.revoked, vec![key.fingerprint_hex()]);
    assert_eq!(applied.unloaded, vec![one_id.clone()]);
    assert_eq!(applied.grace_ms, 10_000);
    assert_eq!(loaded(&client).await, vec![two_id.clone()]);
    client
        .plugins_invoke(&one_id, b"x".to_vec(), 30_000)
        .await
        .unwrap_err();
    let err = load(&client, &one).await.unwrap_err();
    assert!(err.contains("ENTANGLE-E0951"), "{err}");
    let log = home.log();
    let line = log.lines().find(|l| l.contains("ENTANGLE-W0950"));
    assert!(line.is_some_and(|l| l.contains(&one_id)), "{log}");
    assert!(log.contains("ENTANGLE-I0951"), "{log}");

    // A set that cannot be read is an error, and the one in force stays.
    let good = std::fs::read(home.set()).unwrap();
    std::fs::write(home.set(), "").unwrap();
    let err = client.trust_apply_revocations().await.unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0950"), "{err}");
    assert_eq!(loaded(&client).await, vec![two_id.clone()]);
    std::fs::write(home.set(), good).unwrap();

    // The daemon does not try to restore what it unloaded.
    drop(daemon);
    let (_daemon, client) = home.start().await;
    assert_eq!(loaded(&client).await, vec![two_id]);
    assert!(!home.log().contains(&one_id), "{}", home.log());

    // Lifted, the plugin loads again.
    RevocationSet::edit(&home.set(), |set| {
        set.lift(&key.fingerprint(), 1);
        Ok::<_, RevocationError>(())
    })
    .unwrap();
    let applied = client.trust_apply_revocations().await.unwrap();
    assert!(applied.revoked.is_empty());
    assert_eq!(load(&client, &one).await.unwrap(), one_id);
}

#[tokio::test]
async fn a_key_revoked_while_the_daemon_is_down_counts_at_the_next_start() {
    let key = IdentityKeyPair::generate();
    let home = Home::new(&[&key]);
    let (one, one_id) = home.package(&key, "one");
    let (daemon, client) = home.start().await;
    load(&client, &one).await.unwrap();
    drop(daemon);

    home.revoke(&key);
    let (daemon, client) = home.start().await;
    assert!(loaded(&client).await.is_empty());
    let log = home.log();
    let line = log.lines().find(|l| l.contains("ENTANGLE-E0784"));
    assert!(
        line.is_some_and(|l| l.contains(&one_id) && l.contains("ENTANGLE-E0951")),
        "{log}"
    );
    drop(daemon);

    // Without a usable set no daemon starts.
    std::fs::write(home.set(), "").unwrap();
    let out = home.command().stderr(Stdio::piped()).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("ENTANGLE-E0950"), "{err}");
}
