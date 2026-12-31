//! `entangle trust revoke`, `lift` and `revocations`, without a daemon and
//! with one (in-process, on the socket of a temp `$HOME`).
#![cfg(unix)]

use entangle_bin::plugin_state::{PluginStateFile, PluginStateStore, STATE_FILE};
use entangle_bin::{config as daemon_config, server, state::DaemonState};
use entangle_fsutil::FileLock;
use entangle_peers::{PeerStore, TrustLevel, TrustedPeer};
use entangle_runtime::{Kernel, KeyringSource, LifecyclePhase};
use entangle_scheduler::{Dispatcher, WorkerPool};
use entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE;
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, RevocationSet, TrustEntry};
use entangle_types::peer_id::PeerId;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");
/// Computes for N ms on the input `spin:N`.
const PROBE: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/lifecycle-probe.wasm");

struct Home(TempDir);

impl Home {
    /// A home whose keyring has `keys` under these names.
    fn new(keys: &[(&str, &IdentityKeyPair)]) -> Self {
        let home = Self(TempDir::new().unwrap());
        let mut keyring = Keyring::new();
        for (name, key) in keys {
            keyring.add(TrustEntry {
                fingerprint: key.fingerprint(),
                public_key: *key.public().as_bytes(),
                publisher_name: (*name).into(),
                added_at: 0,
                note: String::new(),
            });
        }
        keyring.save(&home.path("keyring.toml")).unwrap();
        home
    }

    /// `~/.entangle/<name>`.
    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(".entangle").join(name)
    }

    /// Exit code, stdout, stderr.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_entangle"))
            .args(args)
            .env("HOME", self.0.path())
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }

    /// Run a command whose output nobody reads: stdout and stderr are pipes
    /// that are closed already.
    fn run_unread(&self, args: &[&str]) {
        let closed = || {
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            writer
        };
        Command::new(env!("CARGO_BIN_EXE_entangle"))
            .args(args)
            .env("HOME", self.0.path())
            .stdin(std::process::Stdio::null())
            .stdout(closed())
            .stderr(closed())
            .status()
            .unwrap();
    }

    /// Revoke `key` in the file only, with a record of another node.
    fn revoke_in_the_file(&self, key: &IdentityKeyPair) {
        RevocationSet::edit(&self.path(PUBLISHER_REVOCATIONS_FILE), |set| {
            set.revoke(key.fingerprint(), "", 1, &kp(200))
        })
        .unwrap();
    }

    /// Run a command that must succeed.
    fn ok(&self, args: &[&str]) -> (String, String) {
        let (exit, out, err) = self.run(args);
        assert_eq!(exit, 0, "{args:?}\n{out}\n{err}");
        (out, err)
    }

    /// Run a command that must fail with `code`.
    fn fails(&self, args: &[&str], code: &str) -> String {
        let (exit, out, err) = self.run(args);
        assert_eq!(exit, 1, "{args:?}\n{out}\n{err}");
        assert!(err.contains(code), "{args:?}\n{out}\n{err}");
        err
    }

    fn set(&self) -> RevocationSet {
        RevocationSet::load(&self.path(PUBLISHER_REVOCATIONS_FILE)).unwrap()
    }

    fn revoked(&self, key: &IdentityKeyPair) -> bool {
        self.set().is_revoked(&key.fingerprint())
    }

    /// A signed package `<name>@0.1.0`: its directory and id.
    fn package(&self, key: &IdentityKeyPair, name: &str) -> (PathBuf, String) {
        self.package_of(HELLO, key, name)
    }

    fn package_of(&self, wasm: &[u8], key: &IdentityKeyPair, name: &str) -> (PathBuf, String) {
        let dir = self.0.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let id = format!("{}/{name}@0.1.0", key.fingerprint_hex());
        let manifest =
            format!("[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n");
        let bundle = sign_artifact(wasm, manifest.as_bytes(), key);
        std::fs::write(dir.join("entangle.toml"), manifest).unwrap();
        std::fs::write(dir.join("plugin.wasm"), wasm).unwrap();
        std::fs::write(
            dir.join("plugin.wasm.sig"),
            toml::to_string(&bundle).unwrap(),
        )
        .unwrap();
        (dir, id)
    }

    /// A daemon of this home inside the test, which reads the files of the
    /// home like the real one. Ends with the test's runtime.
    async fn daemon(&self) -> Arc<Kernel> {
        self.daemon_on("sock").await
    }

    /// The same with `--socket ~/.entangle/<socket>`.
    async fn daemon_on(&self, socket: &str) -> Arc<Kernel> {
        let dir = self.path("");
        let config = daemon_config::load_config(&self.path("config.toml")).unwrap();
        let keys = KeyringSource::file(
            self.path("keyring.toml"),
            self.path(PUBLISHER_REVOCATIONS_FILE),
        );
        let kernel =
            Arc::new(Kernel::new(daemon_config::kernel_config(&config, &dir), keys).unwrap());
        let pool = WorkerPool::new();
        let identity = IdentityKeyPair::generate();
        let local = PeerId::from_public_key_bytes(identity.public().as_bytes());
        let state = DaemonState::new(
            kernel.clone(),
            Arc::new(Dispatcher::new(pool.clone(), kernel.clone(), local)),
            pool,
            PeerStore::new(),
            identity,
            "test".into(),
        )
        .with_plugin_state(Arc::new(PluginStateStore::new(self.path(STATE_FILE))));
        let socket = self.path(socket);
        tokio::spawn(server::serve(socket.clone(), Arc::new(state)));
        for _ in 0..6000 {
            if socket.exists() {
                return kernel;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the daemon socket never appeared");
    }
}

fn kp(seed: u8) -> IdentityKeyPair {
    IdentityKeyPair::from_seed(&[seed; 32])
}

#[test]
fn a_key_is_revoked_by_name_fingerprint_and_public_key() {
    let (key, twin, upper) = (kp(1), kp(2), kp(3).fingerprint_hex().to_uppercase());
    let public = hex::encode(key.public().as_bytes());
    let fingerprint = key.fingerprint_hex();
    for text in [
        "acme",
        &fingerprint,
        &public,
        &format!("ed25519:{fingerprint}"),
        &format!("ed25519:{public}"),
    ] {
        let home = Home::new(&[("acme", &key), ("other", &twin)]);
        let (out, err) = home.ok(&["trust", "revoke", text, "--reason", "key leaked"]);
        assert!(home.revoked(&key) && !home.revoked(&twin), "{text}");
        for part in [&*fingerprint, "\"acme\"", "no daemon uses", "sudo -u"] {
            assert!(out.contains(part), "{part}: {out}");
        }
        assert_eq!(err, "");

        let (out, _) = home.ok(&["trust", "revocations"]);
        for part in [
            &*fingerprint,
            "\"acme\"",
            "REVOKED",
            "this node",
            "key leaked",
        ] {
            assert!(out.contains(part), "{part}: {out}");
        }
    }

    let home = Home::new(&[("acme", &key), ("acme", &twin)]);
    let err = home.fails(&["trust", "revoke", "acme"], "ENTANGLE-E0955");
    for key in [&key, &twin] {
        assert!(err.contains(&key.fingerprint_hex()), "{err}");
    }
    for text in ["nobody", &upper] {
        home.fails(&["trust", "revoke", text], "ENTANGLE-E0955");
        home.fails(&["trust", "lift", text], "ENTANGLE-E0955");
    }
    assert!(!home.path(PUBLISHER_REVOCATIONS_FILE).exists());
    home.fails(
        &["trust", "revoke", &fingerprint, "--reason", "line\nbreak"],
        "ENTANGLE-E0957",
    );
}

#[test]
fn a_revoked_key_cannot_be_added_until_it_is_lifted() {
    let key = kp(1);
    let public = hex::encode(key.public().as_bytes());
    let home = Home::new(&[("acme", &key)]);
    let add = ["keyring", "add", &public, "--name", "acme"];
    home.ok(&["trust", "revoke", "acme"]);
    home.fails(&add, "ENTANGLE-E0951");
    home.ok(&["keyring", "remove", &key.fingerprint_hex()]);
    home.fails(&add, "ENTANGLE-E0951");

    // Again: nothing new is recorded, and it is no error.
    let before = home.set();
    let fingerprint = key.fingerprint_hex();
    let (out, _) = home.ok(&["trust", "revoke", &fingerprint]);
    assert!(out.contains("already revoked"), "{out}");
    assert_eq!(home.set(), before);

    let (out, _) = home.ok(&["trust", "lift", &fingerprint]);
    assert!(out.contains("in no keyring"), "{out}");
    assert!(!home.revoked(&key));
    home.ok(&add);
    let (out, _) = home.ok(&["trust", "lift", &fingerprint]);
    assert!(out.contains("still in"), "{out}");
    home.fails(
        &["trust", "lift", &kp(9).fingerprint_hex()],
        "ENTANGLE-E0955",
    );

    let (out, _) = home.ok(&["trust", "revocations", "--json"]);
    let list: serde_json::Value = serde_json::from_str(&out).unwrap();
    let record = &list["revocations"][0];
    assert_eq!(record["key"], fingerprint);
    assert_eq!(record["name"], "acme");
    assert_eq!(record["active"], false);
    assert_eq!(record["own"], true);
}

#[test]
fn the_operator_is_warned_about_the_key_he_names() {
    let (stranger, peer) = (kp(1), kp(2));
    let home = Home::new(&[]);
    let public = peer.public();
    PeerStore::open(home.path("peers.toml"))
        .unwrap()
        .add(TrustedPeer::new(
            PeerId::from_public_key_bytes(public.as_bytes()),
            hex::encode(public.as_bytes()),
            "laptop".into(),
        ))
        .unwrap();

    let (_, err) = home.ok(&["trust", "revoke", &stranger.fingerprint_hex()]);
    assert!(err.contains("in no keyring"), "{err}");
    let (_, err) = home.ok(&["trust", "revoke", &peer.fingerprint_hex()]);
    assert!(err.contains("\"laptop\""), "{err}");
    assert!(err.contains("entangle mesh revoke"), "{err}");

    // The first revocation created the identity of this node.
    let pem = std::fs::read_to_string(home.path("identity.key")).unwrap();
    let own = IdentityKeyPair::from_pem(&pem).unwrap();
    let (_, err) = home.ok(&["trust", "revoke", &own.fingerprint_hex()]);
    assert!(err.contains("this node itself"), "{err}");
}

#[test]
fn nothing_is_revoked_without_an_identity_to_sign_with() {
    let key = kp(1);
    let home = Home::new(&[("acme", &key)]);
    std::fs::write(home.path("identity.key"), "damaged").unwrap();
    let err = home.fails(&["trust", "revoke", "acme"], "identity.key");
    assert!(err.contains("NOT revoked"), "{err}");
    assert!(!home.path(PUBLISHER_REVOCATIONS_FILE).exists());
}

#[test]
fn a_damaged_set_is_reported_and_not_replaced() {
    let home = Home::new(&[("acme", &kp(1))]);
    let set = home.path(PUBLISHER_REVOCATIONS_FILE);
    std::fs::write(&set, "").unwrap();
    for args in [
        &["trust", "revoke", "acme"][..],
        &["trust", "lift", "acme"],
        &["trust", "revocations"],
    ] {
        home.fails(args, "ENTANGLE-E0950");
    }
    assert_eq!(std::fs::read_to_string(&set).unwrap(), "");
    let (_, out, _) = home.run(&["doctor"]);
    let line = out.lines().find(|l| l.contains("revoked-publishers"));
    assert!(line.is_some_and(|l| l.contains("unusable")), "{out}");
}

/// The lock without a listener is a daemon with another `--socket`: it may
/// have plugins of the key loaded.
#[test]
fn a_daemon_that_cannot_be_told_is_an_error_after_the_key_is_saved() {
    let key = kp(1);
    let home = Home::new(&[("acme", &key)]);
    let _daemon = FileLock::try_acquire(&home.path("sock")).unwrap().unwrap();
    let err = home.fails(&["trust", "revoke", "acme"], "ENTANGLE-E0956");
    assert!(err.contains("--socket"), "{err}");
    assert!(home.revoked(&key));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_daemon_enforces_a_revocation_and_a_lift() {
    let (key, other) = (kp(1), kp(2));
    let home = Home::new(&[("acme", &key), ("other", &other)]);
    let (one, one_id) = home.package(&key, "one");
    let (two, two_id) = home.package(&other, "two");
    let kernel = home.daemon().await;
    let loaded = || {
        let mut ids: Vec<_> = kernel
            .list_plugins()
            .iter()
            .map(ToString::to_string)
            .collect();
        ids.sort();
        ids
    };
    tokio::task::block_in_place(|| {
        let (one, two) = (one.to_str().unwrap(), two.to_str().unwrap());
        home.ok(&["plugins", "load", one]);
        home.ok(&["plugins", "load", two]);

        let (out, _) = home.ok(&["trust", "revoke", "acme"]);
        assert!(out.contains(&format!("unloaded {one_id}")), "{out}");
        assert!(out.contains("after 10 seconds"), "{out}");
        assert!(!out.contains(&two_id), "{out}");
        assert_eq!(loaded(), [&*two_id]);
        let saved = PluginStateFile::read(&home.path(STATE_FILE)).unwrap();
        assert!(!format!("{saved:?}").contains(&one_id), "{saved:?}");
        home.fails(&["plugins", "load", one], "ENTANGLE-E0951");

        // Again: the daemon is told again, and has nothing left to unload.
        let (out, _) = home.ok(&["trust", "revoke", "acme"]);
        assert!(out.contains("no loaded plugin was affected"), "{out}");

        let (out, _) = home.ok(&["trust", "lift", "acme"]);
        assert!(out.contains("trusted again"), "{out}");
        assert_eq!(loaded(), [&*two_id]);
        home.ok(&["plugins", "load", one]);
        assert_eq!(loaded().len(), 2);
    });
}

/// The key is revoked, also by the record of another node, and a repeated
/// command cannot sign a new one. It must not say that the key is not
/// revoked, and it still tells the daemon.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_repetition_says_that_the_key_stays_revoked_and_tells_the_daemon() {
    let (key, other) = (kp(1), kp(2));
    let home = Home::new(&[("acme", &key), ("other", &other)]);
    let (one, one_id) = home.package(&key, "one");
    let (two, two_id) = home.package(&other, "two");
    let kernel = home.daemon().await;
    tokio::task::block_in_place(|| {
        home.ok(&["plugins", "load", one.to_str().unwrap()]);
        home.ok(&["plugins", "load", two.to_str().unwrap()]);
        // The daemon does not know of these revocations yet.
        home.revoke_in_the_file(&key);
        let long = "x".repeat(201);
        let revoke = ["trust", "revoke", "acme", "--reason", &long];
        let (exit, out, err) = home.run(&revoke);
        assert_eq!(exit, 1, "{err}");
        assert!(err.contains("stays revoked"), "{err}");
        assert!(err.contains("ENTANGLE-E0957"), "{err}");
        assert!(!err.contains("NOT revoked"), "{err}");
        assert!(out.contains(&format!("unloaded {one_id}")), "{out}");
        assert_eq!(kernel.list_plugins().len(), 1);

        home.revoke_in_the_file(&other);
        std::fs::write(home.path("identity.key"), "damaged").unwrap();
        let (exit, out, err) = home.run(&["trust", "revoke", "other"]);
        assert_eq!(exit, 1, "{err}");
        assert!(err.contains("stays revoked"), "{err}");
        assert!(err.contains("identity.key"), "{err}");
        assert!(out.contains(&format!("unloaded {two_id}")), "{out}");
        assert!(kernel.list_plugins().is_empty());
    });
}

/// `| grep -q` and `| head -1` close the pipe early. The daemon has been told
/// by then, and an import with `--yes` does not need a reader either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn output_that_nobody_reads_does_not_keep_the_daemon_from_being_told() {
    let (key, imported, peer) = (kp(1), kp(2), kp(3));
    let home = Home::new(&[("acme", &key), ("other", &imported)]);
    let public = peer.public();
    let mut entry = TrustedPeer::new(
        PeerId::from_public_key_bytes(public.as_bytes()),
        hex::encode(public.as_bytes()),
        "peer".into(),
    );
    entry.trust = TrustLevel::Trusted;
    let peers = PeerStore::open(home.path("peers.toml")).unwrap();
    peers.add(entry).unwrap();
    let mut theirs = RevocationSet::new();
    theirs.revoke(imported.fingerprint(), "", 1, &peer).unwrap();
    let file = home.0.path().join("export.toml");
    std::fs::write(&file, theirs.export(public.as_bytes()).unwrap()).unwrap();
    let file = file.to_str().unwrap();

    let (one, _) = home.package(&key, "one");
    let (two, two_id) = home.package(&imported, "two");
    let kernel = home.daemon().await;
    let loaded = || -> Vec<String> {
        let ids = kernel.list_plugins();
        ids.iter().map(ToString::to_string).collect()
    };
    tokio::task::block_in_place(|| {
        home.ok(&["plugins", "load", one.to_str().unwrap()]);
        home.ok(&["plugins", "load", two.to_str().unwrap()]);
        home.run_unread(&["trust", "revoke", "acme"]);
        assert_eq!(loaded(), [&*two_id]);
        // A damaged file of names gives a warning before the import.
        std::fs::write(home.path("release-keyring.toml"), "damaged").unwrap();
        home.run_unread(&["trust", "import-revocations", file, "--yes"]);
        assert!(loaded().is_empty());
        home.run_unread(&["trust", "lift", "acme"]);
        home.ok(&["plugins", "load", one.to_str().unwrap()]);
    });
}

/// The lock of the default socket says that a daemon uses this home,
/// `--socket` says where it listens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_on_another_socket_is_told_with_the_option() {
    let key = kp(1);
    let home = Home::new(&[("acme", &key)]);
    let (one, one_id) = home.package(&key, "one");
    let _lock = FileLock::try_acquire(&home.path("sock")).unwrap().unwrap();
    let kernel = home.daemon_on("other").await;
    kernel.load_plugin_from_dir(&one).await.unwrap();
    tokio::task::block_in_place(|| {
        let err = home.fails(&["trust", "revoke", "acme"], "ENTANGLE-E0956");
        assert!(err.contains("--socket <PATH>"), "{err}");
        assert_eq!(kernel.list_plugins().len(), 1);

        let socket = home.path("other");
        let socket = ["--socket", socket.to_str().unwrap()];
        let (out, _) = home.ok(&[&["trust", "revoke", "acme"], &socket[..]].concat());
        assert!(out.contains(&format!("unloaded {one_id}")), "{out}");
        assert!(kernel.list_plugins().is_empty());
        let (out, _) = home.ok(&[&["trust", "lift", "acme"], &socket[..]].concat());
        assert!(out.contains("the daemon accepts the key again"), "{out}");
    });
    kernel.load_plugin_from_dir(&one).await.unwrap();
}

/// The plugin is not in the list any more, but its code still runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_on_a_plugin_that_is_being_unloaded_are_named() {
    let key = kp(1);
    let home = Home::new(&[("acme", &key)]);
    let (dir, _) = home.package_of(PROBE, &key, "worker");
    let kernel = home.daemon().await;
    let id = kernel.load_plugin_from_dir(&dir).await.unwrap();
    let mut events = kernel.bus().subscribe();
    let (k, plugin) = (kernel.clone(), id.clone());
    tokio::spawn(async move { k.invoke(&plugin, b"spin:600000", 600_000).await });
    while events.recv().await.unwrap().payload.phase != LifecyclePhase::Activated {}
    let (k, plugin) = (kernel.clone(), id.clone());
    let drain = Duration::from_secs(600);
    tokio::spawn(async move { k.unload_within(&plugin, drain).await });
    while !kernel.list_plugins().is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::task::block_in_place(|| {
        let (out, _) = home.ok(&["trust", "revoke", "acme"]);
        assert!(
            out.contains(&format!("calls still running on {id}")),
            "{out}"
        );
        assert!(out.contains("after at most 10 seconds"), "{out}");
    });
}
