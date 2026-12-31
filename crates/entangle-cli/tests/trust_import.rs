//! `entangle trust export-revocations` and `import-revocations` between homes
//! whose nodes are paired.
#![cfg(unix)]

use entangle_fsutil::FileLock;
use entangle_peers::{PeerStore, TrustLevel, TrustedPeer};
use entangle_rpc::methods::PluginsListResult;
use entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE;
use entangle_signing::{IdentityKeyPair, RevocationSet};
use entangle_types::peer_id::PeerId;
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

/// A home with an identity.
struct Node {
    home: TempDir,
    key: IdentityKeyPair,
}

impl Node {
    fn new(seed: u8) -> Self {
        let node = Self {
            home: TempDir::new().unwrap(),
            key: kp(seed),
        };
        std::fs::create_dir_all(node.path("")).unwrap();
        std::fs::write(node.path("identity.key"), node.key.to_pem().as_bytes()).unwrap();
        node
    }

    /// `~/.entangle/<name>`.
    fn path(&self, name: &str) -> PathBuf {
        self.home.path().join(".entangle").join(name)
    }

    fn id(&self) -> PeerId {
        PeerId::from_public_key_bytes(self.key.public().as_bytes())
    }

    /// Put `peer` on the list of this node.
    fn pair(&self, peer: &IdentityKeyPair, name: &str, trust: TrustLevel) {
        let public = peer.public();
        let mut entry = TrustedPeer::new(
            PeerId::from_public_key_bytes(public.as_bytes()),
            hex::encode(public.as_bytes()),
            name.into(),
        );
        entry.trust = trust;
        let store = PeerStore::open(self.path("peers.toml")).unwrap();
        store.add(entry).unwrap();
    }

    /// Exit code, stdout, stderr.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_entangle"))
            .arg("trust")
            .args(args)
            .env("HOME", self.home.path())
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }

    /// Run a command that must succeed.
    fn ok(&self, args: &[&str]) -> String {
        let (exit, out, err) = self.run(args);
        assert_eq!(exit, 0, "{args:?}\n{out}\n{err}");
        out
    }

    /// Run a command that must fail with `text`.
    fn fails(&self, args: &[&str], text: &str) -> String {
        let (exit, out, err) = self.run(args);
        assert_eq!(exit, 1, "{args:?}\n{out}\n{err}");
        assert!(err.contains(text), "{args:?}\n{out}\n{err}");
        out
    }

    /// The output of `export-revocations` in a file.
    fn export(&self) -> String {
        self.save(&self.ok(&["export-revocations"]))
    }

    fn save(&self, text: &str) -> String {
        let file = self.home.path().join("export.toml");
        std::fs::write(&file, text).unwrap();
        file.to_str().unwrap().to_owned()
    }

    fn set(&self) -> RevocationSet {
        RevocationSet::load(&self.path(PUBLISHER_REVOCATIONS_FILE)).unwrap()
    }
}

fn kp(seed: u8) -> IdentityKeyPair {
    IdentityKeyPair::from_seed(&[seed; 32])
}

/// An export of `issuer` with one record per key.
fn export_of(issuer: &IdentityKeyPair, keys: &[[u8; 16]], at: u64) -> String {
    let mut set = RevocationSet::new();
    for key in keys {
        set.revoke(*key, "", at, issuer).unwrap();
    }
    set.export(issuer.public().as_bytes()).unwrap()
}

#[test]
fn a_revocation_travels_to_a_node_that_trusts_the_issuer() {
    let (alice, bob, leaked) = (Node::new(1), Node::new(2), kp(3));
    let fingerprint = leaked.fingerprint_hex();
    let (exit, out, err) = alice.run(&["export-revocations"]);
    assert_eq!(exit, 0, "{err}");
    assert!(err.contains("the export is empty"), "{err}");
    let empty = bob.save(&out);
    assert!(bob
        .ok(&["import-revocations", &empty])
        .contains("nothing new"));

    alice.ok(&["revoke", &fingerprint, "--reason", "stolen laptop"]);
    let file = alice.export();
    let id = alice.id().to_hex();
    let import = ["import-revocations", &file, "--from", &id];
    let import_yes = [&import[..], &["--yes"]].concat();
    bob.fails(&import_yes, "ENTANGLE-E0954");
    bob.pair(&alice.key, "alice", TrustLevel::Trusted);

    // Without a terminal and without --yes it only shows.
    let out = bob.fails(&import, "--yes");
    for part in [&*fingerprint, "alice", "stolen laptop", "1 key(s) in all"] {
        assert!(out.contains(part), "{part}: {out}");
    }
    assert!(!bob.path(PUBLISHER_REVOCATIONS_FILE).exists());

    bob.ok(&import_yes);
    assert!(bob.set().is_revoked(&leaked.fingerprint()));
    assert!(bob.ok(&["revocations"]).contains("alice"));
    // It is not Bob's statement, so he does not pass it on.
    let (_, out, _) = bob.run(&["export-revocations"]);
    assert!(!out.contains(&fingerprint), "{out}");

    // Lifted here, the same file does not bring it back; a new one does.
    bob.ok(&["lift", &fingerprint]);
    assert!(bob.ok(&import_yes).contains("nothing new"));
    assert!(!bob.set().is_revoked(&leaked.fingerprint()));
    alice.ok(&["lift", &fingerprint]);
    alice.ok(&["revoke", &fingerprint]);
    alice.export();
    let out = bob.fails(&import, "--yes");
    assert!(out.contains("you lifted an earlier revocation"), "{out}");
    bob.ok(&import_yes);
    assert!(bob.set().is_revoked(&leaked.fingerprint()));
}

#[test]
fn only_the_records_of_trusted_peers_are_accepted() {
    let node = Node::new(1);
    let (trusted, observer, revoked, leaked, stranger) = (kp(2), kp(3), kp(4), kp(5), kp(6));
    node.pair(&trusted, "trusted", TrustLevel::Trusted);
    node.pair(&observer, "observer", TrustLevel::Observer);
    node.pair(&revoked, "revoked", TrustLevel::Revoked);
    node.pair(&leaked, "leaked", TrustLevel::Trusted);
    node.ok(&["revoke", &leaked.fingerprint_hex()]);
    let before = node.set();

    for (who, issuer) in [
        ("observer", &observer),
        ("revoked", &revoked),
        ("leaked", &leaked),
        ("stranger", &stranger),
        ("itself", &node.key),
    ] {
        let file = node.save(&export_of(issuer, &[[7; 16]], 1));
        let out = node.fails(&["import-revocations", &file, "--yes"], "ENTANGLE-E0954");
        assert_eq!(out, "", "{who}");
    }

    let good = export_of(&trusted, &[[7; 16]], 1);
    let file = node.save(&good);
    let other = PeerId::from_public_key_bytes(observer.public().as_bytes()).to_hex();
    let args = ["import-revocations", &file, "--yes", "--from", &other];
    node.fails(&args, "ENTANGLE-E0954");

    let import = ["import-revocations", &*file, "--yes"];
    let changed = good.replace(&"07".repeat(16), &"08".repeat(16));
    assert_ne!(changed, good);
    for bad in [&*changed, "", "version = 2", &format!("{good}\nx = 1")] {
        node.save(bad);
        node.fails(&import, "ENTANGLE-E0953");
    }
    // An unusable list of peers trusts nobody.
    node.save(&good);
    let peers = std::fs::read(node.path("peers.toml")).unwrap();
    std::fs::write(node.path("peers.toml"), "damaged").unwrap();
    node.fails(&import, "peers.toml");
    std::fs::write(node.path("peers.toml"), peers).unwrap();
    assert_eq!(node.set(), before);

    node.ok(&import);
    assert!(node.set().is_revoked(&[7; 16]));
}

/// The set is saved when the daemon cannot be told. The second import has
/// nothing new to save, and tells the daemon all the same.
#[test]
fn a_repeated_import_tells_the_daemon_again() {
    let (node, peer) = (Node::new(1), kp(2));
    node.pair(&peer, "peer", TrustLevel::Trusted);
    let file = node.save(&export_of(&peer, &[[7; 16]], 1));
    let import = ["import-revocations", &file, "--yes"];
    let lock = FileLock::try_acquire(&node.path("sock")).unwrap().unwrap();
    node.fails(&import, "ENTANGLE-E0956");
    assert!(node.set().is_revoked(&[7; 16]));
    let out = node.fails(&import, "ENTANGLE-E0956");
    assert!(out.contains("nothing new"), "{out}");
    drop(lock);
    node.ok(&import);
}

/// The operator reads the start of a long list: the keys that matter here
/// come first. A record of another node can hold any time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_preview_starts_with_the_keys_of_loaded_plugins() {
    let (node, peer) = (Node::new(1), kp(2));
    node.pair(&peer, "pe\u{1b}[31mer", TrustLevel::Trusted);
    let keys: Vec<[u8; 16]> = (0..1024u128).map(|n| (n << 64).to_be_bytes()).collect();
    let loaded = hex::encode(keys[1000]);
    let at = i64::MAX as u64;
    let file = node.save(&export_of(&peer, &keys, at));

    // A daemon that only lists one loaded plugin.
    let listener = tokio::net::UnixListener::bind(node.path("sock")).unwrap();
    let plugin = format!("{loaded}/shell@1.0.0");
    let result = serde_json::to_string(&PluginsListResult {
        plugins: vec![plugin.clone()],
    })
    .unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut lines = BufReader::new(stream).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                if request["method"] == "plugins/list" {
                    let id = &request["id"];
                    let reply =
                        format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}\n");
                    let stream = lines.get_mut().get_mut();
                    stream.write_all(reply.as_bytes()).await.unwrap();
                }
            }
        }
    });

    tokio::task::block_in_place(|| {
        let out = node.fails(&["import-revocations", &file], "--yes");
        let first = out.lines().find(|l| l.len() == 32).unwrap();
        assert_eq!(first, loaded);
        assert!(out.contains(&format!("loaded:  {plugin}")), "{out}");
        assert!(out.contains("1024 key(s) in all: 1 with loaded"), "{out}");
        assert!(out.contains(&at.to_string()), "{out}");
        assert!(!out.contains('\u{1b}'), "{out}");
        std::fs::remove_file(node.path("sock")).unwrap();
        node.ok(&["import-revocations", &file, "--yes"]);
        assert!(node.ok(&["revocations"]).contains(&at.to_string()));
    });
}

/// The last line stands above the question. It must not hide a record that
/// matters among many that do not, or claim to know what it does not.
#[test]
fn the_last_line_counts_the_keys_of_nodes_and_admits_what_is_unknown() {
    let (node, issuer, peer) = (Node::new(1), kp(2), kp(3));
    node.pair(&issuer, "issuer", TrustLevel::Trusted);
    node.pair(&peer, "carol", TrustLevel::Trusted);
    let mut keys: Vec<[u8; 16]> = (0..60).map(|n| [n; 16]).collect();
    let file = node.save(&export_of(&issuer, &keys, 1));
    let last = |out: &str| out.lines().last().unwrap().to_owned();
    let import = ["import-revocations", &*file];
    let out = node.fails(&import, "--yes");
    assert_eq!(
        last(&out),
        "60 key(s) in all: 0 with loaded plugins, 0 in a keyring of this node, 0 of paired peers"
    );

    keys.extend([node.key.fingerprint(), peer.fingerprint()]);
    node.save(&export_of(&issuer, &keys, 1));
    // A daemon that serves another socket: nobody knows what it has loaded.
    let lock = FileLock::try_acquire(&node.path("sock")).unwrap().unwrap();
    let out = node.fails(&import, "--yes");
    assert_eq!(
        last(&out),
        "62 key(s) in all: loaded plugins unknown, 0 in a keyring of this node, 1 of paired \
         peers; this node's own key is among them"
    );
    assert!(out.contains("revocations that this peer issues are refused"));
    drop(lock);

    // The note is right.
    node.ok(&["import-revocations", &file, "--yes"]);
    let theirs = node.save(&export_of(&peer, &[[200; 16]], 1));
    node.fails(&["import-revocations", &theirs, "--yes"], "ENTANGLE-E0954");
}
