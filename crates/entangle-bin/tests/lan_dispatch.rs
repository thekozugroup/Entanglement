//! Two real `entangled` processes with the configuration `entangle init`
//! writes (`transports = ["local"]`): once they are paired, one gives work to
//! the other over the LAN.
//!
//! The daemons find each other over mDNS, so the test needs a network
//! interface with multicast. `tests/mesh_iroh.rs` covers the same path
//! without mDNS.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use entangle_biscuits::templates::mint_mesh_peer;
use entangle_peers::{PeerStore, TrustedPeer};
use entangle_rpc::methods::{
    ComputeDispatchParams, ComputeIntegrity, DiagMeshParams, DiagMeshResult,
};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::peer_id::PeerId;

const PLUGIN: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

const DEADLINE: Duration = Duration::from_secs(90);

struct Node {
    child: Child,
    home: tempfile::TempDir,
    identity: IdentityKeyPair,
}

impl Node {
    /// `compute` is the `[compute]` part of the configuration.
    fn start(name: &str, plugin: &Package, identity: IdentityKeyPair, compute: &str) -> Self {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".entangle");
        std::fs::create_dir_all(&dir).unwrap();
        // The file `entangle init` writes with every default.
        std::fs::write(
            dir.join("config.toml"),
            format!(
                "[node]\nlabel = \"{name}\"\n\n[mesh]\ntransports = [\"local\"]\n\
                 multi_node = false\n\n[security]\nmax_tier_allowed = 5\n\n{compute}"
            ),
        )
        .unwrap();
        let key = dir.join("identity.key");
        std::fs::write(&key, identity.to_pem()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        plugin.keyring.save(&dir.join("keyring.toml")).unwrap();
        let log = std::fs::File::create(home.path().join("log")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_entangled"))
            .arg("run")
            .env("HOME", home.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("spawn entangled");
        Self {
            child,
            home,
            identity,
        }
    }

    fn id(&self) -> PeerId {
        PeerId::from_public_key_bytes(self.identity.public().as_bytes())
    }

    fn client(&self) -> entangle_rpc::Client {
        entangle_rpc::Client::new(self.home.path().join(".entangle/sock"))
    }

    /// What `entangle pair` leaves in this node's `peers.toml`, written from
    /// outside the daemon, as the CLI does.
    fn pair_with(&self, other: &Self) {
        let token = mint_mesh_peer(&other.identity, self.id(), None).unwrap();
        let key = hex::encode(other.identity.public().as_bytes());
        PeerStore::open(self.home.path().join(".entangle/peers.toml"))
            .unwrap()
            .add(
                TrustedPeer::new(other.id(), key, "peer".into())
                    .with_tokens(Some(&token.bytes), &[]),
            )
            .unwrap();
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.home.path().join("log")).unwrap_or_default()
    }

    async fn report(&self) -> Option<DiagMeshResult> {
        self.client()
            .diag_mesh(DiagMeshParams {
                probe: false,
                probe_timeout_ms: 0,
            })
            .await
            .ok()
    }

    /// The first report that `ready` accepts.
    async fn wait_report(
        &self,
        what: &str,
        ready: impl Fn(&DiagMeshResult) -> bool,
    ) -> DiagMeshResult {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let report = self.report().await;
            if let Some(report) = &report {
                if ready(report) {
                    return report.clone();
                }
            }
            assert!(
                Instant::now() < deadline,
                "{what}: not within {DEADLINE:?}; last report {report:?}\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A signed `hello-pong` package and the keyring that trusts its publisher.
struct Package {
    dir: tempfile::TempDir,
    id: String,
    keyring: Keyring,
}

fn package() -> Package {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path();
    let publisher = IdentityKeyPair::generate();
    let mut keyring = Keyring::new();
    keyring.add(TrustEntry {
        fingerprint: publisher.fingerprint(),
        public_key: *publisher.public().as_bytes(),
        publisher_name: "lan-dispatch".into(),
        added_at: 0,
        note: String::new(),
    });
    let id = format!("{}/hello-pong@0.1.0", publisher.fingerprint_hex());
    let manifest = format!(
        "[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n\n\
         [capabilities]\n"
    );
    std::fs::write(pkg.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(pkg.join("plugin.wasm"), PLUGIN).unwrap();
    std::fs::write(
        pkg.join("plugin.wasm.sig"),
        toml::to_string(&sign_artifact(PLUGIN, manifest.as_bytes(), &publisher)).unwrap(),
    )
    .unwrap();
    Package { dir, id, keyring }
}

#[tokio::test(flavor = "multi_thread")]
async fn paired_daemons_with_the_default_configuration_share_work() {
    let plugin = package();
    let (key_a, key_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let id_b = PeerId::from_public_key_bytes(key_b.public().as_bytes()).to_hex();
    // a trusts the results of b, and b offers a resource of its own.
    let trusts_b = format!("[compute.peers]\ntrusted = [\"{id_b}\"]\n");
    let (a, b) = (
        Node::start("node-a", &plugin, key_a, &trusts_b),
        Node::start(
            "node-b",
            &plugin,
            key_b,
            "[compute.resources]\nscanner = 1\n",
        ),
    );
    // Not paired: both run, and neither listens for the other.
    for node in [&a, &b] {
        let report = node.wait_report("the daemon answers", |_| true).await;
        assert!(report.endpoints.is_empty(), "{:?}", report.endpoints);
    }

    a.pair_with(&b);
    b.pair_with(&a);
    for node in [&a, &b] {
        let report = node
            .wait_report("a LAN route to the peer", |r| {
                r.peers.iter().any(|p| {
                    p.route
                        .as_ref()
                        .is_some_and(|route| route.order == ["local"])
                })
            })
            .await;
        // One line per network interface.
        assert!(!report.endpoints.is_empty());
        assert!(
            report.endpoints.iter().all(|e| e.transport == "local"),
            "{:?}",
            report.endpoints
        );
    }

    // A daemon dispatches only plugins it has loaded itself.
    // Only b has the plugin.
    b.client()
        .plugins_load(plugin.dir.path())
        .await
        .expect("load");
    // Each knows the other from its own report, plugins included.
    for (node, other, plugins) in [(&a, &b, vec![plugin.id.clone()]), (&b, &a, vec![])] {
        let report = node
            .wait_report("a report with the plugins", |r| {
                r.peers.iter().any(|p| {
                    p.worker
                        .as_ref()
                        .is_some_and(|w| w.source == "report" && w.plugins == plugins)
                })
            })
            .await;
        let seen = report.peers[0].worker.clone().unwrap();
        let own = other.report().await.and_then(|r| r.local_worker).unwrap();
        assert_eq!(own.source, "local");
        assert_eq!(
            (seen.cpu_cores, seen.memory_bytes, seen.task_slots),
            (own.cpu_cores, own.memory_bytes, own.task_slots)
        );
    }
    let done = a
        .client()
        .compute_dispatch(ComputeDispatchParams {
            plugin_id: plugin.id.clone(),
            input: b"over the LAN".to_vec(),
            timeout_ms: 30_000,
            cpu_cores: 1.0,
            // More than is known about a peer without a report.
            memory_bytes: 1 << 20,
            ..Default::default()
        })
        .await
        .unwrap_or_else(|e| panic!("dispatch from a: {e}\n{}", b.log()));
    assert_eq!(done.chosen_peer, b.id().to_hex());
    let local = b
        .client()
        .plugins_invoke(&plugin.id, b"over the LAN".to_vec(), 30_000)
        .await
        .expect("the same call on b itself");
    assert_eq!(done.output, local.output);
    let report = a.report().await.expect("a still answers");
    let route = report.peers[0].route.as_ref().expect("a route");
    assert_eq!(route.last_used.as_deref(), Some("local"));

    let digest = done.executed_component.expect("b names its component");
    a_task_says_what_it_needs(&a, &b, &plugin.id, &digest).await;
}

/// `node` has `worker` in its list of trusted executors, and only `worker`
/// offers a scanner.
async fn a_task_says_what_it_needs(node: &Node, worker: &Node, plugin: &str, component: &str) {
    let task = || ComputeDispatchParams {
        plugin_id: plugin.to_owned(),
        input: b"x".to_vec(),
        timeout_ms: 30_000,
        ..Default::default()
    };
    let scanner = |amount: f32| [("scanner".to_owned(), amount)].into();
    let done = node
        .client()
        .compute_dispatch(ComputeDispatchParams {
            component: Some(component.to_owned()),
            custom_resources: scanner(1.0),
            integrity: ComputeIntegrity::TrustedExecutor { allowlist: vec![] },
            prefer: vec![node.id().to_hex()],
            ..task()
        })
        .await
        .unwrap_or_else(|e| panic!("dispatch: {e}\n{}", worker.log()));
    assert_eq!(done.chosen_peer, worker.id().to_hex());
    assert_eq!(done.executed_component.as_deref(), Some(component));

    for (params, reason) in [
        (
            ComputeDispatchParams {
                custom_resources: scanner(2.0),
                ..task()
            },
            "scanner",
        ),
        (
            ComputeDispatchParams {
                component: Some("00".repeat(32)),
                ..task()
            },
            "another component",
        ),
    ] {
        let refused = node.client().compute_dispatch(params).await;
        let error = refused.expect_err(reason).to_string();
        assert!(error.contains(reason), "{error}");
    }
}
