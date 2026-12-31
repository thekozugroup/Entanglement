//! Two real `entangled` processes with the configuration `entangle init`
//! writes (`transports = ["local"]`): once they are paired, one gives work to
//! the other over the LAN.
//!
//! The daemons find each other over mDNS, so the test needs a network
//! interface with multicast. `tests/mesh_iroh.rs` covers the same path
//! without mDNS.

#![cfg(unix)]

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use entangle_biscuits::templates::mint_mesh_peer;
use entangle_peers::{PeerStore, TrustedPeer};
use entangle_rpc::methods::{
    ComputeDispatchParams, ComputeDispatchResult, ComputeIntegrity, DiagMeshParams, DiagMeshResult,
};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::peer_id::PeerId;

const PLUGIN: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

const METRIC: &[u8] = include_bytes!("../../entangle-scheduler/tests/fixtures/metric-bleu-4.wasm");

const DEADLINE: Duration = Duration::from_secs(90);

struct Node {
    child: Child,
    home: tempfile::TempDir,
    identity: IdentityKeyPair,
}

impl Node {
    /// `compute` is the `[compute]` part of the configuration.
    fn start(name: &str, keyring: &Keyring, identity: IdentityKeyPair, compute: &str) -> Self {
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
        keyring.save(&dir.join("keyring.toml")).unwrap();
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

/// Signs packages; both nodes trust it.
struct Publisher {
    key: IdentityKeyPair,
    keyring: Keyring,
}

fn publisher() -> Publisher {
    let key = IdentityKeyPair::generate();
    let mut keyring = Keyring::new();
    keyring.add(TrustEntry {
        fingerprint: key.fingerprint(),
        public_key: *key.public().as_bytes(),
        publisher_name: "lan-dispatch".into(),
        added_at: 0,
        note: String::new(),
    });
    Publisher { key, keyring }
}

/// A signed package.
struct Package {
    dir: tempfile::TempDir,
    id: String,
}

impl Publisher {
    fn package(&self, name: &str, wasm: &[u8], capabilities: &str) -> Package {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path();
        let id = format!("{}/{name}@0.1.0", self.key.fingerprint_hex());
        let manifest = format!(
            "[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n\n\
             [capabilities]\n{capabilities}"
        );
        std::fs::write(pkg.join("entangle.toml"), &manifest).unwrap();
        std::fs::write(pkg.join("plugin.wasm"), wasm).unwrap();
        std::fs::write(
            pkg.join("plugin.wasm.sig"),
            toml::to_string(&sign_artifact(wasm, manifest.as_bytes(), &self.key)).unwrap(),
        )
        .unwrap();
        Package { dir, id }
    }
}

/// A plugin that fails on its first call on a node and answers `passed` on
/// every later one. It remembers the first call as the directory `ran` in its
/// `storage.local`.
fn flaky() -> Vec<u8> {
    wat::parse_str(
        r#"(component
  (import "entangle:plugin/types@0.1.0" (instance $types
    (type $e (variant (case "invalid-input" string) (case "resource-exhausted" string)
      (case "capability-denied" string) (case "internal" string)))
    (export "plugin-error" (type (eq $e)))))
  (alias export $types "plugin-error" (type $plugin-error))
  (import "wasi:filesystem/types@0.2.0" (instance $fs
    (export "descriptor" (type $d (sub resource)))
    (type $c (enum "access" "would-block" "already" "bad-descriptor" "busy" "deadlock" "quota"
      "exist" "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted" "invalid" "io"
      "is-directory" "loop" "too-many-links" "message-size" "name-too-long" "no-device" "no-entry"
      "no-lock" "insufficient-memory" "insufficient-space" "not-directory" "not-empty"
      "not-recoverable" "unsupported" "no-tty" "no-such-device" "overflow" "not-permitted" "pipe"
      "read-only" "invalid-seek" "text-file-busy" "cross-device"))
    (export "error-code" (type $code (eq $c)))
    (export "[method]descriptor.create-directory-at"
      (func (param "self" (borrow $d)) (param "path" string) (result (result (error $code)))))))
  (alias export $fs "descriptor" (type $descriptor))
  (import "wasi:filesystem/preopens@0.2.0" (instance $preopens
    (export "descriptor" (type $d (eq $descriptor)))
    (export "get-directories" (func (result (list (tuple (own $d) string)))))))
  (core module $mem
    (memory (export "memory") 1)
    (data (i32.const 0) "ran")
    (data (i32.const 128) "first run")
    (data (i32.const 144) "passed")
    (global $next (mut i32) (i32.const 1024))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $p i32)
      (local.set $p (i32.and (i32.add (global.get $next) (i32.const 7)) (i32.const -8)))
      (global.set $next (i32.add (local.get $p) (local.get 3)))
      (local.get $p)))
  (core instance $mem (instantiate $mem))
  (alias core export $mem "memory" (core memory $memory))
  (alias core export $mem "realloc" (core func $realloc))
  (core func $dirs (canon lower (func $preopens "get-directories")
    (memory $memory) (realloc $realloc)))
  (core func $mkdir (canon lower (func $fs "[method]descriptor.create-directory-at")
    (memory $memory)))
  (core module $main
    (import "h" "memory" (memory 1))
    (import "h" "dirs" (func $dirs (param i32)))
    (import "h" "mkdir" (func $mkdir (param i32 i32 i32 i32)))
    (func (export "run") (param i32 i32) (result i32)
      ;; The list of directories: address at 16, length at 20.
      (call $dirs (i32.const 16))
      (if (i32.eqz (i32.load (i32.const 20))) (then (unreachable)))
      ;; Create "ran" in the first one; the result is at 32, its error at 33.
      (call $mkdir (i32.load (i32.load (i32.const 16)))
        (i32.const 0) (i32.const 3) (i32.const 32))
      (if (i32.eqz (i32.load8_u (i32.const 32)))
        (then
          ;; err(internal("first run"))
          (i32.store8 (i32.const 96) (i32.const 1))
          (i32.store8 (i32.const 100) (i32.const 3))
          (i32.store (i32.const 104) (i32.const 128))
          (i32.store (i32.const 108) (i32.const 9)))
        (else
          ;; Another error than "exist" is a trap.
          (if (i32.ne (i32.load8_u (i32.const 33)) (i32.const 7)) (then (unreachable)))
          ;; ok("passed")
          (i32.store (i32.const 100) (i32.const 144))
          (i32.store (i32.const 104) (i32.const 6))))
      (i32.const 96)))
  (core instance $host
    (export "memory" (memory $memory))
    (export "dirs" (func $dirs))
    (export "mkdir" (func $mkdir)))
  (core instance $main (instantiate $main (with "h" (instance $host))))
  (func (export "run") (param "input" (list u8))
    (result (result (list u8) (error $plugin-error)))
    (canon lift (core func $main "run") (memory $memory) (realloc $realloc))))"#,
    )
    .expect("the component assembles")
}

#[tokio::test(flavor = "multi_thread")]
async fn paired_daemons_with_the_default_configuration_share_work() {
    let publisher = publisher();
    let plugin = publisher.package("hello-pong", PLUGIN, "");
    let unsteady = publisher.package("flaky", &flaky(), "\"storage.local\" = {}\n");
    let metric = publisher.package("bleu", METRIC, "");
    let (key_a, key_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let id_b = PeerId::from_public_key_bytes(key_b.public().as_bytes()).to_hex();
    // a trusts the results of b. b offers a resource of its own and refuses a
    // metric.
    let trusts_b = format!("[compute.peers]\ntrusted = [\"{id_b}\"]\n");
    let offers = format!(
        "[compute]\nrefuse_metrics = [\"{}/bleu\"]\n\n[compute.resources]\nscanner = 1\n",
        publisher.key.fingerprint_hex()
    );
    let (a, b) = (
        Node::start("node-a", &publisher.keyring, key_a, &trusts_b),
        Node::start("node-b", &publisher.keyring, key_b, &offers),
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
    // Only b has the plugins.
    for package in [&plugin, &unsteady] {
        b.client()
            .plugins_load(package.dir.path())
            .await
            .expect("load");
    }
    // Each knows the other from its own report, plugins included.
    let of_b = HashSet::from([&plugin.id, &unsteady.id]);
    for (node, other, plugins) in [(&a, &b, of_b), (&b, &a, HashSet::new())] {
        let report = node
            .wait_report("a report with the plugins", |r| {
                r.peers.iter().any(|p| {
                    p.worker.as_ref().is_some_and(|w| {
                        w.source == "report" && w.plugins.iter().collect::<HashSet<_>>() == plugins
                    })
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
    a_flaky_task_runs_once_more(&a, &b, &unsteady.id).await;
    a_worker_refuses_a_metric(&a, &b, &plugin, &metric).await;
}

/// `worker` has `metric` in `refuse_metrics`. It refuses its replica, which
/// then runs on `node`, because no other node is left for it.
async fn a_worker_refuses_a_metric(node: &Node, worker: &Node, plugin: &Package, metric: &Package) {
    let client = node.client();
    client.plugins_load(plugin.dir.path()).await.expect("load");
    let task = |integrity| ComputeDispatchParams {
        plugin_id: plugin.id.clone(),
        input: b"x".to_vec(),
        timeout_ms: 30_000,
        integrity,
        ..Default::default()
    };
    let refusals = |done: &ComputeDispatchResult| {
        let of_worker = done.attempts.iter();
        let of_worker = of_worker.filter(|a| a.peer == worker.id().to_hex());
        of_worker.map(|a| a.error.clone()).collect::<Vec<_>>()
    };
    let compared = client
        .compute_dispatch(task(ComputeIntegrity::SemanticEquivalent {
            replicas: 2,
            quorum: 1,
            metric: metric.id.clone(),
            metric_dir: Some(metric.dir.path().display().to_string()),
            threshold: 0.5,
        }))
        .await
        .unwrap_or_else(|e| panic!("dispatch: {e}\n{}", worker.log()));
    let [Some(error)] = &refusals(&compared)[..] else {
        panic!("{:?}\n{}", compared.attempts, worker.log())
    };
    assert!(
        error.contains("metric-refused") && error.contains("ENTANGLE-E0217"),
        "{error}"
    );
    let ran_on: Vec<_> = compared.replicas.iter().map(|r| r.peer.clone()).collect();
    assert_eq!(ran_on, [node.id().to_hex(), node.id().to_hex()]);

    // The same two replicas without the metric: the worker runs one.
    let plain = client
        .compute_dispatch(task(ComputeIntegrity::Deterministic { replicas: 2 }))
        .await
        .unwrap_or_else(|e| panic!("dispatch: {e}\n{}", worker.log()));
    assert_eq!(refusals(&plain), [None], "{:?}", plain.attempts);
}

/// Workload `c` on `worker`, the only node that has `plugin` ([`flaky`]).
async fn a_flaky_task_runs_once_more(node: &Node, worker: &Node, plugin: &str) {
    let run = |rerun_failed: bool| {
        let client = node.client();
        let params = ComputeDispatchParams {
            plugin_id: plugin.to_owned(),
            timeout_ms: 30_000,
            integrity: ComputeIntegrity::Deterministic { replicas: 1 },
            rerun_failed,
            ..Default::default()
        };
        async move { client.compute_dispatch(params).await }
    };
    let done = run(true)
        .await
        .unwrap_or_else(|e| panic!("dispatch: {e}\n{}", worker.log()));
    assert_eq!(done.output, b"passed");
    assert!(done.flaky);
    let [first, second] = &done.attempts[..] else {
        panic!("{:?}", done.attempts)
    };
    for (attempt, kind, outcome) in [(first, "first", "failed"), (second, "rerun", "used")] {
        assert_eq!(attempt.peer, worker.id().to_hex());
        assert!(attempt.remote);
        assert_eq!((&*attempt.kind, &*attempt.outcome), (kind, outcome));
    }
    let why = first.error.as_deref().expect("why the first run failed");
    assert!(why.contains("first run"), "{why}");

    // It passes from now on: one run, and not flaky.
    let done = run(true).await.expect("the plugin remembers its first run");
    assert_eq!(done.output, b"passed");
    assert!(!done.flaky);
    assert_eq!(done.attempts.len(), 1);

    // Without the option the first failure is the result.
    let publisher = plugin.split('/').next().unwrap();
    let data = worker.home.path().join(".entangle/data/plugins");
    std::fs::remove_dir(data.join(publisher).join("flaky/ran")).expect("the plugin's mark");
    let error = run(false).await.unwrap_err().to_string();
    assert!(error.contains("first run"), "{error}");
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
