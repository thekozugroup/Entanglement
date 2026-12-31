//! `compute/dispatch` with the fields that say what a task runs, what it
//! needs and whose result counts.

use std::sync::Arc;

use entangle_bin::compute_config::TrustedExecutors;
use entangle_bin::{methods, state::DaemonState};
use entangle_peers::{PeerStore, TrustedPeer};
use entangle_runtime::{Kernel, KernelConfig};
use entangle_scheduler::{Dispatcher, NodeCapabilities, WorkerInfo, WorkerPool};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::peer_id::PeerId;
use serde_json::{json, Value};

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

/// A daemon without workers that has the hello-pong plugin loaded.
struct Daemon {
    state: Arc<DaemonState>,
    plugin: String,
    /// Holds the plugin package and `peers.toml`.
    dir: tempfile::TempDir,
}

impl Daemon {
    /// `trusted` gets the id of the daemon and returns
    /// `[compute.peers] trusted`.
    async fn start(trusted: impl FnOnce(PeerId) -> Vec<PeerId>) -> Self {
        let publisher = IdentityKeyPair::generate();
        let mut keyring = Keyring::new();
        keyring.add(TrustEntry {
            fingerprint: publisher.fingerprint(),
            public_key: *publisher.public().as_bytes(),
            publisher_name: "dispatch-policy".into(),
            added_at: 0,
            note: String::new(),
        });
        let kernel = Arc::new(Kernel::new(KernelConfig::default(), keyring).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let plugin = format!("{}/demo@0.1.0", publisher.fingerprint_hex());
        let manifest = format!(
            "[plugin]\nid = \"{plugin}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n"
        );
        let signature = sign_artifact(HELLO, manifest.as_bytes(), &publisher);
        for (name, bytes) in [
            ("entangle.toml", manifest.as_bytes()),
            ("plugin.wasm", HELLO),
            (
                "plugin.wasm.sig",
                toml::to_string(&signature).unwrap().as_bytes(),
            ),
        ] {
            std::fs::write(dir.path().join(name), bytes).unwrap();
        }
        kernel.load_plugin_from_dir(dir.path()).await.unwrap();

        let identity = IdentityKeyPair::generate();
        let me = PeerId::from_public_key_bytes(identity.public().as_bytes());
        let pool = WorkerPool::new();
        let node = WorkerInfo {
            peer_id: me,
            display_name: "this node".into(),
            cpu_cores: 4.0,
            memory_bytes: 1 << 30,
            gpu: None,
            npu: None,
            network_bandwidth_bps: 0,
            rtt_ms: 0,
            load: 0.0,
            cost: 1.0,
            custom: [("licence".to_owned(), 1.0)].into(),
        };
        let dispatcher = Dispatcher::new(pool.clone(), kernel.clone(), me)
            .with_local(Arc::new(NodeCapabilities::new(kernel.clone(), node)));
        let state = DaemonState::new(
            kernel,
            Arc::new(dispatcher),
            pool,
            PeerStore::open(dir.path().join("peers.toml")).unwrap(),
            identity,
            "node-a".into(),
        )
        .with_trusted_executors(TrustedExecutors::new(trusted(me)));
        Self {
            state: Arc::new(state),
            plugin,
            dir,
        }
    }

    /// Dispatch the plugin with the input `x` and with `fields` added to the
    /// parameters that every client sends.
    async fn dispatch(&self, fields: Value) -> Value {
        let mut params = json!({
            "plugin_id": self.plugin, "input": [120], "timeout_ms": 30_000,
            "cpu_cores": 0.0, "memory_bytes": 0, "gpu_required": false,
            "gpu_vram_min_bytes": 0, "integrity": { "kind": "none" },
        });
        for (name, value) in fields.as_object().unwrap() {
            params[name] = value.clone();
        }
        let request =
            json!({ "jsonrpc": "2.0", "id": 1, "method": "compute/dispatch", "params": params });
        let answer = methods::dispatch(&request.to_string(), &self.state).await;
        serde_json::from_str(&answer).unwrap()
    }
}

/// What the error of `answer` says.
fn error(answer: &Value) -> &str {
    answer["error"]["message"]
        .as_str()
        .unwrap_or_else(|| panic!("no error: {answer}"))
}

fn trusted_executor(ids: &[PeerId]) -> Value {
    let allowlist: Vec<String> = ids.iter().map(PeerId::to_hex).collect();
    json!({ "integrity": { "kind": "trusted-executor", "allowlist": allowlist } })
}

#[tokio::test]
async fn a_task_that_names_no_node_uses_the_trusted_nodes_of_the_config() {
    let daemon = Daemon::start(|me| vec![me]).await;
    let answer = daemon.dispatch(trusted_executor(&[])).await;
    assert_eq!(answer["result"]["output"], json!(b"Hello, x!"), "{answer}");
    assert_eq!(
        answer["result"]["chosen_peer"],
        daemon.state.local_peer_id.to_hex()
    );

    // While peers.toml cannot be read nobody is trusted, this node neither.
    std::fs::write(daemon.dir.path().join("peers.toml"), "not TOML [").unwrap();
    let answer = daemon.dispatch(trusted_executor(&[])).await;
    assert!(error(&answer).contains("ENTANGLE-E0219"), "{answer}");
}

/// Every field changes what the daemon does. A field that it did not read
/// would run the task as if it was not there.
#[tokio::test]
async fn the_daemon_acts_on_every_field() {
    let daemon = Daemon::start(|_| vec![]).await;
    let answer = daemon.dispatch(json!({})).await;
    let digest = answer["result"]["executed_component"]
        .as_str()
        .expect("a digest")
        .to_owned();
    let answer = daemon.dispatch(json!({ "component": digest })).await;
    let result = &answer["result"];
    assert_eq!(result["output"], json!(b"Hello, x!"), "{answer}");
    assert_eq!(result["executed_component"], json!(digest));
    assert_eq!(result["replicas"][0]["component"], json!(digest));
    assert_eq!(result.get("flaky"), None, "sent only when it is true");

    let offered = json!({ "custom_resources": { "licence": 1.0 }, "network_bandwidth_bps": 9 });
    let answer = daemon.dispatch(offered).await;
    assert_eq!(answer["result"]["output"], json!(b"Hello, x!"), "{answer}");

    let replicas = json!({ "kind": "deterministic", "replicas": 3 });
    for (fields, text) in [
        (json!({ "component": "00".repeat(32) }), "another component"),
        (json!({ "component": "00" }), "ENTANGLE-E0605"),
        (json!({ "gpu_backend": "cuda" }), "GPU"),
        (json!({ "gpu_backend": "opencl" }), "ENTANGLE-E0218"),
        (json!({ "npu_vendor": "nobody" }), "NPU"),
        (json!({ "custom_resources": { "scanner": 1.0 } }), "scanner"),
        (
            json!({ "custom_resources": { "A B": 1.0 } }),
            "ENTANGLE-E0218",
        ),
        (json!({ "prefer": ["desk"] }), "ENTANGLE-E0605"),
        (
            json!({ "rerun_failed": true, "integrity": replicas }),
            "ENTANGLE-E0221",
        ),
    ] {
        let answer = daemon.dispatch(fields.clone()).await;
        assert!(error(&answer).contains(text), "{fields}: {answer}");
    }
}

#[tokio::test]
async fn a_listed_peer_counts_only_while_it_is_trusted_to_run_work() {
    let key = [7; 32];
    let peer = PeerId::from_public_key_bytes(&key);
    let daemon = Daemon::start(|_| vec![peer]).await;
    let answer = daemon.dispatch(trusted_executor(&[])).await;
    assert!(error(&answer).contains("ENTANGLE-E0219"), "{answer}");

    let store = &daemon.state.peer_store;
    store
        .add(TrustedPeer::new(peer, hex::encode(key), "desk".into()))
        .unwrap();
    // The list has a node now. The task does not run here instead of there.
    let answer = daemon.dispatch(trusted_executor(&[])).await;
    assert!(!error(&answer).contains("ENTANGLE-E0219"), "{answer}");

    store.revoke(&peer).unwrap();
    let answer = daemon.dispatch(trusted_executor(&[])).await;
    assert!(error(&answer).contains("ENTANGLE-E0219"), "{answer}");
}
