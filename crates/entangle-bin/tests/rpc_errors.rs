//! What a `compute/dispatch` caller learns when another node refuses the
//! task: the error carries the node's reason as `error.data.remote_code`.

use entangle_bin::{methods, state::DaemonState};
use entangle_mesh_iroh::{IrohPeer, MeshIroh, MeshIrohConfig, MeshTransport, ALPN_SCHEDULER};
use entangle_peers::PeerStore;
use entangle_runtime::{Kernel, KernelConfig};
use entangle_scheduler::{
    CapabilityGate, Dispatcher, PeerDirectory, RemoteDispatch, RemoteTaskServer, StaticAllowlist,
    WorkerInfo, WorkerPool,
};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn iroh_config() -> MeshIrohConfig {
    MeshIrohConfig {
        alpn: ALPN_SCHEDULER.to_vec(),
        connect_timeout: Duration::from_secs(3),
        request_timeout: Duration::from_secs(10),
        ..MeshIrohConfig::loopback()
    }
}

/// Write a signed package of the hello-pong component and return its id.
fn write_package(dir: &Path, key: &IdentityKeyPair) -> String {
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../entangle-host/tests/fixtures/hello-pong.wasm"
    ))
    .unwrap();
    let id = format!("{}/test-plugin@0.1.0", key.fingerprint_hex());
    let manifest = format!(
        "[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n\
         description = \"rpc error test\"\n"
    );
    std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(dir.join("plugin.wasm"), &wasm).unwrap();
    let bundle = sign_artifact(&wasm, manifest.as_bytes(), key);
    std::fs::write(
        dir.join("plugin.wasm.sig"),
        toml::to_string(&bundle).unwrap(),
    )
    .unwrap();
    id
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_by_the_other_node_carries_its_remote_code() {
    let publisher = IdentityKeyPair::generate();
    let mut keyring = Keyring::new();
    keyring.add(TrustEntry {
        fingerprint: publisher.public().fingerprint(),
        public_key: *publisher.public().as_bytes(),
        publisher_name: "test".to_owned(),
        added_at: 0,
        note: String::new(),
    });
    let package = tempfile::tempdir().unwrap();
    let plugin_id = write_package(package.path(), &publisher);

    // Node B trusts nobody, so it refuses A's task.
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = Arc::new(MeshIroh::start(iroh_config(), &id_a).await.unwrap());
    let b = Arc::new(MeshIroh::start(iroh_config(), &id_b).await.unwrap());
    let server = Arc::new(RemoteTaskServer::new(
        Arc::new(Kernel::new(KernelConfig::default(), Keyring::new()).unwrap()),
        Arc::new(StaticAllowlist::new()),
        Arc::new(CapabilityGate::new(&b.local_public_key()).unwrap()),
    ));
    tokio::spawn(entangle_scheduler::serve_tasks(Arc::clone(&b), server));

    let address = b
        .local_addrs()
        .into_iter()
        .find(|addr| addr.ip().is_loopback())
        .unwrap();
    let directory = PeerDirectory::new();
    directory.insert(IrohPeer::new(b.local_public_key(), address));

    let kernel = Arc::new(Kernel::new(KernelConfig::default(), keyring).unwrap());
    kernel.load_plugin_from_dir(package.path()).await.unwrap();
    // B is the only worker, and the task asks for a CPU, so it goes to B.
    let pool = WorkerPool::new();
    pool.upsert(WorkerInfo {
        peer_id: b.local_peer_id(),
        display_name: "node-b".into(),
        cpu_cores: 16.0,
        memory_bytes: 1 << 34,
        gpu: None,
        npu: None,
        network_bandwidth_bps: 1_000_000_000,
        rtt_ms: 1,
        load: 0.0,
        cost: 1.0,
    });
    let remote = Arc::new(RemoteDispatch::new(
        Arc::clone(&a) as Arc<dyn MeshTransport>,
        Arc::new(directory),
    ));
    let dispatcher = Arc::new(
        Dispatcher::new(pool.clone(), kernel.clone(), a.local_peer_id()).with_remote(remote),
    );
    let state = Arc::new(DaemonState::new(
        kernel,
        dispatcher,
        pool,
        PeerStore::new(),
        id_a,
        "node-a".into(),
    ));

    let request = serde_json::json!({
        "jsonrpc": "2.0", "id": 4, "method": "compute/dispatch",
        "params": {
            "plugin_id": plugin_id, "input": [1, 2, 3], "timeout_ms": 10_000,
            "cpu_cores": 1.0, "memory_bytes": 0, "gpu_required": false,
            "gpu_vram_min_bytes": 0, "integrity": { "kind": "none" },
        },
    });
    let response = methods::dispatch(&request.to_string(), &state).await;
    let response: serde_json::Value = serde_json::from_str(&response).unwrap();
    assert_eq!(response["id"], 4);
    assert_eq!(response["error"]["code"], -32000, "{response}");
    assert_eq!(
        response["error"]["data"],
        serde_json::json!({ "code": "ENTANGLE-E0403", "remote_code": "not-authorized" }),
        "{response}"
    );
}
