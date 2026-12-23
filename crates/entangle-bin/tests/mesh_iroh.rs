//! Who the daemon's iroh endpoint lets in, and how a refusal is reported.

use std::sync::Arc;
use std::time::Duration;

use entangle_bin::config::SchedulerConfig;
use entangle_bin::diag;
use entangle_bin::mesh_iroh::start_endpoint;
use entangle_bin::remote::PeerStoreAllowlist;
use entangle_bin::state::{DaemonState, MeshDiagSources};
use entangle_mesh_iroh::{parse_node_addr, IrohPeer, MeshIroh, MeshTransport};
use entangle_peers::{PeerStore, TrustedPeer};
use entangle_runtime::{Kernel, KernelConfig};
use entangle_scheduler::{Dispatcher, PeerDirectory, RemoteDispatch, WorkerPool};
use entangle_signing::{IdentityKeyPair, Keyring};
use entangle_types::peer_id::PeerId;

fn loopback() -> SchedulerConfig {
    SchedulerConfig {
        bind: "127.0.0.1:0".into(),
        relay: false,
        ..SchedulerConfig::default()
    }
}

fn address(t: &MeshIroh) -> IrohPeer {
    parse_node_addr(&t.node_addrs()[0]).expect("own address parses")
}

fn entry(t: &MeshIroh, name: &str) -> TrustedPeer {
    TrustedPeer::new(
        t.local_peer_id(),
        hex::encode(t.local_public_key()),
        name.into(),
    )
}

/// Pairing with a node opens its endpoint to the peer and revoking closes it
/// again, without a restart; `diag mesh --probe` reports a refusal as such.
#[tokio::test]
async fn the_endpoint_follows_the_peer_store_and_a_refusal_is_explained() {
    let store = PeerStore::new();
    let server = start_endpoint(
        &loopback(),
        &IdentityKeyPair::generate(),
        Some(Arc::new(PeerStoreAllowlist::new(store.clone()))),
        false,
    )
    .await
    .unwrap();
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(&server),
        |_peer: PeerId, bytes: Vec<u8>| async move { bytes },
    ));
    let client = start_endpoint(&loopback(), &IdentityKeyPair::generate(), None, false)
        .await
        .unwrap();
    let at = address(&server);

    let refused = client.request(&at, b"1").await.unwrap_err().to_string();
    assert!(refused.contains("ENTANGLE-E0320"), "{refused}");
    assert!(refused.contains("does not trust this node"), "{refused}");

    // The same through the daemon's report.
    let kernel = Arc::new(Kernel::new(KernelConfig::default(), Keyring::new()).unwrap());
    let directory = PeerDirectory::new();
    directory.insert(at.clone());
    let pool = WorkerPool::new();
    let dispatcher = Dispatcher::new(pool.clone(), kernel.clone(), client.local_peer_id())
        .with_remote(Arc::new(RemoteDispatch::new(
            Arc::clone(&client) as Arc<dyn MeshTransport>,
            Arc::new(directory.clone()),
        )));
    let peers = PeerStore::new();
    peers.add(entry(&server, "server")).unwrap();
    let state = DaemonState::new(
        kernel,
        Arc::new(dispatcher),
        pool,
        peers,
        IdentityKeyPair::generate(),
        "client".into(),
    )
    .with_diag(MeshDiagSources {
        iroh_directory: Some(directory),
        ..MeshDiagSources::default()
    });
    let report = diag::mesh_report(&state, true, Duration::from_secs(10)).await;
    let path = &report.peers[0].paths[0];
    assert!(path.rtt_ms.is_some(), "the peer was reached: {path:?}");
    let why = path.probe_error.as_deref().unwrap_or_default();
    assert!(why.contains("does not trust this node"), "{path:?}");

    store.add(entry(&client, "client")).unwrap();
    assert_eq!(client.request(&at, b"2").await.unwrap(), b"2");
    store.revoke(&client.local_peer_id()).unwrap();
    let refused = client.request(&at, b"3").await.unwrap_err().to_string();
    assert!(refused.contains("ENTANGLE-E0320"), "{refused}");
}
