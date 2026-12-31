//! When the daemon's iroh endpoint runs, who it lets in, and how a refusal is
//! reported.

use std::sync::Arc;
use std::time::{Duration, Instant};

use entangle_bin::config::SchedulerConfig;
use entangle_bin::diag;
use entangle_bin::mesh::{build_router, scheduler_servers, RouterInputs};
use entangle_bin::mesh_iroh::{start_endpoint, IrohServer, IrohSetup, Slot, StoreAdmission};
use entangle_bin::remote::capability_gate;
use entangle_bin::state::{DaemonState, MeshDiagSources};
use entangle_biscuits::templates::mint_mesh_peer;
use entangle_mesh_iroh::{
    parse_node_addr, IrohPeer, MeshIroh, MeshIrohError, MeshTransport, RefusalReason,
};
use entangle_peers::{PeerStore, RevocationStore, TrustLevel, TrustedPeer};
use entangle_runtime::{Kernel, KernelConfig};
use entangle_scheduler::{
    DispatchError, Dispatcher, PeerDirectory, RemoteDispatch, RemoteErrorCode, TransportKind,
    TransportRouter, WorkerPool,
};
use entangle_signing::{IdentityKeyPair, Keyring};
use entangle_types::peer_id::PeerId;
use entangle_types::task::OneShotTask;

fn loopback() -> SchedulerConfig {
    SchedulerConfig {
        bind: "127.0.0.1:0".into(),
        relay: false,
        port_mapping: false,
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
        Some(Arc::new(StoreAdmission(store.clone()))),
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

/// `mesh status` says whether the running endpoint asks the router for a port.
#[tokio::test]
async fn mesh_status_reports_port_mapping() {
    let identity = IdentityKeyPair::generate();
    let kernel = Arc::new(Kernel::new(KernelConfig::default(), Keyring::new()).unwrap());
    let pool = WorkerPool::new();
    let id = PeerId::from_public_key_bytes(identity.public().as_bytes());
    let dispatcher = Dispatcher::new(pool.clone(), kernel.clone(), id);
    let endpoint = Slot::default();
    let state = DaemonState::new(
        kernel,
        Arc::new(dispatcher),
        pool,
        PeerStore::new(),
        identity.clone(),
        "node".into(),
    )
    .with_diag(MeshDiagSources {
        iroh: endpoint.clone(),
        ..MeshDiagSources::default()
    });
    let state = Arc::new(state);
    let status = || async {
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"mesh/status","params":{}}"#;
        let answer = entangle_bin::methods::dispatch(request, &state).await;
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert!(answer["result"].is_object(), "{answer}");
        answer["result"]["port_mapping"].as_bool()
    };
    assert_eq!(status().await, None, "no endpoint runs");
    let running = start_endpoint(&loopback(), &identity, None, true).await;
    endpoint.set(Some(running.unwrap()));
    assert_eq!(status().await, Some(false));
}

/// One node's [`IrohServer`] with only `"local"` enabled, and what it needs.
struct Node {
    server: IrohServer,
    store: PeerStore,
    router: Arc<TransportRouter>,
    sightings: PeerDirectory,
    identity: IdentityKeyPair,
}

impl Node {
    fn new(bind: &str) -> Self {
        Self::with_store(bind, PeerStore::new())
    }

    fn with_store(bind: &str, store: PeerStore) -> Self {
        let identity = IdentityKeyPair::generate();
        let kernel = Arc::new(Kernel::new(KernelConfig::default(), Keyring::new()).unwrap());
        let gate = capability_gate(
            &identity,
            true,
            Arc::new(RevocationStore::new()),
            &store,
            None,
        )
        .unwrap();
        let servers = scheduler_servers(kernel, store.clone(), identity.clone(), None, gate);
        let sightings = PeerDirectory::new();
        let router = build_router(
            PeerId::from_public_key_bytes(identity.public().as_bytes()),
            RouterInputs {
                await_links: true,
                ..RouterInputs::default()
            },
        )
        .map(Arc::new)
        .unwrap();
        let server = IrohServer::new(IrohSetup {
            iroh: false,
            scheduler: SchedulerConfig {
                bind: bind.into(),
                // Both ignored: they are for "iroh" only.
                relay: true,
                port_mapping: true,
                ..SchedulerConfig::default()
            },
            identity: identity.clone(),
            store: store.clone(),
            servers,
            router: Arc::clone(&router),
            book: None,
            sightings: Some(sightings.clone()),
        });
        Self {
            server,
            store,
            router,
            sightings,
            identity,
        }
    }

    fn id(&self) -> PeerId {
        PeerId::from_public_key_bytes(self.identity.public().as_bytes())
    }

    /// Trust `other`, holding the token it minted for this node.
    fn trust(&self, other: &Self) {
        let token = mint_mesh_peer(&other.identity, self.id(), None).unwrap();
        let key = hex::encode(other.identity.public().as_bytes());
        self.store
            .add(
                TrustedPeer::new(other.id(), key, "other".into())
                    .with_tokens(Some(&token.bytes), &[]),
            )
            .unwrap();
    }

    fn why_no_local(&self, peer: &PeerId) -> String {
        let plan = self.router.plan(peer);
        let skipped = plan
            .skipped
            .iter()
            .find(|s| s.transport == TransportKind::Local);
        skipped.expect("local is skipped").reason.clone()
    }
}

/// With only `"local"` enabled no port is open until a peer is trusted, and
/// none after the last one is revoked.
#[tokio::test]
async fn a_lan_endpoint_exists_only_while_a_peer_is_trusted() {
    let (mut node, other) = (Node::new("127.0.0.1:0"), Node::new("127.0.0.1:0"));
    let endpoint = node.server.endpoint();
    node.server.update().await;
    assert!(endpoint.get().is_none() && !node.router.has_links());
    let why = node.why_no_local(&other.id());
    assert!(why.contains("no peer is trusted"), "{why}");

    // An observer runs no work and gets none, so it opens nothing.
    node.trust(&other);
    let mut observer = node.store.get(&other.id()).unwrap();
    observer.trust = TrustLevel::Observer;
    node.store.add(observer).unwrap();
    node.server.update().await;
    assert!(endpoint.get().is_none());

    node.trust(&other);
    node.server.update().await;
    assert!(endpoint.get().is_some());
    assert_eq!(node.router.transports(), [TransportKind::Local]);
    let running = endpoint.get().unwrap();
    assert!(!running.config().allow_derp_relay);
    assert!(!running.config().port_mapping, "the router is not asked");

    node.store.revoke(&other.id()).unwrap();
    node.server.update().await;
    assert!(endpoint.get().is_none() && !node.router.has_links());
}

/// `mesh/status` names the bound addresses and whether the router is asked
/// for a port.
#[tokio::test]
async fn the_status_shows_what_the_endpoint_uses() {
    let (mut node, other) = (Node::new("127.0.0.1:0"), Node::new("127.0.0.1:0"));
    let kernel = Arc::new(Kernel::new(KernelConfig::default(), Keyring::new()).unwrap());
    let pool = WorkerPool::new();
    let state = Arc::new(
        DaemonState::new(
            kernel.clone(),
            Arc::new(Dispatcher::new(pool.clone(), kernel, node.id())),
            pool,
            node.store.clone(),
            IdentityKeyPair::generate(),
            "node".into(),
        )
        .with_diag(MeshDiagSources {
            iroh: node.server.endpoint(),
            ..MeshDiagSources::default()
        }),
    );
    let status = || async {
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"mesh/status","params":{}}"#;
        let answer = entangle_bin::methods::dispatch(request, &state).await;
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
        answer["result"].clone()
    };
    assert_eq!(status().await["endpoint"], serde_json::json!([]));

    node.trust(&other);
    node.server.update().await;
    let bound = node.server.endpoint().get().unwrap().local_addrs();
    let shown = status().await;
    assert_eq!(shown["endpoint"], serde_json::json!([bound[0].to_string()]));
    assert_eq!(shown["port_mapping"], false);
}

/// A port that is taken delays the endpoint; it does not disable it until
/// the next restart of the daemon.
#[tokio::test]
async fn a_failed_start_is_tried_again() {
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut node = Node::new(&taken.local_addr().unwrap().to_string());
    let other = Node::new("127.0.0.1:0");
    node.trust(&other);
    let endpoint = node.server.endpoint();
    node.server.update().await;
    assert!(endpoint.get().is_none());
    let why = node.why_no_local(&other.id());
    assert!(why.contains("failed to start"), "{why}");

    drop(taken);
    let started = Instant::now();
    while endpoint.get().is_none() {
        assert!(started.elapsed() < Duration::from_secs(30), "never started");
        tokio::time::sleep(Duration::from_millis(50)).await;
        node.server.update().await;
    }
    assert!(
        started.elapsed() > Duration::from_millis(500),
        "attempts are spaced out"
    );
    assert_eq!(node.router.transports(), [TransportKind::Local]);
}

/// Two nodes with only `"local"` enabled reach each other over a sighting,
/// and the running server loops answer.
#[tokio::test]
async fn two_lan_nodes_exchange_a_request() {
    let (mut a, mut b) = (Node::new("127.0.0.1:0"), Node::new("127.0.0.1:0"));
    a.trust(&b);
    b.trust(&a);
    a.server.update().await;
    b.server.update().await;
    let b_endpoint = b.server.endpoint().get().unwrap();
    a.sightings.insert(address(&b_endpoint));
    let b_id = b.id();
    tokio::spawn(b.server.run());

    let task = OneShotTask::with_defaults(
        "0123456789abcdef0123456789abcdef/demo@1.0.0"
            .parse()
            .unwrap(),
        b"x".to_vec(),
    );
    let remote = RemoteDispatch::with_router(Arc::clone(&a.router));
    // No plugin is installed on b: its answer proves that the request was
    // admitted and read there.
    let answer = remote.dispatch(&task, b_id).await;
    match answer {
        Err(DispatchError::RemoteRejected { code, .. }) => {
            assert_ne!(code, RemoteErrorCode::NotAuthorized);
        }
        other => panic!("expected an answer from b, got {other:?}"),
    }
    let route = a.router.last_route(&b_id).expect("b was reached");
    assert_eq!(route.transport, TransportKind::Local);
}

fn assert_not_allowed(answer: Result<Vec<u8>, MeshIrohError>) {
    let refused = matches!(
        answer,
        Err(MeshIrohError::Refused {
            reason: RefusalReason::NotAllowed,
            ..
        })
    );
    assert!(refused, "{answer:?}");
}

async fn client() -> Arc<MeshIroh> {
    start_endpoint(&loopback(), &IdentityKeyPair::generate(), None, false)
        .await
        .unwrap()
}

/// The endpoint the daemon runs asks the peer store who may connect, also
/// about the connections that are open already.
#[tokio::test]
async fn the_running_server_admits_only_peers_of_its_store() {
    let mut node = Node::new("127.0.0.1:0");
    let (first, second) = (client().await, client().await);
    node.store.add(entry(&first, "first")).unwrap();
    node.store.add(entry(&second, "second")).unwrap();
    node.server.update().await;
    let at = address(&node.server.endpoint().get().unwrap());
    let store = node.store.clone();
    tokio::spawn(node.server.run());

    assert_not_allowed(client().await.request(&at, b"let me in").await);

    let mut held = Vec::new();
    for _ in 0..2 {
        let conn = first.connect(&at).await.unwrap();
        conn.request(b"no task").await.expect("answered");
        held.push(conn);
    }
    store.revoke(&first.local_peer_id()).unwrap();
    // One gets no answer any more, the other one ends by itself.
    assert!(held[0].request(b"no task").await.is_err());
    tokio::time::timeout(Duration::from_secs(60), held[1].closed())
        .await
        .expect("the idle connection of a revoked peer ends");
    assert_not_allowed(first.request(&at, b"again").await);
    second.request(&at, b"no task").await.expect("still served");
}

/// A typing error in `peers.toml` lets nobody in, but it does not close the
/// endpoint that the running work of all peers depends on.
#[tokio::test]
async fn an_unusable_peers_file_does_not_close_the_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.toml");
    let mut node = Node::with_store("127.0.0.1:0", PeerStore::open(&path).unwrap());
    let endpoint = node.server.endpoint();

    // One that does not run is not started, and the reason is the file.
    std::fs::write(&path, "[[peer]").unwrap();
    node.server.update().await;
    assert!(endpoint.get().is_none());
    let why = node.why_no_local(&PeerId::from_public_key_bytes(&[1; 32]));
    assert!(why.contains("ENTANGLE-E0107"), "{why}");

    std::fs::remove_file(&path).unwrap();
    let peer = client().await;
    node.store.add(entry(&peer, "peer")).unwrap();
    node.server.update().await;
    let running = endpoint.get().expect("started");
    let at = address(&running);

    let good = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, good.replace("\"trusted\"", "\"trusted")).unwrap();
    assert!(node.store.check().is_err());
    node.server.update().await;
    let still = endpoint.get().expect("still running");
    assert!(Arc::ptr_eq(&running, &still));
    assert_not_allowed(peer.request(&at, b"no task").await);

    std::fs::write(&path, good).unwrap();
    node.server.update().await;
    peer.request(&at, b"no task").await.expect("served again");

    node.store.revoke(&peer.local_peer_id()).unwrap();
    node.server.update().await;
    assert!(endpoint.get().is_none(), "nobody is trusted");
}
