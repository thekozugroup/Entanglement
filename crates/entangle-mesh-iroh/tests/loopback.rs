//! End-to-end tests for the `mesh.iroh` transport over real QUIC on loopback.
//!
//! Every test here opens two genuine iroh endpoints in one process, bound to
//! `127.0.0.1:0` with relays disabled, and moves real packets between them.
//! Nothing is mocked: if these pass, two Entanglement daemons can talk.
//!
//! Relays are off here; `tests/relay.rs` covers them with a relay server of its
//! own. No test needs the internet.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{
    parse_node_addr, DynMeshTransport, IrohPeer, MeshConn, MeshIroh, MeshIrohConfig, MeshIrohError,
    MeshTransport, ALPN_CONTROL, ALPN_SCHEDULER,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use tokio::sync::mpsc;

/// Ceiling on how long any single test may take. Every await in this file is
/// wrapped in it, so a regression that hangs shows up as a failure with a
/// message rather than as a CI timeout with no explanation.
const TEST_DEADLINE: Duration = Duration::from_secs(30);

async fn deadline<F: std::future::Future>(what: &str, fut: F) -> F::Output {
    match tokio::time::timeout(TEST_DEADLINE, fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what} did not finish within {TEST_DEADLINE:?}"),
    }
}

fn loopback_config() -> MeshIrohConfig {
    MeshIrohConfig {
        // Short enough that "unreachable" tests finish quickly, long enough
        // that a loopback handshake never trips it.
        connect_timeout: Duration::from_secs(3),
        request_timeout: Duration::from_secs(5),
        ..MeshIrohConfig::loopback()
    }
}

async fn start(identity: &IdentityKeyPair) -> Arc<MeshIroh> {
    Arc::new(
        MeshIroh::start(loopback_config(), identity)
            .await
            .expect("loopback endpoint must bind"),
    )
}

/// The loopback socket a peer is reachable on.
fn loopback_addr(t: &MeshIroh) -> SocketAddr {
    t.local_addrs()
        .into_iter()
        .find(|a| a.ip().is_loopback())
        .expect("a loopback-bound endpoint must report a loopback socket")
}

/// A dialable descriptor for `t`, as a peer would learn it from pairing.
fn peer_of(t: &MeshIroh) -> IrohPeer {
    IrohPeer::new(t.local_public_key(), loopback_addr(t))
}

/// Serve `handler` for every inbound request until the transport shuts down.
fn spawn_echo(transport: Arc<MeshIroh>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(entangle_mesh_iroh::serve(
        transport,
        |_peer, bytes| async move { bytes },
    ))
}

// ---------------------------------------------------------------------------
// 1. A real round-trip.
// ---------------------------------------------------------------------------

/// Two endpoints, one process, real QUIC: A dials B, sends a payload, B echoes
/// it, A gets exactly those bytes back.
#[tokio::test]
async fn payload_round_trips_over_real_quic() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = start(&id_a).await;
    let b = start(&id_b).await;
    let _server = spawn_echo(Arc::clone(&b));

    // Deliberately not a tidy ASCII string: any framing bug that assumed
    // text, or that lost the length prefix, shows up here.
    let payload: Vec<u8> = (0u8..=255).cycle().take(9_999).collect();

    let reply = deadline("request", a.request(&peer_of(&b), &payload))
        .await
        .expect("round trip must succeed");
    assert_eq!(reply, payload, "echo must be byte-identical");

    deadline("shutdown", async {
        a.shutdown().await;
        b.shutdown().await;
    })
    .await;
}

/// An empty payload is a legal frame, not an end-of-stream marker.
#[tokio::test]
async fn empty_payload_round_trips() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = start(&id_a).await;
    let b = start(&id_b).await;
    let _server = spawn_echo(Arc::clone(&b));

    let reply = deadline("request", a.request(&peer_of(&b), b""))
        .await
        .expect("empty round trip must succeed");
    assert!(reply.is_empty());
}

/// One connection, many requests: each round-trip uses its own QUIC stream, so
/// they must not interfere.
#[tokio::test]
async fn one_connection_serves_many_requests() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = start(&id_a).await;
    let b = start(&id_b).await;
    let _server = spawn_echo(Arc::clone(&b));

    let conn: MeshConn = deadline("connect", a.connect(&peer_of(&b)))
        .await
        .expect("connect must succeed");

    for i in 0..8u8 {
        let payload = vec![i; 64];
        let reply = deadline("request", conn.request(&payload))
            .await
            .expect("request must succeed");
        assert_eq!(reply, payload, "request {i} came back wrong");
    }
}

/// The trait is what the dispatcher will hold; exercise the whole flow through
/// a `dyn` handle so an accidental loss of object-safety is caught here too.
#[tokio::test]
async fn works_through_the_boxed_trait_object() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = start(&id_a).await;
    let b = start(&id_b).await;
    let _server = spawn_echo(Arc::clone(&b));

    let peer = peer_of(&b);
    let boxed: DynMeshTransport = a;
    let reply = deadline("request", boxed.request(&peer, b"through the trait"))
        .await
        .expect("round trip must succeed");
    assert_eq!(reply, b"through the trait");
}

// ---------------------------------------------------------------------------
// 2. Identity binding — the trust model rests on this.
// ---------------------------------------------------------------------------

/// B must observe A's `PeerId`, and that `PeerId` must be exactly the one
/// derived from A's Ed25519 public key.
///
/// This is the load-bearing assertion of the whole crate: if iroh's node
/// identity and our `PeerId` could ever disagree, every peer-allowlist and
/// biscuit check downstream would be checking the wrong subject.
#[tokio::test]
async fn observed_peer_id_matches_ed25519_identity() {
    let id_a = IdentityKeyPair::generate();
    let id_b = IdentityKeyPair::generate();
    let a = start(&id_a).await;
    let b = start(&id_b).await;

    // The identity we expect the far side to see, computed only from the
    // signing keypair — no transport involved.
    let expected_key: [u8; 32] = *id_a.public().as_bytes();
    let expected_peer_id = PeerId::from_public_key_bytes(&expected_key);

    // The local endpoint must already agree.
    assert_eq!(
        a.local_public_key(),
        expected_key,
        "iroh EndpointId must be the identity's Ed25519 public key verbatim"
    );
    assert_eq!(a.local_peer_id(), expected_peer_id);

    let (tx, mut rx) = mpsc::channel::<(PeerId, [u8; 32])>(1);
    let server = Arc::clone(&b);
    tokio::spawn(async move {
        let conn = server
            .accept()
            .await
            .expect("accept must not error")
            .expect("a connection must arrive");
        // Observed at the QUIC layer: the peer proved possession of the
        // secret key during the handshake.
        let observed = (conn.remote_peer_id(), conn.remote_public_key());
        let req = conn
            .accept_request()
            .await
            .expect("request must arrive")
            .expect("stream must not be closed");
        assert_eq!(req.peer_id(), observed.0, "request must carry the same id");
        req.respond(b"ok").await.expect("respond must succeed");
        let _ = tx.send(observed).await;
        // Hold the connection open until the requester is done with it;
        // dropping it here would discard the response still in flight.
        conn.closed().await;
    });

    let reply = deadline("request", a.request(&peer_of(&b), b"who am i"))
        .await
        .expect("round trip must succeed");
    assert_eq!(reply, b"ok");

    let (observed_peer_id, observed_key) = deadline("observation", rx.recv())
        .await
        .expect("server must report what it saw");

    assert_eq!(
        observed_key, expected_key,
        "B must observe A's raw Ed25519 public key"
    );
    assert_eq!(
        observed_peer_id, expected_peer_id,
        "B's observed PeerId must equal PeerId::from_public_key_bytes(A's pubkey)"
    );
    assert_eq!(
        observed_peer_id,
        PeerId::from_public_key_bytes(&observed_key),
        "observed id and key must be self-consistent"
    );
}

/// The long address a node advertises must round-trip back into a descriptor
/// that dials that same node. This is the pairing copy-paste path.
#[tokio::test]
async fn advertised_node_addr_round_trips_and_dials() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = start(&id_a).await;
    let b = start(&id_b).await;
    let _server = spawn_echo(Arc::clone(&b));

    let advertised = b
        .node_addrs()
        .into_iter()
        .find(|s| s.contains("127.0.0.1"))
        .expect("a loopback node-addr must be advertised");

    let parsed = parse_node_addr(&advertised).expect("advertised addr must parse");
    assert_eq!(parsed.public_key, b.local_public_key());
    assert_eq!(parsed.peer_id, b.local_peer_id());

    let reply = deadline("request", a.request(&parsed, b"paired"))
        .await
        .expect("dialling the parsed addr must work");
    assert_eq!(reply, b"paired");
}

/// The same seed must always produce the same network identity — otherwise
/// backup/restore (§ disaster recovery) would silently change a node's id.
#[tokio::test]
async fn identity_is_deterministic_in_the_seed() {
    let seed = [0x42u8; 32];
    let first = MeshIroh::start_with_seed(loopback_config(), &seed)
        .await
        .expect("bind");
    let second = MeshIroh::start_with_seed(loopback_config(), &seed)
        .await
        .expect("bind");
    assert_eq!(first.local_public_key(), second.local_public_key());
    assert_eq!(first.local_peer_id(), second.local_peer_id());
    assert_eq!(
        first.local_peer_id(),
        PeerId::from_public_key_bytes(IdentityKeyPair::from_seed(&seed).public().as_bytes()),
        "the seed must yield the same PeerId as entangle-signing computes"
    );
    assert_ne!(
        loopback_addr(&first),
        loopback_addr(&second),
        "two endpoints must still get distinct sockets"
    );
}

// ---------------------------------------------------------------------------
// 3. Oversize frames — untrusted remote input.
// ---------------------------------------------------------------------------

/// A frame whose declared length exceeds the receiver's cap is rejected on the
/// header, before the body is read or allocated.
///
/// The sender here is a *real remote peer* over real QUIC: the client is
/// configured with a larger cap than the server, so it happily emits a frame
/// the server must refuse. That is exactly the hostile-peer shape.
#[tokio::test]
async fn oversize_frame_from_a_peer_is_rejected_on_the_header() {
    const SERVER_CAP: usize = 1024;
    const CLIENT_PAYLOAD: usize = 512 * 1024;

    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());

    let a = Arc::new(
        MeshIroh::start(
            MeshIrohConfig {
                max_frame_bytes: 4 * 1024 * 1024,
                ..loopback_config()
            },
            &id_a,
        )
        .await
        .expect("bind"),
    );
    let b = Arc::new(
        MeshIroh::start(
            MeshIrohConfig {
                max_frame_bytes: SERVER_CAP,
                ..loopback_config()
            },
            &id_b,
        )
        .await
        .expect("bind"),
    );
    assert_eq!(b.config().max_frame_bytes, SERVER_CAP);

    let (tx, mut rx) = mpsc::channel::<MeshIrohError>(1);
    let server = Arc::clone(&b);
    tokio::spawn(async move {
        let conn = server
            .accept()
            .await
            .expect("accept must not error")
            .expect("a connection must arrive");
        let err = conn
            .accept_request()
            .await
            .expect_err("an oversize frame must not be accepted");
        let _ = tx.send(err).await;
    });

    // The client's own cap is high enough that it sends this happily.
    let _ = deadline(
        "oversize request",
        a.request(&peer_of(&b), &vec![0u8; CLIENT_PAYLOAD]),
    )
    .await;

    let err = deadline("server rejection", rx.recv())
        .await
        .expect("server must report the rejection");
    match err {
        MeshIrohError::FrameTooLarge { declared, max } => {
            assert_eq!(declared, CLIENT_PAYLOAD as u64);
            assert_eq!(max, SERVER_CAP);
        }
        other => panic!("expected FrameTooLarge, got {other}"),
    }
}

/// The symmetric local guard: a payload over our own cap fails before any
/// bytes reach the wire.
#[tokio::test]
async fn oversize_local_payload_is_refused_before_sending() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = Arc::new(
        MeshIroh::start(
            MeshIrohConfig {
                max_frame_bytes: 256,
                ..loopback_config()
            },
            &id_a,
        )
        .await
        .expect("bind"),
    );
    let b = start(&id_b).await;
    let _server = spawn_echo(Arc::clone(&b));

    let err = deadline("oversize request", a.request(&peer_of(&b), &[0u8; 1024]))
        .await
        .expect_err("must be refused");
    match err {
        MeshIrohError::FrameTooLarge { declared, max } => {
            assert_eq!(declared, 1024);
            assert_eq!(max, 256);
        }
        other => panic!("expected FrameTooLarge, got {other}"),
    }
    assert!(err.to_string().contains("ENTANGLE-E0636"));
}

// ---------------------------------------------------------------------------
// 4. Failure modes must be typed errors, not hangs.
// ---------------------------------------------------------------------------

/// Dialling a peer that does not exist fails with a typed error inside the
/// configured deadline. The outer `deadline` is the anti-hang assertion.
#[tokio::test]
async fn unreachable_peer_fails_with_a_typed_error_not_a_hang() {
    let id_a = IdentityKeyPair::generate();
    let a = Arc::new(
        MeshIroh::start(
            MeshIrohConfig {
                connect_timeout: Duration::from_secs(2),
                ..loopback_config()
            },
            &id_a,
        )
        .await
        .expect("bind"),
    );

    // A syntactically valid identity nobody holds, at a port nobody serves.
    let ghost = IdentityKeyPair::generate();
    let peer = IrohPeer::new(
        *ghost.public().as_bytes(),
        "127.0.0.1:1".parse().expect("addr"),
    );

    let err = deadline("connect to nowhere", a.connect(&peer))
        .await
        .expect_err("dialling nowhere must fail");
    match err {
        MeshIrohError::Connect { peer: p, .. } | MeshIrohError::ConnectTimeout { peer: p, .. } => {
            assert_eq!(p, peer.peer_id, "the error must name the peer we dialled");
        }
        other => panic!("expected Connect/ConnectTimeout, got {other}"),
    }
}

/// A peer speaking a different ALPN is refused rather than half-connected.
/// This is what keeps §6.7's protocol multiplexing honest.
#[tokio::test]
async fn alpn_mismatch_is_refused() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = Arc::new(
        MeshIroh::start(
            MeshIrohConfig {
                alpn: ALPN_CONTROL.to_vec(),
                connect_timeout: Duration::from_secs(3),
                ..loopback_config()
            },
            &id_a,
        )
        .await
        .expect("bind"),
    );
    let b = Arc::new(
        MeshIroh::start(
            MeshIrohConfig {
                alpn: ALPN_SCHEDULER.to_vec(),
                ..loopback_config()
            },
            &id_b,
        )
        .await
        .expect("bind"),
    );
    let server = Arc::clone(&b);
    tokio::spawn(async move {
        let _ = server.accept().await;
    });

    let err = deadline("alpn mismatch", a.connect(&peer_of(&b)))
        .await
        .expect_err("mismatched ALPN must not connect");
    assert!(
        matches!(
            err,
            MeshIrohError::Connect { .. } | MeshIrohError::ConnectTimeout { .. }
        ),
        "got {err}"
    );
}

/// After shutdown, the accept loop terminates instead of spinning.
#[tokio::test]
async fn accept_returns_none_after_shutdown() {
    let id = IdentityKeyPair::generate();
    let t = start(&id).await;
    let listener = Arc::clone(&t);
    let handle = tokio::spawn(async move { listener.accept().await });
    deadline("shutdown", t.shutdown()).await;
    let result = deadline("accept", handle)
        .await
        .expect("task must not panic");
    assert!(
        matches!(result, Ok(None)),
        "accept after shutdown must yield Ok(None)"
    );
}

/// A peer address may name the host. The name is looked up when the peer is
/// dialled; one that does not resolve fails that dial and nothing else.
#[tokio::test]
async fn a_peer_can_be_dialled_by_host_name() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = MeshIroh::start(loopback_config(), &id_a).await.unwrap();
    let b = Arc::new(MeshIroh::start(loopback_config(), &id_b).await.unwrap());
    let server = Arc::clone(&b);
    tokio::spawn(async move { while let Ok(Some(_conn)) = server.accept().await {} });

    let key = hex::encode(b.local_public_key());
    let port = b.local_addrs()[0].port();
    let by_name = parse_node_addr(&format!("{key}@localhost:{port}")).unwrap();
    let conn = deadline("connect", a.connect(&by_name)).await.unwrap();
    assert_eq!(conn.remote_peer_id(), b.local_peer_id());

    // `.invalid` never resolves (RFC 2606).
    let unknown = parse_node_addr(&format!("{key}@nobody.invalid:{port}")).unwrap();
    let err = deadline("connect", a.connect(&unknown)).await.unwrap_err();
    assert!(
        matches!(
            err,
            MeshIrohError::Connect { .. } | MeshIrohError::ConnectTimeout { .. }
        ),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// Long-lived framed streams (`entangle/stream/1`).
// ---------------------------------------------------------------------------

/// A framed stream whose send half is dropped without `finish` — its writer
/// was abandoned, e.g. because the peer stopped reading — is **reset**: the
/// peer sees a stream error, never a clean end of stream, and the sender's
/// QUIC stack discards what it could not send instead of holding it (and the
/// stream) until the peer reads.
#[tokio::test]
async fn an_abandoned_framed_stream_is_reset_not_finished() {
    let stream_config = || MeshIrohConfig {
        alpn: entangle_mesh_iroh::ALPN_STREAM.to_vec(),
        ..loopback_config()
    };
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = MeshIroh::start(stream_config(), &id_a).await.unwrap();
    let b = Arc::new(MeshIroh::start(stream_config(), &id_b).await.unwrap());
    let b_peer = peer_of(&b);

    // B accepts one stream and reports what each of its first two reads saw.
    let reader = tokio::spawn(async move {
        let inbound = b
            .accept_alpn(entangle_mesh_iroh::ALPN_STREAM)
            .await
            .unwrap()
            .expect("a connection");
        let mut peer = inbound.accept_stream().await.unwrap().expect("a stream");
        let first = peer.recv().await;
        let second = peer.recv().await;
        (first, second, inbound, b)
    });

    let conn = deadline(
        "connect",
        a.connect_alpn(&b_peer, entangle_mesh_iroh::ALPN_STREAM),
    )
    .await
    .unwrap();
    let mut io = deadline("open stream", conn.open_stream()).await.unwrap();
    deadline("first frame", io.send(b"first")).await.unwrap();
    // Let the frame reach B before the send half goes away.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (send, _recv) = io.split();
    drop(send);

    let (first, second, _inbound, _b) = deadline("B's reads", reader).await.unwrap();
    assert_eq!(first.unwrap().as_deref(), Some(&b"first"[..]));
    match second {
        Err(MeshIrohError::Stream(detail)) => {
            assert!(detail.contains("reset"), "{detail}");
        }
        other => panic!("an abandoned stream must not look like a clean end: {other:?}"),
    }
    conn.close();
}

// ---------------------------------------------------------------------------
// The side that answers last lets the peer close first.
// ---------------------------------------------------------------------------

/// A server that has written the last frame of an exchange must not close
/// before the requester has read it: a QUIC close discards whatever the peer
/// has not yet handed to its application. `close_when_peer_done` holds the
/// connection until the requester — which reads last — closes it, so the
/// server can then shut its endpoint down at once without losing the answer,
/// even to a requester that is slow to read it.
#[tokio::test]
async fn close_when_peer_done_waits_for_a_slow_reader_to_close() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = start(&id_a).await;
    let b = start(&id_b).await;
    let b_peer = peer_of(&b);
    let read_it = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let flag = Arc::clone(&read_it);
    let server = tokio::spawn(async move {
        let conn = b.accept().await.unwrap().expect("a connection");
        let req = conn.accept_request().await.unwrap().expect("a request");
        req.respond(b"last word").await.unwrap();
        let peer_closed = conn.close_when_peer_done(Duration::from_secs(10)).await;
        let read_before_close = flag.load(std::sync::atomic::Ordering::SeqCst);
        // The abrupt teardown a process exiting right after would do.
        b.shutdown().await;
        (peer_closed, read_before_close)
    });

    let conn = deadline("connect", a.connect(&b_peer)).await.unwrap();
    // A raw stream speaks the request framing but lets the read lag the write.
    let mut io = deadline("open stream", conn.open_stream()).await.unwrap();
    io.send(b"question").await.unwrap();
    io.finish().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let answer = deadline("read the answer", io.recv()).await;
    read_it.store(true, std::sync::atomic::Ordering::SeqCst);
    conn.close();

    let (peer_closed, read_before_close) = deadline("server", server).await.unwrap();
    assert_eq!(answer.unwrap().as_deref(), Some(&b"last word"[..]));
    assert!(
        peer_closed,
        "the requester closed, so the server must say so"
    );
    assert!(
        read_before_close,
        "close_when_peer_done returned before the requester had read the answer"
    );
    a.shutdown().await;
}

/// A peer that never closes cannot pin the connection: past `grace` the
/// server closes anyway, reports that the peer did not, and the peer sees the
/// connection end.
#[tokio::test]
async fn close_when_peer_done_gives_up_after_the_grace() {
    let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let a = start(&id_a).await;
    let b = start(&id_b).await;
    let b_peer = peer_of(&b);

    let server = tokio::spawn(async move {
        let conn = b.accept().await.unwrap().expect("a connection");
        let req = conn.accept_request().await.unwrap().expect("a request");
        req.respond(b"answer").await.unwrap();
        let started = std::time::Instant::now();
        let peer_closed = conn.close_when_peer_done(Duration::from_millis(300)).await;
        (peer_closed, started.elapsed(), b)
    });

    let conn = deadline("connect", a.connect(&b_peer)).await.unwrap();
    let answer = deadline("request", conn.request(b"question"))
        .await
        .unwrap();
    assert_eq!(answer, b"answer");
    // Deliberately keep the connection open.
    let (peer_closed, waited, b) = deadline("server", server).await.unwrap();
    assert!(!peer_closed, "the requester never closed");
    assert!(
        waited >= Duration::from_millis(300),
        "returned after {waited:?}, before the grace ran out"
    );
    // The server's close reaches the requester.
    deadline("requester sees the close", conn.closed()).await;
    a.shutdown().await;
    b.shutdown().await;
}

/// An endpoint without an IPv6 socket says so at once, instead of waiting for
/// an answer that cannot come. Another address of the peer is still used.
#[tokio::test]
async fn an_address_of_the_other_family_is_named_as_the_reason() {
    let a = start(&IdentityKeyPair::generate()).await;
    let b = start(&IdentityKeyPair::generate()).await;
    spawn_echo(Arc::clone(&b));
    let six: SocketAddr = "[2001:db8::7]:41641".parse().unwrap();

    let err = deadline("dial", a.connect(&IrohPeer::new(b.local_public_key(), six))).await;
    let err = err.expect_err("no socket to dial from");
    assert!(matches!(err, MeshIrohError::Connect { .. }), "{err}");
    let text = err.to_string();
    assert!(text.contains("[2001:db8::7]:41641 is IPv6"), "{text}");
    assert!(text.contains("no IPv6 socket"), "{text}");

    let both = IrohPeer::new(b.local_public_key(), six).with_addr(loopback_addr(&b));
    let answer = deadline("request", a.request(&both, b"hi")).await;
    assert_eq!(answer.expect("over IPv4"), b"hi");
}

/// An endpoint for both families has them on one port and serves and dials
/// both. On a machine without IPv6 it uses IPv4.
#[tokio::test]
async fn an_endpoint_can_use_both_families() {
    let config = MeshIrohConfig {
        bind: "0.0.0.0:0".parse().unwrap(),
        ..loopback_config()
    }
    .with_ipv6();
    let start = || async {
        let started = MeshIroh::start(config.clone(), &IdentityKeyPair::generate()).await;
        Arc::new(started.expect("bind"))
    };
    let (a, b) = (start().await, start().await);
    spawn_echo(Arc::clone(&b));
    let mut ips = vec!["127.0.0.1"];
    if std::net::UdpSocket::bind("[::1]:0").is_ok() {
        let bound = b.local_addrs();
        assert_eq!(bound.len(), 2);
        assert_eq!(bound[0].port(), bound[1].port());
        assert!(bound[0].is_ipv4() && bound[1].is_ipv6(), "{bound:?}");
        ips.push("::1");
    }
    for ip in ips {
        let at = SocketAddr::new(ip.parse().unwrap(), b.local_addrs()[0].port());
        let to = IrohPeer::new(b.local_public_key(), at);
        let answer = deadline("request", a.request(&to, b"hi")).await;
        assert_eq!(answer.expect("reached"), b"hi", "{ip}");
    }
}
