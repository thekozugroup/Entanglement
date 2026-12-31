//! What an inbound connection can hold on an endpoint, over real QUIC on
//! loopback: the allowlist, the connection budgets and the timeouts.

use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use entangle_mesh_iroh::{
    parse_node_addr, IrohPeer, MeshConn, MeshIroh, MeshIrohConfig, MeshIrohError, MeshTransport,
    PeerAdmission, RefusalReason, Refuse, ServerLimits, ALPN_SCHEDULER, ALPN_STREAM,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

const TEST_DEADLINE: Duration = Duration::from_secs(30);

async fn deadline<F: Future>(what: &str, fut: F) -> F::Output {
    match tokio::time::timeout(TEST_DEADLINE, fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what} did not finish within {TEST_DEADLINE:?}"),
    }
}

#[derive(Clone, Debug)]
struct Only(Arc<Mutex<HashSet<PeerId>>>);

impl PeerAdmission for Only {
    fn may_connect(&self, peer: &PeerId) -> bool {
        self.0.lock().unwrap().contains(peer)
    }
}

/// A server for `allowed` serving both scheduler ALPNs from one socket.
async fn server(limits: ServerLimits, allowed: &[&MeshIroh]) -> Arc<MeshIroh> {
    server_with_list(limits, allowed).await.0
}

async fn server_with_list(limits: ServerLimits, allowed: &[&MeshIroh]) -> (Arc<MeshIroh>, Only) {
    let allowed = allowed.iter().map(|c| c.local_peer_id()).collect();
    let allowed = Only(Arc::new(Mutex::new(allowed)));
    let config = MeshIrohConfig {
        alpn: ALPN_SCHEDULER.to_vec(),
        extra_alpns: vec![ALPN_STREAM.to_vec()],
        limits,
        admission: Some(Arc::new(allowed.clone())),
        ..MeshIrohConfig::loopback()
    };
    let server = MeshIroh::start(config, &IdentityKeyPair::generate())
        .await
        .expect("bind");
    (Arc::new(server), allowed)
}

/// A connection for frames that [`MeshConn`] would not send.
async fn raw(client: &MeshIroh, server: &MeshIroh) -> iroh::endpoint::Connection {
    let at = iroh::EndpointAddr::new(server.endpoint().id()).with_ip_addr(server.local_addrs()[0]);
    deadline("raw connect", client.endpoint().connect(at, ALPN_SCHEDULER))
        .await
        .expect("up")
}

async fn client() -> MeshIroh {
    let config = MeshIrohConfig {
        alpn: ALPN_SCHEDULER.to_vec(),
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(10),
        ..MeshIrohConfig::loopback()
    };
    MeshIroh::start(config, &IdentityKeyPair::generate())
        .await
        .expect("bind")
}

fn address(t: &MeshIroh) -> IrohPeer {
    parse_node_addr(&t.node_addrs()[0]).expect("own address parses")
}

/// Echo every request and count them.
fn echo(server: &Arc<MeshIroh>) -> Arc<AtomicUsize> {
    let served = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&served);
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(server),
        move |_peer, bytes| {
            let count = Arc::clone(&count);
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                bytes
            }
        },
    ));
    served
}

fn assert_refused(result: Result<Vec<u8>, MeshIrohError>, by: &MeshIroh, why: RefusalReason) {
    match result {
        Err(e @ MeshIrohError::Refused { peer, reason }) => {
            assert_eq!((peer, reason), (by.local_peer_id(), why));
            assert!(e.to_string().starts_with("ENTANGLE-E0320"), "{e}");
        }
        other => panic!("expected Refused({why:?}), got {other:?}"),
    }
}

/// Dial until the peer admits the connection: it notices a closed one a
/// moment after its peer closed it.
async fn request_when_free(client: &MeshIroh, peer: &IrohPeer) -> Vec<u8> {
    deadline("a freed place", async {
        loop {
            match client.request(peer, b"again").await {
                Ok(answer) => return answer,
                Err(MeshIrohError::Refused {
                    reason: RefusalReason::Busy,
                    ..
                }) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
    })
    .await
}

/// A connection that stays open: one answered request proves it is admitted.
async fn hold(client: &MeshIroh, peer: &IrohPeer) -> MeshConn {
    let conn = deadline("connect", client.connect(peer)).await.expect("up");
    assert_eq!(conn.request(b"hold").await.expect("admitted"), b"hold");
    conn
}

#[tokio::test]
async fn a_peer_off_the_allowlist_is_closed_before_anything_is_read() {
    let (friend, stranger) = (client().await, client().await);
    let server = server(ServerLimits::default(), &[&friend]).await;
    let served = echo(&server);
    let at = address(&server);

    let answer = deadline("stranger", stranger.request(&at, b"let me in")).await;
    assert_refused(answer, &server, RefusalReason::NotAllowed);
    assert_eq!(served.load(Ordering::SeqCst), 0, "no request was read");

    let answer = deadline("friend", friend.request(&at, b"hello")).await;
    assert_eq!(answer.expect("allowed"), b"hello");
}

#[tokio::test]
async fn strangers_cannot_use_up_the_places_of_allowed_peers() {
    let (friend, stranger) = (client().await, client().await);
    let limits = ServerLimits {
        max_connections: 1,
        max_connections_per_peer: 1,
        ..ServerLimits::default()
    };
    let server = server(limits, &[&friend]).await;
    echo(&server);
    let at = address(&server);

    let mut held = Vec::new();
    for _ in 0..6 {
        held.push(deadline("stranger", stranger.connect(&at)).await);
    }
    let answer = deadline("friend", friend.request(&at, b"hello")).await;
    assert_eq!(answer.expect("the only place is free"), b"hello");
}

#[tokio::test]
async fn connections_are_limited_per_peer_and_in_total_and_freed_when_closed() {
    let (a, b, c) = (client().await, client().await, client().await);
    let limits = ServerLimits {
        max_connections: 3,
        max_connections_per_peer: 2,
        ..ServerLimits::default()
    };
    let server = server(limits, &[&a, &b, &c]).await;
    echo(&server);
    let at = address(&server);

    let first = hold(&a, &at).await;
    let _second = hold(&a, &at).await;
    assert_refused(a.request(&at, b"3").await, &server, RefusalReason::Busy);
    // One peer at its limit does not affect another one.
    let _third = hold(&b, &at).await;
    assert_refused(c.request(&at, b"4").await, &server, RefusalReason::Busy);

    first.close();
    assert_eq!(request_when_free(&c, &at).await, b"again");
}

#[tokio::test]
async fn tasks_and_streams_have_separate_places() {
    let peer = client().await;
    let limits = ServerLimits {
        max_connections: 1,
        max_connections_per_peer: 1,
        ..ServerLimits::default()
    };
    let server = server(limits, &[&peer]).await;
    echo(&server);
    let at = address(&server);

    let _task = hold(&peer, &at).await;
    let streams = Arc::clone(&server);
    let accepted = tokio::spawn(async move {
        let conn = streams.accept_alpn(ALPN_STREAM).await.expect("accept");
        conn.expect("a stream connection")
    });
    let _stream = deadline("connect", peer.connect_alpn(&at, ALPN_STREAM))
        .await
        .expect("connect");
    let accepted = deadline("the stream place is free", accepted).await;
    assert_eq!(accepted.unwrap().remote_peer_id(), peer.local_peer_id());
}

/// Silent, half-sent and used-then-silent connections all end by themselves
/// and give their place back; a slow handler is not cut off.
#[tokio::test]
async fn idle_and_incomplete_connections_are_closed() {
    let peer = client().await;
    let limits = ServerLimits {
        max_connections: 1,
        max_connections_per_peer: 1,
        opening_timeout: Duration::from_millis(300),
        idle_timeout: Duration::from_millis(300),
        ..ServerLimits::default()
    };
    let server = server(limits, &[&peer]).await;
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(&server),
        |_peer, bytes| async move {
            tokio::time::sleep(Duration::from_millis(900)).await;
            bytes
        },
    ));
    let at = address(&server);

    let silent = deadline("connect", peer.connect(&at)).await.expect("up");
    deadline("the silent connection ends", silent.closed()).await;

    // Two of the four header bytes, then nothing.
    let raw = raw(&peer, &server).await;
    let (mut send, _recv) = raw.open_bi().await.expect("open");
    send.write_all(&[0, 0]).await.expect("write");
    deadline("the half-sent connection ends", raw.closed()).await;

    // The handler takes three times the timeouts and still answers.
    let conn = deadline("connect", peer.connect(&at)).await.expect("up");
    let answer = deadline("slow handler", conn.request(b"slow")).await;
    assert_eq!(answer.expect("answered"), b"slow");
    deadline("the used connection ends", conn.closed()).await;
    assert_eq!(request_when_free(&peer, &at).await, b"again");
}

/// With every handshake slot counted as scarce, each dial must first prove
/// its source address, and still gets through.
#[tokio::test]
async fn a_dial_that_must_prove_its_address_succeeds() {
    let peer = client().await;
    let limits = ServerLimits {
        max_handshakes: 1,
        ..ServerLimits::default()
    };
    let server = server(limits, &[&peer]).await;
    echo(&server);
    let answer = deadline("request", peer.request(&address(&server), b"hi")).await;
    assert_eq!(answer.expect("validated"), b"hi");
}

/// Connections without a request in progress, used before or not, and one
/// with a request that is still arriving end soon after the peer is taken
/// off the allowlist. Work that was accepted before is still answered.
#[tokio::test]
async fn a_peer_that_loses_its_place_loses_its_connections() {
    let (peer, friend) = (client().await, client().await);
    let limits = ServerLimits {
        opening_timeout: Duration::from_secs(3600),
        admission_recheck: Duration::from_millis(200),
        ..ServerLimits::default()
    };
    let (server, allowed) = server_with_list(limits, &[&peer, &friend]).await;
    let started = Arc::new(tokio::sync::Notify::new());
    let finish = Arc::new(tokio::sync::Notify::new());
    let (on_start, may_finish) = (Arc::clone(&started), Arc::clone(&finish));
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(&server),
        move |_peer, bytes| {
            let (started, finish) = (Arc::clone(&on_start), Arc::clone(&may_finish));
            async move {
                if bytes == b"slow" {
                    started.notify_one();
                    finish.notified().await;
                }
                bytes
            }
        },
    ));
    let at = address(&server);

    let used = hold(&peer, &at).await;
    let unused = deadline("connect", peer.connect(&at)).await.expect("up");
    let arriving = raw(&peer, &server).await;
    let (mut send, _recv) = arriving.open_bi().await.expect("open");
    send.write_all(&[0, 1, 0, 0, 7]).await.expect("write");
    let other = hold(&friend, &at).await;
    let busy = hold(&peer, &at).await;
    let answer = tokio::spawn({
        let busy = busy.clone();
        async move { busy.request(b"slow").await }
    });
    deadline("the slow request arrives", started.notified()).await;

    allowed.0.lock().unwrap().remove(&peer.local_peer_id());
    deadline("the used connection ends", used.closed()).await;
    deadline("the unused connection ends", unused.closed()).await;
    deadline("the arriving request ends", arriving.closed()).await;
    finish.notify_one();
    let answer = deadline("the accepted request", answer).await.unwrap();
    assert_eq!(answer.expect("answered"), b"slow");
    deadline("the busy connection ends", busy.closed()).await;
    assert_eq!(other.request(b"still here").await.unwrap(), b"still here");
}

/// The check is also made for each request, not only from time to time.
#[tokio::test]
async fn the_next_request_after_losing_the_place_is_not_read() {
    let peer = client().await;
    let limits = ServerLimits {
        admission_recheck: Duration::from_secs(3600),
        ..ServerLimits::default()
    };
    let (server, allowed) = server_with_list(limits, &[&peer]).await;
    let served = echo(&server);
    let conn = hold(&peer, &address(&server)).await;
    allowed.0.lock().unwrap().clear();
    let answer = deadline("request", conn.request(b"one more")).await;
    assert_refused(answer, &server, RefusalReason::NotAllowed);
    assert_eq!(served.load(Ordering::SeqCst), 1);
}

/// A peer that may connect but not make requests gets its answer although
/// its request never arrives, or is larger than what the network buffers.
#[tokio::test]
async fn a_refused_request_is_answered_unread() {
    let peer = client().await;
    let server = server(ServerLimits::default(), &[&peer]).await;
    let refuse: Refuse = Arc::new(|_peer| Some(b"no".to_vec()));
    tokio::spawn(entangle_mesh_iroh::serve_with_progress(
        Arc::clone(&server),
        None,
        Some(refuse),
        |_peer, bytes| async move { bytes },
    ));
    let conn = raw(&peer, &server).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open");
    // A frame of 16 MiB is announced and nothing of it is sent.
    send.write_all(&[1, 0, 0, 0]).await.expect("write");
    let answer = deadline("the refusal", recv.read_to_end(64)).await;
    assert_eq!(answer.expect("answered"), b"\0\0\0\x02no");

    let conn = deadline("connect", peer.connect(&address(&server)))
        .await
        .expect("up");
    for _ in 0..2 {
        let answer = deadline("large request", conn.request(&vec![7; 16 << 20])).await;
        assert_eq!(answer.expect("answered"), b"no");
    }
}

/// With a receive window, a peer that opens many streams nobody reads gets no
/// further than that window.
#[tokio::test]
async fn a_receive_window_bounds_what_a_connection_can_send_unread() {
    const WINDOW: usize = 64 * 1024;
    let config = MeshIrohConfig {
        alpn: ALPN_SCHEDULER.to_vec(),
        receive_window: Some(WINDOW as u32),
        ..MeshIrohConfig::loopback()
    };
    let server = MeshIroh::start(config, &IdentityKeyPair::generate())
        .await
        .unwrap();
    let client = client().await;
    let to = address(&server);
    let both = async { tokio::join!(client.connect(&to), server.accept()) };
    let (conn, inbound) = deadline("connect", both).await;
    let (conn, _held) = (conn.unwrap(), inbound.unwrap().unwrap());

    let chunk = vec![0u8; 8 * 1024];
    let mut streams = Vec::new();
    let mut sent = 0;
    for _ in 0..50 {
        let mut stream = conn.open_stream().await.unwrap();
        // The peer grants no more credit, so this write never ends.
        let write = tokio::time::timeout(Duration::from_secs(2), stream.send(&chunk));
        if write.await.is_err() {
            break;
        }
        sent += chunk.len();
        streams.push(stream);
    }
    assert!(sent > 0 && sent <= WINDOW, "sent {sent} bytes unread");
}
