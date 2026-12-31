//! What an inbound connection can hold on an endpoint, over real QUIC on
//! loopback: the allowlist, the connection budgets and the timeouts.

use std::collections::HashSet;
use std::future::Future;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use entangle_mesh_iroh::{
    parse_node_addr, IrohPeer, MeshConn, MeshIroh, MeshIrohConfig, MeshIrohError, MeshTransport,
    PeerAdmission, RefusalReason, Refuse, ServerLimits, ALPN_SCHEDULER, ALPN_STREAM,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use iroh::endpoint::{presets, ConnectOptions, QuicTransportConfig, WriteError};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};

const TEST_DEADLINE: Duration = Duration::from_secs(30);

async fn deadline<F: Future>(what: &str, fut: F) -> F::Output {
    match tokio::time::timeout(TEST_DEADLINE, fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what} did not finish within {TEST_DEADLINE:?}"),
    }
}

#[derive(Clone, Debug)]
struct Only(Arc<Mutex<HashSet<PeerId>>>);

impl FromIterator<PeerId> for Only {
    fn from_iter<T: IntoIterator<Item = PeerId>>(peers: T) -> Self {
        Self(Arc::new(Mutex::new(peers.into_iter().collect())))
    }
}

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
    let allowed: Only = allowed.iter().map(|c| c.local_peer_id()).collect();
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

/// Passes the datagrams of a peer on to `server`: `pass` sees each one and
/// sends it on, or does not. Its argument chooses between two source
/// addresses. Answers go back if `back`. Returns the address to dial.
fn on_the_way(
    server: SocketAddr,
    back: bool,
    mut pass: impl FnMut(&[u8], &dyn Fn(usize)) + Send + 'static,
) -> SocketAddr {
    let bind = || Arc::new(UdpSocket::bind("127.0.0.1:0").expect("bind"));
    let (front, rear) = (bind(), [bind(), bind()]);
    let address = front.local_addr().expect("address");
    let dialler: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    for rear in rear.iter().filter(|_| back) {
        let (front, rear, dialler) = (front.clone(), rear.clone(), dialler.clone());
        std::thread::spawn(move || {
            let mut buffer = vec![0u8; 65536];
            while let Ok((n, _)) = rear.recv_from(&mut buffer) {
                if let Some(to) = *dialler.lock().unwrap() {
                    let _ = front.send_to(&buffer[..n], to);
                }
            }
        });
    }
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; 65536];
        while let Ok((n, from)) = front.recv_from(&mut buffer) {
            *dialler.lock().unwrap() = Some(from);
            let datagram = &buffer[..n];
            pass(datagram, &|source| {
                let _ = rear[source].send_to(datagram, server);
            });
        }
    });
    address
}

/// Whether a datagram starts a handshake with the proof of address that the
/// server asked for: an Initial packet with a token.
fn has_token(datagram: &[u8]) -> bool {
    let initial = datagram.first().is_some_and(|b| b & 0xb0 == 0x80);
    // After the first byte and the version come the two connection ids, each
    // after its length, and then the length of the token.
    let skip = |at: usize| Some(at + 1 + usize::from(*datagram.get(at)?));
    let token_length = skip(5).and_then(skip).and_then(|at| datagram.get(at));
    initial && token_length.is_some_and(|n| *n != 0)
}

fn dial_in_background(client: MeshIroh, to: IrohPeer) {
    tokio::spawn(async move {
        let _ = client.connect(&to).await;
    });
}

/// Eight hosts start a handshake from the address of a trusted peer and never
/// answer, as with a forged source address. The peer still gets in.
#[tokio::test(flavor = "multi_thread")]
async fn forged_packets_do_not_take_the_places_of_the_peer_at_that_address() {
    let friend = client().await;
    let server = server(ServerLimits::default(), &[&friend]).await;
    echo(&server);

    let arrived = Arc::new(AtomicUsize::new(0));
    for _ in 0..8 {
        let (arrived, mut first) = (Arc::clone(&arrived), true);
        let via = on_the_way(server.local_addrs()[0], false, move |_, send| {
            send(0);
            if std::mem::take(&mut first) {
                arrived.fetch_add(1, Ordering::SeqCst);
            }
        });
        let to = IrohPeer::new(server.local_public_key(), via);
        dial_in_background(client().await, to);
    }
    deadline("eight packets", async {
        while arrived.load(Ordering::SeqCst) < 8 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    // They are in the server's socket before anything the friend sends.
    let answer = deadline("friend", friend.request(&address(&server), b"hello")).await;
    assert_eq!(answer.expect("let in"), b"hello");
}

/// A peer with several addresses may send the proof of address from another
/// one than the one it was made for. That ends the attempt, but not the dial.
#[tokio::test(flavor = "multi_thread")]
async fn a_proof_that_arrives_from_another_address_does_not_fail_the_dial() {
    let peer = client().await;
    // Every handshake needs the proof.
    let limits = ServerLimits {
        max_handshakes: 1,
        ..ServerLimits::default()
    };
    let server = server(limits, &[&peer]).await;
    echo(&server);

    let misplaced = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&misplaced);
    // The first attempt, by the connection id that the server chose for it.
    // Its hello takes several packets, each with the proof.
    let mut first: Option<Vec<u8>> = None;
    let via = on_the_way(server.local_addrs()[0], true, move |datagram, send| {
        let mut misplace = false;
        if has_token(datagram) {
            let id = &datagram[6..][..usize::from(datagram[5])];
            misplace = first.get_or_insert_with(|| id.to_vec()) == id;
        }
        send(usize::from(misplace));
        count.fetch_add(usize::from(misplace), Ordering::SeqCst);
    });
    let to = IrohPeer::new(server.local_public_key(), via);
    let answer = deadline("request", peer.request(&to, b"hi")).await;
    assert_eq!(answer.expect("dialled again"), b"hi");
    assert_ne!(misplaced.load(Ordering::SeqCst), 0);
}

/// The same with the real addresses of this machine, from which packets go out
/// with different source addresses.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_with_several_addresses_is_reached_if_every_dial_needs_a_proof() {
    let any = |limits, admission| MeshIrohConfig {
        bind: "0.0.0.0:0".parse().expect("address"),
        alpn: ALPN_SCHEDULER.to_vec(),
        limits,
        admission,
        ..MeshIrohConfig::loopback()
    };
    let key = IdentityKeyPair::generate();
    let peer = MeshIroh::start(any(ServerLimits::default(), None), &key).await;
    let peer = peer.expect("bind");
    let limits = ServerLimits {
        max_handshakes: 1,
        ..ServerLimits::default()
    };
    let only: Arc<dyn PeerAdmission> = Arc::new(Only::from_iter([peer.local_peer_id()]));
    let server = MeshIroh::start(any(limits, Some(only)), &IdentityKeyPair::generate()).await;
    let server = Arc::new(server.expect("bind"));
    echo(&server);
    let mut known = Vec::new();
    for address in server.node_addrs() {
        let address = parse_node_addr(&address).expect("own address parses");
        address.merge_into(&mut known);
    }
    for round in 0..10 {
        let answer = deadline("request", peer.request(&known[0], b"hi")).await;
        assert_eq!(answer.expect("reached"), b"hi", "dial {round}");
    }
}

/// A stream says why the peer did not take it, like a request does, whether
/// the refusal arrives before or after the stream is opened.
#[tokio::test]
async fn a_refused_stream_says_so() {
    let stranger = client().await;
    let server = server(ServerLimits::default(), &[]).await;
    let at = address(&server);
    let dial = || async {
        let conn = stranger.connect_alpn(&at, ALPN_STREAM).await;
        conn.expect("the handshake itself succeeds")
    };
    let refused = |e: MeshIrohError| assert_refused(Err(e), &server, RefusalReason::NotAllowed);

    let conn = deadline("connect", dial()).await;
    deadline("the refusal", conn.closed()).await;
    refused(conn.refused_early().await.expect("it has arrived"));
    refused(conn.open_stream().await.expect_err("closed"));

    let conn = deadline("connect", dial()).await;
    if let Ok(stream) = conn.open_stream().await {
        let (mut send, mut recv) = stream.split();
        refused(deadline("receive", recv.recv()).await.expect_err("closed"));
        refused(send.send(b"frame").await.expect_err("closed"));
        refused(send.finish().await.expect_err("closed"));
    }
}

/// An open connection is not taken for a refused one.
#[tokio::test]
async fn an_accepted_connection_is_not_refused() {
    let peer = client().await;
    let server = server(ServerLimits::default(), &[&peer]).await;
    echo(&server);
    let conn = hold(&peer, &address(&server)).await;
    assert!(conn.refused_early().await.is_none());
}

/// A dialler that is not bound to the protocols of this crate and buffers
/// more than any limit here, so that a write takes what the server allows.
async fn plain_endpoint() -> Endpoint {
    let transport = QuicTransportConfig::builder().send_window(1 << 30).build();
    Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .relay_mode(RelayMode::Disabled)
        .transport_config(transport)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .expect("address")
        .bind()
        .await
        .expect("bind")
}

fn plain_address(server: &MeshIroh) -> EndpointAddr {
    EndpointAddr::new(server.endpoint().id()).with_ip_addr(server.local_addrs()[0])
}

/// What a peer sends with its first packets arrives before the server knows
/// who it is. The server takes little of it, and passes none on.
#[tokio::test(flavor = "multi_thread")]
async fn early_data_of_a_stranger_is_bounded_and_not_read() {
    let server = server(ServerLimits::default(), &[]).await;
    let served = echo(&server);
    let stranger = plain_endpoint().await;
    // An earlier connection leaves the ticket that early data needs.
    let (_early, mut send, _recv, taken) = deadline("early data", async {
        loop {
            let options = ConnectOptions::default();
            let to = plain_address(&server);
            let dialled = stranger.connect_with_opts(to, ALPN_SCHEDULER, options);
            match dialled.await.expect("dial").into_0rtt() {
                Ok(early) => {
                    let Ok((mut send, recv)) = early.open_bi().await else {
                        continue;
                    };
                    match send.write(&vec![0u8; 1 << 20]).await {
                        Ok(taken) => break (early, send, recv, taken),
                        // The refusal was there before the data.
                        Err(WriteError::ConnectionLost(_)) => {}
                        Err(e) => panic!("early data: {e}"),
                    }
                }
                Err(connecting) => {
                    connecting.await.expect("handshake").closed().await;
                }
            }
        }
    })
    .await;
    assert!(taken <= 64 * 1024, "{taken} bytes were taken");
    // Nothing more is taken until the server closes the connection.
    let more = deadline("the refusal", send.write(&[0u8; 1024])).await;
    assert!(more.is_err(), "{more:?}");
    assert_eq!(served.load(Ordering::SeqCst), 0);
}

/// A peer that is let in and opens streams that nobody reads fills a fixed
/// amount, however many it opens.
#[tokio::test(flavor = "multi_thread")]
async fn unread_streams_of_a_peer_hold_a_fixed_amount() {
    let peer = plain_endpoint().await;
    let config = MeshIrohConfig {
        alpn: ALPN_STREAM.to_vec(),
        admission: Some(Arc::new(Only::from_iter([PeerId::from_public_key_bytes(
            peer.id().as_bytes(),
        )]))),
        ..MeshIrohConfig::loopback()
    };
    let server = MeshIroh::start(config, &IdentityKeyPair::generate()).await;
    let server = Arc::new(server.expect("bind"));
    let accepting = Arc::clone(&server);
    let held = tokio::spawn(async move { accepting.accept_alpn(ALPN_STREAM).await });
    let conn = deadline("dial", peer.connect(plain_address(&server), ALPN_STREAM)).await;
    let conn = conn.expect("let in");
    let _unread = held.await.unwrap().expect("accept").expect("a connection");

    let taken = Arc::new(AtomicUsize::new(0));
    let mut writers = tokio::task::JoinSet::new();
    for kind in 0..16 {
        let (conn, taken) = (conn.clone(), Arc::clone(&taken));
        writers.spawn(async move {
            let mut send = if kind % 2 == 0 {
                conn.open_uni().await.expect("open")
            } else {
                conn.open_bi().await.expect("open").0
            };
            let chunk = vec![0u8; 256 * 1024];
            while let Ok(n) = send.write(&chunk).await {
                taken.fetch_add(n, Ordering::SeqCst);
            }
        });
    }
    // The peer gets more than a stranger does...
    deadline("the full window", async {
        while taken.load(Ordering::SeqCst) < 4_000_000 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // ...and then no more. Without a limit this much arrives in far less.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let taken = taken.load(Ordering::SeqCst);
    assert!(taken <= 5_000_000, "{taken} bytes were taken");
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

    // Fewer streams than a peer may open are enough to fill it.
    let chunk = vec![0u8; 24 * 1024];
    let mut streams = Vec::new();
    let mut sent = 0;
    for _ in 0..4 {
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
