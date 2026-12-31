//! What a connected peer can make this node hold: data that nobody reads,
//! and answers that the peer does not take. Real endpoints on loopback; the
//! peer is a plain iroh endpoint, which is not bound to the exchanges of
//! this crate.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{
    IrohPeer, MeshConn, MeshIroh, MeshIrohConfig, MeshTransport as _, ALPN_CONTROL, MAX_FRAME_BYTES,
};
use entangle_signing::IdentityKeyPair;
use iroh::endpoint::{Connection, QuicTransportConfig, SendStream};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};

/// The most a node may hold unread for one connection.
const UNREAD_LIMIT: u64 = 5_000_000;
/// What the plain endpoint keeps of written bytes before they are
/// acknowledged: written bytes beyond this have arrived at the other node.
const SEND_WINDOW: u64 = 1_250_000;

/// A generous limit for steps that must finish.
async fn soon<F: std::future::Future>(what: &str, step: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(60), step)
        .await
        .unwrap_or_else(|_| panic!("{what} did not finish"))
}

async fn node(request_timeout: Duration) -> Arc<MeshIroh> {
    let config = MeshIrohConfig {
        request_timeout,
        ..MeshIrohConfig::loopback()
    };
    let started = MeshIroh::start(config, &IdentityKeyPair::generate()).await;
    Arc::new(started.expect("bind"))
}

/// A peer that sends as much as it is given credit for.
async fn plain_endpoint() -> Endpoint {
    let transport = QuicTransportConfig::builder()
        .send_window(SEND_WINDOW)
        .build();
    Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(SecretKey::generate())
        .alpns(vec![ALPN_CONTROL.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .transport_config(transport)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .expect("address")
        .bind()
        .await
        .expect("bind")
}

async fn connect_plain(peer: &Endpoint, node: &MeshIroh) -> Connection {
    let address = EndpointAddr::new(node.endpoint().id()).with_ip_addr(node.local_addrs()[0]);
    soon("connect", peer.connect(address, ALPN_CONTROL))
        .await
        .expect("connected")
}

/// Open as many streams of both kinds as `conn` allows, write to all of them
/// without end and return how many bytes were taken once no more are.
async fn flood(conn: &Connection) -> u64 {
    async fn fill(mut stream: SendStream, taken: &AtomicU64) {
        let chunk = vec![0u8; 64 * 1024];
        while let Ok(n) = stream.write(&chunk).await {
            taken.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
    let taken = Arc::new(AtomicU64::new(0));
    let mut writers = tokio::task::JoinSet::new();
    for _ in 0..200 {
        let (own, both) = (conn.clone(), Arc::clone(&taken));
        writers.spawn(async move {
            if let Ok((stream, _recv)) = own.open_bi().await {
                fill(stream, &both).await;
            }
        });
        let (own, one) = (conn.clone(), Arc::clone(&taken));
        writers.spawn(async move {
            if let Ok(stream) = own.open_uni().await {
                fill(stream, &one).await;
            }
        });
    }
    // Loopback carries this much every second, so a second without a byte
    // means that the other side gives no more credit.
    let mut last = 0;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = taken.load(Ordering::Relaxed);
        if now > 0 && now == last {
            return now;
        }
        last = now;
    }
}

fn assert_bounded(taken: u64) {
    assert!(
        taken <= UNREAD_LIMIT + SEND_WINDOW,
        "{taken} bytes were taken although nobody reads them"
    );
}

/// The node that asks holds little of what the asked peer sends beside its
/// answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_is_asked_cannot_fill_the_memory_of_the_node_that_asks() {
    let asking = node(Duration::from_secs(120)).await;
    let peer = plain_endpoint().await;
    let address = IrohPeer::new(*peer.id().as_bytes(), peer.bound_sockets()[0]);
    let request = {
        let asking = Arc::clone(&asking);
        tokio::spawn(async move { asking.request(&address, b"question").await })
    };
    let conn = soon("accept", peer.accept())
        .await
        .expect("a connection arrives")
        .await
        .expect("handshake");
    let _unanswered = soon("the request", conn.accept_bi()).await.expect("stream");
    assert_bounded(soon("the flood", flood(&conn)).await);
    request.abort();
}

/// The node that serves holds little of what a peer sends beside the request
/// that is being answered.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_asks_cannot_fill_the_memory_of_the_node_that_serves() {
    let serving = node(Duration::from_secs(120)).await;
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(&serving),
        |_peer, _request| std::future::pending(),
    ));
    let peer = plain_endpoint().await;
    let conn = connect_plain(&peer, &serving).await;
    let (mut send, _recv) = conn.open_bi().await.expect("open");
    send.write_all(&[0, 0, 0, 1, 7]).await.expect("request");
    send.finish().expect("finish");
    assert_bounded(soon("the flood", flood(&conn)).await);
}

/// The largest frame passes in both directions, on several streams at once.
#[tokio::test(flavor = "multi_thread")]
async fn the_largest_frames_pass_in_both_directions() {
    let serving = node(Duration::from_secs(60)).await;
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(&serving),
        |_peer, request| async move { request },
    ));
    let asking = node(Duration::from_secs(60)).await;
    let address = IrohPeer::new(serving.local_public_key(), serving.local_addrs()[0]);
    let conn: MeshConn = soon("connect", asking.connect(&address)).await.expect("up");
    let largest: Vec<u8> = (0..MAX_FRAME_BYTES).map(|i| (i % 251) as u8).collect();
    let (a, b, c) = soon("three exchanges", async {
        tokio::join!(
            conn.request(&largest),
            conn.request(&largest),
            conn.request(&largest)
        )
    })
    .await;
    for answer in [a, b, c] {
        assert!(answer.expect("answered") == largest);
    }
}

/// A requester that never reads its answer loses the connection, and the
/// answer is not kept any longer.
#[tokio::test(flavor = "multi_thread")]
async fn a_requester_that_does_not_read_its_answer_is_given_up() {
    // More than the buffers on both sides take, so that sending has to wait.
    let answer = vec![7u8; MAX_FRAME_BYTES];
    let serving = node(Duration::from_secs(1)).await;
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(&serving),
        move |_peer, _request| {
            let answer = answer.clone();
            async move { answer }
        },
    ));
    let peer = plain_endpoint().await;
    let conn = connect_plain(&peer, &serving).await;
    let (mut send, _unread) = conn.open_bi().await.expect("open");
    send.write_all(&[0, 0, 0, 1, 7]).await.expect("request");
    send.finish().expect("finish");
    soon("the connection ends", conn.closed()).await;
}
