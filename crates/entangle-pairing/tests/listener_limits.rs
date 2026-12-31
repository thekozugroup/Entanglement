//! What a stranger can hold on a pairing listener, and for how long.

mod support;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{MeshIrohError, MeshTransport as _, RefusalReason};
use entangle_pairing::mesh::{
    dial_and_pair, loopback_pairing_config, pairing_transport_config, IrohPeer, PairingListener,
    PairingMeshError, PairingRelays,
};
use entangle_pairing::net::{
    PairingNetError, PairingWire, RejectReason, MAX_PAIRING_FRAME_BYTES, PAIRING_PROTOCOL_VERSION,
};
use entangle_signing::IdentityKeyPair;
use tokio::net::UdpSocket;

use support::{ask, deadline, dialable, listener, listener_with, transport, DEADLINE};

const TTL: Duration = Duration::from_secs(60);
/// Longer than any test waits: a test that needs it to pass fails.
const LONG: Duration = Duration::from_secs(300);

const HELLO: PairingWire = PairingWire::Hello {
    version: PAIRING_PROTOCOL_VERSION,
};

/// An honest device pairs with `host`, and `wait` reports it.
async fn pairs(host: &PairingListener) {
    let id = IdentityKeyPair::generate();
    let endpoint = transport(&id).await;
    let peer = dialable(host);
    let (theirs, ours) = deadline("an honest pairing", async {
        tokio::join!(
            host.wait(),
            dial_and_pair(&endpoint, &peer, &id, "laptop", host.code())
        )
    })
    .await;
    assert!(ours.is_ok(), "{ours:?}");
    assert!(theirs.is_ok(), "{theirs:?}");
}

#[tokio::test]
async fn silent_and_unfinished_dialers_do_not_block_the_next_one() {
    let mut config = loopback_pairing_config();
    config.limits.opening_timeout = LONG;
    config.limits.idle_timeout = LONG;
    let host = listener_with(TTL, 5, config).await;
    let (a, b) = (
        transport(&IdentityKeyPair::generate()).await,
        transport(&IdentityKeyPair::generate()).await,
    );
    let _silent = a.connect(&dialable(&host)).await.unwrap();
    let unfinished = b.connect(&dialable(&host)).await.unwrap();
    assert!(matches!(
        ask(&unfinished, &HELLO).await,
        PairingWire::Offer(_)
    ));
    pairs(&host).await;
    host.shutdown().await;
}

/// A dialer behind a forwarder that drops what the host sends: its handshake
/// starts and never ends.
#[tokio::test]
async fn a_stalled_handshake_does_not_block_the_next_one() {
    let mut config = loopback_pairing_config();
    config.limits.handshake_timeout = LONG;
    let host = listener_with(TTL, 5, config).await;
    let target = dialable(&host).addrs().next().unwrap();

    let inside = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let outside = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let entrance: SocketAddr = inside.local_addr().unwrap();
    let (forwarded_tx, forwarded) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut first = Some(forwarded_tx);
        while let Ok((n, _)) = inside.recv_from(&mut buf).await {
            let _ = outside.send_to(&buf[..n], target).await;
            if let Some(tx) = first.take() {
                let _ = tx.send(());
            }
        }
    });
    let stalled = transport(&IdentityKeyPair::generate()).await;
    let peer = IrohPeer::new(dialable(&host).public_key, entrance);
    let dial = tokio::spawn(async move { stalled.connect(&peer).await.map(drop) });
    deadline("the first packet", forwarded).await.unwrap();
    pairs(&host).await;
    dial.abort();
    host.shutdown().await;
}

#[tokio::test]
async fn a_connection_that_never_sends_a_request_is_closed() {
    let mut config = loopback_pairing_config();
    config.limits.opening_timeout = Duration::from_secs(1);
    let host = listener_with(TTL, 5, config).await;
    let silent = transport(&IdentityKeyPair::generate()).await;
    let conn = silent.connect(&dialable(&host)).await.unwrap();
    deadline("the close", conn.closed()).await;
    host.shutdown().await;
}

/// The endpoints of `entangle pair` have the limits that the module docs
/// state, with every kind of relays, and the tests here use the same ones.
#[test]
fn the_defaults_are_bounded() {
    let own = vec!["https://a.example".parse().unwrap()];
    let real = [
        PairingRelays::None,
        PairingRelays::Public,
        PairingRelays::Only(own),
    ]
    .map(|relays| pairing_transport_config("0.0.0.0:0".parse().unwrap(), &relays));
    let mut configs = real.to_vec();
    configs.push(loopback_pairing_config());
    for config in configs {
        let limits = &config.limits;
        assert!(limits.max_connections <= 8, "{config:?}");
        assert!(limits.max_connections_per_peer <= 2, "{config:?}");
        assert!(limits.max_handshakes <= 4, "{config:?}");
        assert!(limits.max_handshakes_per_source <= 2, "{config:?}");
        assert!(limits.handshake_timeout <= Duration::from_secs(5));
        assert!(limits.opening_timeout <= Duration::from_secs(10));
        assert!(limits.idle_timeout <= Duration::from_secs(30));
        assert!(config.receive_window.is_some_and(|w| w <= 64 * 1024));
        assert_eq!(config.max_frame_bytes, MAX_PAIRING_FRAME_BYTES);
    }
}

#[tokio::test]
async fn the_ninth_connection_is_refused_as_busy() {
    let host = listener(TTL, 5).await;
    let peer = dialable(&host);
    let mut held = Vec::new();
    for _ in 0..8 {
        let endpoint = transport(&IdentityKeyPair::generate()).await;
        let conn = deadline("connect", endpoint.connect(&peer)).await.unwrap();
        assert!(matches!(ask(&conn, &HELLO).await, PairingWire::Offer(_)));
        held.push((endpoint, conn));
    }
    let id = IdentityKeyPair::generate();
    let ninth = transport(&id).await;
    let err = deadline(
        "the refusal",
        dial_and_pair(&ninth, &peer, &id, "laptop", host.code()),
    )
    .await
    .expect_err("the listener is full");
    assert!(
        matches!(
            err,
            PairingMeshError::Transport(MeshIrohError::Refused {
                reason: RefusalReason::Busy,
                ..
            })
        ),
        "{err:?}"
    );

    // A place that is free again can be used.
    let (gone, _) = held.pop().unwrap();
    gone.shutdown().await;
    deadline("a free place", async {
        loop {
            let id = IdentityKeyPair::generate();
            let next = transport(&id).await;
            if dial_and_pair(&next, &peer, &id, "laptop", host.code())
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    host.shutdown().await;
}

// ── A device that enters the code late ───────────────────────────────────

/// After the time limit the listener stays up for a while: it refuses the
/// right code and says why, and stops as soon as one device knows.
#[tokio::test]
async fn a_late_dialer_is_told_that_the_code_expired() {
    let host = listener(Duration::from_millis(200), 5).await;
    let ended = deadline("the time limit", host.wait()).await;
    assert!(
        matches!(ended, Err(PairingMeshError::Timeout(_))),
        "{ended:?}"
    );

    let id = IdentityKeyPair::generate();
    let late = transport(&id).await;
    let peer = dialable(&host);
    let code = host.code();
    let (answer, ()) = tokio::time::timeout(DEADLINE, async {
        tokio::join!(
            dial_and_pair(&late, &peer, &id, "laptop", code),
            host.linger(LONG)
        )
    })
    .await
    .expect("lingering ends after one answer");
    assert!(
        matches!(
            answer,
            Err(PairingMeshError::Net(PairingNetError::Rejected(
                RejectReason::Expired
            )))
        ),
        "{answer:?}"
    );
    assert!(host.session().outcome().is_none());
    host.shutdown().await;
}

#[tokio::test]
async fn lingering_ends_when_nobody_comes() {
    let host = Arc::new(listener(Duration::from_millis(100), 5).await);
    let _ = deadline("the time limit", host.wait()).await;
    deadline("lingering", host.linger(Duration::from_secs(1))).await;
}
