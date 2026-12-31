//! Peers without a direct path, over a relay server in this process.

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{
    parse_node_addr, parse_relay_url, IrohPeer, MeshIroh, MeshIrohConfig, MeshTransport as _,
    RelayUrl,
};
use entangle_signing::IdentityKeyPair;
use iroh_relay::server::{RelayConfig, Server, ServerConfig};

/// A relay on loopback, without TLS.
async fn relay() -> (Server, RelayUrl) {
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new((Ipv4Addr::LOCALHOST, 0)));
    let server = Server::spawn(config).await.expect("the relay starts");
    let addr = server.http_addr().expect("an http listener");
    let url = parse_relay_url(&format!("http://{addr}")).unwrap();
    (server, url)
}

fn config(relay: Option<&RelayUrl>) -> MeshIrohConfig {
    MeshIrohConfig {
        allow_derp_relay: relay.is_some(),
        relay_urls: relay.into_iter().cloned().collect(),
        connect_timeout: Duration::from_secs(5),
        ..MeshIrohConfig::loopback()
    }
}

/// An endpoint that echoes, connected to `url`, and its key with an address
/// that nothing answers on.
async fn echo_behind(url: &RelayUrl, silent: &UdpSocket) -> (Arc<MeshIroh>, IrohPeer) {
    let id = IdentityKeyPair::generate();
    let b = Arc::new(MeshIroh::start(config(Some(url)), &id).await.unwrap());
    tokio::time::timeout(Duration::from_secs(30), b.endpoint().online())
        .await
        .expect("connected to the relay");
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(&b),
        |_peer, bytes| async move { bytes },
    ));
    let peer = IrohPeer::new(b.local_public_key(), silent.local_addr().unwrap());
    (b, peer)
}

/// The address names the relay, no direct address works, and the request
/// arrives. Without the relay in the address, or with relays off, it does
/// not.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_without_a_direct_path_is_reached_over_its_relay() {
    let (_server, url) = relay().await;
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (b, unreachable) = echo_behind(&url, &silent).await;
    let relayed = unreachable.clone().with_relay(url.clone());

    let id = IdentityKeyPair::generate();
    let a = MeshIroh::start(config(Some(&url)), &id).await.unwrap();
    let answer = a.request(&relayed, b"over the relay").await.unwrap();
    assert_eq!(answer, b"over the relay");

    // Fresh endpoints, which remember no path to b.
    let direct = MeshIroh::start(config(Some(&url)), &IdentityKeyPair::generate())
        .await
        .unwrap();
    assert!(direct.connect(&unreachable).await.is_err());
    let off = MeshIroh::start(config(None), &IdentityKeyPair::generate())
        .await
        .unwrap();
    assert!(off.connect(&relayed).await.is_err());
    assert_eq!(off.relay_url(), None);
    b.shutdown().await;
}

/// A laptop that left the network of the peer: the name is not known here,
/// and the relay is enough.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_whose_name_is_not_found_is_reached_over_its_relay() {
    let (_server, url) = relay().await;
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (b, _) = echo_behind(&url, &silent).await;
    let key = hex::encode(b.local_public_key());
    let named = |rest: &str| parse_node_addr(&format!("{key}@studio.invalid:41641{rest}")).unwrap();

    let config = MeshIrohConfig {
        connect_timeout: Duration::from_secs(30),
        ..config(Some(&url))
    };
    let a = MeshIroh::start(config, &IdentityKeyPair::generate())
        .await
        .unwrap();
    let err = a.connect(&named("")).await.unwrap_err();
    assert!(err.to_string().contains("cannot be looked up"), "{err}");
    let relayed = named(&format!("?relay={url}"));
    let answer = a.request(&relayed, b"over the relay").await.unwrap();
    assert_eq!(answer, b"over the relay");
    b.shutdown().await;
}

/// The address an endpoint shows for itself names its relay, so it can be
/// copied to a peer as it is.
#[tokio::test(flavor = "multi_thread")]
async fn an_endpoint_shows_its_relay_in_its_address() {
    let (_server, url) = relay().await;
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (b, _) = echo_behind(&url, &silent).await;
    assert_eq!(b.relay_url(), Some(url.clone()));
    let shown = b.node_addrs_with_relay();
    assert!(!shown.is_empty());
    for address in shown {
        let parsed = parse_node_addr(&address).unwrap();
        assert_eq!(parsed.relay.as_ref(), Some(&url));
        assert_eq!(parsed.public_key, b.local_public_key());
    }
}
