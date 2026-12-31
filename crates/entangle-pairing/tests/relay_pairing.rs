//! Which relays a pairing endpoint uses, with a relay server in this process.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use entangle_pairing::mesh::{
    dial_and_pair, pairing_transport_config, parse_node_addr, start_pairing_transport,
    start_pairing_transport_with, IrohPeer, PairingListener, PairingRelays,
    PairingTransportExt as _, RelayUrl,
};
use entangle_pairing::net::HostConfig;
use entangle_signing::IdentityKeyPair;
use iroh_relay::server::{RelayConfig, Server, ServerConfig};

const LOOPBACK: &str = "127.0.0.1:0";

/// A relay on loopback, without TLS.
async fn relay() -> (Server, RelayUrl) {
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new((Ipv4Addr::LOCALHOST, 0)));
    let server = Server::spawn(config).await.expect("the relay starts");
    let addr = server.http_addr().expect("an http listener");
    let url = format!("http://{addr}").parse().expect("a relay url");
    (server, url)
}

async fn listener(relays: &PairingRelays) -> PairingListener {
    PairingListener::start(
        IdentityKeyPair::generate(),
        HostConfig::new("studio"),
        LOOPBACK.parse().unwrap(),
        relays,
        false,
    )
    .await
    .expect("the listener binds")
}

/// A config names exactly the relays it was given.
#[test]
fn the_endpoint_config_has_the_given_relays_and_no_others() {
    let bind = LOOPBACK.parse().unwrap();
    let off = pairing_transport_config(bind, &PairingRelays::None);
    assert!(!off.allow_derp_relay && off.relay_urls.is_empty());
    let public = pairing_transport_config(bind, &PairingRelays::Public);
    // A mapping in the router would outlive the command.
    assert!(!off.port_mapping && !public.port_mapping);
    assert!(public.allow_derp_relay && public.relay_urls.is_empty());
    let mine: Vec<RelayUrl> = vec!["https://a.example".parse().unwrap()];
    let own = pairing_transport_config(bind, &PairingRelays::Only(mine.clone()));
    assert!(own.allow_derp_relay);
    assert_eq!(own.relay_urls, mine);
}

/// An address of the other device cannot bring in a relay that this node may
/// not use.
#[test]
fn a_relay_in_an_address_is_used_only_if_allowed() {
    let a: RelayUrl = "https://a.example".parse().unwrap();
    let b: RelayUrl = "https://b.example".parse().unwrap();
    let key = *IdentityKeyPair::generate().public().as_bytes();
    let peer = IrohPeer::new(key, "192.0.2.1:1".parse().unwrap()).with_relay(a.clone());
    for (relays, kept) in [
        (PairingRelays::None, false),
        (PairingRelays::Only(vec![b]), false),
        (PairingRelays::Only(vec![a.clone()]), true),
        (PairingRelays::Public, true),
    ] {
        let mut peer = peer.clone();
        let taken = relays.restrict(&mut peer);
        assert_eq!(peer.relay.is_some(), kept, "{relays}");
        assert_eq!(taken.is_some(), !kept, "{relays}");
    }
}

/// The addresses the listener shows name its relay, and a device that has no
/// direct path to it pairs through that relay. A device that may not use
/// relays does not.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_without_a_direct_path_pairs_over_the_relay() {
    let (_server, url) = relay().await;
    let relays = PairingRelays::Only(vec![url.clone()]);
    let host = listener(&relays).await;
    assert_eq!(host.relay_url(), Some(url.clone()));
    let shown = host.node_addrs();
    assert!(!shown.is_empty());
    let parsed = parse_node_addr(&shown[0]).unwrap();
    assert_eq!(parsed.relay, Some(url));

    // Nothing answers on this address: only the relay works.
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut peer = IrohPeer::new(parsed.public_key, silent.local_addr().unwrap());
    peer.relay = parsed.relay;

    let id = IdentityKeyPair::generate();
    let bind = LOOPBACK.parse().unwrap();
    let mut no_relay = pairing_transport_config(bind, &PairingRelays::None);
    no_relay.connect_timeout = Duration::from_secs(2);
    let off = start_pairing_transport_with(&id, no_relay).await.unwrap();
    assert!(dial_and_pair(&off, &peer, &id, "laptop", host.code())
        .await
        .is_err());
    off.shutdown().await;

    let on = start_pairing_transport(&id, bind, &relays).await.unwrap();
    let pairing = dial_and_pair(&on, &peer, &id, "laptop", host.code());
    let paired = tokio::time::timeout(Duration::from_secs(60), pairing)
        .await
        .expect("in time")
        .expect("paired over the relay");
    assert_eq!(paired.peer().display_name, "studio");
    host.shutdown().await;
    on.shutdown().await;
}
