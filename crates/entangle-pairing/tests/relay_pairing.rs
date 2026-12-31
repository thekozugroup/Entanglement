//! Which relays a pairing endpoint uses, with a relay server in this process.

use std::future::{pending, ready};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{MeshIroh, MeshIrohConfig, ALPN_SCHEDULER};
use entangle_pairing::confirm::CONFIRM_TIMEOUT;
use entangle_pairing::mesh::{
    dial_and_pair, pairing_transport_config, parse_node_addr, start_pairing_transport,
    start_pairing_transport_with, IrohPeer, PairingListener, PairingRelays, PairingTarget,
    PairingTransportExt as _, RelayKey, RelayUrl,
};
use entangle_pairing::net::{HostConfig, PairingNetError};
use entangle_pairing::{grant, PairingMeshError, ShortFingerprint};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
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
        RelayKey::Node,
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
/// not use: without a list of its own that is every relay but the public ones.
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
        (PairingRelays::Public, false),
    ] {
        let mut peer = peer.clone();
        let taken = relays.restrict(&mut peer);
        assert_eq!(peer.relay.is_some(), kept, "{relays}");
        assert_eq!(taken.is_some(), !kept, "{relays}");
    }
    for relay in entangle_mesh_iroh::public_relays() {
        assert!(PairingRelays::Public.allows(&relay), "{relay}");
        assert!(!PairingRelays::None.allows(&relay), "{relay}");
        assert!(!PairingRelays::Only(vec![a.clone()]).allows(&relay));
    }
    for url in ["http://a.example", "http://127.0.0.1:8080"] {
        assert!(!PairingRelays::Public.allows(&url.parse().unwrap()));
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

/// An endpoint with the key of a node that is connected to `url`, as the
/// daemon of that node has it. It echoes.
async fn daemon(node: &IdentityKeyPair, url: &RelayUrl) -> Arc<MeshIroh> {
    let endpoint = Arc::new(on_relay(node, url).await);
    let online = endpoint.endpoint().online();
    in_time("a daemon at the relay", online).await;
    tokio::spawn(entangle_mesh_iroh::serve(
        Arc::clone(&endpoint),
        |_peer, bytes| async move { bytes },
    ));
    endpoint
}

async fn on_relay(key: &IdentityKeyPair, url: &RelayUrl) -> MeshIroh {
    let config = MeshIrohConfig {
        allow_derp_relay: true,
        relay_urls: vec![url.clone()],
        alpn: ALPN_SCHEDULER.to_vec(),
        ..MeshIrohConfig::loopback()
    };
    MeshIroh::start(config, key).await.expect("it binds")
}

async fn in_time<F: std::future::Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(60), f)
        .await
        .unwrap_or_else(|_| panic!("{what}: not in time"))
}

/// Both nodes run a daemon that is connected to the relay. They pair over
/// that relay with temporary keys: what each learns and grants is the node
/// key of the other, and both daemons are still reached over the relay
/// afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn pairing_over_the_relay_leaves_the_daemons_in_place() {
    let (_server, url) = relay().await;
    let relays = PairingRelays::Only(vec![url.clone()]);
    let (studio, laptop) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let _daemons = (daemon(&studio, &url).await, daemon(&laptop, &url).await);
    let node = |id: &IdentityKeyPair| PeerId::from_public_key_bytes(id.public().as_bytes());

    let host = PairingListener::start(
        studio.clone(),
        HostConfig::new("studio"),
        LOOPBACK.parse().unwrap(),
        &relays,
        RelayKey::Temporary,
        false,
    )
    .await
    .expect("the listener binds");
    // The endpoint with the node key uses no relay.
    for addr in host.node_addrs() {
        let own = parse_node_addr(&addr).unwrap();
        assert_eq!((own.peer_id, own.relay), (node(&studio), None));
    }
    assert_eq!(host.relay_url(), Some(url.clone()));
    let shown = parse_node_addr(&host.temporary_addr().expect("on the relay")).unwrap();
    assert_eq!(shown.relay.as_ref(), Some(&url));
    assert_ne!(shown.peer_id, node(&studio), "a key of its own");

    // No direct address works, so everything goes over the relay.
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let nowhere = silent.local_addr().unwrap();
    let target = IrohPeer::new(shown.public_key, nowhere).with_relay(url.clone());
    let temporary = IdentityKeyPair::generate();
    let endpoint = start_pairing_transport(&temporary, LOOPBACK.parse().unwrap(), &relays)
        .await
        .unwrap();
    let (h, d) = in_time("the exchange", async {
        tokio::join!(
            host.wait(),
            dial_and_pair(&endpoint, &target, &laptop, "laptop", host.code())
        )
    })
    .await;
    let (h, d) = (h.expect("host"), d.expect("dialer"));
    for (seen, of) in [(h.peer(), &laptop), (d.peer(), &studio)] {
        assert_eq!(seen.peer_id, node(of));
        assert_eq!(seen.pubkey_hex, hex::encode(of.public().as_bytes()));
        assert_eq!(
            seen.fingerprint,
            ShortFingerprint::from_public_key(of.public().as_bytes())
        );
    }

    // The tokens and the addresses are those of the nodes too.
    let (h, d) = in_time("two answers", async {
        tokio::join!(
            h.confirm(ready(true), pending(), CONFIRM_TIMEOUT),
            d.confirm(ready(true), pending(), CONFIRM_TIMEOUT)
        )
    })
    .await;
    let (mut h, mut d) = (h.unwrap(), d.unwrap());
    let address = |id: &IdentityKeyPair| {
        let key = *id.public().as_bytes();
        IrohPeer::new(key, nowhere).with_relay(url.clone())
    };
    let for_laptop = grant::issue(&studio, node(&laptop)).unwrap().bytes;
    let for_studio = grant::issue(&laptop, node(&studio)).unwrap().bytes;
    let (at_studio, at_laptop) = in_time("the tokens", async {
        tokio::join!(
            h.exchange(&for_laptop, Some(address(&studio).to_node_addr())),
            d.exchange(&for_studio, Some(address(&laptop).to_node_addr()))
        )
    })
    .await;
    let (at_studio, at_laptop) = (at_studio.unwrap(), at_laptop.unwrap());
    assert_eq!(at_studio.token, for_studio);
    assert_eq!(at_laptop.token, for_laptop);
    assert_eq!(at_studio.address, Some(address(&laptop).to_node_addr()));
    assert_eq!(at_laptop.address, Some(address(&studio).to_node_addr()));

    // Pairing is still connected to the relay, and so are the daemons.
    let client = on_relay(&IdentityKeyPair::generate(), &url).await;
    for id in [&studio, &laptop] {
        let answer = in_time("a daemon", client.request(&address(id), b"still there?")).await;
        assert_eq!(answer.expect("over the relay"), b"still there?");
    }
    host.shutdown().await;
    endpoint.shutdown().await;
}

/// An address without a relay names the node, so the device there must have
/// that node key: nobody is paired under another identity than the one that
/// was dialled.
#[tokio::test]
async fn the_node_key_must_be_the_one_of_a_direct_address() {
    let studio = IdentityKeyPair::generate();
    let relays = PairingRelays::Only(vec!["http://127.0.0.1:9".parse().unwrap()]);
    let start = |key| {
        PairingListener::start(
            studio.clone(),
            HostConfig::new("studio"),
            LOOPBACK.parse().unwrap(),
            &relays,
            key,
            false,
        )
    };
    // The relay does not exist, so no address with a temporary key is shown.
    let host = start(RelayKey::Temporary).await.unwrap();
    assert_eq!(host.temporary_addr(), None);
    assert_eq!(host.relay_url(), None);

    let id = IdentityKeyPair::generate();
    let endpoint = start_pairing_transport(&id, LOOPBACK.parse().unwrap(), &PairingRelays::None)
        .await
        .unwrap();
    let peer = parse_node_addr(&host.node_addrs()[0]).unwrap();
    let mut target = PairingTarget::from(&peer);
    assert_eq!(target.node_key, Some(*studio.public().as_bytes()));
    target.node_key = Some(*id.public().as_bytes());
    let refused = dial_and_pair(&endpoint, target, &id, "laptop", host.code()).await;
    assert!(
        matches!(
            refused,
            Err(PairingMeshError::Net(PairingNetError::Identity(_)))
        ),
        "{refused:?}"
    );
    assert_eq!(host.session().attempts(), 0, "no proof was sent");

    let relayed = peer.with_relay("https://a.example".parse().unwrap());
    assert_eq!(PairingTarget::from(relayed).node_key, None);
    host.shutdown().await;
    endpoint.shutdown().await;
}
