//! From the search on the tailnet to a proved code. Loopback stands for the
//! tailnet: the addresses of a real one exist on no interface of a test
//! machine.

mod support;

use std::time::Duration;

use entangle_mesh_tailscale::{AddressPolicy, TailnetNode, TailscaleStatus};
use entangle_pairing::mesh::{dial_and_pair, PairingListener};
use entangle_pairing::net::HostConfig;
use entangle_pairing::tailnet::{discover_tailnet_hosts, TailnetBeacon};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

use support::{deadline, transport};

#[tokio::test]
async fn a_device_found_on_the_tailnet_pairs() {
    let (host_id, id) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    let host = PairingListener::with_transport(
        transport(&host_id).await,
        host_id.clone(),
        HostConfig::new("studio"),
        false,
    )
    .unwrap();
    let port = host.local_addr().expect("bound").port();
    let bind = "127.0.0.1:0".parse().unwrap();
    let policy = AddressPolicy::Any;
    let beacon = TailnetBeacon::start(&host_id, "studio", port, bind, policy)
        .await
        .unwrap();

    let mut status = TailscaleStatus::parse(r#"{"BackendState":"Running"}"#).unwrap();
    status.peers.push(TailnetNode {
        online: true,
        dns_name: "studio.example.ts.net".into(),
        ips: vec!["127.0.0.1".parse().unwrap()],
        host_name: "studio".into(),
    });
    let me = PeerId::from_public_key_bytes(id.public().as_bytes());
    let port = beacon.local_addr().port();
    let search = discover_tailnet_hosts(me, &status, port, policy, Duration::from_secs(10));
    let found = deadline("the search", search).await.unwrap();
    assert_eq!(found.len(), 1, "{found:?}");

    let dialer = transport(&id).await;
    let peer = found[0].to_peer().unwrap();
    let pairing = dial_and_pair(&dialer, &peer, &id, "laptop", host.code());
    let pairing = deadline("the pairing", pairing).await.unwrap();
    assert_eq!(pairing.peer().fingerprint, host.local_fingerprint());
    host.shutdown().await;
}
