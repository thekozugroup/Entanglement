//! Shared by the test programs that run real QUIC endpoints on loopback.
#![allow(dead_code)]

use std::future::{pending, ready, Future};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{MeshConn, MeshIroh, MeshIrohConfig, MeshTransport as _};
use entangle_pairing::confirm::CONFIRM_TIMEOUT;
use entangle_pairing::grant;
use entangle_pairing::mesh::{
    dial_and_pair, loopback_pairing_config, start_pairing_transport_with, IrohPeer, PairingListener,
};
use entangle_pairing::net::{HostConfig, PairingWire};
use entangle_pairing::{AcceptedPairing, ConfirmError, Granted, PairingCode, PendingPairing};
use entangle_signing::IdentityKeyPair;

/// Ceiling on any single await, so a regression that hangs fails with a
/// message instead of stalling CI.
pub const DEADLINE: Duration = Duration::from_secs(30);

pub async fn deadline<F: Future>(what: &str, fut: F) -> F::Output {
    match tokio::time::timeout(DEADLINE, fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what} did not finish within {DEADLINE:?}"),
    }
}

pub async fn transport(identity: &IdentityKeyPair) -> Arc<MeshIroh> {
    transport_with(identity, loopback_pairing_config()).await
}

pub async fn transport_with(identity: &IdentityKeyPair, config: MeshIrohConfig) -> Arc<MeshIroh> {
    start_pairing_transport_with(identity, config)
        .await
        .expect("loopback endpoint must bind")
}

/// A listener bound to a fresh loopback endpoint, with no mDNS beacon.
pub async fn listener(ttl: Duration, max_attempts: u32) -> PairingListener {
    listener_with(ttl, max_attempts, loopback_pairing_config()).await
}

pub async fn listener_with(
    ttl: Duration,
    max_attempts: u32,
    config: MeshIrohConfig,
) -> PairingListener {
    let identity = IdentityKeyPair::generate();
    let transport = transport_with(&identity, config).await;
    PairingListener::with_transport(
        transport,
        identity,
        HostConfig {
            display_name: "studio".into(),
            ttl,
            max_attempts,
        },
        false,
    )
    .expect("listener must build")
}

/// The descriptor the other device would have learned from mDNS: the raw
/// public key plus a loopback address.
pub fn dialable(listener: &PairingListener) -> IrohPeer {
    let addr = listener
        .node_addrs()
        .into_iter()
        .find(|a| a.contains("127.0.0.1"))
        .expect("a loopback listener must advertise a loopback address");
    entangle_pairing::mesh::parse_node_addr(&addr).expect("advertised addr must parse")
}

pub fn other_code(than: PairingCode) -> PairingCode {
    loop {
        let c = PairingCode::generate();
        if c != than {
            return c;
        }
    }
}

/// One device in a pairing that both have proved the code for.
pub struct Side<P> {
    pub pairing: P,
    pub identity: IdentityKeyPair,
    /// Must live as long as the pairing.
    pub endpoint: Endpoint,
}

/// What a device shuts down when its command ends.
pub enum Endpoint {
    Listener(Box<PairingListener>),
    Dialer(Arc<MeshIroh>),
}

impl Endpoint {
    pub async fn shutdown(self) {
        match self {
            Self::Listener(l) => l.shutdown().await,
            Self::Dialer(t) => t.shutdown().await,
        }
    }
}

/// Two devices up to the point where the users decide: host, dialer.
pub async fn verified_pair() -> (Side<PendingPairing>, Side<PendingPairing>) {
    let host_id = IdentityKeyPair::generate();
    let host = PairingListener::with_transport(
        transport(&host_id).await,
        host_id.clone(),
        HostConfig::new("studio"),
        false,
    )
    .expect("listener must build");
    let dialer_id = IdentityKeyPair::generate();
    let dialer = transport(&dialer_id).await;
    let (peer, code) = (dialable(&host), host.code());
    let (theirs, ours) = deadline("the exchange", async {
        tokio::join!(
            host.wait(),
            dial_and_pair(&dialer, &peer, &dialer_id, "laptop", code)
        )
    })
    .await;
    (
        Side {
            pairing: theirs.expect("the host has a pairing"),
            identity: host_id,
            endpoint: Endpoint::Listener(Box::new(host)),
        },
        Side {
            pairing: ours.expect("the dialer has a pairing"),
            identity: dialer_id,
            endpoint: Endpoint::Dialer(dialer),
        },
    )
}

/// Answer yes on this device.
pub async fn say_yes(pending: PendingPairing) -> Result<AcceptedPairing, ConfirmError> {
    confirm(pending, ready(true)).await
}

pub async fn confirm(
    pending_pairing: PendingPairing,
    local: impl Future<Output = bool>,
) -> Result<AcceptedPairing, ConfirmError> {
    pending_pairing
        .confirm(local, pending(), CONFIRM_TIMEOUT)
        .await
}

/// Two devices whose users both said yes: host, dialer.
pub async fn accepted_pair() -> (Side<AcceptedPairing>, Side<AcceptedPairing>) {
    let (host, dialer) = verified_pair().await;
    let (h, d) = deadline("two yes answers", async {
        tokio::join!(say_yes(host.pairing), say_yes(dialer.pairing))
    })
    .await;
    (
        Side {
            pairing: h.expect("the host's side"),
            identity: host.identity,
            endpoint: host.endpoint,
        },
        Side {
            pairing: d.expect("the dialer's side"),
            identity: dialer.identity,
            endpoint: dialer.endpoint,
        },
    )
}

/// Everything after two yes answers, on one device. Returns what the other
/// one granted and the revocation ids of the token this one issued.
pub async fn complete(
    side: Side<AcceptedPairing>,
) -> Result<(Granted, Vec<Vec<u8>>), ConfirmError> {
    let mut pairing = side.pairing;
    let issued = grant::issue(&side.identity, pairing.peer().peer_id).expect("a token");
    let granted = pairing.exchange(&issued.bytes, None).await?;
    pairing.before_store().await?;
    pairing.finish().await?;
    side.endpoint.shutdown().await;
    Ok((granted, issued.revocation_ids))
}

/// Send one frame as a request and decode the answer.
pub async fn ask(conn: &MeshConn, wire: &PairingWire) -> PairingWire {
    let reply = deadline("the answer", conn.request(&wire.encode().unwrap()))
        .await
        .expect("an answer");
    PairingWire::decode(&reply).expect("a pairing frame")
}
