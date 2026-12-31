//! Daemon wiring for multi-transport scheduling (spec §6.1, §6.1.1).
//!
//! The daemon serves and dispatches the scheduler protocols over every
//! transport it runs:
//!
//! * **inbound** — one [`RemoteTaskServer`] and one [`StreamServer`]
//!   ([`scheduler_servers`]) behind the peer-store allowlist, served on the
//!   iroh endpoint (per ALPN) and on the tailnet listener (per selected
//!   sub-protocol), so in-flight tables and stream limits span transports;
//! * **outbound** — a [`TransportRouter`](entangle_scheduler::TransportRouter) ([`build_router`]) with a link
//!   per transport: `local` (mDNS sightings dialled over the iroh endpoint),
//!   `tailscale` (tailnet discovery candidates, while the tailnet is
//!   active) and `iroh` (`[scheduler] peers`), ordered by `[mesh]
//!   preferred` / `[mesh.overrides]`.
//!
//! mDNS sightings become `local` dial targets only for paired,
//! non-revoked peers that advertise their key and mesh port
//! ([`track_sighting`]); the QUIC handshake then authenticates the key, so
//! a spoofed sighting can at worst point at an address that fails to
//! authenticate.

use std::sync::Arc;

use entangle_mesh_iroh::{IrohPeer, MeshIroh};
use entangle_mesh_local::{Discovery, DiscoveryConfig, DiscoveryError, DiscoveryEvent, PeerSeen};
use entangle_peers::PeerStore;
use entangle_runtime::Kernel;
use entangle_scheduler::capability::CapabilityGate;
use entangle_scheduler::{
    NodeCapabilities, Offer, PeerDirectory, RemoteTaskServer, StreamServer, TransportKind,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;

use crate::config::MeshConfig;
use crate::remote::PeerStoreAllowlist;

/// The servers every transport hands inbound scheduler traffic to.
#[derive(Clone, Debug)]
pub struct SchedulerServers {
    /// One-shot tasks (`entangle/scheduler/1`).
    pub tasks: Arc<RemoteTaskServer>,
    /// Streaming tasks (`entangle/stream/1`).
    pub streams: Arc<StreamServer>,
}

impl SchedulerServers {
    /// Take the tasks that `offer` allows. Call this before
    /// [`SchedulerServers::with_capabilities`], and before anything else keeps
    /// one of the servers.
    #[must_use]
    pub fn with_offer(mut self, offer: Offer) -> Self {
        self.streams = Arc::new((*self.streams).clone().with_offer(offer.clone()));
        self.tasks = Arc::new((*self.tasks).clone().with_offer(offer));
        self
    }

    /// Let the task server tell the peers that may submit work what this node
    /// can run and how busy it is.
    #[must_use]
    pub fn with_capabilities(mut self, node: Arc<NodeCapabilities>) -> Self {
        // A clone shares the running tasks with the original.
        self.tasks = Arc::new((*self.tasks).clone().with_capabilities(node));
        self
    }
}

/// Build the task and stream servers, both gated on `store` (see
/// [`PeerStoreAllowlist`]) and then on capability tokens, checked by the
/// one shared `gate` (see [`crate::remote::capability_gate`]) so both paths
/// share its replay cache and revocation set. Chunks are signed with
/// `identity`, which must be the transports' identity (and the gate's).
pub fn scheduler_servers(
    kernel: Arc<Kernel>,
    store: PeerStore,
    identity: IdentityKeyPair,
    metrics: Option<entangle_observability::Registry>,
    gate: Arc<CapabilityGate>,
) -> SchedulerServers {
    let allowlist = Arc::new(PeerStoreAllowlist::new(store));
    let mut tasks =
        RemoteTaskServer::new(Arc::clone(&kernel), allowlist.clone(), Arc::clone(&gate));
    let mut streams = StreamServer::new(kernel, allowlist.clone(), identity)
        .with_capability_gate(Arc::clone(&gate));
    if let Some(registry) = metrics {
        tasks = tasks.with_metrics(registry.clone());
        streams = streams.with_metrics(registry);
    }
    tracing::info!(
        trusted_peers = ?allowlist,
        require_capability_tokens = gate.requires_tokens(),
        "serving scheduler tasks and streams for trusted peers"
    );
    SchedulerServers {
        tasks: Arc::new(tasks),
        streams: Arc::new(streams),
    }
}

/// Serve `servers` on the iroh scheduler endpoint: `entangle/scheduler/1`
/// and `entangle/stream/1` on the same socket. Returns the accept loops,
/// which end when the endpoint is closed.
pub fn serve_on_iroh(
    transport: &Arc<MeshIroh>,
    servers: &SchedulerServers,
) -> tokio::task::JoinSet<()> {
    let (t, tasks) = (Arc::clone(transport), Arc::clone(&servers.tasks));
    let (s, streams) = (Arc::clone(transport), Arc::clone(&servers.streams));
    let mut loops = tokio::task::JoinSet::new();
    loops.spawn(async move {
        // Debug-build fault points (spec §2.1 tests): the supervisor must
        // turn a panic or an early return of this server into exit 70.
        entangle_core::fault::inject("mesh-task-server");
        if !entangle_core::fault::injected("mesh-task-server-return") {
            entangle_scheduler::serve_tasks(t, tasks).await;
        }
    });
    loops.spawn(async move {
        entangle_core::fault::inject("mesh-stream-server");
        if !entangle_core::fault::injected("mesh-stream-server-return") {
            entangle_scheduler::serve_streams(s, streams).await;
        }
    });
    loops
}

/// The `mesh.local` dial target an mDNS sighting gives: its advertised key
/// and every resolved address on its advertised mesh port. `None` when the
/// sighting carries no key or no address.
pub fn sighting_route(seen: &PeerSeen) -> Option<IrohPeer> {
    let key = seen.public_key?;
    let mut addrs = seen.dial_targets().into_iter();
    let first = addrs.next()?;
    Some(addrs.fold(IrohPeer::new(key, first), IrohPeer::with_addr))
}

/// The daemon's LAN discovery. `mesh.local` dials exactly the peers of `store`
/// that may connect, so their sightings are kept however many others there are.
pub fn lan_discovery(
    config: DiscoveryConfig,
    store: &PeerStore,
) -> Result<Discovery, DiscoveryError> {
    let store = store.clone();
    Ok(Discovery::new(config)?.with_known_peers(move |peer| store.may_connect(peer)))
}

/// Keep `sightings` — the `local` link's address book — in step with one
/// discovery event: paired, non-revoked, dialable peers other than this
/// node are (re)inserted; anything else, and a peer that disappeared, is
/// removed.
pub fn track_sighting(
    sightings: &PeerDirectory,
    event: &DiscoveryEvent,
    store: &PeerStore,
    local: PeerId,
) {
    match event {
        DiscoveryEvent::PeerAppeared(p) | DiscoveryEvent::PeerUpdated(p) => {
            match sighting_route(p) {
                Some(route) if p.peer_id != local && store.may_connect(&p.peer_id) => {
                    sightings.insert(route);
                }
                _ => {
                    sightings.remove(&p.peer_id);
                }
            }
        }
        DiscoveryEvent::PeerDisappeared { peer_id, .. } => {
            sightings.remove(peer_id);
        }
    }
}

/// Rebuild `sightings` from `snapshot`, the current sightings of at least the
/// peers in `store`.
pub fn resync_sightings(
    sightings: &PeerDirectory,
    snapshot: &[PeerSeen],
    store: &PeerStore,
    local: PeerId,
) {
    for peer in sightings.peers() {
        if !snapshot.iter().any(|p| p.peer_id == peer) {
            sightings.remove(&peer);
        }
    }
    for seen in snapshot {
        track_sighting(
            sightings,
            &DiscoveryEvent::PeerUpdated(seen.clone()),
            store,
            local,
        );
    }
}

/// The router inputs and builder live in the scheduler library, shared with
/// `entangle compute stream`, so the daemon and the CLI pick transports the
/// same way.
pub use entangle_scheduler::transport::{build_router, RouterInputs};

/// Warn about `[mesh] preferred` / `[mesh.overrides]` entries naming a
/// transport this node is not running: they are kept (the transport may be
/// enabled later) but cannot carry anything now.
pub fn warn_unavailable_choices(mesh: &MeshConfig, running: &[TransportKind]) {
    let off = |name: &str| {
        name.parse::<TransportKind>()
            .is_ok_and(|k| !running.contains(&k))
    };
    if let Some(p) = mesh.preferred.as_deref().filter(|p| off(p)) {
        tracing::warn!(
            preferred = p,
            running = ?running.iter().map(|k| k.as_str()).collect::<Vec<_>>(),
            "[mesh] preferred names a transport that is not running; the others are used"
        );
    }
    for (peer, choice) in &mesh.overrides {
        let names = choice.names();
        if names.iter().all(|n| off(n)) {
            tracing::warn!(
                %peer,
                transports = ?names,
                "[mesh.overrides]: none of this peer's transports is running, so it is unreachable"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_peers::{TrustLevel, TrustedPeer};
    use entangle_scheduler::PeerAddressBook;
    use std::net::{IpAddr, Ipv4Addr};

    fn seen(key: [u8; 32], with_key: bool) -> PeerSeen {
        PeerSeen {
            peer_id: PeerId::from_public_key_bytes(&key),
            display_name: "desk".into(),
            addresses: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 31)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 31)),
            ],
            port: 7001,
            version: "0".into(),
            hardware: None,
            public_key: with_key.then_some(key),
            mesh_port: Some(41641),
            last_seen: std::time::SystemTime::now(),
        }
    }

    #[tokio::test]
    async fn lan_discovery_knows_the_peers_that_may_connect() {
        let store = PeerStore::new();
        // Sandboxed CI may not allow the mDNS daemon to start.
        let Ok(discovery) = lan_discovery(DiscoveryConfig::default(), &store) else {
            return;
        };
        let peer = PeerId::from_public_key_bytes(&[1; 32]);
        assert!(!discovery.knows(&peer), "a stranger");
        let mut entry = TrustedPeer::new(peer, hex::encode([1; 32]), "x".into());
        // Paired while the daemon runs.
        for (trust, known) in [
            (TrustLevel::Trusted, true),
            (TrustLevel::Observer, true),
            (TrustLevel::Revoked, false),
        ] {
            entry.trust = trust;
            store.add(entry.clone()).unwrap();
            assert_eq!(discovery.knows(&peer), known, "{trust:?}");
        }
        discovery.shutdown().unwrap();
    }

    #[test]
    fn only_trusted_dialable_sightings_become_local_routes() {
        let store = PeerStore::new();
        let (trusted_key, stranger_key, keyless) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        for key in [trusted_key, keyless] {
            store
                .add(TrustedPeer::new(
                    PeerId::from_public_key_bytes(&key),
                    hex::encode(key),
                    "x".into(),
                ))
                .unwrap();
        }
        let dir = PeerDirectory::new();
        let me = PeerId::from_public_key_bytes(&[9; 32]);
        for p in [
            seen(trusted_key, true),
            seen(stranger_key, true),
            seen(keyless, false),
        ] {
            track_sighting(&dir, &DiscoveryEvent::PeerAppeared(p), &store, me);
        }
        assert_eq!(dir.len(), 1, "only the trusted sighting with a key");
        let route = dir
            .lookup(&PeerId::from_public_key_bytes(&trusted_key))
            .unwrap();
        assert_eq!(route.public_key, trusted_key);
        assert_eq!(route.addr.to_string(), "192.168.1.31:41641");
        assert_eq!(
            route.extra_addrs.len(),
            1,
            "every resolved address is a hint"
        );

        // Revocation and disappearance remove the route.
        store
            .revoke(&PeerId::from_public_key_bytes(&trusted_key))
            .unwrap();
        track_sighting(
            &dir,
            &DiscoveryEvent::PeerUpdated(seen(trusted_key, true)),
            &store,
            me,
        );
        assert!(dir.is_empty());
        let resync_store = PeerStore::new();
        resync_store
            .add(TrustedPeer::new(
                PeerId::from_public_key_bytes(&stranger_key),
                hex::encode(stranger_key),
                "y".into(),
            ))
            .unwrap();
        resync_sightings(&dir, &[seen(stranger_key, true)], &resync_store, me);
        assert_eq!(dir.peers(), [PeerId::from_public_key_bytes(&stranger_key)]);
        resync_sightings(&dir, &[], &resync_store, me);
        assert!(dir.is_empty());
    }

    #[test]
    fn no_running_transport_means_no_router() {
        assert!(build_router(
            PeerId::from_public_key_bytes(&[1; 32]),
            RouterInputs::default()
        )
        .is_none());
    }
}
