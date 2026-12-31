//! The daemon's mesh endpoints over time: when the iroh endpoint runs, who
//! may connect to it, and what happens when a transport does not start.
//!
//! The iroh endpoint carries two transports: `local` (LAN addresses learned
//! over mDNS) and `iroh` (the addresses in `[scheduler] peers`, those that
//! peers sent while pairing, and relays).
//! [`IrohServer`] runs it as follows:
//!
//! | `[mesh] transports` has | The endpoint runs | Relays | A port of the router |
//! |---|---|---|---|
//! | `"iroh"` | always, because its address is what the operator gives to a peer | `[scheduler] relay` | `[scheduler] port_mapping` |
//! | `"local"` only | while at least one peer is trusted | never | never |
//!
//! A node with only `"local"` therefore opens no port before it is paired.
//! While `peers.toml` cannot be used nobody is trusted, but an endpoint that
//! runs is kept: it admits nobody ([`StoreAdmission`]), and closing it would
//! end the work that runs on it because of a typing error in the file.
//!
//! An endpoint that does not start (its port is taken, for example) is tried
//! again with a growing pause ([`Backoff`]). The links appear in the router,
//! and the address in the mDNS announcement, when it runs.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{
    IrohPeer, MeshIroh, MeshIrohConfig, MeshTransport, PeerAdmission, RelayUrl, ALPN_SCHEDULER,
    ALPN_STREAM,
};
use entangle_mesh_local::{Discovery, DiscoveryError};
use entangle_peers::{PeerStore, TrustedPeer};
use entangle_scheduler::transport::iroh_links;
use entangle_scheduler::{PeerAddressBook, PeerDirectory, TransportKind, TransportRouter};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::config::SchedulerConfig;
use crate::mesh::{serve_on_iroh, SchedulerServers};

/// How often the endpoint is started or stopped if a change of trust asks for
/// it.
pub const TRUST_POLL: Duration = Duration::from_secs(3);

/// Something that may start late, stop, or start again, shared between the
/// task that runs it and those that use it.
#[derive(Clone, Debug)]
pub struct Slot<T>(Arc<watch::Sender<Option<T>>>);

impl<T> Default for Slot<T> {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(None)))
    }
}

impl<T> From<T> for Slot<T> {
    fn from(value: T) -> Self {
        Self(Arc::new(watch::Sender::new(Some(value))))
    }
}

impl<T: Clone> Slot<T> {
    /// What runs now, if anything does.
    pub fn get(&self) -> Option<T> {
        self.0.borrow().clone()
    }

    /// Publish what runs now.
    pub fn set(&self, value: Option<T>) {
        self.0.send_replace(value);
    }

    /// Follow the changes.
    pub fn subscribe(&self) -> watch::Receiver<Option<T>> {
        self.0.subscribe()
    }
}

/// The pause before the next attempt to start a transport: 2 s after the
/// first failure, twice as long after each further one, at most 5 minutes.
#[derive(Clone, Debug, Default)]
pub struct Backoff {
    failures: u32,
}

impl Backoff {
    const FIRST: Duration = Duration::from_secs(2);
    const LONGEST: Duration = Duration::from_secs(300);

    /// Count a failure and return the pause before the next attempt.
    pub fn failed(&mut self) -> Duration {
        let pause = Self::FIRST
            .saturating_mul(1 << self.failures.min(16))
            .min(Self::LONGEST);
        self.failures = self.failures.saturating_add(1);
        pause
    }
}

/// Peers of the store that are not revoked may connect; everybody else is
/// closed right after the handshake, and a peer that is revoked or removed
/// later when its connection has nothing running. What a connected peer may
/// do is decided for each request by the servers.
#[derive(Clone)]
pub struct StoreAdmission(pub PeerStore);

impl std::fmt::Debug for StoreAdmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreAdmission")
            .field("peers", &self.0.len())
            .finish()
    }
}

impl PeerAdmission for StoreAdmission {
    fn may_connect(&self, peer: &PeerId) -> bool {
        self.0.may_connect(peer)
    }
}

/// The settings of the daemon's QUIC endpoint, for the peers `admission` lets
/// connect. Only with `iroh` (that transport is active) may it use what lies
/// outside the local network: relays, and a port of the router.
///
/// Bound to [`SchedulerConfig::bind_addrs`] and speaking [`ALPN_SCHEDULER`], plus
/// [`ALPN_STREAM`] for streaming tasks on the same socket, but never
/// `ALPN_CONTROL`, so scheduler traffic cannot arrive on, or be confused
/// with, the membership protocol. One port and one long address serve both.
pub fn endpoint_config(
    cfg: &SchedulerConfig,
    admission: Option<Arc<dyn PeerAdmission>>,
    iroh: bool,
) -> anyhow::Result<MeshIrohConfig> {
    let bind = cfg.bind_addrs(iroh)?;
    Ok(MeshIrohConfig {
        bind: bind[0],
        also_bind: bind.get(1).copied(),
        allow_derp_relay: iroh && cfg.relay,
        relay_urls: cfg.relays()?,
        // A forwarded port would lead to nothing on a loopback address.
        port_mapping: iroh && cfg.port_mapping && !bind[0].ip().is_loopback(),
        alpn: ALPN_SCHEDULER.to_vec(),
        extra_alpns: vec![ALPN_STREAM.to_vec()],
        admission,
        ..MeshIrohConfig::default()
    })
}

/// Start the daemon's QUIC endpoint, with the settings of [`endpoint_config`].
pub async fn start_endpoint(
    cfg: &SchedulerConfig,
    identity: &IdentityKeyPair,
    admission: Option<Arc<dyn PeerAdmission>>,
    iroh: bool,
) -> anyhow::Result<Arc<MeshIroh>> {
    let transport = MeshIroh::start(endpoint_config(cfg, admission, iroh)?, identity).await?;

    tracing::info!(
        peer_id = %transport.local_peer_id(),
        addrs = ?transport.local_addrs(),
        relay = transport.config().allow_derp_relay,
        port_mapping = transport.config().port_mapping,
        "mesh.iroh scheduler transport listening",
    );
    Ok(Arc::new(transport))
}

/// What [`IrohServer`] works with.
pub struct IrohSetup {
    /// `[mesh] transports` has `"iroh"`.
    pub iroh: bool,
    /// `[scheduler]`.
    pub scheduler: SchedulerConfig,
    /// The daemon identity, which is the endpoint's.
    pub identity: IdentityKeyPair,
    /// Who may connect, and whether anybody is trusted.
    pub store: PeerStore,
    /// What the endpoint serves.
    pub servers: SchedulerServers,
    /// Where the `local` and `iroh` links go while the endpoint runs.
    pub router: Arc<TransportRouter>,
    /// The address book of the `iroh` link (only with `"iroh"`): the entries
    /// of `[scheduler] peers`. [`IrohServer`] adds the addresses in the store.
    pub book: Option<PeerDirectory>,
    /// The address book of the `local` link (only with `"local"`).
    pub sightings: Option<PeerDirectory>,
}

/// Runs the iroh endpoint; see the module docs.
pub struct IrohServer {
    setup: IrohSetup,
    endpoint: Slot<Arc<MeshIroh>>,
    running: Option<Running>,
    backoff: Backoff,
    retry_at: Option<Instant>,
    paired: PairedAddresses,
}

/// The addresses that peers sent while pairing ([`TrustedPeer::address`]) in
/// the address book, besides the entries of `[scheduler] peers`.
#[derive(Default)]
struct PairedAddresses(HashMap<PeerId, PairedAddress>);

struct PairedAddress {
    sent: String,
    /// The entry of `[scheduler] peers`, if there is one.
    configured: Option<IrohPeer>,
}

impl PairedAddresses {
    /// Make `book` follow `peers`. `allowed` are the relays of `[scheduler]
    /// relay_urls`; empty stands for the public relays
    /// ([`IrohPeer::sent_by`]).
    fn update(&mut self, book: &PeerDirectory, peers: &[TrustedPeer], allowed: &[RelayUrl]) {
        let now: HashMap<PeerId, (&String, IrohPeer)> = peers
            .iter()
            .filter(|p| p.trust.may_connect())
            .filter_map(|p| {
                let sent = p.address.as_ref()?;
                let given = IrohPeer::sent_by(p.peer_id, sent, allowed)?;
                Some((p.peer_id, (sent, given)))
            })
            .collect();
        self.0.retain(|id, old| {
            let kept = now.contains_key(id);
            if !kept {
                match old.configured.take() {
                    Some(configured) => book.insert(configured),
                    None => drop(book.remove(id)),
                }
            }
            kept
        });
        for (id, (sent, given)) in now {
            let configured = match self.0.get(&id) {
                Some(known) if known.sent == *sent => continue,
                Some(known) => known.configured.clone(),
                None => book.lookup(&id),
            };
            let entry = match configured.clone() {
                Some(mut entry) => {
                    entry.merge(given);
                    entry
                }
                None => given,
            };
            tracing::info!(peer_id = %id, relay = ?entry.relay, "using the address that the peer sent while pairing");
            book.insert(entry);
            let sent = sent.clone();
            self.0.insert(id, PairedAddress { sent, configured });
        }
    }
}

struct Running {
    transport: Arc<MeshIroh>,
    loops: JoinSet<()>,
}

impl IrohServer {
    /// A server that is not running yet: call [`IrohServer::update`].
    pub fn new(setup: IrohSetup) -> Self {
        Self {
            setup,
            endpoint: Slot::default(),
            running: None,
            backoff: Backoff::default(),
            retry_at: None,
            paired: PairedAddresses::default(),
        }
    }

    /// Where the running endpoint is found.
    pub fn endpoint(&self) -> Slot<Arc<MeshIroh>> {
        self.endpoint.clone()
    }

    /// Start or stop the endpoint if that is due. A failed start is logged
    /// and tried again by a later call.
    pub async fn update(&mut self) {
        let s = &self.setup;
        // Such an address leads over a relay, so without relays it is no use.
        if let (Some(book), true, Ok(relays)) = (&s.book, s.scheduler.relay, s.scheduler.relays()) {
            self.paired.update(book, &s.store.list(), &relays);
        }
        let trusted = self.setup.store.try_trusted_count();
        let wanted = self.setup.iroh
            || match &trusted {
                Ok(peers) => *peers > 0,
                Err(_) => self.running.is_some(),
            };
        if !wanted {
            self.retry_at = None;
            self.backoff = Backoff::default();
            if let Some(running) = self.running.take() {
                tracing::info!("mesh.local: no peer is trusted any more, closing the endpoint");
                self.endpoint.set(None);
                running.transport.shutdown().await;
            }
            match trusted {
                Ok(_) => self.no_links("not listening: no peer is trusted yet (`entangle pair`)"),
                Err(e) => self.no_links(&format!("not listening: {e}")),
            }
        } else if self.running.is_none() && self.retry_at.is_none_or(|at| at <= Instant::now()) {
            self.start().await;
        }
    }

    async fn start(&mut self) {
        let s = &self.setup;
        let admission = Arc::new(StoreAdmission(s.store.clone()));
        match start_endpoint(&s.scheduler, &s.identity, Some(admission), s.iroh).await {
            Ok(transport) => {
                let loops = serve_on_iroh(&transport, &s.servers);
                for link in iroh_links(&transport, s.book.clone(), s.sightings.clone()) {
                    s.router.add_link(link);
                }
                self.endpoint.set(Some(Arc::clone(&transport)));
                self.running = Some(Running { transport, loops });
                self.retry_at = None;
                self.backoff = Backoff::default();
            }
            Err(e) => {
                // A transport that will not bind is a degraded node, not a
                // dead one: local work goes on.
                let pause = self.backoff.failed();
                self.retry_at = Some(Instant::now() + pause);
                tracing::error!(
                    error = %e,
                    retry_in_s = pause.as_secs(),
                    "the mesh.iroh endpoint failed to start; no work goes over mesh.local or \
                     mesh.iroh until it does"
                );
                self.no_links(&format!("the endpoint failed to start: {e}"));
            }
        }
    }

    fn no_links(&self, reason: &str) {
        let s = &self.setup;
        for (kind, enabled) in [
            (TransportKind::Local, s.sightings.is_some()),
            (TransportKind::Iroh, s.book.is_some()),
        ] {
            if enabled {
                s.router.remove_link(kind, reason);
            }
        }
    }

    /// Keep the endpoint in the state it should be in. Returns only if a
    /// server loop ended while the endpoint was up, which is a fault.
    pub async fn run(mut self) {
        loop {
            let poll = tokio::time::sleep(TRUST_POLL);
            match &mut self.running {
                Some(running) => tokio::select! {
                    _ = running.loops.join_next() => return,
                    () = poll => {}
                },
                None => poll.await,
            }
            self.update().await;
        }
    }
}

/// The key and the sockets of a running endpoint, as mDNS announces them.
fn announced(endpoint: Option<&Arc<MeshIroh>>) -> Option<([u8; 32], Vec<SocketAddr>)> {
    let endpoint = endpoint?;
    Some((endpoint.local_public_key(), endpoint.local_addrs()))
}

/// Announce this node with `endpoint` if that runs already. A record without
/// it that is replaced at once can lose the node its mDNS name: on a host with
/// two adapters on one LAN each adapter sees what the other one sends, and the
/// old and the new record contradict each other.
pub fn start_announcing(
    discovery: &Discovery,
    endpoint: &Slot<Arc<MeshIroh>>,
) -> Result<(), DiscoveryError> {
    discovery.set_bound_transport(announced(endpoint.get().as_ref()))?;
    discovery.start_announcing()
}

/// Keep the mDNS announcement in step with `endpoint`: its key and addresses
/// while it runs, neither while it does not.
pub async fn announce_endpoint(discovery: Arc<Discovery>, endpoint: Slot<Arc<MeshIroh>>) {
    follow(&endpoint, |running| {
        discovery.set_bound_transport(announced(running))
    })
    .await;
}

/// Call `announce` with what runs now and after each change. A call that
/// failed is repeated after a growing pause ([`Backoff`]).
async fn follow<T: Clone>(
    slot: &Slot<T>,
    mut announce: impl FnMut(Option<&T>) -> Result<(), DiscoveryError>,
) {
    let mut changes = slot.subscribe();
    let mut backoff = Backoff::default();
    loop {
        let running = changes.borrow_and_update().clone();
        let changed = match announce(running.as_ref()) {
            Ok(()) => {
                backoff = Backoff::default();
                changes.changed().await
            }
            Err(e) => {
                let pause = backoff.failed();
                tracing::warn!(
                    error = %e,
                    retry_in_s = pause.as_secs(),
                    "mDNS: announcing the mesh endpoint failed"
                );
                tokio::time::timeout(pause, changes.changed())
                    .await
                    .unwrap_or(Ok(()))
            }
        };
        if changed.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_mesh_iroh::{parse_node_addr, parse_relay_url, public_relays};

    /// The relay a peer named while pairing is used, also beside an entry of
    /// `[scheduler] peers`, follows a new pairing, and goes with the peer.
    #[test]
    fn addresses_from_pairing_follow_the_peer_store() {
        let peer = |seed: u8, relay: Option<&str>| {
            let key = [seed; 32];
            let mut p = TrustedPeer::new(
                PeerId::from_public_key_bytes(&key),
                hex::encode(key),
                "p".into(),
            );
            let key = hex::encode(key);
            p.address = relay.map(|r| format!("{key}@192.0.2.{seed}:5000?relay={r}"));
            p
        };
        let relay_of = |book: &PeerDirectory, p: &TrustedPeer| {
            Some(book.lookup(&p.peer_id)?.relay?.to_string())
        };
        const A: &str = "https://a.example/";
        const B: &str = "https://b.example/";

        let (one, two) = (peer(1, Some(A)), peer(2, Some(A)));
        let book = PeerDirectory::new();
        let configured = parse_node_addr(&format!("{}@198.51.100.2:41641", hex::encode([2; 32])));
        let configured = configured.unwrap();
        book.insert(configured.clone());
        let mut paired = PairedAddresses::default();
        let both = [A, B].map(|url| parse_relay_url(url).unwrap());
        paired.update(&book, &[one.clone(), two.clone(), peer(3, None)], &both);
        assert_eq!(relay_of(&book, &one).as_deref(), Some(A));
        assert_eq!(relay_of(&book, &two).as_deref(), Some(A));
        assert_eq!(book.lookup(&two.peer_id).unwrap().addr, configured.addr);
        assert_eq!(book.len(), 2);

        // Paired again, now with another relay.
        paired.update(&book, &[peer(1, Some(B)), peer(2, Some(B))], &both);
        assert_eq!(relay_of(&book, &one).as_deref(), Some(B));
        assert_eq!(relay_of(&book, &two).as_deref(), Some(B));

        // `relay_urls` names the only relays that may be used.
        let only_a = [parse_relay_url(A).unwrap()];
        paired.update(&book, &[peer(1, Some(B)), two.clone()], &only_a);
        assert_eq!(relay_of(&book, &one), None);
        assert_eq!(relay_of(&book, &two).as_deref(), Some(A));

        // Revoked or removed: only the configured entry is left.
        let mut revoked = one.clone();
        revoked.trust = entangle_peers::TrustLevel::Revoked;
        paired.update(&book, &[revoked], &both);
        assert!(book.lookup(&one.peer_id).is_none());
        assert_eq!(book.lookup(&two.peer_id), Some(configured));

        // An address of another key is not used.
        let mut wrong = peer(4, None);
        wrong.address = one.address.clone();
        paired.update(&book, &[wrong], &both);
        assert_eq!(book.len(), 1);

        // Without `relay_urls` only the public relays are used.
        let public = public_relays()[0].to_string();
        paired.update(&book, &[peer(1, Some(&public)), peer(5, Some(A))], &[]);
        assert_eq!(relay_of(&book, &one), Some(public));
        assert_eq!(book.len(), 2);
        for relay in ["http://127.0.0.1:8080/", "http://a.example/"] {
            paired.update(&book, &[peer(1, Some(relay))], &[]);
            assert_eq!(relay_of(&book, &one), None, "{relay}");
        }
    }

    /// Relays and port mapping belong to the `iroh` transport, and each has
    /// its own switch.
    #[test]
    fn a_lan_endpoint_uses_neither_relay_nor_router() {
        let set = |relay, port_mapping| SchedulerConfig {
            relay,
            port_mapping,
            ..SchedulerConfig::default()
        };
        let on = SchedulerConfig::default();
        assert!(on.relay && on.port_mapping, "the defaults");
        for (cfg, iroh, relay, port_mapping) in [
            (on.clone(), true, true, true),
            (on, false, false, false),
            (set(false, true), true, false, true),
            (set(true, false), true, true, false),
        ] {
            let c = endpoint_config(&cfg, None, iroh).unwrap();
            assert_eq!(
                (c.allow_derp_relay, c.port_mapping),
                (relay, port_mapping),
                "iroh = {iroh}, {cfg:?}"
            );
        }
    }

    /// With `"local"` only, nothing outside the network is contacted, whatever
    /// `[scheduler]` says.
    #[test]
    fn only_the_iroh_transport_uses_relays_and_the_router() {
        let mut cfg = SchedulerConfig::default();
        let contacts = |cfg: &SchedulerConfig, iroh| {
            let c = endpoint_config(cfg, None, iroh).unwrap();
            (c.allow_derp_relay, c.port_mapping)
        };
        assert_eq!(contacts(&cfg, false), (false, false));
        assert_eq!(contacts(&cfg, true), (true, true));
        cfg.port_mapping = false;
        assert_eq!(contacts(&cfg, true), (true, false));
        cfg = SchedulerConfig {
            relay: false,
            bind: "127.0.0.1:0".into(),
            ..SchedulerConfig::default()
        };
        assert_eq!(contacts(&cfg, true), (false, false), "bound to loopback");
    }

    #[tokio::test]
    async fn a_running_endpoint_is_in_the_first_announcement() {
        use entangle_mesh_local::DiscoveryConfig;
        // Sandboxed CI may not allow the mDNS daemon to start.
        let Some(discovery) = Discovery::new(DiscoveryConfig::default())
            .and_then(|d| d.with_service_type("_ent-t-first._udp.local."))
            .ok()
            .map(Arc::new)
        else {
            return;
        };
        let config = SchedulerConfig {
            bind: "127.0.0.1:0".into(),
            ..SchedulerConfig::default()
        };
        let endpoint = start_endpoint(&config, &IdentityKeyPair::generate(), None, false)
            .await
            .unwrap();
        let slot = Slot::from(endpoint);
        start_announcing(&discovery, &slot).unwrap();
        let follow = announce_endpoint(discovery.clone(), slot.clone());
        assert!(tokio::time::timeout(Duration::from_millis(100), follow)
            .await
            .is_err());
        assert_eq!(
            discovery.registrations(),
            1,
            "registered once, with its port"
        );
        discovery.shutdown().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_announcement_is_repeated_until_it_succeeds() {
        let slot = Slot::from(7);
        let started = Instant::now();
        let mut calls = Vec::new();
        let follow = follow(&slot, |running| {
            calls.push((running.copied(), started.elapsed().as_secs()));
            match calls.len() {
                3 => Ok(()),
                _ => Err(DiscoveryError::Mdns("try again".into())),
            }
        });
        assert!(tokio::time::timeout(Duration::from_secs(60), follow)
            .await
            .is_err());
        assert_eq!(calls, [(Some(7), 0), (Some(7), 2), (Some(7), 6)]);
    }

    #[test]
    fn the_pause_between_attempts_grows_to_five_minutes() {
        let mut backoff = Backoff::default();
        let pauses: Vec<u64> = (0..10).map(|_| backoff.failed().as_secs()).collect();
        assert_eq!(pauses, [2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
        for _ in 0..100 {
            assert_eq!(backoff.failed(), Backoff::LONGEST);
        }
    }
}
