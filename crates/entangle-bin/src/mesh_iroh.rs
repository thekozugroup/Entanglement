//! The daemon's mesh endpoints over time: when the iroh endpoint runs, who
//! may connect to it, and what happens when a transport does not start.
//!
//! The iroh endpoint carries two transports: `local` (LAN addresses learned
//! over mDNS) and `iroh` (the addresses in `[scheduler] peers`, and relays).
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

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{
    MeshIroh, MeshIrohConfig, MeshTransport, PeerAdmission, ALPN_SCHEDULER, ALPN_STREAM,
};
use entangle_mesh_local::{Discovery, DiscoveryError};
use entangle_peers::PeerStore;
use entangle_scheduler::transport::iroh_links;
use entangle_scheduler::{PeerDirectory, TransportKind, TransportRouter};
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

/// The daemon's QUIC endpoint for the peers `admission` lets connect. Only
/// with `iroh` (that transport is active) may it use what lies outside the
/// local network: relays, and a port of the router.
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

/// Start an endpoint like the daemon's, with `relay` in place of the relay
/// setting of `cfg`, that never asks the router for a port.
pub async fn start_endpoint(
    cfg: &SchedulerConfig,
    identity: &IdentityKeyPair,
    admission: Option<Arc<dyn PeerAdmission>>,
    relay: bool,
) -> anyhow::Result<Arc<MeshIroh>> {
    let config = MeshIrohConfig {
        allow_derp_relay: relay,
        port_mapping: false,
        ..endpoint_config(cfg, admission, true)?
    };
    start_with(config, identity).await
}

async fn start_with(
    config: MeshIrohConfig,
    identity: &IdentityKeyPair,
) -> anyhow::Result<Arc<MeshIroh>> {
    let transport = MeshIroh::start(config, identity).await?;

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
    /// The address book of the `iroh` link (only with `"iroh"`).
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
        }
    }

    /// Where the running endpoint is found.
    pub fn endpoint(&self) -> Slot<Arc<MeshIroh>> {
        self.endpoint.clone()
    }

    /// Start or stop the endpoint if that is due. A failed start is logged
    /// and tried again by a later call.
    pub async fn update(&mut self) {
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
        let started = async {
            let config = endpoint_config(&s.scheduler, Some(admission), s.iroh)?;
            start_with(config, &s.identity).await
        };
        match started.await {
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
