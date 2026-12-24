//! The daemon's mesh endpoints over time: when the iroh endpoint runs, who
//! may connect to it, and what happens when a transport does not start.
//!
//! The iroh endpoint carries two transports: `local` (LAN addresses learned
//! over mDNS) and `iroh` (the addresses in `[scheduler] peers`, and relays).
//! [`IrohServer`] runs it as follows:
//!
//! | `[mesh] transports` has | The endpoint runs | Relays |
//! |---|---|---|
//! | `"iroh"` | always, because its address is what the operator gives to a peer | `[scheduler] relay` |
//! | `"local"` only | while at least one peer is trusted | never |
//!
//! A node with only `"local"` therefore opens no port before it is paired.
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
use entangle_mesh_local::{Discovery, PeerSeen, TransportAdvert};
use entangle_peers::{PeerStore, TrustLevel};
use entangle_scheduler::transport::iroh_links;
use entangle_scheduler::{PeerDirectory, TransportKind, TransportRouter};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::config::SchedulerConfig;
use crate::mesh::{serve_on_iroh, SchedulerServers};

/// How often the peer store is looked at for a change of trust.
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
/// closed right after the handshake. What a connected peer may do is decided
/// for each request by the servers.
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
        matches!(self.0.get(peer), Some(p) if p.trust != TrustLevel::Revoked)
    }
}

/// Start the QUIC endpoint that carries scheduler traffic, for the peers
/// `admission` lets connect.
///
/// Bound to `cfg.bind` and speaking [`ALPN_SCHEDULER`], plus
/// [`ALPN_STREAM`] for streaming tasks on the same socket, but never
/// `ALPN_CONTROL`, so scheduler traffic cannot arrive on, or be confused
/// with, the membership protocol. One port and one long address serve both.
pub async fn start_endpoint(
    cfg: &SchedulerConfig,
    identity: &IdentityKeyPair,
    admission: Option<Arc<dyn PeerAdmission>>,
    relay: bool,
) -> anyhow::Result<Arc<MeshIroh>> {
    let bind: SocketAddr = cfg
        .bind
        .parse()
        .map_err(|e| anyhow::anyhow!("[scheduler] bind = {:?} is not host:port: {e}", cfg.bind))?;

    let transport = MeshIroh::start(
        MeshIrohConfig {
            bind,
            allow_derp_relay: relay,
            relay_urls: cfg.relays()?,
            alpn: ALPN_SCHEDULER.to_vec(),
            extra_alpns: vec![ALPN_STREAM.to_vec()],
            admission,
            ..MeshIrohConfig::default()
        },
        identity,
    )
    .await?;

    tracing::info!(
        peer_id = %transport.local_peer_id(),
        addrs = ?transport.local_addrs(),
        relay,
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
        reload_if_changed(&self.setup.store);
        let wanted = self.setup.iroh || anybody_trusted(&self.setup.store);
        if !wanted {
            self.retry_at = None;
            self.backoff = Backoff::default();
            if let Some(running) = self.running.take() {
                tracing::info!("mesh.local: no peer is trusted any more, closing the endpoint");
                self.endpoint.set(None);
                running.transport.shutdown().await;
            }
            self.no_links("not listening: no peer is trusted yet (`entangle pair`)");
        } else if self.running.is_none() && self.retry_at.is_none_or(|at| at <= Instant::now()) {
            self.start().await;
        }
    }

    async fn start(&mut self) {
        let s = &self.setup;
        let relay = s.iroh && s.scheduler.relay;
        let admission = Arc::new(StoreAdmission(s.store.clone()));
        match start_endpoint(&s.scheduler, &s.identity, Some(admission), relay).await {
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

fn anybody_trusted(store: &PeerStore) -> bool {
    store.list().iter().any(|p| p.trust == TrustLevel::Trusted)
}

/// Every peer and its trust level, in a fixed order.
fn trust_levels(store: &PeerStore) -> Vec<(PeerId, TrustLevel)> {
    let mut levels: Vec<_> = store.list().iter().map(|p| (p.peer_id, p.trust)).collect();
    levels.sort_by_key(|(id, _)| id.to_hex());
    levels
}

/// Make `store` show what its file says: `entangle pair` and `entangle mesh
/// trust` write the file from another process.
fn reload_if_changed(store: &PeerStore) {
    let Some(path) = store.path() else { return };
    let on_disk = match PeerStore::open(path) {
        Ok(on_disk) => on_disk,
        Err(e) => {
            tracing::debug!(error = %e, "peers.toml cannot be read; keeping the last known peers");
            return;
        }
    };
    let sorted = |s: &PeerStore| {
        let mut peers = s.list();
        peers.sort_by_key(|p| p.peer_id.to_hex());
        peers
    };
    if sorted(&on_disk) != sorted(store) {
        // Every change of the store reads the file first. Touching a peer
        // that cannot be in it changes nothing else.
        let nobody = PeerId::from_public_key_bytes(&[0; 32]);
        if let Err(e) = store.touch_last_seen(&nobody) {
            tracing::warn!(error = %e, "peers.toml changed but could not be reloaded");
        }
    }
}

/// Keep the mDNS announcement in step with `endpoint`: its key and port
/// while it runs, neither while it does not.
pub async fn announce_endpoint(discovery: Arc<Discovery>, endpoint: Slot<Arc<MeshIroh>>) {
    let mut changes = endpoint.subscribe();
    loop {
        let advert = changes.borrow_and_update().as_ref().and_then(|t| {
            let port = t.local_addrs().first()?.port();
            Some(TransportAdvert::new(t.local_public_key(), port))
        });
        if let Err(e) = discovery.set_transport_advert(advert) {
            tracing::warn!(error = %e, "mDNS: announcing the mesh endpoint failed");
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Call `apply` with every current sighting whenever a peer was added to
/// `store`, removed from it or changed its trust level. mDNS reports a peer
/// that does not change only once, which may be before it is paired.
pub async fn on_trust_change(
    discovery: Arc<Discovery>,
    store: PeerStore,
    apply: impl Fn(&[PeerSeen]) + Send,
) {
    let mut known = trust_levels(&store);
    loop {
        tokio::time::sleep(TRUST_POLL).await;
        let now = trust_levels(&store);
        if now != known {
            known = now;
            apply(&discovery.snapshot_peers().await);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pause_between_attempts_grows_to_five_minutes() {
        let mut backoff = Backoff::default();
        let pauses: Vec<u64> = (0..10).map(|_| backoff.failed().as_secs()).collect();
        assert_eq!(pauses, [2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
        for _ in 0..100 {
            assert_eq!(backoff.failed(), Backoff::LONGEST);
        }
    }

    #[test]
    fn a_change_of_the_file_reaches_the_open_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let daemon = PeerStore::open(&path).unwrap();
        assert!(!anybody_trusted(&daemon));
        reload_if_changed(&daemon);
        assert!(!path.exists(), "an unchanged store writes nothing");

        let key = [7; 32];
        let id = PeerId::from_public_key_bytes(&key);
        let cli = PeerStore::open(&path).unwrap();
        cli.add(entangle_peers::TrustedPeer::new(
            id,
            hex::encode(key),
            "desk".into(),
        ))
        .unwrap();
        reload_if_changed(&daemon);
        assert!(anybody_trusted(&daemon));
        cli.revoke(&id).unwrap();
        reload_if_changed(&daemon);
        assert!(!anybody_trusted(&daemon));
        assert!(!StoreAdmission(daemon).may_connect(&id));
    }
}
