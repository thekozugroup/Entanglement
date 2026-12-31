//! mDNS service registration and browsing for the `mesh.local` transport.

use crate::{
    announce::Announcer,
    errors::DiscoveryError,
    nets::{is_private, LocalNets},
    peer::{HardwareAdvert, LocalPeer, PeerSeen, TransportAdvert},
};
use entangle_types::{peer_id::PeerId, text::clean_text};
use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

/// mDNS-SD service type for Entanglement daemons.
pub const SERVICE_TYPE: &str = "_entangle._udp.local.";

/// mDNS-SD service type for devices that are *currently waiting to pair*.
///
/// Deliberately separate from [`SERVICE_TYPE`]:
///
/// * A device is only listed here for the few minutes `entangle pair
///   --responder` is running, so the chooser on the other device shows exactly
///   the devices that are expecting a pairing attempt — not every daemon on
///   the LAN.
/// * The pairing listener runs inside the CLI process with the *same*
///   identity as the daemon, and the mDNS instance name is the peer id hex.
///   Announcing it under [`SERVICE_TYPE`] would collide with the daemon's own
///   record for the same instance name.
pub const PAIRING_SERVICE_TYPE: &str = "_entangle-pair._udp.local.";

/// Upper bound on advertised CPU cores. Non-finite, negative, or larger values
/// are treated as poisoned and coerced to `0.0`.
const MAX_CPU_CORES: f32 = 4096.0;
/// Upper bound on advertised host memory (1 PiB).
const MAX_MEMORY_BYTES: u64 = 1 << 50;
/// Upper bound on advertised GPU VRAM (16 TiB).
const MAX_GPU_VRAM_BYTES: u64 = 1 << 44;
/// Upper bound on advertised network bandwidth (~17.6 Tbit/s).
const MAX_BANDWIDTH_BPS: u64 = 1 << 44;
/// Maximum byte length of a sanitized human-facing label (display name,
/// version, NPU vendor). Longer values are truncated on a UTF-8 char boundary.
const MAX_LABEL_LEN: usize = 128;
/// Maximum byte length of a single DNS host label (RFC 1035 §2.3.4).
const MAX_HOSTNAME_LEN: usize = 63;
/// Most addresses kept from one record, and so dialled for one peer.
const MAX_ADDRESSES: usize = 16;
/// Most sightings kept of peers this node does not know (see
/// [`Discovery::with_known_peers`]). Anybody on the LAN can make up any number
/// of them.
const MAX_STRANGERS: usize = 256;
/// The time between two restarts of the browse. The mDNS library reports a
/// record only when it changes and keeps it for as long as the sender asked,
/// up to 136 years. A restart empties its cache and asks the LAN again, which
/// limits how long a record of a node that is gone, or a forged one, counts.
const RESTART_INTERVAL: Duration = Duration::from_secs(300);
/// The same after something that a restart can clear up: a known peer was
/// withdrawn or moved to other addresses, or a peer was refused because the
/// table was full.
const RESTART_SOON: Duration = Duration::from_secs(30);
/// The same after [`MANY_EVENTS`], which only a flood of records causes.
const RESTART_FLOODED: Duration = Duration::from_secs(5);
/// See [`RESTART_FLOODED`]. Bounds what the library's cache holds.
const MANY_EVENTS: usize = 4096;
/// How long a peer has to answer after a restart before its sighting ends. The
/// library asks at 0, 1, 3, 7 and 15 s.
const CONFIRM_WITHIN: Duration = Duration::from_secs(20);
/// Least time between two warnings about records that were not accepted.
const WARN_INTERVAL: Duration = Duration::from_secs(60);
/// How long [`Discovery::shutdown`] waits for the goodbye to be sent.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(2);

/// Events emitted by the discovery layer.
#[derive(Clone, Debug)]
pub enum DiscoveryEvent {
    /// A new peer appeared on the network.
    PeerAppeared(PeerSeen),
    /// An already-known peer re-announced: its addresses or metadata changed,
    /// or it answered when the daemon asked the LAN again.
    PeerUpdated(PeerSeen),
    /// A peer sent a goodbye, its TTL expired, or it did not answer when the
    /// daemon asked the LAN again; or browsing stopped.
    PeerDisappeared {
        /// Identifier of the departing peer.
        peer_id: PeerId,
        /// Last-known display name.
        display_name: String,
    },
}

/// Configuration for [`Discovery`].
#[derive(Clone, Debug)]
pub struct DiscoveryConfig {
    /// Description of the local node to advertise.
    pub local: LocalPeer,
    /// Re-announce interval in seconds. Handled internally by mdns_sd; stored
    /// here for documentation purposes. Default: 30.
    pub announce_interval_secs: u64,
    /// Capacity of the broadcast channel. Default: 256.
    pub channel_capacity: usize,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            local: LocalPeer {
                peer_id: PeerId::from_public_key_bytes(&[0u8; 32]),
                display_name: "entangled".to_string(),
                port: 7700,
                version: env!("CARGO_PKG_VERSION").to_string(),
                hardware: None,
            },
            announce_interval_secs: 30,
            channel_capacity: 256,
        }
    }
}

/// A dialable transport and the addresses its sockets are bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Endpoint {
    advert: TransportAdvert,
    /// Sorted. A wildcard stands for every interface address of its family.
    bound_ips: Vec<IpAddr>,
}

impl Endpoint {
    /// `None` without a socket. See [`Discovery::with_bound_transport`].
    fn bound(public_key: [u8; 32], sockets: &[SocketAddr]) -> Option<Self> {
        let port = sockets.first()?.port();
        let (announced, left_out): (Vec<SocketAddr>, Vec<SocketAddr>) =
            sockets.iter().partition(|socket| socket.port() == port);
        if !left_out.is_empty() {
            info!(
                port,
                ?left_out,
                "mDNS announces one port, so the sockets on other ports are not announced"
            );
        }
        let mut bound_ips: Vec<IpAddr> = announced.iter().map(SocketAddr::ip).collect();
        bound_ips.sort_unstable();
        bound_ips.dedup();
        Some(Self {
            advert: TransportAdvert::new(public_key, port),
            bound_ips,
        })
    }
}

/// mDNS-based LAN peer discovery handle.
///
/// Create with [`Discovery::new`], then call [`Discovery::start_announcing`]
/// and [`Discovery::spawn_browser`] to begin the discovery loop.
pub struct Discovery {
    daemon: ServiceDaemon,
    sender: broadcast::Sender<DiscoveryEvent>,
    sightings: Arc<Mutex<Sightings>>,
    local: LocalPeer,
    instance_name: String,
    /// Service type this handle announces and browses. [`SERVICE_TYPE`] by
    /// default; the pairing flow switches it to [`PAIRING_SERVICE_TYPE`].
    service_type: String,
    /// Dialable transport advertisement, when the caller attached one.
    endpoint: Mutex<Option<Endpoint>>,
    /// Keeps the registered record under this node's name.
    announcer: Arc<Announcer>,
    /// Set once [`Discovery::start_announcing`] has registered the service, so
    /// a second call is rejected instead of double-registering.
    announcing: AtomicBool,
    /// Handle to the background browse task, if one has been spawned. Guards
    /// against spawning two racing browsers over the shared peer map.
    browser: Mutex<Option<JoinHandle<()>>>,
    /// Closed when the task of `browser` ends, because it holds the sender.
    browsing: Mutex<Option<watch::Receiver<()>>>,
}

impl Discovery {
    /// Create a new `Discovery` handle from the given config.
    pub fn new(config: DiscoveryConfig) -> Result<Self, DiscoveryError> {
        let daemon = ServiceDaemon::new().map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        let (sender, _) = broadcast::channel(config.channel_capacity);

        // Instance name is the peer_id hex — guaranteed unique on the link.
        let instance_name = config.local.peer_id.to_hex();

        Ok(Self {
            daemon,
            sender,
            sightings: Arc::default(),
            local: config.local,
            announcer: Arc::new(Announcer::new(format!("{instance_name}.{SERVICE_TYPE}"))),
            instance_name,
            service_type: SERVICE_TYPE.to_string(),
            endpoint: Mutex::new(None),
            announcing: AtomicBool::new(false),
            browser: Mutex::new(None),
            browsing: Mutex::new(None),
        })
    }

    /// Announce and browse `service_type` instead of [`SERVICE_TYPE`].
    ///
    /// Must be called before [`Discovery::start_announcing`] /
    /// [`Discovery::spawn_browser`]; it is a consuming builder rather than a
    /// [`DiscoveryConfig`] field so that adding it did not break existing
    /// struct-literal construction of the config.
    ///
    /// # Errors
    /// [`DiscoveryError::Mdns`] if `service_type` is not a well-formed mDNS-SD
    /// type (`_name._udp.local.` / `_name._tcp.local.`).
    pub fn with_service_type(
        mut self,
        service_type: impl Into<String>,
    ) -> Result<Self, DiscoveryError> {
        let service_type = service_type.into();
        if !service_type.starts_with('_')
            || !service_type.ends_with(".local.")
            || !(service_type.contains("._udp.") || service_type.contains("._tcp."))
        {
            return Err(DiscoveryError::Mdns(format!(
                "malformed mDNS service type: {service_type}"
            )));
        }
        self.announcer = Arc::new(Announcer::new(format!(
            "{}.{service_type}",
            self.instance_name
        )));
        self.service_type = service_type;
        Ok(self)
    }

    /// Always keep the sightings of the peers for which `known` is true.
    ///
    /// Of all other peers at most 256 are kept, because anybody on the LAN can
    /// make up any number of them. Without this call every peer counts as
    /// unknown. `known` is called for each record that arrives.
    #[must_use]
    pub fn with_known_peers(self, known: impl Fn(&PeerId) -> bool + Send + Sync + 'static) -> Self {
        self.sightings.lock().known = Some(Box::new(known));
        self
    }

    /// Whether this handle counts `peer` as known (see
    /// [`Discovery::with_known_peers`]).
    pub fn knows(&self, peer: &PeerId) -> bool {
        let table = self.sightings.lock();
        table.known.as_ref().is_some_and(|known| known(peer))
    }

    /// Attach the public key + transport port that make this node dialable.
    ///
    /// Without it the announcement carries only a `peer_id`, which no peer can
    /// dial — see [`TransportAdvert`] for why. Must be called before
    /// [`Discovery::start_announcing`].
    ///
    /// The announced addresses are every IPv4 interface address. Use
    /// [`Discovery::with_bound_transport`] when the bound sockets are known.
    #[must_use]
    pub fn with_transport_advert(mut self, advert: TransportAdvert) -> Self {
        *self.endpoint.get_mut() = Some(Endpoint {
            advert,
            bound_ips: vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
        });
        self
    }

    /// [`Discovery::with_transport_advert`] for a transport bound to `sockets`:
    /// the announced port is theirs, and the announced addresses are those the
    /// sockets accept connections on. Without a socket nothing is dialable.
    ///
    /// A record has one port, so sockets on another port than the first are
    /// left out. A line in the log names them.
    ///
    /// A concrete address is announced alone. A wildcard address is announced
    /// as every interface address of its family, and the mDNS daemon adds and
    /// removes addresses as interfaces change. Each interface only carries the
    /// addresses of its own subnet.
    #[must_use]
    pub fn with_bound_transport(mut self, public_key: [u8; 32], sockets: Vec<SocketAddr>) -> Self {
        *self.endpoint.get_mut() = Endpoint::bound(public_key, &sockets);
        self
    }

    /// Change what [`Discovery::with_bound_transport`] announces, while
    /// announcing or before: `Some` once an endpoint runs, `None` when it
    /// stops. Peers that browse receive the new record.
    ///
    /// # Errors
    /// [`DiscoveryError::Mdns`] if the mDNS library did not take the new
    /// record. The next call tries again, also with the same value, and so does
    /// a change of the interface addresses.
    pub fn set_bound_transport(
        &self,
        bound: Option<([u8; 32], Vec<SocketAddr>)>,
    ) -> Result<(), DiscoveryError> {
        let endpoint = bound.and_then(|(key, sockets)| Endpoint::bound(key, &sockets));
        let changed = {
            let mut current = self.endpoint.lock();
            let changed = *current != endpoint;
            *current = endpoint;
            changed
        };
        if self.announcing.load(Ordering::SeqCst) && (changed || self.announcer.outdated()) {
            self.announcer.update(self.service_info()?)?;
        }
        Ok(())
    }

    /// Whether another host on the LAN holds this node's mDNS name. No peer
    /// finds this node then. Discovery tries to take the name back by itself.
    pub fn name_contested(&self) -> bool {
        self.announcer.contested()
    }

    /// How often a record of this node was handed to the mDNS library: once by
    /// [`Discovery::start_announcing`], and again for each change of the
    /// endpoint and each attempt to take the name back.
    pub fn registrations(&self) -> u64 {
        self.announcer.registrations()
    }

    /// The mDNS service type this handle uses.
    pub fn service_type(&self) -> &str {
        &self.service_type
    }

    /// Register this node as an mDNS service. Blocks until the registration
    /// command is queued in the daemon.
    ///
    /// Idempotency guard: a second call while already announcing returns
    /// [`DiscoveryError::AlreadyRunning`] rather than registering the service
    /// twice.
    pub fn start_announcing(&self) -> Result<(), DiscoveryError> {
        // Only the first caller flips the flag from `false`; anyone else bails.
        if self.announcing.swap(true, Ordering::SeqCst) {
            return Err(DiscoveryError::AlreadyRunning);
        }
        match self
            .service_info()
            .and_then(|info| self.announcer.start(&self.daemon, info))
        {
            Ok(()) => {
                debug!(
                    peer_id = %self.local.peer_id,
                    port = self.local.port,
                    "mDNS service registered"
                );
                Ok(())
            }
            Err(e) => {
                // Roll the flag back so a later retry is still possible.
                self.announcing.store(false, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    /// Build the mDNS [`ServiceInfo`] for this node. The service is the
    /// endpoint, if there is one.
    fn service_info(&self) -> Result<ServiceInfo, DiscoveryError> {
        let hostname = format!(
            "{}.local.",
            host_label(&self.service_type, &self.local.peer_id)
        );
        let any = [IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
        let (port, addresses) = match &*self.endpoint.lock() {
            Some(e) => (e.advert.mesh_port, announced_addresses(&e.bound_ips)),
            None => (self.local.port, announced_addresses(&any)),
        };
        let mut info = ServiceInfo::new(
            &self.service_type,
            &self.instance_name,
            &hostname,
            "",
            port,
            self.txt_map(),
        )
        .map_err(|e| DiscoveryError::Mdns(e.to_string()))?
        // Also for one fixed address: the library announces only such a service
        // on an interface that comes later.
        .enable_addr_auto();
        info.set_interfaces(addresses);
        Ok(info)
    }

    /// Spawn a Tokio task that consumes the mDNS browse stream and forwards
    /// [`DiscoveryEvent`]s to all broadcast subscribers.
    ///
    /// The task handle is stored internally; it runs until the daemon shuts
    /// down, the browse channel closes, or [`Discovery::stop_browser`] (or drop)
    /// aborts it. When it ends, other than by drop, every sighting is removed
    /// with a [`DiscoveryEvent::PeerDisappeared`]. It starts the browse again
    /// every five minutes, and sooner when a sighting became doubtful; a peer
    /// that does not answer then is removed.
    ///
    /// Calling this a second time while a browser is already running
    /// returns [`DiscoveryError::AlreadyRunning`] instead of spawning a second
    /// task racing the shared peer map.
    pub fn spawn_browser(&self) -> Result<(), DiscoveryError> {
        // Hold the slot lock across the spawn so two callers can't both win.
        let mut slot = self.browser.lock();
        if slot.is_some() {
            return Err(DiscoveryError::AlreadyRunning);
        }

        let receiver = self
            .daemon
            .browse(&self.service_type)
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))?;

        let epoch = {
            let mut table = self.sightings.lock();
            table.restarted(Instant::now());
            table.epoch
        };
        let browse = browse(
            self.daemon.clone(),
            self.service_type.clone(),
            receiver,
            self.sightings.clone(),
            epoch,
            self.local.peer_id,
            self.sender.clone(),
        );
        let (running, browsing) = watch::channel(());
        let handle = tokio::spawn(async move {
            let _running = running;
            browse.await;
        });

        *slot = Some(handle);
        *self.browsing.lock() = Some(browsing);
        Ok(())
    }

    /// Resolves when the browser that runs now has ended: after
    /// [`Discovery::stop_browser`], after a shutdown, or through a fault.
    /// Without a browser it never does.
    pub fn browser_ended(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let browsing = self.browsing.lock().clone();
        async move {
            match browsing {
                Some(mut running) => while running.changed().await.is_ok() {},
                None => std::future::pending().await,
            }
        }
    }

    /// Abort the background browser task if one is running, and remove every
    /// sighting.
    ///
    /// Returns [`DiscoveryError::NotRunning`] if no browser has been spawned
    /// (or it was already stopped).
    pub fn stop_browser(&self) -> Result<(), DiscoveryError> {
        match self.browser.lock().take() {
            Some(handle) => {
                handle.abort();
                self.sightings.lock().clear(&self.sender);
                Ok(())
            }
            None => Err(DiscoveryError::NotRunning),
        }
    }

    /// Subscribe to [`DiscoveryEvent`]s. Can be called multiple times for fan-out.
    pub fn subscribe(&self) -> broadcast::Receiver<DiscoveryEvent> {
        self.sender.subscribe()
    }

    /// Return a point-in-time snapshot of all currently known remote peers.
    pub async fn snapshot_peers(&self) -> Vec<PeerSeen> {
        let table = self.sightings.lock();
        table.peers.values().map(|s| s.peer.clone()).collect()
    }

    /// The sightings of the peers in `ids` only. The announcements are not
    /// authenticated, so any host on the LAN can fill the table: a caller
    /// that acts on every event uses this instead of
    /// [`Discovery::snapshot_peers`], and its work does not grow with it.
    pub fn sightings_of(&self, ids: &HashSet<PeerId>) -> Vec<PeerSeen> {
        self.sightings.lock().of(ids)
    }

    /// Number of currently known remote peers, without cloning the table.
    pub async fn peer_count(&self) -> usize {
        self.sightings.lock().peers.len()
    }

    /// Unregister the mDNS service and shut down the daemon.
    ///
    /// Stops the browser, removes every sighting, and returns once the daemon
    /// has sent the goodbye, so a caller that exits next does not cut it off.
    ///
    /// # Errors
    /// [`DiscoveryError::Mdns`] if the daemon is already shut down, or does not
    /// confirm within two seconds.
    pub fn shutdown(&self) -> Result<(), DiscoveryError> {
        if let Some(handle) = self.browser.lock().take() {
            handle.abort();
        }
        self.sightings.lock().clear(&self.sender);
        self.announcing.store(false, Ordering::SeqCst);
        let own = self.announcer.stop();
        let shared = self
            .daemon
            .shutdown()
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        for goodbye in own.into_iter().chain([shared]) {
            goodbye
                .recv_timeout(GOODBYE_TIMEOUT)
                .map_err(|e| DiscoveryError::Mdns(format!("goodbye not confirmed: {e}")))?;
        }
        Ok(())
    }

    // ── private helpers ──────────────────────────────────────────────────────

    fn txt_map(&self) -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert("peer_id".into(), self.local.peer_id.to_hex());
        m.insert("display_name".into(), self.local.display_name.clone());
        m.insert("version".into(), self.local.version.clone());
        // The two keys that make a sighting dialable (see `TransportAdvert`):
        // the raw Ed25519 public key, which a `peer_id` cannot be inverted
        // back into, and the QUIC port, which need not equal the service port.
        if let Some(Endpoint { advert: t, .. }) = &*self.endpoint.lock() {
            m.insert("public_key".into(), hex::encode(t.public_key));
            m.insert("mesh_port".into(), t.mesh_port.to_string());
        }
        if let Some(hw) = &self.local.hardware {
            m.insert("cpu_cores".into(), hw.cpu_cores.to_string());
            m.insert("memory_bytes".into(), hw.memory_bytes.to_string());
            if let Some(backend) = hw.gpu_backend {
                // Use serde's kebab-case representation for forward-compat.
                let backend_str = match backend {
                    entangle_types::resource::GpuBackend::Metal => "metal",
                    entangle_types::resource::GpuBackend::Cuda => "cuda",
                    entangle_types::resource::GpuBackend::Vulkan => "vulkan",
                    entangle_types::resource::GpuBackend::Rocm => "rocm",
                    entangle_types::resource::GpuBackend::Any => "any",
                };
                m.insert("gpu_backend".into(), backend_str.into());
                m.insert("gpu_vram".into(), hw.gpu_vram_bytes.to_string());
            }
            m.insert(
                "network_bandwidth_bps".into(),
                hw.network_bandwidth_bps.to_string(),
            );
            if let Some(npu) = &hw.npu_vendor {
                m.insert("npu_vendor".into(), npu.clone());
            }
        }
        m
    }
}

// ── sighting table ────────────────────────────────────────────────────────────

/// Decides whether this node knows a peer.
type Known = Box<dyn Fn(&PeerId) -> bool + Send + Sync>;

/// A peer in the table.
struct Sighting {
    peer: PeerSeen,
    /// Whether this node knew the peer when its last record came.
    known: bool,
    /// Set by a restart of the browse until the peer answers. The sighting
    /// ends at this time.
    confirm_by: Option<Instant>,
}

/// Counts records that were not accepted, so that the log gets one warning a
/// minute whatever the LAN sends.
#[derive(Default)]
struct Refusals {
    count: usize,
    warned: Option<Instant>,
}

impl Refusals {
    /// Count one. The number since the last warning if another one is due.
    fn add(&mut self) -> Option<usize> {
        self.count += 1;
        if self.warned.is_some_and(|at| at.elapsed() < WARN_INTERVAL) {
            return None;
        }
        self.warned = Some(Instant::now());
        Some(std::mem::take(&mut self.count))
    }
}

/// The peers currently sighted.
#[derive(Default)]
struct Sightings {
    peers: HashMap<PeerId, Sighting>,
    /// Counts the times the table was cleared. A browser started before the
    /// last one adds nothing, even if it is still running.
    epoch: u64,
    /// See [`Discovery::with_known_peers`].
    known: Option<Known>,
    nets: LocalNets,
    /// When the browse was started last.
    started: Option<Instant>,
    /// Events since then.
    events: usize,
    /// Whether something happened since then that a restart can clear up.
    doubt: bool,
    malformed: Refusals,
    no_room: Refusals,
}

impl Sightings {
    fn of(&self, ids: &HashSet<PeerId>) -> Vec<PeerSeen> {
        ids.iter()
            .filter_map(|id| self.peers.get(id).map(|s| s.peer.clone()))
            .collect()
    }

    /// Update the table for one event of the browser started at `epoch`, and
    /// tell the subscribers. `false` when that browser is stale.
    fn apply(
        &mut self,
        epoch: u64,
        event: &ServiceEvent,
        self_id: PeerId,
        sender: &broadcast::Sender<DiscoveryEvent>,
    ) -> bool {
        if epoch != self.epoch {
            return false;
        }
        self.events += 1;
        match event {
            ServiceEvent::ServiceResolved(info) => {
                self.nets
                    .refresh(info.get_addresses().iter().flat_map(interfaces_of));
                match parse_service(info, &self.nets) {
                    Ok(peer) if peer.peer_id == self_id => {} // our own announcement
                    Ok(peer) => self.insert(peer, sender),
                    Err(Rejected::Malformed(why)) => {
                        debug!(why, "rejecting an mDNS record");
                        if let Some(count) = self.malformed.add() {
                            warn!(count, last = why, "rejected mDNS records from the LAN");
                        }
                    }
                    Err(Rejected::NoAddress(peer_id)) => {
                        debug!(%peer_id, "rejecting an mDNS record: no address can be dialled");
                        // The peer may have lost its addresses, or the record
                        // is forged. A restart tells: only an answer that can
                        // be dialled keeps the sighting.
                        if let Some(sighting) = self.peers.get(&peer_id) {
                            self.doubt |= sighting.confirm_by.is_none();
                        }
                    }
                }
            }
            ServiceEvent::ServiceRemoved(_, fullname) => {
                // fullname: "<instance>.<service-type>"; instance == peer_id hex
                let Some((instance, _)) = fullname.split_once('.') else {
                    return true;
                };
                // Another spelling is another instance for the library.
                if let Some(peer_id) = PeerId::from_hex(instance)
                    .ok()
                    .filter(|id| id.to_hex() == instance)
                {
                    // Anybody can send a goodbye for a peer that is still there.
                    self.doubt |= self.peers.get(&peer_id).is_some_and(|s| s.known);
                    self.remove(peer_id, sender);
                }
            }
            _ => {} // SearchStarted, ServiceFound — not actionable here
        }
        true
    }

    /// Add or replace the sighting of a peer, if there is room for it.
    fn insert(&mut self, peer: PeerSeen, sender: &broadcast::Sender<DiscoveryEvent>) {
        let known = self
            .known
            .as_ref()
            .is_some_and(|known| known(&peer.peer_id));
        let event = match self.peers.get(&peer.peer_id) {
            Some(old) => {
                // An honest peer that moved, or a forged record that hides the
                // honest one. After a restart the peer itself answers.
                self.doubt |= known && old.confirm_by.is_none() && moved(&old.peer, &peer);
                DiscoveryEvent::PeerUpdated(peer.clone())
            }
            None => {
                if !known && self.peers.values().filter(|s| !s.known).count() >= MAX_STRANGERS {
                    // The library does not report this peer again by itself.
                    self.doubt = true;
                    if let Some(count) = self.no_room.add() {
                        warn!(
                            count,
                            limit = MAX_STRANGERS,
                            "too many unknown peers on the LAN; ignoring further ones"
                        );
                    }
                    return;
                }
                DiscoveryEvent::PeerAppeared(peer.clone())
            }
        };
        self.peers.insert(
            peer.peer_id,
            Sighting {
                peer,
                known,
                confirm_by: None,
            },
        );
        let _ = sender.send(event);
    }

    /// The browse was started at `now`: every peer has to answer again.
    fn restarted(&mut self, now: Instant) {
        self.started = Some(now);
        self.events = 0;
        self.doubt = false;
        for sighting in self.peers.values_mut() {
            sighting.confirm_by.get_or_insert(now + CONFIRM_WITHIN);
        }
    }

    /// When the browse has to be restarted.
    fn restart_at(&self, now: Instant) -> Instant {
        let pause = if self.events >= MANY_EVENTS {
            RESTART_FLOODED
        } else if self.doubt {
            RESTART_SOON
        } else {
            RESTART_INTERVAL
        };
        self.started.unwrap_or(now) + pause
    }

    /// When [`Sightings::expire`] or a restart is due next.
    fn next_wake(&self, now: Instant) -> Instant {
        self.peers
            .values()
            .filter_map(|s| s.confirm_by)
            .fold(self.restart_at(now), Instant::min)
    }

    /// Remove the peers that did not answer after a restart.
    fn expire(&mut self, now: Instant, sender: &broadcast::Sender<DiscoveryEvent>) {
        let silent = |s: &Sighting| s.confirm_by.is_some_and(|by| by <= now);
        let gone: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, s)| silent(s))
            .map(|(id, _)| *id)
            .collect();
        for peer_id in gone {
            self.remove(peer_id, sender);
        }
    }

    /// Remove every sighting, telling the subscribers about each.
    fn clear(&mut self, sender: &broadcast::Sender<DiscoveryEvent>) {
        self.epoch += 1;
        for peer_id in self.peers.keys().copied().collect::<Vec<_>>() {
            self.remove(peer_id, sender);
        }
    }

    fn remove(&mut self, peer_id: PeerId, sender: &broadcast::Sender<DiscoveryEvent>) {
        if let Some(sighting) = self.peers.remove(&peer_id) {
            let _ = sender.send(DiscoveryEvent::PeerDisappeared {
                peer_id,
                display_name: sighting.peer.display_name,
            });
        }
    }
}

/// Whether nothing of what made `old` dialable is left in `new`.
fn moved(old: &PeerSeen, new: &PeerSeen) -> bool {
    let before = old.dial_targets();
    old.is_dialable() && !new.is_dialable()
        || !new.dial_targets().iter().any(|to| before.contains(to))
}

/// Feed the events of a browse into the table until the browse ends or the
/// table was cleared, and restart the browse when the table asks for it.
async fn browse(
    daemon: ServiceDaemon,
    service_type: String,
    mut receiver: mdns_sd::Receiver<ServiceEvent>,
    sightings: Arc<Mutex<Sightings>>,
    epoch: u64,
    self_id: PeerId,
    sender: broadcast::Sender<DiscoveryEvent>,
) {
    loop {
        let wake = sightings.lock().next_wake(Instant::now());
        tokio::select! {
            event = receiver.recv_async() => match event {
                Err(_) | Ok(ServiceEvent::SearchStopped(_)) => break,
                Ok(event) => if !sightings.lock().apply(epoch, &event, self_id, &sender) {
                    break;
                }
            },
            () = tokio::time::sleep_until(wake) => {}
        }
        let due = {
            let mut table = sightings.lock();
            let now = Instant::now();
            if table.epoch != epoch {
                break;
            }
            table.expire(now, &sender);
            table.restart_at(now) <= now
        };
        if due {
            // The library may be waiting for room in this channel, and takes no
            // command until then.
            drop(receiver);
            match restart(&daemon, &service_type, &sightings, epoch).await {
                Some(new) => receiver = new,
                None => break,
            }
        }
    }
    debug!("mDNS browsing ended; browser task exiting");
    let mut table = sightings.lock();
    // A table cleared since this browser started belongs to another.
    if table.epoch == epoch {
        table.clear(&sender);
    }
}

/// Empty the library's cache for `service_type` and browse again. `None` if
/// the table was cleared since `epoch`, or the library has ended.
async fn restart(
    daemon: &ServiceDaemon,
    service_type: &str,
    sightings: &Mutex<Sightings>,
    epoch: u64,
) -> Option<mdns_sd::Receiver<ServiceEvent>> {
    let mut stopped = false;
    loop {
        {
            // Held while the commands are queued, so that they cannot end the
            // browse of a browser that was started meanwhile.
            let mut table = sightings.lock();
            if table.epoch != epoch {
                return None;
            }
            let queued = if stopped {
                Ok(())
            } else {
                daemon.stop_browse(service_type)
            }
            .and_then(|()| {
                stopped = true;
                daemon.browse(service_type)
            });
            match queued {
                Ok(receiver) => {
                    table.restarted(Instant::now());
                    return Some(receiver);
                }
                Err(mdns_sd::Error::Again) => {}
                Err(_) => return None,
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// ── free functions ────────────────────────────────────────────────────────────

/// The addresses the library may announce for sockets bound to `ips`: every
/// address of the family for a wildcard, else the address alone. It adds and
/// removes them as the interfaces change.
fn announced_addresses(ips: &[IpAddr]) -> Vec<IfKind> {
    ips.iter()
        .map(|ip| match ip {
            ip if !ip.is_unspecified() => IfKind::Addr(*ip),
            IpAddr::V4(_) => IfKind::IPv4,
            IpAddr::V6(_) => IfKind::IPv6,
        })
        .collect()
}

/// Why a record was not accepted.
#[derive(Debug, PartialEq, Eq)]
enum Rejected {
    /// It is not a record of an Entanglement node.
    Malformed(&'static str),
    /// It is well formed, but names no address that this node could dial.
    NoAddress(PeerId),
}

/// The interfaces a record with this address came in on.
fn interfaces_of(address: &mdns_sd::ScopedIp) -> Vec<u32> {
    match address {
        mdns_sd::ScopedIp::V4(v4) => v4.interface_ids().iter().map(|id| id.index).collect(),
        mdns_sd::ScopedIp::V6(v6) => vec![v6.scope_id().index],
        _ => vec![], // ScopedIp is #[non_exhaustive]
    }
}

/// Parse a [`mdns_sd::ResolvedService`] into a [`PeerSeen`].
///
/// Rejects the whole record when `peer_id` is missing or malformed, the
/// instance name is not that `peer_id`, `public_key` or `mesh_port` is present
/// but wrong, or no address can be dialled.
fn parse_service(info: &mdns_sd::ResolvedService, nets: &LocalNets) -> Result<PeerSeen, Rejected> {
    let txt = info.get_properties();
    let peer_id = txt
        .get_property_val_str("peer_id")
        .and_then(|hex| PeerId::from_hex(hex).ok())
        .ok_or(Rejected::Malformed("no peer_id, or a bad one"))?;
    // A removal names only the instance, so a record is accepted only under
    // the id it claims. Without this any instance could overwrite any peer. The
    // library treats another spelling as another instance, which could then
    // replace or remove the peer's own record here but not there.
    let instance = info.get_fullname().split('.').next();
    if instance != Some(peer_id.to_hex().as_str()) {
        return Err(Rejected::Malformed("its instance name is not its peer_id"));
    }
    // display_name / version are untrusted and flow into CLI output and logs;
    // clean them and bound their length before storing them.
    let display_name = sanitize_label(txt.get_property_val_str("display_name").unwrap_or(""));
    let version = sanitize_label(txt.get_property_val_str("version").unwrap_or(""));

    // ── parse optional hardware advertisement ────────────────────────────
    let hardware = parse_hardware(txt);

    // ── parse the dialable transport advertisement ───────────────────────
    // Both may be absent (a node without a transport). A value that is present
    // and wrong makes the record malformed.
    let public_key_txt = txt.get_property_val_str("public_key");
    let public_key = parse_public_key(public_key_txt, &peer_id);
    let mesh_port_txt = txt.get_property_val_str("mesh_port");
    let mesh_port = parse_port(mesh_port_txt);
    if public_key_txt.is_some() != public_key.is_some()
        || mesh_port_txt.is_some() != mesh_port.is_some()
    {
        return Err(Rejected::Malformed("bad public_key or mesh_port"));
    }

    let addresses = usable_addresses(
        info.get_addresses()
            .iter()
            .map(|a| (a.to_ip_addr(), interfaces_of(a))),
        nets,
    );
    if addresses.is_empty() {
        return Err(Rejected::NoAddress(peer_id));
    }

    Ok(PeerSeen {
        peer_id,
        display_name,
        addresses,
        port: info.get_port(),
        version,
        hardware,
        public_key,
        mesh_port,
        last_seen: SystemTime::now(),
    })
}

/// The addresses of a record that can be dialled, at most [`MAX_ADDRESSES`].
/// Each comes with the interfaces it was received on.
///
/// Anybody on the LAN can send a record in the name of any peer, so an address
/// is kept only if it can belong to this LAN: it is in a network of the
/// interface it came in on, or in a private range (an mDNS repeater connects
/// routed networks). Loopback addresses are kept only from the loopback
/// interface and only when there is no other: a daemon on this host that has
/// another address is reached through it.
///
/// Addresses of the interface's own networks come first, so that others cannot
/// push them out; among each, IPv4 before IPv6 and link-local last.
fn usable_addresses(
    addresses: impl Iterator<Item = (IpAddr, Vec<u32>)>,
    nets: &LocalNets,
) -> Vec<IpAddr> {
    let mut usable: Vec<(bool, bool, IpAddr)> = addresses
        .filter(|(ip, _)| {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && match ip {
                    IpAddr::V4(v4) => !v4.is_broadcast(),
                    // Dialling a link-local IPv6 address needs an interface
                    // scope, which `PeerSeen` does not carry.
                    IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
                }
        })
        .filter_map(|(ip, interfaces)| {
            let on_link = nets.on_link(&interfaces, ip);
            let from_here = if ip.is_loopback() {
                nets.any_loopback(&interfaces)
            } else {
                on_link || is_private(ip)
            };
            let link_local = matches!(ip, IpAddr::V4(v4) if v4.is_link_local());
            from_here.then_some((!on_link, link_local, ip))
        })
        .collect();
    if usable.iter().any(|(.., ip)| !ip.is_loopback()) {
        usable.retain(|(.., ip)| !ip.is_loopback());
    }
    usable.sort_unstable();
    let mut ips = Vec::new();
    for (.., ip) in usable {
        // The same address can come in on two interfaces.
        if ips.len() < MAX_ADDRESSES && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

/// Parse the `public_key` TXT value into raw key bytes.
///
/// Untrusted input, so three things must all hold before it is accepted:
/// exactly 64 hex characters, a successful decode, and — critically —
/// `BLAKE3(key)[..16] == peer_id`. Without that last check a hostile
/// announcement could pair a well-known `peer_id` with an attacker's key and
/// have the discovering side dial (and pin) the wrong identity.
fn parse_public_key(raw: Option<&str>, peer_id: &PeerId) -> Option<[u8; 32]> {
    let raw = raw.filter(|raw| raw.len() == 64)?;
    let key: [u8; 32] = hex::decode(raw).ok()?.try_into().ok()?;
    (PeerId::from_public_key_bytes(&key) == *peer_id).then_some(key)
}

/// Parse the `mesh_port` TXT value. `0` is rejected: it is not a dialable port.
fn parse_port(raw: Option<&str>) -> Option<u16> {
    raw.and_then(|s| s.parse::<u16>().ok()).filter(|p| *p != 0)
}

/// Parse hardware advertisement fields from a mDNS TXT property map.
///
/// Returns `None` if the mandatory `cpu_cores` key is absent (i.e. the remote
/// peer does not advertise hardware).
fn parse_hardware(txt: &mdns_sd::TxtProperties) -> Option<HardwareAdvert> {
    use entangle_types::resource::GpuBackend;

    // `f32::from_str` accepts "NaN"/"inf"/"1e40"; sanitize before use so poisoned
    // values never reach the scheduler.
    let cpu_cores = parse_cpu_cores(txt.get_property_val_str("cpu_cores")?);

    let memory_bytes = parse_bytes(txt.get_property_val_str("memory_bytes"), MAX_MEMORY_BYTES);

    let gpu_backend: Option<GpuBackend> =
        txt.get_property_val_str("gpu_backend")
            .and_then(|s| match s {
                "metal" => Some(GpuBackend::Metal),
                "cuda" => Some(GpuBackend::Cuda),
                "vulkan" => Some(GpuBackend::Vulkan),
                "rocm" => Some(GpuBackend::Rocm),
                "any" => Some(GpuBackend::Any),
                _ => None, // of a newer version, or nonsense
            });

    let gpu_vram_bytes = parse_bytes(txt.get_property_val_str("gpu_vram"), MAX_GPU_VRAM_BYTES);

    let network_bandwidth_bps = parse_bytes(
        txt.get_property_val_str("network_bandwidth_bps"),
        MAX_BANDWIDTH_BPS,
    );

    // npu_vendor is untrusted and surfaces in logs/CLI output — sanitize it.
    let npu_vendor = txt.get_property_val_str("npu_vendor").map(sanitize_label);

    Some(HardwareAdvert {
        cpu_cores,
        memory_bytes,
        gpu_backend,
        gpu_vram_bytes,
        network_bandwidth_bps,
        npu_vendor,
    })
}

/// Parse a CPU-core count from an untrusted TXT value.
///
/// `f32::from_str` happily accepts `"NaN"`, `"inf"`, `"-inf"`, and huge
/// exponents like `"1e40"`, so the naive `.parse().unwrap_or(0.0)` fallback
/// never fires for those poisoned inputs. Anything non-finite, negative, or
/// above [`MAX_CPU_CORES`] is coerced to `0.0`.
fn parse_cpu_cores(raw: &str) -> f32 {
    raw.parse::<f32>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0 && *v <= MAX_CPU_CORES)
        .unwrap_or(0.0)
}

/// Parse a byte-count TXT value, defaulting to `0` on absence/parse failure and
/// clamping to `ceiling` (an untrusted peer can otherwise advertise
/// `u64::MAX`).
fn parse_bytes(raw: Option<&str>, ceiling: u64) -> u64 {
    raw.and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        .min(ceiling)
}

/// Sanitize an untrusted TXT string for safe display and structured logging.
///
/// Drops control, invisible and bidirectional characters ([`clean_text`]) and
/// truncates to [`MAX_LABEL_LEN`] bytes on a UTF-8 char boundary, so a
/// malicious peer cannot forge log lines, blow up CLI output, or change how the
/// fingerprint next to its name looks.
fn sanitize_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_LABEL_LEN));
    for c in clean_text(input).chars() {
        if out.len() + c.len_utf8() > MAX_LABEL_LEN {
            break;
        }
        out.push(c);
    }
    out
}

/// Host label of the address records this node announces for `service_type`.
///
/// The label must differ between every pair of announcers, including two
/// daemons on one host and a daemon and its pairing listener, which have the
/// same identity. Announcers that share a label have their addresses merged in
/// every browser's cache, and the goodbye of one expires the other's.
fn host_label(service_type: &str, peer_id: &PeerId) -> String {
    let service = service_type.split('.').next().unwrap_or_default();
    sanitize_hostname_label(&format!("{service}-{}", peer_id.to_hex()))
}

/// Reduce an arbitrary string to a single DNS host label: keep only ASCII
/// letters, digits and hyphens, lower-case it, strip leading/trailing hyphens,
/// and bound it to [`MAX_HOSTNAME_LEN`] bytes. Returns an empty string if
/// nothing usable remains.
fn sanitize_hostname_label(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(MAX_HOSTNAME_LEN)
        .collect::<String>()
        .to_ascii_lowercase()
        .trim_matches('-')
        .to_string()
}

impl Drop for Discovery {
    /// Best-effort cleanup so no background task or daemon socket outlives the
    /// handle: abort the browser task and shut the daemon down (errors ignored,
    /// e.g. if [`Discovery::shutdown`] was already called).
    fn drop(&mut self) {
        if let Some(handle) = self.browser.get_mut().take() {
            handle.abort();
        }
        let _ = self.announcer.stop();
        let _ = self.daemon.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_cores_rejects_poisoned_values() {
        // f32::from_str accepts every one of these; they must map to 0.0.
        for bad in [
            "NaN",
            "nan",
            "inf",
            "-inf",
            "+inf",
            "infinity",
            "-infinity",
            "1e40",
            "-1",
            "-0.5",
        ] {
            assert_eq!(parse_cpu_cores(bad), 0.0, "poisoned input {bad:?}");
        }
        // Non-numeric / empty also fall back.
        assert_eq!(parse_cpu_cores("abc"), 0.0);
        assert_eq!(parse_cpu_cores(""), 0.0);
        // Finite but out of range clamps to 0.0.
        assert_eq!(parse_cpu_cores("1000000"), 0.0);
        // Sane values pass through unchanged.
        assert_eq!(parse_cpu_cores("0"), 0.0);
        assert_eq!(parse_cpu_cores("8"), 8.0);
        assert_eq!(parse_cpu_cores("8.5"), 8.5);
    }

    #[test]
    fn bytes_default_and_clamp() {
        assert_eq!(parse_bytes(None, MAX_MEMORY_BYTES), 0);
        assert_eq!(parse_bytes(Some("not-a-number"), MAX_MEMORY_BYTES), 0);
        assert_eq!(parse_bytes(Some("1024"), MAX_MEMORY_BYTES), 1024);
        // u64::MAX is clamped down to each ceiling.
        let huge = u64::MAX.to_string();
        assert_eq!(parse_bytes(Some(&huge), MAX_MEMORY_BYTES), MAX_MEMORY_BYTES);
        assert_eq!(
            parse_bytes(Some(&huge), MAX_GPU_VRAM_BYTES),
            MAX_GPU_VRAM_BYTES
        );
    }

    #[test]
    fn sanitize_label_strips_control_chars() {
        assert_eq!(sanitize_label("a\0b\tc\r\nd"), "abcd");
        assert_eq!(sanitize_label("plain"), "plain");
        // ANSI escape sequence introducer (ESC) is a control char and dropped.
        assert_eq!(sanitize_label("\u{1b}[31mred\u{1b}[0m"), "[31mred[0m");
        // Non-control multi-byte scalars are preserved.
        assert_eq!(sanitize_label("café"), "café");
        // Nor may the name reorder or hide what is printed after it.
        assert_eq!(
            sanitize_label("de\u{200b}sk\u{202e}\u{2066}\u{2028}"),
            "desk"
        );
    }

    #[test]
    fn sanitize_label_truncates_on_char_boundary() {
        // ASCII: exactly MAX_LABEL_LEN bytes retained.
        let long_ascii = "x".repeat(MAX_LABEL_LEN + 50);
        assert_eq!(sanitize_label(&long_ascii).len(), MAX_LABEL_LEN);

        // Multi-byte: never split a scalar, never exceed the byte budget.
        let long_multi = "é".repeat(MAX_LABEL_LEN); // 2 bytes each
        let s = sanitize_label(&long_multi);
        assert!(s.len() <= MAX_LABEL_LEN);
        assert!(s.is_char_boundary(s.len()));
        assert!(s.chars().all(|c| c == 'é'));
    }

    #[test]
    fn hostname_label_is_dns_safe() {
        assert_eq!(sanitize_hostname_label("My.Host_Name!"), "myhostname");
        assert_eq!(sanitize_hostname_label("  spaced  "), "spaced");
        assert_eq!(
            sanitize_hostname_label("-lead-and-trail-"),
            "lead-and-trail"
        );
        assert!(sanitize_hostname_label("").is_empty());
        assert!(sanitize_hostname_label("!!!").is_empty());
        // Bounded to the DNS label limit.
        assert!(sanitize_hostname_label(&"a".repeat(200)).len() <= MAX_HOSTNAME_LEN);
    }

    /// A well-formed key that matches the announced peer id is accepted, and
    /// is the exact 32 bytes the QUIC transport will dial.
    #[test]
    fn public_key_txt_round_trips_when_consistent() {
        let key = [0x5Au8; 32];
        let id = PeerId::from_public_key_bytes(&key);
        assert_eq!(parse_public_key(Some(&hex::encode(key)), &id), Some(key));
    }

    /// The load-bearing rejection: an announcement that pairs someone else's
    /// `peer_id` with the attacker's key must not be dialable. Otherwise a
    /// LAN attacker could impersonate a known device in the pairing chooser.
    #[test]
    fn public_key_txt_rejected_when_it_does_not_derive_to_peer_id() {
        let honest = [0x11u8; 32];
        let attacker = [0x22u8; 32];
        let honest_id = PeerId::from_public_key_bytes(&honest);
        assert_eq!(
            parse_public_key(Some(&hex::encode(attacker)), &honest_id),
            None,
            "key/id mismatch must not yield a dialable key"
        );
    }

    #[test]
    fn public_key_txt_rejects_malformed_input() {
        let id = PeerId::from_public_key_bytes(&[0u8; 32]);
        assert_eq!(parse_public_key(None, &id), None);
        assert_eq!(parse_public_key(Some(""), &id), None);
        assert_eq!(parse_public_key(Some("nope"), &id), None);
        // Right length, not hex.
        assert_eq!(parse_public_key(Some(&"z".repeat(64)), &id), None);
        // Valid hex, wrong length (31 bytes).
        assert_eq!(parse_public_key(Some(&"ab".repeat(31)), &id), None);
    }

    #[test]
    fn mesh_port_txt_is_bounded_and_rejects_zero() {
        assert_eq!(parse_port(Some("41641")), Some(41641));
        assert_eq!(parse_port(Some("0")), None, "port 0 is not dialable");
        assert_eq!(parse_port(Some("65536")), None, "out of u16 range");
        assert_eq!(parse_port(Some("-1")), None);
        assert_eq!(parse_port(Some("abc")), None);
        assert_eq!(parse_port(None), None);
    }

    #[test]
    fn service_type_builder_rejects_malformed_types() {
        for bad in [
            "entangle",
            "_entangle._udp",
            "_entangle.local.",
            "",
            "x.local.",
        ] {
            let d = match Discovery::new(DiscoveryConfig::default()) {
                Ok(d) => d,
                // Sandboxed CI may not allow the mDNS daemon to bind.
                Err(_) => return,
            };
            assert!(
                d.with_service_type(bad).is_err(),
                "{bad:?} must be rejected as a service type"
            );
        }
    }

    #[test]
    fn dial_targets_prefer_mesh_port_over_service_port() {
        let key = [7u8; 32];
        let seen = PeerSeen {
            peer_id: PeerId::from_public_key_bytes(&key),
            display_name: "d".into(),
            addresses: vec![IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5))],
            port: 7001,
            version: "0".into(),
            hardware: None,
            public_key: Some(key),
            mesh_port: Some(41641),
            last_seen: SystemTime::now(),
        };
        assert_eq!(
            seen.dial_targets(),
            vec!["10.0.0.5:41641".parse::<std::net::SocketAddr>().unwrap()]
        );
        assert!(seen.is_dialable());

        let no_key = PeerSeen {
            public_key: None,
            mesh_port: None,
            ..seen
        };
        assert_eq!(
            no_key.dial_targets(),
            vec!["10.0.0.5:7001".parse::<std::net::SocketAddr>().unwrap()],
            "falls back to the service port"
        );
        assert!(
            !no_key.is_dialable(),
            "a sighting without a public key is not dialable"
        );
    }

    /// The interfaces of the host in these tests.
    const LO: u32 = 1;
    const LAN: u32 = 2;

    fn nets() -> LocalNets {
        let net = |index, ip: &str, prefix| crate::nets::Net {
            index,
            ip: ip.parse().unwrap(),
            prefix,
        };
        vec![
            net(LO, "127.0.0.1", 8),
            net(LO, "::1", 128),
            net(LAN, "192.168.1.2", 24),
            net(LAN, "2001:db8::2", 64),
        ]
        .into()
    }

    fn parse(info: &mdns_sd::ResolvedService) -> Result<PeerSeen, Rejected> {
        parse_service(info, &nets())
    }

    /// A browse result as the mDNS library reports it.
    fn record(instance: &str, txt: &[(&str, &str)], addresses: &str) -> mdns_sd::ResolvedService {
        let properties: HashMap<String, String> = txt
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        ServiceInfo::new(
            SERVICE_TYPE,
            instance,
            "host.local.",
            addresses,
            7001,
            properties,
        )
        .unwrap()
        .as_resolved_service()
    }

    /// The announcement says how to dial this node exactly while an endpoint
    /// runs: `set_bound_transport` changes the record in both directions.
    #[test]
    fn the_announced_endpoint_can_change_after_construction() {
        let key = [0x21; 32];
        let config = DiscoveryConfig {
            local: LocalPeer {
                peer_id: PeerId::from_public_key_bytes(&key),
                display_name: "advert".into(),
                port: 0,
                version: "0".into(),
                hardware: None,
            },
            announce_interval_secs: 30,
            channel_capacity: 4,
        };
        let Ok(d) = Discovery::new(config) else {
            eprintln!("no mDNS socket here");
            return;
        };
        assert!(!d.txt_map().contains_key("mesh_port"));
        assert_eq!(d.service_info().unwrap().get_port(), 0);
        d.set_bound_transport(Some((key, sockets(&["192.0.2.7:4242"]))))
            .unwrap();
        let info = d.service_info().unwrap();
        assert_eq!(info.get_port(), 4242);
        let debug = format!("{info:?}");
        assert!(debug.contains("[Addr(192.0.2.7)]"), "{debug}");
        let txt = d.txt_map();
        assert_eq!(txt.get("mesh_port").map(String::as_str), Some("4242"));
        assert_eq!(txt.get("public_key"), Some(&hex::encode(key)));
        d.set_bound_transport(None).unwrap();
        assert!(!d.txt_map().contains_key("mesh_port"));
        assert!(!d.txt_map().contains_key("public_key"));
        assert!(d.service_info().unwrap().get_addresses().is_empty());
        let _ = d.shutdown();
    }

    /// The record on the LAN is the old one until the library took the new
    /// one, so the same value must not count as announced before.
    #[test]
    fn a_failed_registration_is_repeated_with_the_same_endpoint() {
        // Sandboxed CI may not allow the mDNS daemon to start.
        let Some(d) = Discovery::new(DiscoveryConfig::default())
            .and_then(|d| d.with_service_type("_ent-t-again._udp.local."))
            .ok()
        else {
            return;
        };
        d.start_announcing().unwrap();
        // From here on the library refuses every record.
        let ended = d.daemon.shutdown().unwrap();
        ended.recv_timeout(Duration::from_secs(10)).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let bound = (1..)
            .map(|port| Some(([0; 32], vec![SocketAddr::from(([192, 0, 2, 7], port))])))
            .find(|bound| {
                assert!(std::time::Instant::now() < deadline, "still accepted");
                d.set_bound_transport(bound.clone()).is_err()
            })
            .unwrap();
        let before = d.registrations();
        assert!(
            d.set_bound_transport(bound.clone()).is_err(),
            "tried again, and refused again"
        );

        let fresh = ServiceDaemon::new().unwrap();
        d.announcer.replace_library(&fresh);
        d.set_bound_transport(bound.clone()).unwrap();
        assert_eq!(d.registrations(), before + 1);
        d.set_bound_transport(bound).unwrap();
        assert_eq!(d.registrations(), before + 1, "nothing is left to do");
        drop(fresh.shutdown());
    }

    const PEER_KEY: [u8; 32] = [0x41; 32];

    /// A record of the peer holding [`PEER_KEY`], with `extra` TXT values
    /// replacing the good ones.
    fn peer_record(extra: &[(&str, &str)], addresses: &str) -> mdns_sd::ResolvedService {
        let id = PeerId::from_public_key_bytes(&PEER_KEY).to_hex();
        let key = hex::encode(PEER_KEY);
        let mut txt = vec![
            ("peer_id", id.as_str()),
            ("public_key", key.as_str()),
            ("mesh_port", "41641"),
        ];
        for (name, value) in extra {
            txt.retain(|(k, _)| k != name);
            txt.push((name, value));
        }
        record(&id, &txt, addresses)
    }

    #[test]
    fn a_well_formed_record_is_dialable() {
        let seen = parse(&peer_record(&[], "10.0.0.5")).unwrap();
        assert_eq!(seen.peer_id, PeerId::from_public_key_bytes(&PEER_KEY));
        assert_eq!(seen.public_key, Some(PEER_KEY));
        assert_eq!(seen.dial_targets(), vec!["10.0.0.5:41641".parse().unwrap()]);

        // A node without a transport announces neither key nor mesh port.
        let id = seen.peer_id.to_hex();
        let bare = parse(&record(&id, &[("peer_id", &id)], "10.0.0.5")).unwrap();
        assert!(!bare.is_dialable());
    }

    #[test]
    fn an_instance_name_other_than_the_peer_id_is_rejected() {
        let id = PeerId::from_public_key_bytes(&PEER_KEY).to_hex();
        let other = PeerId::from_public_key_bytes(&[0x42; 32]).to_hex();
        // mDNS renames a second claimant of a name to "<name> (2)".
        let renamed = format!("{id} (2)");
        // The library keeps names that differ in case apart, so a second
        // spelling must not count as the peer.
        let upper = id.to_uppercase();
        for instance in [&other, &renamed, &upper, "printer"] {
            let info = record(instance, &[("peer_id", &id)], "10.0.0.5");
            assert!(
                matches!(parse(&info), Err(Rejected::Malformed(_))),
                "{instance}"
            );
        }
    }

    #[test]
    fn a_record_with_a_wrong_value_or_no_usable_address_is_rejected() {
        let other_key = hex::encode([0x42; 32]);
        for extra in [
            ("public_key", "nope"),
            ("public_key", other_key.as_str()),
            ("mesh_port", "0"),
            ("mesh_port", "70000"),
        ] {
            for addresses in ["10.0.0.5", "0.0.0.0"] {
                let info = peer_record(&[extra], addresses);
                assert!(
                    matches!(parse(&info), Err(Rejected::Malformed(_))),
                    "{extra:?}"
                );
            }
        }
        let id = PeerId::from_public_key_bytes(&PEER_KEY);
        for addresses in ["", "0.0.0.0", "224.0.0.251", "fe80::1", "255.255.255.255"] {
            let info = peer_record(&[], addresses);
            assert_eq!(
                parse(&info).unwrap_err(),
                Rejected::NoAddress(id),
                "{addresses:?}"
            );
        }
    }

    #[test]
    fn a_rejected_record_leaves_the_last_good_one() {
        let (sender, mut events) = broadcast::channel(8);
        let mut table = Sightings::default();
        let me = PeerId::from_public_key_bytes(&[0; 32]);
        let id = PeerId::from_public_key_bytes(&PEER_KEY);
        let resolved = |info| ServiceEvent::ServiceResolved(Box::new(info));

        table.apply(0, &resolved(peer_record(&[], "10.0.0.5")), me, &sender);
        assert!(matches!(
            events.try_recv(),
            Ok(DiscoveryEvent::PeerAppeared(_))
        ));
        for bad in [
            peer_record(&[("public_key", "nope")], "10.0.0.66"),
            peer_record(&[], "0.0.0.0"),
        ] {
            table.apply(0, &resolved(bad), me, &sender);
        }
        assert!(events.try_recv().is_err(), "nothing changed");
        assert_eq!(table.peers[&id].peer.public_key, Some(PEER_KEY));
        assert_eq!(table.peers[&id].peer.addresses, vec![ip("10.0.0.5")]);

        // A later good record does replace it, and a removal ends it.
        table.apply(0, &resolved(peer_record(&[], "10.0.0.6")), me, &sender);
        assert!(matches!(
            events.try_recv(),
            Ok(DiscoveryEvent::PeerUpdated(p)) if p.addresses == vec![ip("10.0.0.6")]
        ));
        let gone = format!("{}.{SERVICE_TYPE}", id.to_hex());
        table.apply(
            0,
            &ServiceEvent::ServiceRemoved(SERVICE_TYPE.into(), gone),
            me,
            &sender,
        );
        assert!(matches!(
            events.try_recv(),
            Ok(DiscoveryEvent::PeerDisappeared { peer_id, .. }) if peer_id == id
        ));
        assert!(table.peers.is_empty());
    }

    #[test]
    fn only_the_sightings_asked_for_are_returned() {
        let mut table = Sightings::default();
        let first = parse(&peer_record(&[], "10.0.0.5")).unwrap();
        for n in 1..=9 {
            let peer_id = PeerId::from_public_key_bytes(&[n; 32]);
            let seen = PeerSeen {
                peer_id,
                ..first.clone()
            };
            let sighting = Sighting {
                peer: seen,
                known: false,
                confirm_by: None,
            };
            table.peers.insert(peer_id, sighting);
        }
        let known = PeerId::from_public_key_bytes(&[3; 32]);
        let unknown = PeerId::from_public_key_bytes(&[99; 32]);
        let found = table.of(&HashSet::from([known, unknown]));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].peer_id, known);
    }

    #[test]
    fn a_browser_from_before_a_clear_adds_nothing() {
        let (sender, mut events) = broadcast::channel(8);
        let mut table = Sightings::default();
        let me = PeerId::from_public_key_bytes(&[0; 32]);
        table.clear(&sender);
        let late = ServiceEvent::ServiceResolved(Box::new(peer_record(&[], "10.0.0.5")));
        assert!(!table.apply(0, &late, me, &sender));
        assert!(table.peers.is_empty());
        assert!(events.try_recv().is_err());
        assert!(table.apply(1, &late, me, &sender));
        assert_eq!(table.peers.len(), 1);
    }

    fn key_of(n: u16) -> [u8; 32] {
        let mut key = [0x77; 32];
        key[..2].copy_from_slice(&n.to_be_bytes());
        key
    }

    fn sighting_of(key: [u8; 32], address: &str) -> PeerSeen {
        let mut seen = parse(&peer_record(&[], address)).unwrap();
        seen.peer_id = PeerId::from_public_key_bytes(&key);
        seen.public_key = Some(key);
        seen
    }

    /// A table that knows the peer holding [`PEER_KEY`], and was started now.
    fn table_knowing_the_peer() -> (Sightings, PeerId, Instant) {
        let id = PeerId::from_public_key_bytes(&PEER_KEY);
        let mut table = Sightings {
            known: Some(Box::new(move |peer| *peer == id)),
            ..Sightings::default()
        };
        let now = Instant::now();
        table.restarted(now);
        (table, id, now)
    }

    #[test]
    fn strangers_are_limited_and_known_peers_are_not() {
        let (sender, _events) = broadcast::channel(8);
        let (mut table, id, now) = table_knowing_the_peer();
        for n in 0..MAX_STRANGERS as u16 + 50 {
            table.insert(sighting_of(key_of(n), "10.0.0.9"), &sender);
        }
        assert_eq!(table.peers.len(), MAX_STRANGERS);
        assert_eq!(
            table.restart_at(now),
            now + RESTART_SOON,
            "the library reports a refused peer only after a restart"
        );

        table.insert(sighting_of(PEER_KEY, "10.0.0.5"), &sender);
        assert!(table.peers.contains_key(&id), "a known peer has room");

        // A stranger that is in the table can still change, and one that
        // leaves makes room.
        let first = PeerId::from_public_key_bytes(&key_of(0));
        table.insert(sighting_of(key_of(0), "10.0.0.10"), &sender);
        assert_eq!(table.peers[&first].peer.addresses, vec![ip("10.0.0.10")]);
        table.remove(first, &sender);
        table.insert(sighting_of(key_of(1000), "10.0.0.9"), &sender);
        let late = PeerId::from_public_key_bytes(&key_of(1000));
        assert!(table.peers.contains_key(&late));
    }

    /// The sender chooses the lifetime of its records, so a sighting lasts only
    /// while the peer answers.
    #[test]
    fn a_peer_that_does_not_answer_after_a_restart_is_removed() {
        let (sender, mut events) = broadcast::channel(8);
        let (mut table, id, now) = table_knowing_the_peer();
        let silent = PeerId::from_public_key_bytes(&key_of(1));
        table.insert(sighting_of(PEER_KEY, "10.0.0.5"), &sender);
        table.insert(sighting_of(key_of(1), "10.0.0.9"), &sender);
        assert_eq!(table.next_wake(now), now + RESTART_INTERVAL);
        while events.try_recv().is_ok() {}

        let again = now + RESTART_INTERVAL;
        table.restarted(again);
        table.insert(sighting_of(PEER_KEY, "10.0.0.5"), &sender);
        let deadline = again + CONFIRM_WITHIN;
        assert_eq!(table.next_wake(again), deadline);
        // Another restart gives the silent peer no more time.
        table.restarted(again + RESTART_FLOODED);
        table.insert(sighting_of(PEER_KEY, "10.0.0.5"), &sender);
        while events.try_recv().is_ok() {}
        table.expire(deadline - Duration::from_millis(1), &sender);
        assert_eq!(table.peers.len(), 2);
        table.expire(deadline, &sender);
        assert_eq!(gone(events.try_recv()), silent);
        assert!(table.peers.contains_key(&id));
    }

    #[test]
    fn what_a_restart_can_clear_up_brings_it_forward() {
        let (sender, _events) = broadcast::channel(8);
        let me = PeerId::from_public_key_bytes(&[0; 32]);
        let resolved = |info| ServiceEvent::ServiceResolved(Box::new(info));
        let goodbye = |id: &str| {
            ServiceEvent::ServiceRemoved(SERVICE_TYPE.into(), format!("{id}.{SERVICE_TYPE}"))
        };
        let good = || resolved(peer_record(&[], "10.0.0.5"));
        let id = PeerId::from_public_key_bytes(&PEER_KEY).to_hex();
        for (event, pause) in [
            (good(), RESTART_INTERVAL),
            (
                resolved(peer_record(&[], "10.0.0.5,10.0.0.6")),
                RESTART_INTERVAL,
            ),
            // A forged record in the peer's name, or the peer moved.
            (resolved(peer_record(&[], "10.0.0.66")), RESTART_SOON),
            (
                resolved(peer_record(&[("mesh_port", "9")], "10.0.0.5")),
                RESTART_SOON,
            ),
            (
                resolved(record(&id, &[("peer_id", &id)], "10.0.0.5")),
                RESTART_SOON,
            ),
            // The peer lost its addresses, or a forged record says so.
            (resolved(peer_record(&[], "0.0.0.0")), RESTART_SOON),
            (goodbye(&id), RESTART_SOON),
        ] {
            let (mut table, _, now) = table_knowing_the_peer();
            table.apply(0, &good(), me, &sender);
            table.apply(0, &event, me, &sender);
            assert_eq!(table.restart_at(now), now + pause, "{event:?}");

            // The answer after a restart settles it.
            table.restarted(now);
            table.apply(0, &good(), me, &sender);
            assert_eq!(table.restart_at(now), now + RESTART_INTERVAL);
        }

        let (mut table, _, now) = table_knowing_the_peer();
        for _ in 0..MANY_EVENTS {
            table.apply(0, &good(), me, &sender);
        }
        assert_eq!(table.restart_at(now), now + RESTART_FLOODED);
    }

    /// An answer without an address that can be dialled is no answer: the peer
    /// has withdrawn the addresses in the table.
    #[test]
    fn a_peer_without_a_usable_address_left_is_removed_after_a_restart() {
        let (sender, _events) = broadcast::channel(8);
        let me = PeerId::from_public_key_bytes(&[0; 32]);
        let (mut table, id, now) = table_knowing_the_peer();
        table.insert(sighting_of(PEER_KEY, "10.0.0.5"), &sender);
        table.restarted(now);
        let left = ServiceEvent::ServiceResolved(Box::new(peer_record(&[], "fe80::1")));
        table.apply(0, &left, me, &sender);
        assert_eq!(table.restart_at(now), now + RESTART_INTERVAL);
        assert!(table.peers.contains_key(&id));
        table.expire(now + CONFIRM_WITHIN, &sender);
        assert!(table.peers.is_empty());
    }

    /// The library reports the peer's own record no second time, so a removal
    /// under another spelling would last.
    #[test]
    fn a_goodbye_for_another_spelling_of_the_id_removes_nothing() {
        let (sender, _events) = broadcast::channel(8);
        let (mut table, id, _) = table_knowing_the_peer();
        table.insert(sighting_of(PEER_KEY, "10.0.0.5"), &sender);
        let upper = format!("{}.{SERVICE_TYPE}", id.to_hex().to_uppercase());
        let event = ServiceEvent::ServiceRemoved(SERVICE_TYPE.into(), upper);
        table.apply(0, &event, PeerId::from_public_key_bytes(&[0; 32]), &sender);
        assert!(table.peers.contains_key(&id));
    }

    #[test]
    fn refused_records_are_warned_about_once_a_minute() {
        let mut refusals = Refusals::default();
        assert_eq!(refusals.add(), Some(1));
        for _ in 0..100 {
            assert_eq!(refusals.add(), None);
        }
        refusals.warned = refusals.warned.map(|at| at - WARN_INTERVAL);
        assert_eq!(refusals.add(), Some(101));
    }

    /// A due restart asks every peer again, and the browser goes on.
    #[tokio::test]
    async fn the_browser_restarts_when_it_is_due() {
        let service = "_ent-t-again._udp.local.";
        let (Ok(discovery), Some(long_ago)) = (
            Discovery::new(DiscoveryConfig::default()),
            Instant::now().checked_sub(RESTART_INTERVAL),
        ) else {
            return;
        };
        let seen = parse(&peer_record(&[], "10.0.0.5")).unwrap();
        let id = seen.peer_id;
        {
            let mut table = discovery.sightings.lock();
            table.insert(seen, &discovery.sender);
            table.started = Some(long_ago);
        }
        let browser = tokio::spawn(browse(
            discovery.daemon.clone(),
            service.into(),
            discovery.daemon.browse(service).unwrap(),
            discovery.sightings.clone(),
            0,
            discovery.local.peer_id,
            discovery.sender.clone(),
        ));
        let asked = || {
            let table = discovery.sightings.lock();
            table.peers.get(&id).map(|s| s.confirm_by.is_some())
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            while asked() == Some(false) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no restart");
        // The old browse has ended by now if it was going to end the task.
        discovery.daemon.status().unwrap().recv().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!browser.is_finished());
        assert_eq!(
            asked(),
            Some(true),
            "it stays until the time to answer ends"
        );
    }

    /// A browsing handle that has sighted one peer, on a service type nothing
    /// else announces, and its events from after that.
    fn with_one_sighting(
        service: &str,
    ) -> Option<(Discovery, broadcast::Receiver<DiscoveryEvent>, PeerId)> {
        // Sandboxed CI may not allow the mDNS daemon to start.
        let discovery = Discovery::new(DiscoveryConfig::default())
            .ok()?
            .with_service_type(service)
            .unwrap();
        discovery.spawn_browser().ok()?;
        let seen = parse(&peer_record(&[], "10.0.0.5")).unwrap();
        let id = seen.peer_id;
        discovery.sightings.lock().insert(seen, &discovery.sender);
        let events = discovery.subscribe();
        Some((discovery, events, id))
    }

    fn gone(event: Result<DiscoveryEvent, broadcast::error::TryRecvError>) -> PeerId {
        match event {
            Ok(DiscoveryEvent::PeerDisappeared { peer_id, .. }) => peer_id,
            other => panic!("expected PeerDisappeared, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn stopping_the_browser_removes_every_sighting() {
        let Some((discovery, mut events, id)) = with_one_sighting("_ent-t-stop._udp.local.") else {
            return;
        };
        discovery.stop_browser().unwrap();
        assert_eq!(discovery.peer_count().await, 0);
        assert_eq!(gone(events.try_recv()), id);
    }

    #[tokio::test]
    async fn shutdown_removes_sightings_and_waits_for_the_daemon() {
        let Some((discovery, mut events, id)) = with_one_sighting("_ent-t-down._udp.local.") else {
            return;
        };
        discovery.shutdown().unwrap();
        // The daemon sends the goodbye before it confirms. Had `shutdown` not
        // waited for that, the daemon could still be running here.
        assert_eq!(
            discovery.daemon.status().unwrap().recv().unwrap(),
            mdns_sd::DaemonStatus::Shutdown
        );
        assert_eq!(discovery.peer_count().await, 0);
        assert_eq!(gone(events.try_recv()), id);
    }

    #[tokio::test]
    async fn a_browser_that_ends_by_itself_removes_every_sighting() {
        let Some((discovery, mut events, id)) = with_one_sighting("_ent-t-end._udp.local.") else {
            return;
        };
        drop(discovery.daemon.shutdown().unwrap());
        let event = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("no event after the daemon stopped")
            .unwrap();
        assert_eq!(gone(Ok(event)), id);
        assert_eq!(discovery.peer_count().await, 0);
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn dial_addresses_are_filtered_ordered_and_limited() {
        let from = |index: u32, list: &[&str]| {
            usable_addresses(list.iter().map(|s| (ip(s), vec![index])), &nets())
        };
        assert_eq!(
            from(
                LAN,
                &[
                    "fd00::2",
                    "169.254.3.3",
                    "127.0.0.1",
                    "::1",
                    "0.0.0.0",
                    "::",
                    "ff02::fb",
                    "224.0.0.251",
                    "255.255.255.255",
                    "fe80::1",
                    "::ffff:10.0.0.9",
                    "192.168.1.7",
                    "2001:db8::7",
                    "10.0.0.5",
                    "10.0.0.5",
                ]
            ),
            vec![
                ip("192.168.1.7"),
                ip("2001:db8::7"),
                ip("10.0.0.5"),
                ip("fd00::2"),
                ip("169.254.3.3"),
            ]
        );
        // Not in a network of this host, and not private.
        assert!(from(LAN, &["8.8.8.8", "2001:db8:1::7"]).is_empty());
        // Loopback alone is what a loopback-bound daemon on this host has.
        assert_eq!(from(LO, &["127.0.0.1"]), vec![ip("127.0.0.1")]);
        assert!(from(LAN, &["127.0.0.1", "::1"]).is_empty());
        assert!(from(LO, &["2001:db8::7"]).is_empty(), "the LAN's network");

        // Addresses that a third host adds do not push the peer's out.
        let mut many: Vec<String> = (1..=40).map(|i| format!("10.0.1.{i}")).collect();
        many.push("192.168.1.7".into());
        let list: Vec<&str> = many.iter().map(String::as_str).collect();
        let kept = from(LAN, &list);
        assert_eq!(kept.len(), MAX_ADDRESSES);
        assert_eq!(kept[..2], [ip("192.168.1.7"), ip("10.0.1.1")]);

        // One address that came in on two interfaces.
        let twice = [vec![LAN], vec![LO]].map(|ids| (ip("192.168.1.7"), ids));
        assert_eq!(
            usable_addresses(twice.into_iter(), &nets()),
            vec![ip("192.168.1.7")]
        );
    }

    #[test]
    fn a_record_keeps_the_interface_its_addresses_came_in_on() {
        let scoped = |ip: &str, name: &str, index| {
            let id = mdns_sd::InterfaceId {
                name: name.into(),
                index,
            };
            mdns_sd::ScopedIp::V4(mdns_sd::ScopedIpV4::new(ip.parse().unwrap(), id))
        };
        let mut info = peer_record(&[], "");
        info.addresses = [scoped("127.0.0.1", "eth0", LAN)].into();
        assert!(matches!(parse(&info), Err(Rejected::NoAddress(_))));
        info.addresses = [scoped("127.0.0.1", "lo", LO)].into();
        assert_eq!(parse(&info).unwrap().addresses, vec![ip("127.0.0.1")]);
    }

    /// Two daemons on one host, and a daemon next to its own pairing listener,
    /// must not share address records.
    #[test]
    fn host_labels_differ_per_identity_and_service() {
        let first = PeerId::from_public_key_bytes(&[0x11; 32]);
        let second = PeerId::from_public_key_bytes(&[0x22; 32]);
        let daemon = host_label(SERVICE_TYPE, &first);
        assert_eq!(daemon, format!("entangle-{}", first.to_hex()));
        assert_ne!(daemon, host_label(SERVICE_TYPE, &second));
        assert_ne!(daemon, host_label(PAIRING_SERVICE_TYPE, &first));
        for label in [daemon, host_label(PAIRING_SERVICE_TYPE, &second)] {
            assert_eq!(sanitize_hostname_label(&label), label);
        }
    }

    fn sockets(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|socket| socket.parse().unwrap()).collect()
    }

    fn bound_info(list: &[&str]) -> Option<ServiceInfo> {
        // Sandboxed CI may not allow the mDNS daemon to start.
        let discovery = Discovery::new(DiscoveryConfig::default()).ok()?;
        let info = discovery
            .with_bound_transport([0; 32], sockets(list))
            .service_info()
            .unwrap();
        Some(info)
    }

    #[test]
    fn a_concrete_bound_address_is_announced_alone() {
        for socket in ["192.168.7.9:41641", "127.0.0.1:41641", "[fd00::9]:41641"] {
            let Some(info) = bound_info(&[socket]) else {
                return;
            };
            let bound: SocketAddr = socket.parse().unwrap();
            // The library announces it when an interface has it, also later.
            assert!(info.is_addr_auto(), "{socket}");
            assert!(info.get_addresses().is_empty(), "{socket}");
            assert!(
                matches!(announced_addresses(&[bound.ip()])[..], [IfKind::Addr(ip)] if ip == bound.ip()),
                "{socket}"
            );
            assert_eq!(info.get_port(), 41641, "the service port is the bound one");
            assert_eq!(info.get_property_val_str("mesh_port"), Some("41641"));
        }
    }

    /// Nothing listens on the other family: the sockets are not dual-stack.
    #[test]
    fn a_wildcard_is_announced_with_the_addresses_of_its_family() {
        assert!(matches!(
            announced_addresses(&[ip("0.0.0.0"), ip("::")])[..],
            [IfKind::IPv4, IfKind::IPv6]
        ));
        let Some(info) = bound_info(&["0.0.0.0:41641"]) else {
            return;
        };
        // `ServiceInfo` shows its selection only here.
        let debug = format!("{info:?}");
        assert!(debug.contains("[IPv4]"), "{debug}");
    }

    #[test]
    fn every_bound_socket_is_announced() {
        for (list, port, announced) in [
            (&["0.0.0.0:41641", "[::]:41641"][..], 41641, "[IPv4, IPv6]"),
            (
                &["[fd00::9]:7", "192.168.7.9:7", "[fd00::9]:7"],
                7,
                "[Addr(192.168.7.9), Addr(fd00::9)]",
            ),
            // One record has one port.
            (&["0.0.0.0:7", "[::]:8"], 7, "[IPv4]"),
        ] {
            let Some(info) = bound_info(list) else {
                return;
            };
            assert_eq!(info.get_port(), port, "{list:?}");
            let debug = format!("{info:?}");
            assert!(debug.contains(announced), "{list:?}: {debug}");
        }
        let Some(info) = bound_info(&[]) else {
            return;
        };
        assert_eq!(info.get_property_val_str("mesh_port"), None);
    }

    #[test]
    fn the_order_of_the_sockets_is_no_change() {
        let list = sockets(&["0.0.0.0:7", "[::]:7"]);
        let turned: Vec<_> = list.iter().rev().copied().collect();
        assert_eq!(
            Endpoint::bound([0; 32], &list),
            Endpoint::bound([0; 32], &turned)
        );
    }

    /// No address is fixed at registration, so none is guessed from a route and
    /// the daemon follows interfaces that come and go.
    #[test]
    fn a_wildcard_bound_address_follows_the_interfaces() {
        for socket in ["0.0.0.0:41641", "[::]:41641"] {
            let Some(info) = bound_info(&[socket]) else {
                return;
            };
            assert!(info.is_addr_auto(), "{socket}");
            assert!(info.get_addresses().is_empty(), "{socket}");
            assert_eq!(info.get_port(), 41641);
        }
        // Without a bound socket the addresses are tracked as well.
        let Ok(discovery) = Discovery::new(DiscoveryConfig::default()) else {
            return;
        };
        let info = discovery.service_info().unwrap();
        assert!(info.is_addr_auto());
        assert!(info.get_addresses().is_empty());
    }
}
