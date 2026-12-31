//! mDNS service registration and browsing for the `mesh.local` transport.

use crate::{
    errors::DiscoveryError,
    peer::{HardwareAdvert, LocalPeer, PeerSeen, TransportAdvert},
};
use entangle_types::peer_id::PeerId;
use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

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
/// How long [`Discovery::shutdown`] waits for the goodbye to be sent.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(2);

/// Events emitted by the discovery layer.
#[derive(Clone, Debug)]
pub enum DiscoveryEvent {
    /// A new peer appeared on the network.
    PeerAppeared(PeerSeen),
    /// An already-known peer re-announced (addresses or metadata changed).
    PeerUpdated(PeerSeen),
    /// A peer sent a goodbye or its TTL expired, or browsing stopped.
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

/// A dialable transport and the address its socket is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Endpoint {
    advert: TransportAdvert,
    /// A wildcard stands for every interface address of its family.
    bound_ip: IpAddr,
}

impl Endpoint {
    fn bound(public_key: [u8; 32], socket: SocketAddr) -> Self {
        Self {
            advert: TransportAdvert::new(public_key, socket.port()),
            bound_ip: socket.ip(),
        }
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
    /// Set once [`Discovery::start_announcing`] has registered the service, so
    /// a second call is rejected instead of double-registering.
    announcing: AtomicBool,
    /// Handle to the background browse task, if one has been spawned. Guards
    /// against spawning two racing browsers over the shared peer map.
    browser: Mutex<Option<JoinHandle<()>>>,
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
            instance_name,
            service_type: SERVICE_TYPE.to_string(),
            endpoint: Mutex::new(None),
            announcing: AtomicBool::new(false),
            browser: Mutex::new(None),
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
        self.service_type = service_type;
        Ok(self)
    }

    /// Attach the public key + transport port that make this node dialable.
    ///
    /// Without it the announcement carries only a `peer_id`, which no peer can
    /// dial — see [`TransportAdvert`] for why. Must be called before
    /// [`Discovery::start_announcing`].
    ///
    /// The announced addresses are every IPv4 interface address. Use
    /// [`Discovery::with_bound_transport`] when the bound socket is known.
    #[must_use]
    pub fn with_transport_advert(mut self, advert: TransportAdvert) -> Self {
        *self.endpoint.get_mut() = Some(Endpoint {
            advert,
            bound_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        });
        self
    }

    /// [`Discovery::with_transport_advert`] for a transport bound to `socket`:
    /// the announced port is the socket's, and the announced addresses are
    /// those the socket accepts connections on.
    ///
    /// A concrete address is announced alone. A wildcard address is announced
    /// as every interface address of its family, and the mDNS daemon adds and
    /// removes addresses as interfaces change. Each interface only carries the
    /// addresses of its own subnet.
    #[must_use]
    pub fn with_bound_transport(mut self, public_key: [u8; 32], socket: SocketAddr) -> Self {
        *self.endpoint.get_mut() = Some(Endpoint::bound(public_key, socket));
        self
    }

    /// Change what [`Discovery::with_bound_transport`] announces, while
    /// announcing or before: `Some` once an endpoint runs, `None` when it
    /// stops. Peers that browse receive the new record.
    pub fn set_bound_transport(
        &self,
        bound: Option<([u8; 32], SocketAddr)>,
    ) -> Result<(), DiscoveryError> {
        let endpoint = bound.map(|(key, socket)| Endpoint::bound(key, socket));
        let mut current = self.endpoint.lock();
        if *current == endpoint {
            return Ok(());
        }
        *current = endpoint;
        drop(current);
        if self.announcing.load(Ordering::SeqCst) {
            self.register_service()?;
        }
        Ok(())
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
        match self.register_service() {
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

    /// Hand this node's [`ServiceInfo`] to the daemon.
    fn register_service(&self) -> Result<(), DiscoveryError> {
        self.daemon
            .register(self.service_info()?)
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))
    }

    /// Build the mDNS [`ServiceInfo`] for this node. The service is the
    /// endpoint, if there is one.
    fn service_info(&self) -> Result<ServiceInfo, DiscoveryError> {
        let hostname = format!(
            "{}.local.",
            host_label(&self.service_type, &self.local.peer_id)
        );
        let (port, bound_ip) = match &*self.endpoint.lock() {
            Some(e) => (e.advert.mesh_port, e.bound_ip),
            None => (self.local.port, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        };
        let fixed = (!bound_ip.is_unspecified()).then_some(bound_ip);
        let mut info = ServiceInfo::new(
            &self.service_type,
            &self.instance_name,
            &hostname,
            fixed.as_slice(),
            port,
            self.txt_map(),
        )
        .map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        if fixed.is_none() {
            info = info.enable_addr_auto();
            info.set_interfaces(vec![if bound_ip.is_ipv4() {
                IfKind::IPv4
            } else {
                IfKind::IPv6
            }]);
        }
        Ok(info)
    }

    /// Spawn a Tokio task that consumes the mDNS browse stream and forwards
    /// [`DiscoveryEvent`]s to all broadcast subscribers.
    ///
    /// The task handle is stored internally; it runs until the daemon shuts
    /// down, the browse channel closes, or [`Discovery::stop_browser`] (or drop)
    /// aborts it. When it ends, other than by drop, every sighting is removed
    /// with a [`DiscoveryEvent::PeerDisappeared`]. Calling this a second time while a browser is already running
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

        let sender = self.sender.clone();
        let sightings = self.sightings.clone();
        let self_id = self.local.peer_id;

        let epoch = sightings.lock().epoch;

        let handle = tokio::spawn(async move {
            while let Ok(event) = receiver.recv_async().await {
                if matches!(event, ServiceEvent::SearchStopped(_))
                    || !sightings.lock().apply(epoch, &event, self_id, &sender)
                {
                    break;
                }
            }
            debug!("mDNS browsing ended; browser task exiting");
            let mut table = sightings.lock();
            // A table cleared since this browser started belongs to another.
            if table.epoch == epoch {
                table.clear(&sender);
            }
        });

        *slot = Some(handle);
        Ok(())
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
        self.sightings.lock().peers.values().cloned().collect()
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
        self.daemon
            .shutdown()
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))?
            .recv_timeout(GOODBYE_TIMEOUT)
            .map_err(|e| DiscoveryError::Mdns(format!("goodbye not confirmed: {e}")))?;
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

/// The peers currently sighted.
#[derive(Default)]
struct Sightings {
    peers: HashMap<PeerId, PeerSeen>,
    /// Counts the times the table was cleared. A browser started before the
    /// last one adds nothing, even if it is still running.
    epoch: u64,
}

impl Sightings {
    fn of(&self, ids: &HashSet<PeerId>) -> Vec<PeerSeen> {
        ids.iter()
            .filter_map(|id| self.peers.get(id).cloned())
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
        match event {
            ServiceEvent::ServiceResolved(info) => {
                // A rejected record leaves the last good one in place.
                let Some(peer) = parse_service(info) else {
                    return true;
                };
                if peer.peer_id == self_id {
                    return true; // our own announcement
                }
                let event = if self.peers.contains_key(&peer.peer_id) {
                    DiscoveryEvent::PeerUpdated(peer.clone())
                } else {
                    DiscoveryEvent::PeerAppeared(peer.clone())
                };
                self.peers.insert(peer.peer_id, peer);
                let _ = sender.send(event);
            }
            ServiceEvent::ServiceRemoved(_, fullname) => {
                // fullname: "<instance>.<service-type>"; instance == peer_id hex
                let Some((instance, _)) = fullname.split_once('.') else {
                    return true;
                };
                if let Ok(peer_id) = PeerId::from_hex(instance) {
                    self.remove(peer_id, sender);
                }
            }
            _ => {} // SearchStarted, ServiceFound — not actionable here
        }
        true
    }

    /// Remove every sighting, telling the subscribers about each.
    fn clear(&mut self, sender: &broadcast::Sender<DiscoveryEvent>) {
        self.epoch += 1;
        for peer_id in self.peers.keys().copied().collect::<Vec<_>>() {
            self.remove(peer_id, sender);
        }
    }

    fn remove(&mut self, peer_id: PeerId, sender: &broadcast::Sender<DiscoveryEvent>) {
        if let Some(peer) = self.peers.remove(&peer_id) {
            let _ = sender.send(DiscoveryEvent::PeerDisappeared {
                peer_id,
                display_name: peer.display_name,
            });
        }
    }
}

// ── free functions ────────────────────────────────────────────────────────────

/// Parse a [`mdns_sd::ResolvedService`] into a [`PeerSeen`].
///
/// Returns `None`, rejecting the whole record, when `peer_id` is missing or
/// malformed, the instance name is not that `peer_id`, `public_key` or
/// `mesh_port` is present but wrong, or no address can be dialled.
fn parse_service(info: &mdns_sd::ResolvedService) -> Option<PeerSeen> {
    let txt = info.get_properties();
    let peer_id_hex = txt.get_property_val_str("peer_id")?;
    let peer_id = PeerId::from_hex(peer_id_hex)
        .map_err(|e| warn!("bad peer_id in mDNS TXT: {e}"))
        .ok()?;
    // A removal names only the instance, so a record is accepted only under
    // the id it claims. Without this any instance could overwrite any peer.
    let (instance, _) = info.get_fullname().split_once('.')?;
    if !instance.eq_ignore_ascii_case(&peer_id.to_hex()) {
        warn!(%peer_id, "rejecting mDNS record: its instance name is not its peer_id");
        return None;
    }
    // display_name / version are untrusted and flow into CLI output and logs;
    // strip control chars and bound their length before storing them.
    let display_name = sanitize_label(txt.get_property_val_str("display_name").unwrap_or(""));
    let version = sanitize_label(txt.get_property_val_str("version").unwrap_or(""));

    // Convert ScopedIp → IpAddr (extract address, drop interface scope).
    // ScopedIp is #[non_exhaustive] so we must have a wildcard arm.
    let addresses = usable_addresses(info.get_addresses().iter().filter_map(|s| match s {
        mdns_sd::ScopedIp::V4(v4) => Some(IpAddr::V4(*v4.addr())),
        mdns_sd::ScopedIp::V6(v6) => Some(IpAddr::V6(*v6.addr())),
        _ => None, // forward-compat with future variants
    }));
    if addresses.is_empty() {
        debug!(%peer_id, "rejecting mDNS record: no address can be dialled");
        return None;
    }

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
        warn!(%peer_id, "rejecting mDNS record: bad public_key or mesh_port");
        return None;
    }

    Some(PeerSeen {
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

/// The addresses of a record that can be dialled, IPv4 and routable ones first,
/// at most [`MAX_ADDRESSES`].
///
/// Loopback addresses are kept only when there is no other: a record from
/// another host must not make this one dial itself, and a daemon on this host
/// that has another address is reached through it.
fn usable_addresses(addresses: impl Iterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut usable: Vec<IpAddr> = addresses
        .filter(|ip| {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && match ip {
                    IpAddr::V4(v4) => !v4.is_broadcast(),
                    // Dialling a link-local IPv6 address needs an interface
                    // scope, which `PeerSeen` does not carry.
                    IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
                }
        })
        .collect();
    if usable.iter().any(|ip| !ip.is_loopback()) {
        usable.retain(|ip| !ip.is_loopback());
    }
    usable.sort_by_key(|ip| (matches!(ip, IpAddr::V4(v4) if v4.is_link_local()), *ip));
    usable.dedup();
    usable.truncate(MAX_ADDRESSES);
    usable
}

/// Parse the `public_key` TXT value into raw key bytes.
///
/// Untrusted input, so three things must all hold before it is accepted:
/// exactly 64 hex characters, a successful decode, and — critically —
/// `BLAKE3(key)[..16] == peer_id`. Without that last check a hostile
/// announcement could pair a well-known `peer_id` with an attacker's key and
/// have the discovering side dial (and pin) the wrong identity.
fn parse_public_key(raw: Option<&str>, peer_id: &PeerId) -> Option<[u8; 32]> {
    let raw = raw?;
    if raw.len() != 64 {
        warn!("public_key in mDNS TXT is not 64 hex chars; ignoring");
        return None;
    }
    let bytes = hex::decode(raw)
        .map_err(|e| warn!("bad public_key in mDNS TXT: {e}"))
        .ok()?;
    let key: [u8; 32] = bytes.try_into().ok()?;
    if PeerId::from_public_key_bytes(&key) != *peer_id {
        warn!("public_key in mDNS TXT does not derive to the announced peer_id; ignoring");
        return None;
    }
    Some(key)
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
                other => {
                    warn!("unknown gpu_backend in mDNS TXT: {other}");
                    None
                }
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
/// Drops control characters (`char::is_control`, e.g. ANSI escapes, NULs,
/// newlines) and truncates to [`MAX_LABEL_LEN`] bytes on a UTF-8 char boundary
/// so a malicious peer cannot forge log lines or blow up CLI output.
fn sanitize_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_LABEL_LEN));
    for c in input.chars().filter(|c| !c.is_control()) {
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
        d.set_bound_transport(Some((key, "192.0.2.7:4242".parse().unwrap())))
            .unwrap();
        let info = d.service_info().unwrap();
        assert_eq!(info.get_port(), 4242);
        assert_eq!(
            info.get_addresses().iter().collect::<Vec<_>>(),
            [&"192.0.2.7".parse::<IpAddr>().unwrap()]
        );
        let txt = d.txt_map();
        assert_eq!(txt.get("mesh_port").map(String::as_str), Some("4242"));
        assert_eq!(txt.get("public_key"), Some(&hex::encode(key)));
        d.set_bound_transport(None).unwrap();
        assert!(!d.txt_map().contains_key("mesh_port"));
        assert!(!d.txt_map().contains_key("public_key"));
        assert!(d.service_info().unwrap().get_addresses().is_empty());
        let _ = d.shutdown();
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
        let seen = parse_service(&peer_record(&[], "10.0.0.5")).expect("accepted");
        assert_eq!(seen.peer_id, PeerId::from_public_key_bytes(&PEER_KEY));
        assert_eq!(seen.public_key, Some(PEER_KEY));
        assert_eq!(seen.dial_targets(), vec!["10.0.0.5:41641".parse().unwrap()]);

        // A node without a transport announces neither key nor mesh port.
        let id = seen.peer_id.to_hex();
        let bare = parse_service(&record(&id, &[("peer_id", &id)], "10.0.0.5")).expect("accepted");
        assert!(!bare.is_dialable());
    }

    #[test]
    fn an_instance_name_other_than_the_peer_id_is_rejected() {
        let id = PeerId::from_public_key_bytes(&PEER_KEY).to_hex();
        let other = PeerId::from_public_key_bytes(&[0x42; 32]).to_hex();
        // mDNS renames a second claimant of a name to "<name> (2)".
        let renamed = format!("{id} (2)");
        for instance in [other.as_str(), renamed.as_str(), "printer"] {
            let info = record(instance, &[("peer_id", &id)], "10.0.0.5");
            assert!(parse_service(&info).is_none(), "{instance}");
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
            let info = peer_record(&[extra], "10.0.0.5");
            assert!(parse_service(&info).is_none(), "{extra:?}");
        }
        for addresses in ["", "0.0.0.0", "224.0.0.251", "fe80::1", "255.255.255.255"] {
            let info = peer_record(&[], addresses);
            assert!(parse_service(&info).is_none(), "{addresses:?}");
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
        assert_eq!(table.peers[&id].public_key, Some(PEER_KEY));
        assert_eq!(table.peers[&id].addresses, vec![ip("10.0.0.5")]);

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
        let first = parse_service(&peer_record(&[], "10.0.0.5")).unwrap();
        for n in 1..=9 {
            let peer_id = PeerId::from_public_key_bytes(&[n; 32]);
            let seen = PeerSeen {
                peer_id,
                ..first.clone()
            };
            table.peers.insert(peer_id, seen);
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
        let seen = parse_service(&peer_record(&[], "10.0.0.5")).unwrap();
        let id = seen.peer_id;
        discovery.sightings.lock().peers.insert(id, seen);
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
        let usable = |list: &[&str]| usable_addresses(list.iter().map(|s| ip(s)));
        assert_eq!(
            usable(&[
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
                "10.0.0.5",
                "10.0.0.5",
            ]),
            vec![
                ip("10.0.0.5"),
                ip("192.168.1.7"),
                ip("fd00::2"),
                ip("169.254.3.3"),
            ]
        );
        // Loopback alone is what a loopback-bound daemon on this host has.
        assert_eq!(usable(&["127.0.0.1"]), vec![ip("127.0.0.1")]);

        let many: Vec<String> = (1..=40).map(|i| format!("10.0.1.{i}")).collect();
        let info = peer_record(&[], &many.join(","));
        let targets = parse_service(&info).expect("accepted").dial_targets();
        assert_eq!(targets.len(), MAX_ADDRESSES);
        assert_eq!(targets[0], "10.0.1.1:41641".parse().unwrap());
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

    fn bound_info(socket: &str) -> Option<ServiceInfo> {
        // Sandboxed CI may not allow the mDNS daemon to start.
        let discovery = Discovery::new(DiscoveryConfig::default()).ok()?;
        let info = discovery
            .with_bound_transport([0; 32], socket.parse().unwrap())
            .service_info()
            .unwrap();
        Some(info)
    }

    #[test]
    fn a_concrete_bound_address_is_announced_alone() {
        for socket in ["192.168.7.9:41641", "127.0.0.1:41641", "[fd00::9]:41641"] {
            let Some(info) = bound_info(socket) else {
                return;
            };
            let socket: SocketAddr = socket.parse().unwrap();
            assert!(!info.is_addr_auto(), "{socket}");
            assert_eq!(
                info.get_addresses().iter().copied().collect::<Vec<_>>(),
                vec![socket.ip()]
            );
            assert_eq!(info.get_port(), 41641, "the service port is the bound one");
            assert_eq!(info.get_property_val_str("mesh_port"), Some("41641"));
        }
    }

    /// No address is fixed at registration, so none is guessed from a route and
    /// the daemon follows interfaces that come and go.
    #[test]
    fn a_wildcard_bound_address_follows_the_interfaces() {
        for socket in ["0.0.0.0:41641", "[::]:41641"] {
            let Some(info) = bound_info(socket) else {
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
