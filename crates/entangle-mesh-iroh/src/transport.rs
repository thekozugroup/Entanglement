//! The `mesh.iroh` transport itself: an iroh QUIC endpoint bound to the
//! daemon's Ed25519 identity, plus the framed request/response round-trip.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use iroh::endpoint::{
    ConnectError, ConnectingError, Connection, ConnectionError, PathId, PortmapperConfig,
    QuicTransportConfig, RecvStream, SendStream, TransportErrorCode,
};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::admission::{
    refusal, Admitted, Gate, PeerAdmission, Slot, CLOSE_BUSY, CLOSE_IDLE, CLOSE_NOT_ALLOWED,
    CLOSE_NO_LONGER_ALLOWED,
};
use crate::error::MeshIrohError;
use crate::exchange::{self, Activity, ExchangeLimits, ProgressFor, Watched};
use crate::framing::{read_frame, read_frame_within, write_frame, MIN_BODY_RATE};
use crate::peer::IrohPeer;
use crate::stream::FramedStream;
use crate::{MeshIrohConfig, MeshTransport};

/// Connections that have completed their handshake but not yet been taken
/// by an `accept` call, per ALPN, when the endpoint accepts several ALPNs.
///
/// Bounds memory: a peer cannot queue unboundedly many connections; past
/// this many, new connections on that ALPN are closed as busy.
const ROUTED_QUEUE_DEPTH: usize = 64;

/// Streams a peer may have open at the same time on one connection. An
/// exchange and a stream task use one each.
const MAX_PEER_STREAMS: u32 = 4;

/// Bytes a peer may send on one stream before this side reads them: enough
/// for 12.5 MB/s at a round trip of 100 ms.
const STREAM_WINDOW: u32 = 1_250_000;

/// Bytes a peer may send on one connection before this side reads them. This
/// is what a connection can hold of data that nobody reads. It has room for
/// every stream to be full, so that unread streams do not keep the one that
/// is being read from receiving data.
const CONNECTION_WINDOW: u32 = MAX_PEER_STREAMS * STREAM_WINDOW;

/// The same before the peer is known and allowed: a dialler can send data
/// together with its first packets.
const START_WINDOW: u32 = 64 * 1024;

/// The flow control of every connection, inbound and outbound. Without
/// limits of its own an endpoint accepts 100 streams of each kind and has no
/// limit for all of them together. Unidirectional streams and datagrams are
/// not part of any protocol here and are refused.
fn flow_control(config: &MeshIrohConfig) -> QuicTransportConfig {
    let at_most = |window: u32| window.min(config.receive_window.unwrap_or(window));
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(MAX_PEER_STREAMS.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window(at_most(STREAM_WINDOW).into())
        .receive_window(at_most(START_WINDOW).into())
        .datagram_receive_buffer_size(None)
        .build()
}

/// Let the peer of `conn`, which is known and allowed, send as much as the
/// protocols need, or `limit` ([`MeshIrohConfig::receive_window`]) if that is
/// less.
pub(crate) fn open_window(conn: &Connection, limit: Option<u32>) {
    let window = CONNECTION_WINDOW.min(limit.unwrap_or(CONNECTION_WINDOW));
    conn.set_receive_window(window.into());
}

/// A live `mesh.iroh` transport.
///
/// Cheap to clone-by-`Arc`; the underlying [`Endpoint`] is itself a handle.
#[derive(Clone)]
pub struct MeshIroh {
    config: MeshIrohConfig,
    endpoint: Endpoint,
    public_key: [u8; 32],
    peer_id: PeerId,
    /// Present when the endpoint accepts more than one ALPN: a background
    /// task completes handshakes and routes each connection to the queue of
    /// its negotiated ALPN.
    router: Option<Arc<Router>>,
    /// The checks every inbound connection passes; shared with the router.
    gate: Arc<Gate>,
}

impl std::fmt::Debug for MeshIroh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshIroh")
            .field("config", &self.config)
            .field("peer_id", &self.peer_id)
            .field("bound", &self.endpoint.bound_sockets())
            .field("router", &self.router)
            .finish_non_exhaustive()
    }
}

/// Routes inbound connections to per-ALPN queues.
struct Router {
    queues: Vec<(Vec<u8>, tokio::sync::Mutex<mpsc::Receiver<MeshConn>>)>,
    task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router")
            .field(
                "alpns",
                &self
                    .queues
                    .iter()
                    .map(|(a, _)| String::from_utf8_lossy(a).into_owned())
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for Router {
    fn drop(&mut self) {
        // The task holds an endpoint handle; stop it with the last transport
        // clone so it does not keep the endpoint alive on its own.
        self.task.abort();
    }
}

impl Router {
    fn spawn(endpoint: Endpoint, config: &MeshIrohConfig, gate: Arc<Gate>) -> Self {
        let mut queues = Vec::new();
        let mut senders = Vec::new();
        for alpn in config.accepted_alpns() {
            let (tx, rx) = mpsc::channel(ROUTED_QUEUE_DEPTH);
            senders.push((alpn.clone(), tx));
            queues.push((alpn, tokio::sync::Mutex::new(rx)));
        }
        let senders = Arc::new(senders);
        let config = Arc::new(config.clone());
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let Some(opening) = gate.open(incoming) else {
                    continue;
                };
                let senders = Arc::clone(&senders);
                let config = Arc::clone(&config);
                let gate = Arc::clone(&gate);
                // Handshake on its own task: one slow peer must not hold up
                // every other inbound connection.
                tokio::spawn(async move {
                    let Some(admitted) = gate.admit(opening).await else {
                        return;
                    };
                    let conn = MeshConn::admitted(admitted, &config);
                    // The gate admits only ALPNs of this config.
                    let Some((_, tx)) = senders.iter().find(|(a, _)| a.as_slice() == conn.alpn())
                    else {
                        return;
                    };
                    if let Err(mpsc::error::TrySendError::Full(conn)) = tx.try_send(conn) {
                        warn!(
                            peer = %conn.remote_peer_id(),
                            alpn = %String::from_utf8_lossy(conn.alpn()),
                            "mesh.iroh: accept queue full, refusing connection"
                        );
                        conn.inner.close(CLOSE_BUSY.into(), b"entangle: busy");
                    }
                });
            }
            // Endpoint closed: dropping the senders ends every accept loop.
        });
        Self { queues, task }
    }

    async fn accept(&self, alpn: &[u8]) -> Option<Result<Option<MeshConn>, MeshIrohError>> {
        let (_, queue) = self.queues.iter().find(|(a, _)| a.as_slice() == alpn)?;
        Some(Ok(queue.lock().await.recv().await))
    }
}

impl MeshIroh {
    /// Bind a transport whose network identity **is** the daemon identity.
    ///
    /// iroh derives its `EndpointId` from an Ed25519 secret key; we hand it
    /// ours, so `EndpointId == IdentityPublicKey` byte-for-byte and therefore
    /// [`PeerId::from_public_key_bytes`] of the observed remote id is the same
    /// `PeerId` the rest of the workspace already uses for trust decisions.
    /// Nothing else in the stack has to learn a second identifier.
    pub async fn start(
        config: MeshIrohConfig,
        identity: &IdentityKeyPair,
    ) -> Result<Self, MeshIrohError> {
        Self::start_with_seed(config, &secret_seed(identity)?).await
    }

    /// Bind a transport from a raw 32-byte Ed25519 secret seed.
    ///
    /// Same as [`MeshIroh::start`] for callers that hold the seed directly
    /// (tests, key-rotation paths) rather than an [`IdentityKeyPair`].
    pub async fn start_with_seed(
        config: MeshIrohConfig,
        seed: &[u8; 32],
    ) -> Result<Self, MeshIrohError> {
        let config = config.normalized();
        let secret = SecretKey::from_bytes(seed);
        let public_key = *secret.public().as_bytes();

        let endpoint = bind_endpoint(&config, secret).await?;

        let peer_id = PeerId::from_public_key_bytes(&public_key);
        debug!(
            peer_id = %peer_id,
            bound = ?endpoint.bound_sockets(),
            relay = config.allow_derp_relay,
            port_mapping = config.port_mapping,
            alpn = %String::from_utf8_lossy(&config.alpn),
            extra_alpns = config.extra_alpns.len(),
            "mesh.iroh endpoint bound"
        );
        let gate = Arc::new(Gate::new(&config));
        let router = (!config.extra_alpns.is_empty())
            .then(|| Arc::new(Router::spawn(endpoint.clone(), &config, Arc::clone(&gate))));
        Ok(Self {
            config,
            endpoint,
            public_key,
            peer_id,
            router,
            gate,
        })
    }

    /// Dial `peer` speaking `alpn` instead of the transport's primary ALPN.
    ///
    /// The peer must accept `alpn` (as its primary or an extra ALPN), or the
    /// handshake fails with [`MeshIrohError::Connect`].
    pub async fn connect_alpn(
        &self,
        peer: &IrohPeer,
        alpn: &[u8],
    ) -> Result<MeshConn, MeshIrohError> {
        let dialing = async {
            let addr = self.peer_addr(peer).await?;
            let mut again = MAX_REPEATED_DIALS;
            loop {
                match self.endpoint.connect(addr.clone(), alpn).await {
                    Err(e) if again > 0 && is_misplaced_token(&e) => again -= 1,
                    dialled => {
                        return dialled.map_err(|e| MeshIrohError::Connect {
                            peer: peer.peer_id,
                            reason: e.to_string(),
                        })
                    }
                }
            }
        };
        let conn = match timeout(self.config.connect_timeout, dialing).await {
            Ok(conn) => conn?,
            Err(_elapsed) => {
                return Err(MeshIrohError::ConnectTimeout {
                    peer: peer.peer_id,
                    after: self.config.connect_timeout,
                })
            }
        };
        let conn = MeshConn::wrap(conn, &self.config);
        // QUIC authenticated *some* key; it must be the one we meant to dial.
        if conn.remote_public_key() != peer.public_key {
            conn.close();
            return Err(MeshIrohError::Identity(format!(
                "dialled {} but the handshake authenticated {}",
                peer.peer_id,
                conn.remote_peer_id()
            )));
        }
        open_window(&conn.inner, self.config.receive_window);
        Ok(conn)
    }

    /// Wait for the next inbound connection that negotiated `alpn`.
    ///
    /// `alpn` must be the primary ALPN or one of
    /// [`MeshIrohConfig::extra_alpns`]; anything else is
    /// [`MeshIrohError::Protocol`]. Returns `Ok(None)` once the transport has
    /// been shut down.
    pub async fn accept_alpn(&self, alpn: &[u8]) -> Result<Option<MeshConn>, MeshIrohError> {
        if let Some(router) = &self.router {
            if let Some(result) = router.accept(alpn).await {
                return result;
            }
        } else if alpn == self.config.alpn.as_slice() {
            return self.accept_direct().await;
        }
        Err(MeshIrohError::Protocol(format!(
            "this transport does not accept ALPN {:?}",
            String::from_utf8_lossy(alpn)
        )))
    }

    /// Accept straight from the endpoint (single-ALPN transports).
    async fn accept_direct(&self) -> Result<Option<MeshConn>, MeshIrohError> {
        loop {
            let Some(incoming) = self.endpoint.accept().await else {
                // `accept()` yields `None` only once the endpoint is closed.
                return Ok(None);
            };
            let Some(opening) = self.gate.open(incoming) else {
                continue;
            };
            if let Some(admitted) = self.gate.admit(opening).await {
                return Ok(Some(MeshConn::admitted(admitted, &self.config)));
            }
        }
    }

    /// Borrow the active (normalized) config.
    pub const fn config(&self) -> &MeshIrohConfig {
        &self.config
    }

    /// The `<pubkey-hex>@<host>:<port>` strings this endpoint is reachable on.
    ///
    /// This is the operator-facing "long address" that `entangle mesh trust`
    /// and the pairing flow consume, and it round-trips through
    /// [`crate::parse_node_addr`].
    ///
    /// A socket bound to the wildcard address (`0.0.0.0` / `::`, the default)
    /// is **expanded** rather than reported verbatim: the wildcard is a *bind*
    /// address, not a reachable one, so printing `0.0.0.0:41641` hands the
    /// operator a string no other machine can dial. Each unspecified bind is
    /// replaced by this host's routable interface address plus loopback, on
    /// the same port. Concrete binds pass through untouched.
    pub fn node_addrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for addr in self.local_addrs() {
            for resolved in expand_unspecified(addr) {
                let s = crate::format_node_addr(&self.public_key, resolved);
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
        out
    }

    /// The relay this endpoint is connected to, once it has chosen one.
    pub fn relay_url(&self) -> Option<iroh::RelayUrl> {
        self.endpoint.addr().relay_urls().next().cloned()
    }

    /// [`MeshIroh::node_addrs`], each with this endpoint's relay, if it has
    /// one: what a peer needs that may have no direct path to this node.
    pub fn node_addrs_with_relay(&self) -> Vec<String> {
        let addrs = self.node_addrs();
        match self.relay_url() {
            Some(relay) => addrs
                .iter()
                .map(|a| crate::peer::add_relay(a, &relay))
                .collect(),
            None => addrs,
        }
    }

    /// Escape hatch for callers that need iroh-specific behaviour (relay
    /// URLs, connection-type watchers, custom protocols).
    ///
    /// Everything the dispatcher and pairing code need is on [`MeshTransport`];
    /// this exists so that needing one extra iroh knob does not force a fork.
    pub const fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Where to dial `peer`. A host name is looked up now. The relay is
    /// enough, so with one a name without an address is no error.
    async fn peer_addr(&self, peer: &IrohPeer) -> Result<EndpointAddr, MeshIrohError> {
        let id = iroh::EndpointId::from_bytes(&peer.public_key).map_err(|e| {
            MeshIrohError::Identity(format!("peer public key is not a valid Ed25519 point: {e}"))
        })?;
        let failed = |reason| MeshIrohError::Connect {
            peer: peer.peer_id,
            reason,
        };
        let relay = peer.relay.as_ref().filter(|_| self.config.allow_derp_relay);
        let hints = match peer.resolve_addrs(relay.is_some()).await {
            Ok(hints) => hints,
            Err(e) if relay.is_some() => {
                debug!(peer = %peer.peer_id, addr = %peer.addr, error = %e, "mesh.iroh: no address found, dialling the relay only");
                Vec::new()
            }
            Err(e) => return Err(failed(format!("{} cannot be looked up: {e}", peer.addr))),
        };
        let (usable, other): (Vec<_>, Vec<_>) = {
            let bound = self.endpoint.bound_sockets();
            let has_socket = |a: &SocketAddr| bound.iter().any(|b| b.is_ipv4() == a.is_ipv4());
            hints.into_iter().partition(has_socket)
        };
        if let (true, None, Some(first)) = (usable.is_empty(), relay, other.first()) {
            let family = if first.is_ipv6() { "IPv6" } else { "IPv4" };
            return Err(failed(format!(
                "its address {first} is {family}, and this endpoint has no {family} socket \
                 (it is bound to {:?}; the daemon's addresses are set with [scheduler] bind)",
                self.endpoint.bound_sockets()
            )));
        }
        let mut addr = EndpointAddr::new(id);
        for hint in usable {
            addr = addr.with_ip_addr(hint);
        }
        if let Some(relay) = relay {
            addr = addr.with_relay_url(relay.clone());
        }
        Ok(addr)
    }
}

/// How often a dial is repeated after [`is_misplaced_token`].
const MAX_REPEATED_DIALS: usize = 4;

/// Whether a dial failed because the packet that proves this node's address
/// reached the peer from another one of its addresses first. A dial sends its
/// first packets to every known address of the peer, which can be from
/// several addresses of this node, and the peer accepts the proof only from
/// the one it was made for. Another dial may arrive in the right order.
fn is_misplaced_token(e: &ConnectError) -> bool {
    let (ConnectError::Connection { source, .. }
    | ConnectError::Connecting {
        source: ConnectingError::ConnectionError { source, .. },
        ..
    }) = e
    else {
        return false;
    };
    matches!(source, ConnectionError::ConnectionClosed(close)
        if close.error_code == TransportErrorCode::INVALID_TOKEN)
}

/// Bind the iroh endpoint that `config` describes.
async fn bind_endpoint(
    config: &MeshIrohConfig,
    secret: SecretKey,
) -> Result<Endpoint, MeshIrohError> {
    /// How often another port is tried when the one that was free for IPv4
    /// is taken for IPv6.
    const PORTS_TRIED: usize = 16;

    let sockets = usable_sockets(config, has_ipv6());
    let choose = sockets.len() > 1 && sockets.iter().all(|a| a.port() == 0);
    let failed = |reason: String| MeshIrohError::Bind {
        bind: sockets[0],
        reason,
    };
    let mut tried = 1;
    loop {
        let mut sockets = sockets.clone();
        if choose {
            let port = std::net::UdpSocket::bind(sockets[0])
                .and_then(|s| s.local_addr())
                .map_err(|e| failed(e.to_string()))?
                .port();
            sockets.iter_mut().for_each(|a| a.set_port(port));
        }
        let builder = endpoint_builder(config, &sockets, secret.clone())?;
        match builder.bind().await {
            Ok(endpoint) => return Ok(endpoint),
            Err(_) if choose && tried < PORTS_TRIED => tried += 1,
            Err(e) => return Err(failed(e.to_string())),
        }
    }
}

/// The addresses to bind: those of `config`, without the IPv6 one if the
/// machine has no IPv6 and there is an IPv4 one.
fn usable_sockets(config: &MeshIrohConfig, ipv6: bool) -> Vec<SocketAddr> {
    let mut sockets: Vec<_> = std::iter::once(config.bind)
        .chain(config.also_bind)
        .collect();
    sockets.sort_by_key(SocketAddr::is_ipv6);
    if !ipv6 && sockets[0].is_ipv4() {
        sockets.retain(SocketAddr::is_ipv4);
        if config.bind.is_ipv6() || config.also_bind.is_some() {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| info!("mesh.iroh: this machine has no IPv6, using IPv4 only"));
        }
    }
    sockets
}

fn has_ipv6() -> bool {
    std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)).is_ok()
}

/// The iroh endpoint `config` describes, for `sockets`, not bound yet.
fn endpoint_builder(
    config: &MeshIrohConfig,
    sockets: &[SocketAddr],
    secret: SecretKey,
) -> Result<iroh::endpoint::Builder, MeshIrohError> {
    let relay_mode = if !config.allow_derp_relay {
        RelayMode::Disabled
    } else if config.relay_urls.is_empty() {
        RelayMode::Default
    } else {
        RelayMode::custom(config.relay_urls.iter().cloned())
    };
    let port_mapping = if config.port_mapping {
        // The default is on.
        PortmapperConfig::default()
    } else {
        PortmapperConfig::Disabled
    };
    let mut builder = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(secret)
        .alpns(config.accepted_alpns())
        .relay_mode(relay_mode)
        .portmapper_config(port_mapping)
        .transport_config(flow_control(config))
        // Replace iroh's default `0.0.0.0` + `[::]` sockets with exactly
        // the address the operator configured, so `bind` means bind.
        .clear_ip_transports();
    for addr in sockets {
        builder = builder.bind_addr(*addr).map_err(|e| MeshIrohError::Bind {
            bind: *addr,
            reason: e.to_string(),
        })?;
    }
    Ok(builder)
}

fn secret_seed(identity: &IdentityKeyPair) -> Result<[u8; 32], MeshIrohError> {
    // `IdentityKeyPair` deliberately does not expose its secret bytes; PKCS#8
    // PEM is the one serialization it does offer, so we round-trip through it
    // rather than widening that crate's API. The PEM never leaves this stack
    // frame.
    use ed25519_dalek::pkcs8::DecodePrivateKey as _;
    let pem = identity.to_pem();
    let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(&pem).map_err(|e| {
        MeshIrohError::Identity(format!("identity key is not decodable PKCS#8: {e}"))
    })?;
    Ok(signing.to_bytes())
}

#[async_trait::async_trait]
impl MeshTransport for MeshIroh {
    fn local_peer_id(&self) -> PeerId {
        self.peer_id
    }

    fn local_public_key(&self) -> [u8; 32] {
        self.public_key
    }

    fn local_addrs(&self) -> Vec<SocketAddr> {
        let mut bound = self.endpoint.bound_sockets();
        bound.sort_by_key(SocketAddr::is_ipv6);
        bound
    }

    async fn connect(&self, peer: &IrohPeer) -> Result<MeshConn, MeshIrohError> {
        self.connect_alpn(peer, &self.config.alpn).await
    }

    async fn request(&self, peer: &IrohPeer, payload: &[u8]) -> Result<Vec<u8>, MeshIrohError> {
        let conn = self.connect(peer).await?;
        let response = conn.request(payload).await;
        conn.close();
        response
    }

    async fn request_with(
        &self,
        peer: &IrohPeer,
        frame: &(dyn Fn() -> Vec<u8> + Send + Sync),
    ) -> Result<Vec<u8>, MeshIrohError> {
        let conn = self.connect(peer).await?;
        // Nothing has been sent yet: the request opens its own QUIC stream.
        let payload = frame();
        let response = conn.request(&payload).await;
        conn.close();
        response
    }

    async fn request_within(
        &self,
        peer: &IrohPeer,
        frame: &(dyn Fn() -> Vec<u8> + Send + Sync),
        limits: &ExchangeLimits,
    ) -> Result<Vec<u8>, MeshIrohError> {
        let conn = self.connect(peer).await?;
        let payload = frame();
        let response = conn.request_within(&payload, limits).await;
        conn.close();
        response
    }

    async fn accept(&self) -> Result<Option<MeshConn>, MeshIrohError> {
        match &self.router {
            // Several ALPNs on this endpoint: only connections that
            // negotiated the primary one are this caller's.
            Some(_) => self.accept_alpn(&self.config.alpn).await,
            None => self.accept_direct().await,
        }
    }

    async fn shutdown(&self) {
        self.endpoint.close().await;
    }
}

/// One established, identity-verified connection to a peer.
///
/// Deliberately exposes no iroh types: the dispatcher works in terms of
/// [`PeerId`] and byte payloads.
#[derive(Debug, Clone)]
pub struct MeshConn {
    inner: Connection,
    remote_public_key: [u8; 32],
    remote_peer_id: PeerId,
    alpn: Vec<u8>,
    max_frame_bytes: usize,
    request_timeout: Duration,
    limits: crate::ServerLimits,
    /// Inbound connections of an endpoint with an allowlist: that list.
    admission: Option<Arc<dyn PeerAdmission>>,
    /// Inbound connections: the place in the endpoint's connection budget,
    /// freed with the last clone.
    _slot: Option<Arc<Slot<PeerId>>>,
}

impl MeshConn {
    fn admitted(admitted: Admitted, config: &MeshIrohConfig) -> Self {
        Self {
            _slot: Some(Arc::new(admitted.slot)),
            admission: config.admission.clone(),
            ..Self::wrap(admitted.conn, config)
        }
    }

    fn wrap(inner: Connection, config: &MeshIrohConfig) -> Self {
        // QUIC has already proven possession of the remote secret key during
        // the handshake, so this id is authenticated, not merely claimed.
        let remote_public_key = *inner.remote_id().as_bytes();
        Self {
            remote_peer_id: PeerId::from_public_key_bytes(&remote_public_key),
            remote_public_key,
            alpn: inner.alpn().to_vec(),
            inner,
            max_frame_bytes: config.max_frame_bytes,
            request_timeout: config.request_timeout,
            limits: config.limits,
            admission: None,
            _slot: None,
        }
    }

    /// Whether the peer may still hold this connection. Always true for an
    /// outbound connection and on an endpoint without [`PeerAdmission`].
    pub fn is_admitted(&self) -> bool {
        self.admission
            .as_ref()
            .is_none_or(|a| a.may_connect(&self.remote_peer_id))
    }

    /// Returns once the peer is not admitted any more. The first check is
    /// made after one interval, which leaves an answer that was just sent
    /// time to arrive.
    async fn admission_lost(&self) {
        if self.admission.is_none() {
            return std::future::pending().await;
        }
        loop {
            tokio::time::sleep(self.limits.admission_recheck).await;
            if !self.is_admitted() {
                return;
            }
        }
    }

    fn close_not_admitted(&self, code: u32) {
        debug!(
            peer = %self.remote_peer_id,
            "mesh.iroh: peer is not allowed any more, closing the connection"
        );
        self.inner
            .close(code.into(), b"entangle: peer not allowed any more");
    }

    /// `error`, or the refusal the peer closed this connection with before
    /// it read anything.
    fn or_refusal(&self, error: MeshIrohError) -> MeshIrohError {
        or_refusal(&self.inner, self.remote_peer_id, error)
    }

    /// The refusal of the peer, if it arrives in the time that one needs.
    ///
    /// The handshake is over for the dialler before the peer has decided
    /// whether to let it in, and nothing tells it that the peer has. So a
    /// caller that would use another path instead waits here before it relies
    /// on the connection: two round trips, at least 10 ms, at most 500 ms. A
    /// refusal that takes longer is the error of the first stream operation
    /// after it.
    pub async fn refused_early(&self) -> Option<MeshIrohError> {
        let round_trip = self.inner.rtt(PathId::ZERO).unwrap_or_default();
        let wait = (2 * round_trip).clamp(Duration::from_millis(10), Duration::from_millis(500));
        let closed = timeout(wait, self.inner.closed()).await.ok()?;
        refused(self.remote_peer_id, &closed)
    }

    /// The ALPN this connection negotiated.
    pub fn alpn(&self) -> &[u8] {
        &self.alpn
    }

    /// Open a long-lived bidirectional framed stream to the peer.
    ///
    /// The peer learns of the stream when the first frame is sent on it.
    /// Frames are capped at the transport's per-frame cap; see
    /// [`FramedStream`]. If the peer refuses this node, this or a later
    /// operation on the stream fails with [`MeshIrohError::Refused`]; see
    /// [`MeshConn::refused_early`].
    pub async fn open_stream(&self) -> Result<FramedStream, MeshIrohError> {
        let (send, recv) =
            self.inner.open_bi().await.map_err(|e| {
                self.or_refusal(MeshIrohError::Stream(format!("opening stream: {e}")))
            })?;
        Ok(
            FramedStream::from_quic(send, recv, self.remote_public_key, self.max_frame_bytes)
                .with_connection(&self.inner),
        )
    }

    /// Wait for the peer to open a framed stream on this connection.
    ///
    /// Returns `Ok(None)` when the peer closed the connection cleanly.
    pub async fn accept_stream(&self) -> Result<Option<FramedStream>, MeshIrohError> {
        let (send, recv) = match self.inner.accept_bi().await {
            Ok(pair) => pair,
            Err(e) if is_clean_close(&e) => return Ok(None),
            Err(e) => return Err(MeshIrohError::Stream(format!("accepting stream: {e}"))),
        };
        Ok(Some(FramedStream::from_quic(
            send,
            recv,
            self.remote_public_key,
            self.max_frame_bytes,
        )))
    }

    /// The authenticated [`PeerId`] of the remote end.
    pub const fn remote_peer_id(&self) -> PeerId {
        self.remote_peer_id
    }

    /// The authenticated raw Ed25519 public key of the remote end.
    ///
    /// `PeerId::from_public_key_bytes(&conn.remote_public_key())` equals
    /// [`MeshConn::remote_peer_id`] by construction.
    pub const fn remote_public_key(&self) -> [u8; 32] {
        self.remote_public_key
    }

    /// Send one framed request and wait for the framed response.
    ///
    /// Each call uses a fresh QUIC bidirectional stream, so concurrent
    /// requests on one connection do not head-of-line block each other.
    pub async fn request(&self, payload: &[u8]) -> Result<Vec<u8>, MeshIrohError> {
        self.request_within(
            payload,
            &ExchangeLimits {
                total: self.request_timeout,
                silence: None,
                max_response_bytes: self.max_frame_bytes,
                progress_frame: None,
            },
        )
        .await
    }

    /// [`MeshConn::request`] under `limits` instead of the transport's
    /// default request timeout.
    pub async fn request_within(
        &self,
        payload: &[u8],
        limits: &ExchangeLimits,
    ) -> Result<Vec<u8>, MeshIrohError> {
        let activity = Activity::new(limits.silence);
        let exchange = async {
            tokio::select! {
                biased;
                answer = self.request_inner(payload, limits, &activity) => answer,
                after = activity.silent() => Err(MeshIrohError::PeerSilent(after)),
            }
        };
        match timeout(limits.total, exchange).await {
            Ok(result) => result.map_err(|e| self.or_refusal(e)),
            Err(_elapsed) => Err(MeshIrohError::RequestTimeout(limits.total)),
        }
    }

    async fn request_inner(
        &self,
        payload: &[u8],
        limits: &ExchangeLimits,
        activity: &Activity,
    ) -> Result<Vec<u8>, MeshIrohError> {
        let (mut send, mut recv) = self
            .inner
            .open_bi()
            .await
            .map_err(|e| MeshIrohError::Stream(format!("opening stream: {e}")))?;
        let written = write_frame(
            &mut Watched::new(&mut send, activity),
            payload,
            self.max_frame_bytes,
        )
        .await;
        let mut recv = Watched::new(&mut recv, activity);
        let max = limits.max_response_bytes.min(self.max_frame_bytes);
        let unsent = match written {
            Ok(()) => {
                send.finish()
                    .map_err(|e| MeshIrohError::Stream(format!("finishing request stream: {e}")))?;
                activity.request_written(payload.len());
                None
            }
            // A server that refuses a request without reading it stops the
            // stream and says why (see `serve_with_progress`).
            Err(e @ MeshIrohError::Stream(_)) => Some(e),
            Err(e) => return Err(e),
        };
        loop {
            match read_frame(&mut recv, max).await {
                Ok(frame) if limits.progress_frame.as_ref() == Some(&frame) => {}
                Ok(frame) => return Ok(frame),
                Err(e) => return Err(unsent.unwrap_or(e)),
            }
        }
    }

    /// Wait for the next inbound request on this connection.
    ///
    /// Returns `Ok(None)` when the peer closed the connection cleanly.
    pub async fn accept_request(&self) -> Result<Option<MeshRequest>, MeshIrohError> {
        let (send, mut recv) = match self.inner.accept_bi().await {
            Ok(pair) => pair,
            Err(e) if is_clean_close(&e) => return Ok(None),
            Err(e) => return Err(MeshIrohError::Stream(format!("accepting stream: {e}"))),
        };
        let payload = read_frame(&mut recv, self.max_frame_bytes).await?;
        Ok(Some(MeshRequest {
            payload,
            send,
            peer: self.remote_peer_id,
            max_frame_bytes: self.max_frame_bytes,
            stall_limit: self.request_timeout,
        }))
    }

    /// [`MeshConn::accept_request`] for a server loop, bounded by the
    /// endpoint's [`ServerLimits`](crate::ServerLimits): the `served`-th
    /// request must begin within the opening timeout (the first) or the idle
    /// timeout (any later one), and once begun must arrive at a minimum
    /// rate. A connection without a request in time, and one whose peer is
    /// not admitted any more, is closed and reported as `Ok(None)`.
    pub async fn accept_request_in_time(
        &self,
        served: usize,
    ) -> Result<Option<MeshRequest>, MeshIrohError> {
        match self.accept_request_unless(served, None).await? {
            Next::Request(request) => Ok(Some(request)),
            Next::Refused | Next::Closed => Ok(None),
        }
    }

    /// [`MeshConn::accept_request_in_time`], but a request that `refuse`
    /// answers is not read.
    async fn accept_request_unless(
        &self,
        served: usize,
        refuse: Option<&Refuse>,
    ) -> Result<Next, MeshIrohError> {
        let Some((mut send, mut recv)) = self.accept_bi_in_time(served == 0).await? else {
            return Ok(Next::Closed);
        };
        if let Some(answer) = refuse.and_then(|refuse| refuse(self.remote_peer_id)) {
            let respond = async {
                write_frame(&mut send, &answer, self.max_frame_bytes).await?;
                send.finish()
                    .map_err(|e| MeshIrohError::Stream(format!("finishing response stream: {e}")))
            };
            timeout(self.limits.opening_timeout, respond)
                .await
                .map_err(|_| MeshIrohError::PeerSilent(self.limits.opening_timeout))??;
            // Dropping `recv` tells the peer to stop sending.
            return Ok(Next::Refused);
        }
        let read = read_frame_within(&mut recv, self.max_frame_bytes, self.limits.opening_timeout);
        let payload = tokio::select! {
            payload = read => payload?,
            () = self.admission_lost() => {
                self.close_not_admitted(CLOSE_NOT_ALLOWED);
                return Ok(Next::Closed);
            }
        };
        Ok(Next::Request(MeshRequest {
            payload,
            send,
            peer: self.remote_peer_id,
            max_frame_bytes: self.max_frame_bytes,
            stall_limit: self.request_timeout,
        }))
    }

    /// [`MeshConn::accept_stream`] for a server loop: the stream must be
    /// opened within the opening timeout (`first`) or the idle timeout, by a
    /// peer that is still admitted, or the connection is closed and
    /// `Ok(None)` returned.
    pub async fn accept_stream_in_time(
        &self,
        first: bool,
    ) -> Result<Option<FramedStream>, MeshIrohError> {
        Ok(self.accept_bi_in_time(first).await?.map(|(send, recv)| {
            FramedStream::from_quic(send, recv, self.remote_public_key, self.max_frame_bytes)
        }))
    }

    async fn accept_bi_in_time(
        &self,
        first: bool,
    ) -> Result<Option<(SendStream, RecvStream)>, MeshIrohError> {
        let limit = if first {
            self.limits.opening_timeout
        } else {
            self.limits.idle_timeout
        };
        let accepted = tokio::select! {
            accepted = timeout(limit, self.inner.accept_bi()) => accepted,
            () = self.admission_lost() => {
                self.close_not_admitted(if first {
                    CLOSE_NOT_ALLOWED
                } else {
                    CLOSE_NO_LONGER_ALLOWED
                });
                return Ok(None);
            }
        };
        match accepted {
            Ok(Ok(_)) if !self.is_admitted() => {
                self.close_not_admitted(CLOSE_NOT_ALLOWED);
                Ok(None)
            }
            Ok(Ok(pair)) => Ok(Some(pair)),
            Ok(Err(e)) if is_clean_close(&e) => Ok(None),
            Ok(Err(e)) => Err(MeshIrohError::Stream(format!("accepting stream: {e}"))),
            Err(_) => {
                debug!(
                    peer = %self.remote_peer_id,
                    after_ms = limit.as_millis() as u64,
                    "mesh.iroh: no request in time, closing the connection"
                );
                self.inner.close(CLOSE_IDLE.into(), b"entangle: idle");
                Ok(None)
            }
        }
    }

    /// Close the connection, telling the peer it was deliberate.
    pub fn close(&self) {
        self.inner.close(0u32.into(), b"entangle: done");
    }

    /// Wait until the connection is closed by either end.
    ///
    /// A server that has answered its last request must await this (or keep
    /// calling [`MeshConn::accept_request`], which is the same thing) before
    /// dropping the connection: dropping a QUIC connection with data still in
    /// flight discards it, and the requester sees a lost connection instead of
    /// its response.
    pub async fn closed(&self) {
        let _ = self.inner.closed().await;
    }

    /// Close the connection after this side has sent the **last** frame of an
    /// exchange, without discarding that frame.
    ///
    /// A QUIC close is abrupt: once it is sent the peer may drop any stream
    /// data it has not yet handed to its application — even data it has
    /// acknowledged — and nothing still queued here is ever retransmitted. So
    /// the side that speaks last must not close first. Only the side that
    /// *reads* last knows everything arrived, and it closes once it has (as
    /// every caller of [`MeshConn::request`] does). This waits for that close,
    /// the peer's application-level acknowledgement, for at most `grace`, and
    /// then closes regardless so a peer that never closes cannot pin the
    /// connection.
    ///
    /// Every response stream must already be finished (as
    /// [`MeshRequest::respond`] does), or the peer cannot finish reading.
    /// Returns `true` if the peer's application closed the connection within
    /// `grace`; `false` if `grace` ran out or the connection ended any other
    /// way (idle timeout, transport error, a local close).
    pub async fn close_when_peer_done(&self, grace: Duration) -> bool {
        use iroh::endpoint::ConnectionError;
        let peer_closed = matches!(
            timeout(grace, self.inner.closed()).await,
            Ok(ConnectionError::ApplicationClosed(_))
        );
        self.close();
        peer_closed
    }
}

/// `closed` as the refusal of `peer`, if it is one.
pub(crate) fn refused(peer: PeerId, closed: &ConnectionError) -> Option<MeshIrohError> {
    refusal(closed).map(|reason| MeshIrohError::Refused { peer, reason })
}

/// `error`, or the refusal `peer` closed `conn` with before it read anything.
fn or_refusal(conn: &Connection, peer: PeerId, error: MeshIrohError) -> MeshIrohError {
    let closed = conn.close_reason();
    closed.and_then(|c| refused(peer, &c)).unwrap_or(error)
}

fn is_clean_close(err: &iroh::endpoint::ConnectionError) -> bool {
    use iroh::endpoint::ConnectionError;
    matches!(
        err,
        ConnectionError::ApplicationClosed(_) | ConnectionError::LocallyClosed
    )
}

/// What a server loop finds on a connection.
enum Next {
    Request(MeshRequest),
    /// A request was refused without being read; another one may follow.
    Refused,
    /// The connection has ended.
    Closed,
}

/// An inbound framed request awaiting a response.
///
/// Dropping it without calling [`MeshRequest::respond`] resets the stream, and
/// the requester observes a stream error rather than hanging.
#[derive(Debug)]
pub struct MeshRequest {
    payload: Vec<u8>,
    send: SendStream,
    peer: PeerId,
    max_frame_bytes: usize,
    stall_limit: Duration,
}

impl MeshRequest {
    /// The authenticated [`PeerId`] that sent this request.
    pub const fn peer_id(&self) -> PeerId {
        self.peer
    }

    /// The request payload.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Take ownership of the payload, keeping the ability to respond.
    pub fn take_payload(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.payload)
    }

    /// Send a frame that is not the answer (see [`Progress`](crate::Progress)).
    pub(crate) async fn send_progress(&mut self, frame: &[u8]) -> Result<(), MeshIrohError> {
        write_frame(&mut self.send, frame, self.max_frame_bytes).await
    }

    /// Send the framed response and finish the stream. Fails once the
    /// requester has taken no byte of it for the config's `request_timeout`,
    /// or has taken it slower than 64 KiB per second after that time.
    ///
    /// Bytes in this side's send buffer count as taken; they are dropped
    /// with the connection.
    pub async fn respond(mut self, payload: &[u8]) -> Result<(), MeshIrohError> {
        let stalled = self.stall_limit;
        let total = stalled + Duration::from_secs((payload.len() / MIN_BODY_RATE) as u64);
        let activity = Activity::new(Some(stalled));
        let mut stream = Watched::new(&mut self.send, &activity);
        tokio::select! {
            biased;
            sent = write_frame(&mut stream, payload, self.max_frame_bytes) => sent?,
            _ = activity.silent() => return Err(MeshIrohError::RequestTimeout(stalled)),
            () = tokio::time::sleep(total) => return Err(MeshIrohError::RequestTimeout(total)),
        }
        self.send
            .finish()
            .map_err(|e| MeshIrohError::Stream(format!("finishing response stream: {e}")))?;
        Ok(())
    }
}

/// Serve inbound requests on `transport` until it is shut down.
///
/// A convenience over [`MeshTransport::accept`] +
/// [`MeshConn::accept_request`] for the common "one handler for every peer"
/// case: the cross-node dispatcher's server half is exactly this loop with a
/// handler that decodes an RPC envelope.
///
/// Each connection is served on its own task; a failing connection is logged
/// and dropped rather than taking the listener down. A connection that sends
/// no request in time is closed (see [`ServerLimits`](crate::ServerLimits)).
pub async fn serve<H, F>(transport: std::sync::Arc<MeshIroh>, handler: H)
where
    H: Fn(PeerId, Vec<u8>) -> F + Clone + Send + Sync + 'static,
    F: std::future::Future<Output = Vec<u8>> + Send + 'static,
{
    serve_with_progress(transport, None, None, handler).await;
}

/// Decides on a request of a peer before anything of it is read: `Some` is
/// the answer that refuses it, `None` lets it be read.
pub type Refuse = Arc<dyn Fn(PeerId) -> Option<Vec<u8>> + Send + Sync>;

/// [`serve`] for handlers whose answer may take long.
///
/// `progress` is asked for each request. With a [`Progress`](crate::Progress),
/// its frame is sent to the requester each time its interval passes before
/// the handler is done, and the handler's future is dropped as soon as the
/// requester is seen to be gone: the connection was closed or has timed out,
/// or the requester gave the exchange up. The requester must expect the frame
/// ([`ExchangeLimits::progress_frame`]).
///
/// With `refuse`, a peer that may connect but not make requests is answered
/// without its request, which can be large, being read. The handler must
/// still check each request itself: the peer can lose the right meanwhile.
pub async fn serve_with_progress<H, F>(
    transport: std::sync::Arc<MeshIroh>,
    progress: Option<ProgressFor>,
    refuse: Option<Refuse>,
    handler: H,
) where
    H: Fn(PeerId, Vec<u8>) -> F + Clone + Send + Sync + 'static,
    F: std::future::Future<Output = Vec<u8>> + Send + 'static,
{
    loop {
        let conn = match transport.accept().await {
            Ok(Some(conn)) => conn,
            Ok(None) => return,
            Err(e) => {
                warn!(error = %e, "mesh.iroh: rejected inbound connection");
                continue;
            }
        };
        let handler = handler.clone();
        let progress = progress.clone();
        let refuse = refuse.clone();
        tokio::spawn(async move {
            let mut served = 0usize;
            loop {
                let next = conn.accept_request_unless(served, refuse.as_ref()).await;
                served = served.saturating_add(1);
                match next {
                    Ok(Next::Request(mut req)) => {
                        let peer = req.peer_id();
                        let progress = progress.as_ref().and_then(|p| p(peer, req.payload()));
                        let work = handler(peer, req.take_payload());
                        if let Err(e) = exchange::answer(&conn, req, work, progress.as_ref()).await
                        {
                            warn!(%peer, error = %e, "mesh.iroh: response failed");
                            return;
                        }
                    }
                    Ok(Next::Refused) => {}
                    Ok(Next::Closed) => return,
                    Err(e) => {
                        warn!(error = %e, "mesh.iroh: inbound request failed");
                        return;
                    }
                }
            }
        });
    }
}

/// Expand a wildcard bind address into addresses another host can actually dial.
///
/// `0.0.0.0` / `::` mean "listen on every interface" — they are never a
/// destination. Reporting one to an operator (or writing it into a peer record)
/// produces an address that silently fails to connect, which is why
/// [`MeshIroh::node_addrs`] routes through here.
///
/// Returns the routable interface address first (that is the one a peer on
/// another machine needs), then loopback so same-host pairing and local
/// integration tests still work. A concrete bind is returned unchanged.
fn expand_unspecified(addr: SocketAddr) -> Vec<SocketAddr> {
    if !addr.ip().is_unspecified() {
        return vec![addr];
    }
    let port = addr.port();
    let mut out = Vec::new();
    if let Some(ip) = routable_local_ip(addr.is_ipv6()) {
        out.push(SocketAddr::new(ip, port));
    }
    let loopback = if addr.is_ipv6() {
        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    };
    if !out.iter().any(|a| a.ip() == loopback) {
        out.push(SocketAddr::new(loopback, port));
    }
    out
}

/// This host's routable interface address, or `None` if it has no route out.
///
/// Uses the standard UDP-connect trick: `connect` on a UDP socket sends no
/// packets, it only asks the kernel to pick the source address it *would* use
/// to reach the target. So this needs no network access and cannot block —
/// it is a routing-table lookup, and the target is never contacted.
fn routable_local_ip(want_v6: bool) -> Option<std::net::IpAddr> {
    use std::net::UdpSocket;
    let (bind, probe) = if want_v6 {
        ("[::]:0", "[2001:4860:4860::8888]:80")
    } else {
        ("0.0.0.0:0", "8.8.8.8:80")
    };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.connect(probe).ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

#[cfg(test)]
mod addr_tests {
    use super::*;

    /// Whether the endpoint for `config` may ask the router for a port.
    fn asks_the_router(config: &MeshIrohConfig) -> bool {
        let secret = SecretKey::from_bytes(&[7; 32]);
        let builder = endpoint_builder(config, &[config.bind], secret).unwrap();
        let shown = format!("{builder:?}");
        match shown
            .split_once("portmapper_config: ")
            .map(|(_, rest)| rest)
        {
            Some(rest) if rest.starts_with("Disabled") => false,
            Some(rest) if rest.starts_with("Enabled") => true,
            _ => panic!("the builder does not show its port mapping: {shown}"),
        }
    }

    #[test]
    fn the_router_is_asked_for_a_port_only_on_request() {
        assert!(!asks_the_router(&MeshIrohConfig::default()));
        assert!(!asks_the_router(&MeshIrohConfig::loopback()));
        assert!(asks_the_router(&MeshIrohConfig {
            port_mapping: true,
            ..MeshIrohConfig::default()
        }));
    }

    #[test]
    fn a_missing_ipv6_leaves_out_only_the_second_address() {
        let config = MeshIrohConfig {
            bind: "[::]:7".parse().unwrap(),
            also_bind: Some("0.0.0.0:7".parse().unwrap()),
            ..MeshIrohConfig::default()
        };
        let shown = |config: &MeshIrohConfig, ipv6| {
            let sockets = usable_sockets(config, ipv6);
            sockets.iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        assert_eq!(shown(&config, true), ["0.0.0.0:7", "[::]:7"]);
        assert_eq!(shown(&config, false), ["0.0.0.0:7"]);
        let only_ipv6 = MeshIrohConfig {
            also_bind: None,
            ..config
        };
        assert_eq!(
            shown(&only_ipv6, false),
            ["[::]:7"],
            "an error, not nothing"
        );
    }

    #[test]
    fn concrete_bind_passes_through_unchanged() {
        let a: SocketAddr = "192.168.1.5:41641".parse().unwrap();
        assert_eq!(expand_unspecified(a), vec![a]);
    }

    #[test]
    fn wildcard_v4_never_reports_the_wildcard() {
        let out = expand_unspecified("0.0.0.0:41641".parse().unwrap());
        assert!(
            !out.is_empty(),
            "wildcard must expand to something dialable"
        );
        for a in &out {
            assert!(!a.ip().is_unspecified(), "0.0.0.0 is not dialable: {a}");
            assert_eq!(a.port(), 41641, "port must be preserved");
        }
    }

    #[test]
    fn wildcard_v4_includes_loopback_so_same_host_pairing_works() {
        let out = expand_unspecified("0.0.0.0:41641".parse().unwrap());
        assert!(
            out.iter().any(|a| a.ip().is_loopback()),
            "expected a loopback fallback, got {out:?}"
        );
    }

    #[test]
    fn wildcard_v6_expands_to_v6_addresses() {
        let out = expand_unspecified("[::]:41641".parse().unwrap());
        assert!(!out.is_empty());
        for a in &out {
            assert!(a.is_ipv6(), "v6 wildcard must stay v6: {a}");
            assert!(!a.ip().is_unspecified());
        }
    }
}
