//! Pairing over the real mesh transport: mDNS to find the device, QUIC to talk
//! to it.
//!
//! This is the wiring layer. [`crate::net`] owns every security decision; this
//! module owns sockets, timeouts and the accept loop, and re-exports the few
//! `entangle-mesh-iroh` / `entangle-mesh-local` types a caller needs so the CLI
//! can drive the whole flow through `entangle-pairing` alone.
//!
//! ```text
//!   device A: entangle pair                  device B: entangle pair <code>
//!   ├─ PairingListener::start                ├─ discover_pairing_hosts()  (mDNS)
//!   │   ├─ MeshIroh on ALPN_CONTROL          ├─ user picks a device
//!   │   └─ mDNS beacon (key + port)          ├─ user types the code
//!   └─ .wait()  ────────── QUIC ─────────────┴─ dial_and_pair()
//!        │                                        │
//!        └────────── PendingPairing::confirm ─────┘   (both users decide)
//! ```
//!
//! # Beside a running daemon
//!
//! A relay keeps one connection for a key, the newest. A pairing endpoint with
//! the key of the node would take the place of the daemon there. While a
//! daemon runs, the endpoint that uses a relay therefore has a temporary key
//! ([`RelayKey::Temporary`]): the listener opens it beside the one with the
//! node key, which mDNS and the tailnet announce and which uses no relay. The
//! node keys are proved inside the exchange, for exactly that connection
//! ([`crate::net`]), so what is paired does not depend on the endpoint.
//!
//! # What a stranger can hold
//!
//! Anybody who reaches the UDP port of a listener, or knows the key of its
//! endpoint at a relay, can connect to it. On each endpoint eight
//! connections are served at the same time, two for one key, each with 64 KiB
//! of buffers; they must send their first request within 10 s and have proved
//! the code within 60 s. Handshakes have their own limits, so one that stalls
//! does not hold up the others. Not covered: a host with many keys can keep
//! all eight places busy. It gains no additional guesses, and the user sees a
//! timeout; `entangle pair --manual` needs no listener.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{
    relay_allowed, MeshConn, MeshIroh, MeshIrohConfig, MeshIrohError, MeshTransport, ServerLimits,
};
use entangle_mesh_local::{
    Discovery, DiscoveryConfig, DiscoveryError, LocalPeer, PeerSeen, PAIRING_SERVICE_TYPE,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinSet;
use tokio::time::Instant as TokioInstant;
use tracing::{debug, warn};

use crate::confirm::{ConfirmError, PendingPairing};
use crate::net::{
    ConnectionKeys, Dialer, HostConfig, HostSession, PairingNetError, PairingWire, RejectReason,
    SessionEnd, MAX_PAIRING_FRAME_BYTES, PAIRING_PROTOCOL_VERSION,
};
use crate::{PairedPeer, PairingCode, ShortFingerprint};

pub use entangle_mesh_iroh::{
    format_node_addr, parse_node_addr, IrohPeer, MeshTransport as PairingTransportExt, RelayUrl,
    ALPN_CONTROL,
};

/// Default listen address for a pairing listener: every interface, kernel-chosen
/// port. The port is published in the mDNS beacon and in the printed long
/// address, so it never has to be well-known.
pub const DEFAULT_PAIRING_BIND: &str = "0.0.0.0:0";

/// How long to wait for a dial to complete before giving up.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an endpoint may take to connect to a relay before its addresses
/// are shown or sent without one.
pub const RELAY_WAIT: Duration = Duration::from_secs(5);
/// How long one request/response round-trip may take.
const ROUND_TRIP_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the listener spends delivering one response before it gives up on
/// the connection: writing the frame and, for the frame that ends the session,
/// then waiting for the dialer to close the connection.
///
/// Writing needs stream credit from the dialer, so a dialer that grants none
/// stalls it indefinitely; this bounds that. And the dialer reads the final
/// frame last, so its close is the only signal that the frame arrived; closing
/// (or shutting the endpoint down) any sooner can discard it. Either way this
/// is a bound for a dialer that misbehaves, not a delay: an honest dialer
/// takes the frame at once and closes as soon as it has read it. It is the
/// dialer's own [`ROUND_TRIP_TIMEOUT`] — past that the dialer has given up on
/// the frame anyway, and anything shorter (the close wait was 3 s) cuts off a
/// dialer on a loaded machine or a lossy link that is still inside its budget.
const DELIVERY_TIMEOUT: Duration = ROUND_TRIP_TIMEOUT;
/// How long one connection may take from its handshake to a verified proof.
/// The dialer's own budget is two round trips.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);
/// Connections whose handshake runs at the same time.
const ACCEPT_TASKS: usize = 4;
/// What strangers can hold on a pairing endpoint. See the module docs.
const LIMITS: ServerLimits = ServerLimits {
    max_connections: 8,
    max_connections_per_peer: 2,
    max_handshakes: ACCEPT_TASKS,
    max_handshakes_per_source: 2,
    handshake_timeout: Duration::from_secs(5),
    opening_timeout: Duration::from_secs(10),
    idle_timeout: Duration::from_secs(30),
    // Without an allowlist, which pairing has not, this has no effect.
    admission_recheck: Duration::from_secs(3),
};
/// Bytes one connection may have buffered here.
const RECEIVE_WINDOW: u32 = 64 * 1024;
/// Frames one connection may send before it is dropped.
const MAX_FRAMES_PER_CONNECTION: usize = 8;

/// Errors from the networked pairing flow.
#[derive(Debug, thiserror::Error)]
pub enum PairingMeshError {
    /// Transport-level failure (bind, dial, stream).
    #[error(transparent)]
    Transport(#[from] MeshIrohError),
    /// Protocol or verification failure.
    #[error(transparent)]
    Net(#[from] PairingNetError),
    /// The pairing ended after the code was proved, or the other device
    /// speaks another protocol version.
    #[error(transparent)]
    Confirm(#[from] ConfirmError),
    /// mDNS failure.
    #[error("discovery: {0}")]
    Discovery(#[from] DiscoveryError),
    /// Nobody paired before the session expired.
    #[error("timed out: no device completed pairing within {0:?}")]
    Timeout(Duration),
    /// The peer descriptor has no address to dial.
    #[error("no reachable address for {0}")]
    NoAddress(String),
}

/// Which relays a pairing endpoint may use: the ones the daemon of this node
/// would use, or none.
///
/// Every function that opens a pairing endpoint takes this, so that a caller
/// cannot reach a relay without having decided to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PairingRelays {
    /// Direct addresses only. No relay is contacted.
    #[default]
    None,
    /// The public relays of n0, the company behind iroh.
    Public,
    /// These, and no others.
    Only(Vec<RelayUrl>),
}

impl PairingRelays {
    /// The relays for a node with these settings: `iroh` says whether
    /// `[mesh] transports` has `"iroh"`, `relay` and `urls` are `[scheduler]
    /// relay` and `relay_urls`.
    pub fn from_settings(iroh: bool, relay: bool, urls: Vec<RelayUrl>) -> Self {
        match (iroh && relay, urls.is_empty()) {
            (false, _) => Self::None,
            (true, true) => Self::Public,
            (true, false) => Self::Only(urls),
        }
    }

    /// Whether any relay may be used.
    pub fn is_on(&self) -> bool {
        *self != Self::None
    }

    /// Whether `url`, named by the other device, may be used
    /// ([`relay_allowed`]).
    pub fn allows(&self, url: &RelayUrl) -> bool {
        self.is_on() && relay_allowed(self.urls(), url)
    }

    /// The relays that were named. None stands for the public ones if relays
    /// are on.
    fn urls(&self) -> &[RelayUrl] {
        match self {
            Self::Only(urls) => urls,
            Self::None | Self::Public => &[],
        }
    }

    /// Take the relay out of `peer` if it may not be used, and return it.
    pub fn restrict(&self, peer: &mut IrohPeer) -> Option<RelayUrl> {
        peer.relay.take_if(|url| !self.allows(url))
    }
}

/// Which key an endpoint that uses a relay has. See the module docs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RelayKey {
    /// The key of this node. Only while no daemon of this node runs.
    #[default]
    Node,
    /// A new one, thrown away with the endpoint.
    Temporary,
}

impl std::fmt::Display for PairingRelays {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("none (direct addresses only)"),
            Self::Public => f.write_str("the public relays of n0"),
            Self::Only(urls) => {
                for (i, url) in urls.iter().enumerate() {
                    write!(f, "{}{url}", if i == 0 { "" } else { ", " })?;
                }
                Ok(())
            }
        }
    }
}

/// Transport config used by both ends of the pairing flow.
///
/// The relays are the caller's decision ([`PairingRelays`]). The frame cap is
/// the pairing protocol's own maximum: this endpoint never carries anything
/// else. Bound to every IPv4 address, it also uses IPv6.
pub fn pairing_transport_config(bind: SocketAddr, relays: &PairingRelays) -> MeshIrohConfig {
    MeshIrohConfig {
        bind,
        allow_derp_relay: relays.is_on(),
        relay_urls: relays.urls().to_vec(),
        alpn: ALPN_CONTROL.to_vec(),
        connect_timeout: DIAL_TIMEOUT,
        request_timeout: ROUND_TRIP_TIMEOUT,
        max_frame_bytes: MAX_PAIRING_FRAME_BYTES,
        receive_window: Some(RECEIVE_WINDOW),
        limits: LIMITS,
        ..MeshIrohConfig::default()
    }
    .with_ipv6()
}

/// The same config without relays, bound to `127.0.0.1:0`.
///
/// For single-machine harnesses and the in-process tests: no DNS, no relay
/// fleet, no traffic that leaves the box.
pub fn loopback_pairing_config() -> MeshIrohConfig {
    let bind = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    pairing_transport_config(bind, &PairingRelays::None)
}

/// Bind a short-lived QUIC endpoint for pairing whose key is that of
/// `identity`: this device's own, or a new one ([`RelayKey::Temporary`]).
pub async fn start_pairing_transport(
    identity: &IdentityKeyPair,
    bind: SocketAddr,
    relays: &PairingRelays,
) -> Result<Arc<MeshIroh>, MeshIrohError> {
    start_pairing_transport_with(identity, pairing_transport_config(bind, relays)).await
}

/// [`start_pairing_transport`] with an explicit transport config.
pub async fn start_pairing_transport_with(
    identity: &IdentityKeyPair,
    config: MeshIrohConfig,
) -> Result<Arc<MeshIroh>, MeshIrohError> {
    Ok(Arc::new(MeshIroh::start(config, identity).await?))
}

/// The addresses of `transport`, with the relay it is connected to. If it
/// uses relays this waits for one, at most until `by`.
pub async fn addresses_with_relay(transport: &MeshIroh, by: TokioInstant) -> Vec<String> {
    if transport.config().allow_derp_relay {
        let _ = tokio::time::timeout_at(by, transport.endpoint().online()).await;
    }
    transport.node_addrs_with_relay()
}

// ── Listener (the device that shows the code) ────────────────────────────────

/// A short-lived listener that waits for another device to pair with it.
///
/// Owns its own QUIC endpoint — it does **not** need the daemon to be running —
/// and, optionally, an mDNS beacon that makes it appear in the other device's
/// chooser. Both are torn down by [`PairingListener::shutdown`].
pub struct PairingListener {
    transport: Arc<MeshIroh>,
    /// With a temporary key, for the relay ([`RelayKey::Temporary`]).
    relay_transport: Option<Arc<MeshIroh>>,
    session: Arc<HostSession>,
    beacon: Option<Discovery>,
    /// Filled by the one connection that ended the session.
    ended: Mutex<mpsc::Receiver<End>>,
    /// Whether a dialer was told that the code expired, and has read it.
    told_expired: watch::Receiver<bool>,
    exchange_timeout: Duration,
    /// The accept loops, which own the tasks of their connections. They keep
    /// answering (with refusals) after the session ends, so a late dialer is
    /// told *why* rather than left hanging, and stop when the endpoint is
    /// shut down.
    servers: JoinSet<()>,
}

impl PairingListener {
    /// Bind the endpoint and start the session clock.
    ///
    /// `announce` controls whether an mDNS beacon is published. A failure to
    /// announce is *not* fatal: the listener still works for a peer given the
    /// long address printed by [`PairingListener::node_addrs`], which is the
    /// cross-subnet path.
    ///
    /// With `relays`, this waits at most 5 s for the connection to one, so
    /// that the addresses name it. With [`RelayKey::Temporary`] a second
    /// endpoint uses them, on another port of the same IP address.
    pub async fn start(
        identity: IdentityKeyPair,
        config: HostConfig,
        bind: SocketAddr,
        relays: &PairingRelays,
        key: RelayKey,
        announce: bool,
    ) -> Result<Self, PairingMeshError> {
        let (transport, relay_transport) = if relays.is_on() && key == RelayKey::Temporary {
            let own = start_pairing_transport(&identity, bind, &PairingRelays::None).await?;
            let temporary = IdentityKeyPair::generate();
            let bind = SocketAddr::new(bind.ip(), 0);
            let relayed = start_pairing_transport(&temporary, bind, relays).await?;
            (own, Some(relayed))
        } else {
            let own = start_pairing_transport(&identity, bind, relays).await?;
            (own, None)
        };
        if relays.is_on() {
            let endpoint = relay_transport.as_ref().unwrap_or(&transport).endpoint();
            let _ = tokio::time::timeout(RELAY_WAIT, endpoint.online()).await;
        }
        Self::build(
            transport,
            relay_transport,
            identity,
            config,
            announce,
            EXCHANGE_TIMEOUT,
        )
    }

    /// Build a listener on an already-bound transport.
    ///
    /// # Errors
    /// [`PairingMeshError::Net`] if `transport` was not bound to `identity`.
    /// This is the endpoint that mDNS announces, and what is announced there
    /// is the identity that the user picks.
    pub fn with_transport(
        transport: Arc<MeshIroh>,
        identity: IdentityKeyPair,
        config: HostConfig,
        announce: bool,
    ) -> Result<Self, PairingMeshError> {
        Self::build(
            transport,
            None,
            identity,
            config,
            announce,
            EXCHANGE_TIMEOUT,
        )
    }

    fn build(
        transport: Arc<MeshIroh>,
        relay_transport: Option<Arc<MeshIroh>>,
        identity: IdentityKeyPair,
        config: HostConfig,
        announce: bool,
        exchange_timeout: Duration,
    ) -> Result<Self, PairingMeshError> {
        if transport.local_public_key() != *identity.public().as_bytes() {
            return Err(PairingNetError::Identity(
                "pairing transport is not bound to this device's identity key".into(),
            )
            .into());
        }
        let session = Arc::new(HostSession::new(identity, config));
        let beacon = if announce {
            match announce_beacon(&transport, &session) {
                Ok(d) => Some(d),
                Err(e) => {
                    warn!(error = %e, "mDNS beacon failed; pair with the long address instead");
                    None
                }
            }
        } else {
            None
        };
        // One message: a session ends once.
        let (ended_tx, ended) = mpsc::channel(1);
        let (told_tx, told_expired) = watch::channel(false);
        let server = Server {
            session: Arc::clone(&session),
            ended: ended_tx,
            told_expired: told_tx,
            exchange_timeout,
        };
        let mut servers = JoinSet::new();
        for transport in std::iter::once(&transport).chain(&relay_transport) {
            for _ in 0..ACCEPT_TASKS {
                servers.spawn(server.clone().accept_loop(Arc::clone(transport)));
            }
        }
        Ok(Self {
            transport,
            relay_transport,
            session,
            beacon,
            ended: Mutex::new(ended),
            told_expired,
            exchange_timeout,
            servers,
        })
    }

    /// The code to read out to the other device.
    pub fn code(&self) -> PairingCode {
        self.session.code()
    }

    /// This device's fingerprint.
    pub fn local_fingerprint(&self) -> ShortFingerprint {
        self.session.local_fingerprint()
    }

    /// `<pubkey-hex>@<host>:<port>` strings this listener can be dialed on.
    ///
    /// The escape hatch when mDNS cannot cross the network in between: the
    /// other device takes one of these with `entangle pair --peer …`. Each
    /// names the relay this endpoint is connected to, if there is one
    /// (`?relay=<url>`).
    pub fn node_addrs(&self) -> Vec<String> {
        self.transport.node_addrs_with_relay()
    }

    /// The address of the endpoint with a temporary key, once it is connected
    /// to a relay. It leads to this listener and is of no use afterwards.
    pub fn temporary_addr(&self) -> Option<String> {
        let transport = self.relay_transport.as_ref()?;
        transport.relay_url()?;
        transport.node_addrs_with_relay().into_iter().next()
    }

    /// The endpoint with the node key.
    pub fn transport(&self) -> &MeshIroh {
        &self.transport
    }

    /// The socket the endpoint with the node key is bound to.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.transport.local_addrs().first().copied()
    }

    /// The relay this listener can be reached over.
    pub fn relay_url(&self) -> Option<RelayUrl> {
        self.relay_transport
            .as_ref()
            .unwrap_or(&self.transport)
            .relay_url()
    }

    /// True if an mDNS beacon is live.
    pub fn is_announcing(&self) -> bool {
        self.beacon.is_some()
    }

    /// The underlying session (attempt counts, expiry, outcome).
    pub fn session(&self) -> &Arc<HostSession> {
        &self.session
    }

    /// Wait for a device to prove that it knows the code, or for the session
    /// to end.
    ///
    /// The accept loops run in the background from construction; this only
    /// observes them. A connection that did not end the session never holds
    /// this up. If a wrong code ended it, this returns once the dialer has
    /// read the refusal, or the bound on that ran out, so that the caller may
    /// shut down at once.
    ///
    /// Always bounded: by the session's TTL, plus the time one connection may
    /// take if it proved the code just before that.
    pub async fn wait(&self) -> Result<PendingPairing, PairingMeshError> {
        let ttl = self.session.ttl();
        let mut ended = self.ended.lock().await;
        let end = tokio::select! {
            biased;
            end = ended.recv() => end,
            () = tokio::time::sleep(self.session.time_remaining()) => {
                if self.session.expire() == SessionEnd::Expired {
                    return Err(PairingMeshError::Timeout(ttl));
                }
                // A connection ended the session before the time was up and
                // reports as soon as it is done.
                tokio::time::timeout(self.exchange_timeout + DELIVERY_TIMEOUT, ended.recv())
                    .await
                    .unwrap_or_default()
            }
        };
        match end {
            Some(End::Pending(pending)) => {
                // Nobody else can use this code.
                self.stop_announcing();
                Ok(*pending)
            }
            Some(End::AttemptsExhausted) => {
                Err(PairingNetError::Rejected(RejectReason::TooManyAttempts).into())
            }
            Some(End::Lost) => Err(ConfirmError::Lost(
                "the other device entered the right code and then went away".into(),
            )
            .into()),
            None => Err(PairingNetError::NoPeer.into()),
        }
    }

    /// After [`PairingMeshError::Timeout`]: stay reachable for at most
    /// `limit`, so that a device that enters the code late is told that it
    /// expired. Returns early once one device has read that. The code is
    /// refused all the time.
    pub async fn linger(&self, limit: Duration) {
        let mut told = self.told_expired.clone();
        let _ = tokio::time::timeout(limit, told.wait_for(|told| *told)).await;
    }

    fn stop_announcing(&self) {
        if let Some(beacon) = &self.beacon {
            let _ = beacon.shutdown();
        }
    }

    /// Tear down the beacon, the accept loops with their connections, and the
    /// endpoints. A pairing that [`PairingListener::wait`] returned uses one
    /// of them too: finish it first.
    pub async fn shutdown(mut self) {
        self.stop_announcing();
        match &self.relay_transport {
            Some(relayed) => {
                tokio::join!(self.transport.shutdown(), relayed.shutdown());
            }
            None => self.transport.shutdown().await,
        }
        self.servers.shutdown().await;
    }
}

/// How a connection ended the session.
enum End {
    /// Its proof was right, and it confirmed the listener's.
    Pending(Box<PendingPairing>),
    /// Its wrong proof used up the last attempt.
    AttemptsExhausted,
    /// Its proof was right, but it was gone before it confirmed the
    /// listener's.
    Lost,
}

/// What the tasks of a listener share.
#[derive(Clone)]
struct Server {
    session: Arc<HostSession>,
    ended: mpsc::Sender<End>,
    told_expired: watch::Sender<bool>,
    exchange_timeout: Duration,
}

impl Server {
    /// Take connections until the endpoint closes, each on its own task.
    ///
    /// The number of connections and handshakes is bounded by the endpoint
    /// ([`LIMITS`]), the number of code guesses by [`HostSession`].
    async fn accept_loop(self, transport: Arc<MeshIroh>) {
        let own_key = transport.local_public_key();
        let mut connections = JoinSet::new();
        loop {
            // Not in a `select!`: `accept` runs the handshake, and dropping
            // it halfway would lose the connection.
            match transport.accept().await {
                Ok(Some(conn)) => {
                    let keys = ConnectionKeys {
                        host: own_key,
                        dialer: conn.remote_public_key(),
                    };
                    connections.spawn(self.clone().serve(conn, keys));
                }
                // The endpoint was shut down.
                Ok(None) => break,
                // A failed handshake is the dialer's problem, not ours.
                Err(e) => {
                    debug!(error = %e, "pairing listener: dropped an inbound connection");
                }
            }
            while connections.try_join_next().is_some() {}
        }
        connections.shutdown().await;
    }

    /// Serve one connection and report the end of the session if this
    /// connection caused it.
    async fn serve(self, conn: MeshConn, keys: ConnectionKeys) {
        let mut caused = None;
        let served = tokio::time::timeout(
            self.exchange_timeout,
            self.exchange(conn.clone(), &keys, &mut caused),
        )
        .await;
        let end = match (served, caused) {
            (Ok(Some(pending)), _) => End::Pending(Box::new(pending)),
            (_, Some(SessionEnd::Paired)) => End::Lost,
            (_, Some(SessionEnd::AttemptsExhausted)) => End::AttemptsExhausted,
            (_, Some(SessionEnd::Expired) | None) => {
                conn.close();
                return;
            }
        };
        if !matches!(end, End::Pending(_)) {
            conn.close();
        }
        // The channel holds the one end a session has.
        let _ = self.ended.try_send(end);
    }

    /// Answer requests on one connection. Returns a pairing if it proved that
    /// it knows the code; `caused` says how it ended the session, if it did.
    async fn exchange(
        &self,
        conn: MeshConn,
        keys: &ConnectionKeys,
        caused: &mut Option<SessionEnd>,
    ) -> Option<PendingPairing> {
        // One honest exchange is two requests. The cap stops a single
        // connection from being an unbounded work source.
        for served in 0..MAX_FRAMES_PER_CONNECTION {
            let request = match conn.accept_request_in_time(served).await {
                Ok(Some(request)) => request,
                Ok(None) => return None,
                Err(e) => {
                    debug!(error = %e, "pairing listener: inbound frame failed");
                    return None;
                }
            };
            let handled = self.session.handle(keys, request.payload());
            *caused = handled.ended;
            // The dialer must grant stream credit for the answer to be
            // written at all, and one may never do that.
            let deliver_by = TokioInstant::now() + DELIVERY_TIMEOUT;
            match tokio::time::timeout_at(deliver_by, request.respond(&handled.reply)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    debug!(error = %e, "pairing listener: response failed");
                    return None;
                }
                Err(_elapsed) => {
                    debug!(
                        "pairing listener: the dialer did not take the response within \
                         {DELIVERY_TIMEOUT:?}"
                    );
                    return None;
                }
            }
            let last = match (handled.ended, handled.refused) {
                (Some(SessionEnd::Paired), _) => return self.verified(conn).await,
                (Some(_), _) => true,
                (None, Some(RejectReason::Expired)) => true,
                (None, _) => false,
            };
            if last {
                // The dialer reads this answer last, and closes once it has.
                // Closing first could discard it.
                let grace = deliver_by.saturating_duration_since(TokioInstant::now());
                let read = conn.close_when_peer_done(grace).await;
                if read && handled.refused == Some(RejectReason::Expired) {
                    self.told_expired.send_replace(true);
                }
                return None;
            }
        }
        None
    }

    /// After the listener's proof was sent: wait until the dialer says that
    /// it is valid. Whoever does not know the code never gets here.
    async fn verified(&self, conn: MeshConn) -> Option<PendingPairing> {
        let peer = self.session.outcome()?;
        let mut stream = conn.accept_stream_in_time(true).await.ok()??;
        let frame = stream.recv().await.ok()??;
        match PairingWire::decode(&frame) {
            Ok(PairingWire::Verified) => {}
            _ => return None,
        }
        let own_id = self.session.local_peer_id();
        Some(PendingPairing::host(conn, stream, peer, own_id))
    }
}

/// Publish the "waiting to pair" mDNS beacon for a listener.
///
/// The TXT record carries the raw public key and the QUIC port, which is what
/// makes the sighting dialable at all — a `peer_id` is a one-way hash and
/// cannot be turned back into the key QUIC needs.
fn announce_beacon(
    transport: &MeshIroh,
    session: &HostSession,
) -> Result<Discovery, PairingMeshError> {
    let bound = transport.local_addrs();

    let discovery = Discovery::new(DiscoveryConfig {
        local: LocalPeer {
            peer_id: session.local_peer_id(),
            display_name: session.display_name().to_string(),
            port: bound.first().map_or(0, SocketAddr::port),
            version: env!("CARGO_PKG_VERSION").to_string(),
            hardware: None,
        },
        announce_interval_secs: 30,
        channel_capacity: 16,
    })?
    .with_service_type(PAIRING_SERVICE_TYPE)?
    .with_bound_transport(transport.local_public_key(), bound);

    discovery.start_announcing()?;
    Ok(discovery)
}

// ── Dialer (the device that types the code) ──────────────────────────────────

/// The device to pair with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingTarget {
    /// Where it answers, and the key its endpoint has.
    pub peer: IrohPeer,
    /// The node key it must have, if that is known. If not, only the
    /// comparison of the fingerprints says who it is.
    pub node_key: Option<[u8; 32]>,
}

/// An address as [`PairingListener`] prints it. The key in it is the node key,
/// except that an address with a relay may have a temporary one
/// ([`RelayKey::Temporary`]).
impl From<IrohPeer> for PairingTarget {
    fn from(peer: IrohPeer) -> Self {
        Self {
            node_key: peer.relay.is_none().then_some(peer.public_key),
            peer,
        }
    }
}

impl From<&IrohPeer> for PairingTarget {
    fn from(peer: &IrohPeer) -> Self {
        peer.clone().into()
    }
}

/// Prove to `target` that the user typed its code, and check that it knows the
/// code too.
///
/// On success both devices have signed the code, the nonce, the keys of this
/// connection and both node keys. Nothing is stored and no capability token
/// exists yet: the caller shows the fingerprints and goes on with
/// [`PendingPairing::confirm`]. `transport` must live until the pairing has
/// ended. It may have the key of `identity` or a temporary one.
pub async fn dial_and_pair(
    transport: &MeshIroh,
    target: impl Into<PairingTarget>,
    identity: &IdentityKeyPair,
    display_name: &str,
    code: PairingCode,
) -> Result<PendingPairing, PairingMeshError> {
    let target = target.into();
    let dialer = Dialer::new(identity, display_name, code);
    let conn = transport.connect(&target.peer).await?;
    let keys = ConnectionKeys {
        host: conn.remote_public_key(),
        dialer: transport.local_public_key(),
    };

    // QUIC authenticated whoever answered; make sure it is who we dialled.
    if keys.host != target.peer.public_key {
        conn.close();
        return Err(PairingNetError::Identity(
            "the device that answered is not the one we dialled".into(),
        )
        .into());
    }

    let paired = match run_exchange(&conn, &dialer, &keys, target.node_key.as_ref()).await {
        Ok(paired) => paired,
        Err(e) => {
            conn.close();
            return Err(e);
        }
    };
    let own_id = PeerId::from_public_key_bytes(identity.public().as_bytes());
    Ok(PendingPairing::dialer(conn, paired, own_id).await?)
}

async fn run_exchange(
    conn: &MeshConn,
    dialer: &Dialer<'_>,
    keys: &ConnectionKeys,
    node_key: Option<&[u8; 32]>,
) -> Result<PairedPeer, PairingMeshError> {
    let offer = match round_trip(conn, &dialer.hello()).await? {
        PairingWire::Offer(offer) => offer,
        // A host of version 1 does not name its version.
        PairingWire::Rejected {
            reason: RejectReason::Malformed,
            version,
        } => return Err(ConfirmError::Version { theirs: version }.into()),
        other => return Err(refused(other, "an offer")),
    };
    dialer.check_offer(node_key, &offer)?;

    let accept = PairingWire::Accept(dialer.accept_for(keys, &offer)?);
    let finalize = match round_trip(conn, &accept).await? {
        PairingWire::Finalize(f) => f,
        other => return Err(refused(other, "a finalize")),
    };
    Ok(dialer.finish(keys, &offer, &finalize)?)
}

async fn round_trip(conn: &MeshConn, wire: &PairingWire) -> Result<PairingWire, PairingMeshError> {
    let reply = conn.request(&wire.encode()?).await?;
    Ok(PairingWire::decode(&reply)?)
}

/// The error for an answer that is not the `wanted` one.
fn refused(answer: PairingWire, wanted: &str) -> PairingMeshError {
    match answer {
        PairingWire::Rejected {
            version: Some(theirs),
            ..
        } if theirs != PAIRING_PROTOCOL_VERSION => ConfirmError::Version {
            theirs: Some(theirs),
        }
        .into(),
        PairingWire::Rejected { reason, .. } => PairingNetError::Rejected(reason).into(),
        other => {
            PairingNetError::Protocol(format!("expected {wanted}, got {}", other.name())).into()
        }
    }
}

// ── Discovery (finding the device that shows the code) ───────────────────────

/// A device seen announcing itself as "waiting to pair".
///
/// Everything here is unauthenticated: it is what an mDNS packet or a node of
/// the tailnet claimed (the latter proved that it holds the key). It becomes
/// trustworthy only once the pairing exchange succeeds, and the `public_key`
/// was already checked to derive to `peer_id` before it got here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingCandidate {
    /// Announced peer id (verified to be this key's fingerprint).
    pub peer_id: PeerId,
    /// Announced display name — sanitized, still untrusted.
    pub display_name: String,
    /// Raw Ed25519 public key: what makes the candidate dialable.
    pub public_key: [u8; 32],
    /// Socket addresses to try.
    pub addrs: Vec<SocketAddr>,
    /// Advertised crate version.
    pub version: String,
    /// Seen on the tailnet and not on the LAN. A tailnet may be shared with
    /// people who are not in the room.
    pub tailnet_only: bool,
}

impl PairingCandidate {
    /// The fingerprint to show in the chooser, so the user can compare it with
    /// the other device's screen *before* dialing.
    pub fn fingerprint(&self) -> ShortFingerprint {
        ShortFingerprint::from_public_key(&self.public_key)
    }

    /// Turn the sighting into a dialable descriptor. The announced key is the
    /// node key: use [`PairingTarget::from`].
    pub fn to_peer(&self) -> Result<IrohPeer, PairingMeshError> {
        let mut addrs = self.addrs.iter().copied();
        let first = addrs
            .next()
            .ok_or_else(|| PairingMeshError::NoAddress(self.peer_id.to_hex()))?;
        Ok(addrs.fold(IrohPeer::new(self.public_key, first), IrohPeer::with_addr))
    }

    fn from_sighting(seen: &PeerSeen) -> Option<Self> {
        Some(Self {
            peer_id: seen.peer_id,
            display_name: seen.display_name.clone(),
            public_key: seen.public_key?,
            addrs: seen.dial_targets(),
            version: seen.version.clone(),
            tailnet_only: false,
        })
    }
}

/// Browse the LAN for devices currently in pairing mode.
///
/// Listens for `window`, then returns what it saw, sorted by display name so
/// the chooser's numbering is stable. Only sightings that carry a usable public
/// key and address are returned; anything else could not be dialled anyway.
pub async fn discover_pairing_hosts(
    local_peer_id: PeerId,
    window: Duration,
) -> Result<Vec<PairingCandidate>, PairingMeshError> {
    let discovery = Discovery::new(DiscoveryConfig {
        local: LocalPeer {
            peer_id: local_peer_id,
            display_name: String::new(),
            port: 0,
            version: env!("CARGO_PKG_VERSION").to_string(),
            hardware: None,
        },
        announce_interval_secs: 30,
        channel_capacity: 64,
    })?
    .with_service_type(PAIRING_SERVICE_TYPE)?;

    // Browse only — a device looking for a peer does not itself announce.
    discovery.spawn_browser()?;
    tokio::time::sleep(window).await;
    let seen = discovery.snapshot_peers().await;
    let _ = discovery.shutdown();

    let mut out: Vec<PairingCandidate> = seen
        .iter()
        .filter(|p| p.peer_id != local_peer_id)
        .filter_map(PairingCandidate::from_sighting)
        .filter(|c| !c.addrs.is_empty())
        .collect();
    sort_candidates(&mut out);
    Ok(out)
}

/// By name, so that the numbers in the chooser are stable.
pub(crate) fn sort_candidates(candidates: &mut [PairingCandidate]) {
    candidates.sort_by(|a, b| {
        a.display_name
            .cmp(&b.display_name)
            .then_with(|| a.peer_id.to_hex().cmp(&b.peer_id.to_hex()))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dialer that opens the exchange and does not go on is cut off, and
    /// the listener keeps waiting for another one.
    #[tokio::test]
    async fn a_slow_exchange_is_ended() {
        let identity = IdentityKeyPair::generate();
        let bound = start_pairing_transport_with(&identity, loopback_pairing_config())
            .await
            .unwrap();
        let peer = IrohPeer::new(bound.local_public_key(), bound.local_addrs()[0]);
        let host = PairingListener::build(
            bound,
            None,
            identity,
            HostConfig::new("studio"),
            false,
            Duration::from_secs(1),
        )
        .unwrap();

        let id = IdentityKeyPair::generate();
        let dialer = start_pairing_transport_with(&id, loopback_pairing_config())
            .await
            .unwrap();
        let conn = dialer.connect(&peer).await.unwrap();
        let hello = Dialer::new(&id, "x", host.code()).hello();
        round_trip(&conn, &hello).await.unwrap();
        // Well below the idle limit, which would close it too.
        tokio::time::timeout(Duration::from_secs(15), conn.closed())
            .await
            .expect("cut off");
        assert_eq!(host.session().ended(), None);
        host.shutdown().await;
    }
}
