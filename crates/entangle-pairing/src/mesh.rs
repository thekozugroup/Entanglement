//! Pairing over the real mesh transport: mDNS to find the device, QUIC to talk
//! to it.
//!
//! This is the wiring layer. [`crate::net`] owns every security decision; this
//! module owns sockets, timeouts and the accept loop, and re-exports the few
//! `entangle-mesh-iroh` / `entangle-mesh-local` types a caller needs so the CLI
//! can drive the whole flow through `entangle-pairing` alone.
//!
//! ```text
//!   device A: entangle pair --responder      device B: entangle pair
//!   ├─ PairingListener::start                ├─ discover_pairing_hosts()  (mDNS)
//!   │   ├─ MeshIroh on ALPN_CONTROL          ├─ user picks a device
//!   │   └─ mDNS beacon (key + port)          ├─ user types the code
//!   └─ .wait()  ────────── QUIC ─────────────┴─ dial_and_pair()
//! ```

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{MeshConn, MeshIroh, MeshIrohConfig, MeshIrohError, MeshTransport};
use entangle_mesh_local::{
    Discovery, DiscoveryConfig, DiscoveryError, LocalPeer, PeerSeen, PAIRING_SERVICE_TYPE,
};
use entangle_signing::IdentityKeyPair;
use entangle_types::peer_id::PeerId;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant as TokioInstant;
use tracing::{debug, warn};

use crate::net::{
    Dialer, HostConfig, HostSession, PairingNetError, PairingWire, SessionEnd,
    MAX_PAIRING_FRAME_BYTES,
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
/// How long the listener waits for its connection to a relay before it shows
/// its addresses. Without one by then the addresses are shown without a relay.
const RELAY_WAIT: Duration = Duration::from_secs(5);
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
/// [`PairingListener::wait`]'s own limit on waiting for the frame that ended
/// the session to be delivered, counted from when it sees the session end.
///
/// A backstop only: the accept loop already gives up on a delivery after
/// [`DELIVERY_TIMEOUT`], and this is twice that so it never cuts a delivery
/// short. It keeps `wait` bounded even if that loop someday is not.
const WAIT_DELIVERY_BACKSTOP: Duration = Duration::from_secs(2 * DELIVERY_TIMEOUT.as_secs());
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

    /// Whether `url`, named by the other device, may be used.
    pub fn allows(&self, url: &RelayUrl) -> bool {
        match self {
            Self::None => false,
            Self::Public => true,
            Self::Only(urls) => urls.contains(url),
        }
    }

    /// Take the relay out of `peer` if it may not be used, and return it.
    pub fn restrict(&self, peer: &mut IrohPeer) -> Option<RelayUrl> {
        peer.relay.take_if(|url| !self.allows(url))
    }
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
/// else.
pub fn pairing_transport_config(bind: SocketAddr, relays: &PairingRelays) -> MeshIrohConfig {
    MeshIrohConfig {
        bind,
        allow_derp_relay: relays.is_on(),
        relay_urls: match relays {
            PairingRelays::Only(urls) => urls.clone(),
            PairingRelays::None | PairingRelays::Public => Vec::new(),
        },
        alpn: ALPN_CONTROL.to_vec(),
        connect_timeout: DIAL_TIMEOUT,
        request_timeout: ROUND_TRIP_TIMEOUT,
        max_frame_bytes: MAX_PAIRING_FRAME_BYTES,
        ..MeshIrohConfig::default()
    }
}

/// The same config with relays disabled and bound to `127.0.0.1:0`.
///
/// For single-machine harnesses and the in-process tests: no DNS, no relay
/// fleet, no traffic that leaves the box.
pub fn loopback_pairing_config() -> MeshIrohConfig {
    MeshIrohConfig {
        alpn: ALPN_CONTROL.to_vec(),
        connect_timeout: DIAL_TIMEOUT,
        request_timeout: ROUND_TRIP_TIMEOUT,
        max_frame_bytes: MAX_PAIRING_FRAME_BYTES,
        ..MeshIrohConfig::loopback()
    }
}

/// Bind a short-lived QUIC endpoint for pairing, bound to this device's own
/// identity key (so its `EndpointId` *is* its `PeerId`).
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

// ── Listener (the device that shows the code) ────────────────────────────────

/// A short-lived listener that waits for another device to pair with it.
///
/// Owns its own QUIC endpoint — it does **not** need the daemon to be running —
/// and, optionally, an mDNS beacon that makes it appear in the other device's
/// chooser. Both are torn down by [`PairingListener::shutdown`].
pub struct PairingListener {
    transport: Arc<MeshIroh>,
    session: Arc<HostSession>,
    beacon: Option<Discovery>,
    /// What the accept loop tells [`PairingListener::wait`].
    progress: Arc<Progress>,
    /// The accept loop. It keeps answering (with refusals) after the session
    /// ends, so a late dialer is told *why* rather than left hanging, and it
    /// stops when the endpoint is shut down.
    server: JoinHandle<()>,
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
    /// that the addresses name it.
    pub async fn start(
        identity: IdentityKeyPair,
        config: HostConfig,
        bind: SocketAddr,
        relays: &PairingRelays,
        announce: bool,
    ) -> Result<Self, PairingMeshError> {
        let transport = start_pairing_transport(&identity, bind, relays).await?;
        if relays.is_on() {
            let _ = tokio::time::timeout(RELAY_WAIT, transport.endpoint().online()).await;
        }
        Self::with_transport(transport, identity, config, announce)
    }

    /// Build a listener on an already-bound transport.
    ///
    /// # Errors
    /// [`PairingMeshError::Net`] if `transport` was not bound to `identity`.
    /// The two must be the same key or the QUIC-authenticated identity would
    /// not be the identity being paired, and every binding check in
    /// [`HostSession::handle`] would be checking the wrong subject.
    pub fn with_transport(
        transport: Arc<MeshIroh>,
        identity: IdentityKeyPair,
        config: HostConfig,
        announce: bool,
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
        let progress = Arc::new(Progress::default());
        let server = tokio::spawn(serve_loop(
            Arc::clone(&transport),
            Arc::clone(&session),
            Arc::clone(&progress),
        ));
        Ok(Self {
            transport,
            session,
            beacon,
            progress,
            server,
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

    /// The relay this endpoint is connected to.
    pub fn relay_url(&self) -> Option<RelayUrl> {
        self.transport.relay_url()
    }

    /// True if an mDNS beacon is live.
    pub fn is_announcing(&self) -> bool {
        self.beacon.is_some()
    }

    /// The underlying session (attempt counts, expiry, outcome).
    pub fn session(&self) -> &Arc<HostSession> {
        &self.session
    }

    /// Wait for a device to pair, or for the session to end.
    ///
    /// The accept loop runs in the background from construction; this only
    /// observes it. Returns the peer that proved knowledge of the code.
    ///
    /// When a frame ends the session, this returns only once that frame has
    /// been delivered: the dialer closed the connection after reading it, or
    /// the listener's bound on that (the dialer's own round-trip timeout) ran
    /// out. A caller may therefore shut the listener down, or exit, the moment
    /// this returns without discarding the dialer's `Finalize`. The session
    /// records the peer *before* that frame is even written, so returning on
    /// the session state alone leaves the dialer without it whenever the
    /// shutdown overtakes the frame (a loaded machine, a lossy link).
    ///
    /// Always bounded: at most the session's TTL, or, once a frame has ended
    /// the session, that frame's delivery bound. A frame that did not end the
    /// session never holds this up, however long its answer takes to deliver.
    pub async fn wait(&self) -> Result<PairedPeer, PairingMeshError> {
        let ttl = self.session.ttl();
        let deadline = TokioInstant::now() + self.session.time_remaining();
        // Set when this first sees the session over with its last frame still
        // being delivered.
        let mut give_up_on_delivery = None;
        loop {
            // Register before checking so a wake-up between the check and the
            // await cannot be lost.
            let woken = self.progress.notify.notified();
            // `is_finished` also records an expiry that has come due.
            if self.session.is_finished() {
                let now = TokioInstant::now();
                let give_up = *give_up_on_delivery.get_or_insert(now + WAIT_DELIVERY_BACKSTOP);
                let delivered = !self.progress.frame_in_flight();
                if !delivered && now >= give_up {
                    warn!(
                        "pairing listener: the session's last frame was still being delivered \
                         {WAIT_DELIVERY_BACKSTOP:?} after it ended; reporting the end anyway"
                    );
                }
                if delivered || now >= give_up {
                    return self
                        .session
                        .outcome()
                        .ok_or_else(|| finished_error(&self.session, ttl));
                }
                // The frame that ended the session is still being delivered.
                // The accept loop bounds that by `DELIVERY_TIMEOUT` and wakes
                // this when it is done; `give_up` is the backstop.
                tokio::select! {
                    () = woken => {}
                    () = tokio::time::sleep_until(give_up) => {}
                }
                continue;
            }
            tokio::select! {
                () = woken => {}
                () = tokio::time::sleep_until(deadline) => {
                    // A frame may have ended the session at the same instant;
                    // if so, go round and wait for it to be delivered.
                    if !self.session.is_finished() {
                        return Err(PairingMeshError::Timeout(ttl));
                    }
                }
            }
        }
    }

    /// Tear down the beacon, the accept loop, and the endpoint.
    pub async fn shutdown(self) {
        if let Some(beacon) = &self.beacon {
            let _ = beacon.shutdown();
        }
        // Closing the endpoint makes `accept()` yield `None`, which ends the
        // serve loop on its own; the abort is the backstop.
        self.transport.shutdown().await;
        self.server.abort();
    }
}

/// What the accept loop tells [`PairingListener::wait`].
#[derive(Default)]
struct Progress {
    /// Woken whenever a frame has been fully handled, so `wait` observes
    /// state changes immediately instead of polling.
    notify: Notify,
    /// Frames that may end the session and have not yet been delivered. The
    /// session can end inside [`HostSession::handle`], before the frame that
    /// ends it is written; while this is non-zero `wait` must not report the
    /// end, or a caller that shuts down right after would discard that frame.
    ///
    /// A frame counts from before it reaches a live session. If the session
    /// outlives it, it stops counting as soon as `handle` returns; only the
    /// frame that ends the session counts until delivered (within
    /// [`DELIVERY_TIMEOUT`]). Frames arriving after the end are not counted:
    /// they cannot change the outcome, and counting them would let late or
    /// hostile dialers hold `wait` open.
    in_flight: AtomicUsize,
}

impl Progress {
    /// Mark a frame as being handled until the returned guard is dropped.
    ///
    /// Taken *before* the frame reaches the session, so anyone who sees the
    /// session state that frame produced also sees it in flight.
    fn frame(&self) -> FrameInFlight<'_> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        FrameInFlight(self)
    }

    fn frame_in_flight(&self) -> bool {
        self.in_flight.load(Ordering::SeqCst) > 0
    }
}

/// One frame being handled; see [`Progress::frame`]. Dropping it — including
/// when the accept loop is aborted mid-delivery — wakes `wait`.
struct FrameInFlight<'a>(&'a Progress);

impl Drop for FrameInFlight<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }
}

/// Answer pairing frames on every inbound connection until the endpoint closes.
///
/// Connections are served one at a time. The protocol is two round-trips long
/// and a pairing listener has exactly one job, so serialising them also bounds
/// how fast a hostile peer can spend the session's attempt budget.
async fn serve_loop(transport: Arc<MeshIroh>, session: Arc<HostSession>, progress: Arc<Progress>) {
    loop {
        match transport.accept().await {
            Ok(Some(conn)) => serve_connection(&session, &conn, &progress).await,
            // The endpoint was shut down.
            Ok(None) => return,
            Err(e) => {
                // A failed handshake is the dialer's problem, not ours.
                debug!(error = %e, "pairing listener: dropped an inbound connection");
            }
        }
    }
}

/// Answer frames on one connection until it closes.
async fn serve_connection(session: &HostSession, conn: &MeshConn, progress: &Progress) {
    let remote_key = conn.remote_public_key();
    // One honest exchange is two frames. The cap stops a single connection
    // from being an unbounded work source; the attempt cap in `HostSession`
    // is what bounds code guesses.
    for _ in 0..MAX_FRAMES_PER_CONNECTION {
        let request = match conn.accept_request().await {
            Ok(Some(req)) => req,
            Ok(None) => break,
            Err(e) => {
                debug!(error = %e, "pairing listener: inbound frame failed");
                break;
            }
        };
        // Tracked only while the session is live: this may be the frame that
        // ends it, and `wait` must then wait for its delivery.
        let mut in_flight = (!session.is_finished()).then(|| progress.frame());
        let response = session.handle(remote_key, request.payload());
        let finished = session.is_finished();
        if !finished {
            // The session outlived this frame, so its answer cannot change
            // what `wait` reports. Holding `wait` for that delivery would let
            // a dialer that never takes the answer keep it past the TTL.
            drop(in_flight.take());
        }
        // The dialer must grant stream credit for the answer to be written at
        // all; one that never does must not stall the loop (or, for the final
        // frame, `wait`) indefinitely.
        let deliver_by = TokioInstant::now() + DELIVERY_TIMEOUT;
        match tokio::time::timeout_at(deliver_by, request.respond(&response)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                debug!(error = %e, "pairing listener: response failed");
                break;
            }
            Err(_elapsed) => {
                debug!(
                    "pairing listener: the dialer did not take the response within \
                     {DELIVERY_TIMEOUT:?}"
                );
                break;
            }
        }
        if finished {
            // This was the session's last frame (a `Finalize`, or the refusal
            // that burned the session) and the dialer reads it last. Writing
            // it only queued it: wait for the dialer to close — its sign that
            // the frame arrived — before letting go, or the close (and the
            // endpoint shutdown that `wait` returning allows) discards it.
            // Writing and this wait share the one delivery budget.
            let grace = deliver_by.saturating_duration_since(TokioInstant::now());
            if !conn.close_when_peer_done(grace).await {
                debug!(
                    "pairing listener: the dialer did not close within {DELIVERY_TIMEOUT:?} \
                     of the final frame"
                );
            }
            return;
        }
    }
    conn.close();
}

fn finished_error(session: &HostSession, ttl: Duration) -> PairingMeshError {
    match session.ended() {
        Some(SessionEnd::AttemptsExhausted) => {
            PairingNetError::Rejected(crate::net::RejectReason::TooManyAttempts).into()
        }
        Some(SessionEnd::Paired) => PairingNetError::NoPeer.into(),
        _ => PairingMeshError::Timeout(ttl),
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
    let bound = transport
        .local_addrs()
        .into_iter()
        .next()
        .unwrap_or_else(|| (std::net::Ipv4Addr::UNSPECIFIED, 0).into());

    let discovery = Discovery::new(DiscoveryConfig {
        local: LocalPeer {
            peer_id: session.local_peer_id(),
            display_name: session.display_name().to_string(),
            port: bound.port(),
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

/// Run the full exchange against `peer` with the code the user typed.
///
/// On success both devices have signed over `nonce ‖ code`, exchanged
/// `mesh.peer` capability tokens ([`crate::grant`]), and this side holds the
/// other's key and token. Nothing is persisted here — the caller shows the
/// fingerprints and asks for confirmation first.
///
/// This side's token for `peer` is minted here; a caller that must be able
/// to revoke it when the exchange fails uses [`dial_and_pair_with_grant`].
pub async fn dial_and_pair(
    transport: &MeshIroh,
    peer: &IrohPeer,
    identity: &IdentityKeyPair,
    display_name: &str,
    code: PairingCode,
) -> Result<PairedPeer, PairingMeshError> {
    dial(transport, peer, Dialer::new(identity, display_name, code)).await
}

/// [`dial_and_pair`], sending `grant` — a `mesh.peer` token the caller minted
/// for `peer` with [`crate::grant::issue`] — as this side's token. The caller
/// knows its revocation ids before dialing, so it can revoke the token when
/// the exchange fails after the token was sent, or when the user does not
/// confirm the fingerprints.
pub async fn dial_and_pair_with_grant(
    transport: &MeshIroh,
    peer: &IrohPeer,
    identity: &IdentityKeyPair,
    display_name: &str,
    code: PairingCode,
    grant: crate::grant::MintedToken,
) -> Result<PairedPeer, PairingMeshError> {
    dial(
        transport,
        peer,
        Dialer::new(identity, display_name, code).with_grant(grant),
    )
    .await
}

async fn dial(
    transport: &MeshIroh,
    peer: &IrohPeer,
    dialer: Dialer<'_>,
) -> Result<PairedPeer, PairingMeshError> {
    let conn = transport.connect(peer).await?;
    let remote_key = conn.remote_public_key();

    // QUIC authenticated whoever answered; make sure it is who we dialled.
    if remote_key != peer.public_key {
        conn.close();
        return Err(PairingNetError::Identity(
            "the device that answered is not the one we dialled".into(),
        )
        .into());
    }

    let result = run_exchange(&conn, &dialer, remote_key).await;
    conn.close();
    result
}

async fn run_exchange(
    conn: &MeshConn,
    dialer: &Dialer<'_>,
    remote_key: [u8; 32],
) -> Result<PairedPeer, PairingMeshError> {
    let reply = conn
        .request(&dialer.hello().encode().map_err(PairingMeshError::from)?)
        .await?;
    let offer = match PairingWire::decode(&reply).map_err(PairingMeshError::from)? {
        PairingWire::Offer(offer) => offer,
        PairingWire::Rejected { reason } => {
            return Err(PairingNetError::Rejected(reason).into());
        }
        other => {
            return Err(PairingNetError::Protocol(format!(
                "expected an offer, got {}",
                wire_name(&other)
            ))
            .into())
        }
    };
    dialer.check_offer(remote_key, &offer)?;

    let accept = PairingWire::Accept(dialer.accept_for(&offer)?)
        .encode()
        .map_err(PairingMeshError::from)?;
    let reply = conn.request(&accept).await?;
    let finalize = match PairingWire::decode(&reply).map_err(PairingMeshError::from)? {
        PairingWire::Finalize(f) => f,
        PairingWire::Rejected { reason } => {
            return Err(PairingNetError::Rejected(reason).into());
        }
        other => {
            return Err(PairingNetError::Protocol(format!(
                "expected a finalize, got {}",
                wire_name(&other)
            ))
            .into())
        }
    };

    Ok(dialer.finish(remote_key, &offer, &finalize)?)
}

fn wire_name(wire: &PairingWire) -> &'static str {
    match wire {
        PairingWire::Hello { .. } => "hello",
        PairingWire::Offer(_) => "offer",
        PairingWire::Accept(_) => "accept",
        PairingWire::Finalize(_) => "finalize",
        PairingWire::Rejected { .. } => "rejected",
    }
}

// ── Discovery (finding the device that shows the code) ───────────────────────

/// A device seen announcing itself as "waiting to pair".
///
/// Everything here is unauthenticated: it is what an mDNS packet claimed. It
/// becomes trustworthy only once the pairing exchange succeeds, and the
/// `public_key` was already checked to derive to `peer_id` before it got here.
#[derive(Clone, Debug)]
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
}

impl PairingCandidate {
    /// The fingerprint to show in the chooser, so the user can compare it with
    /// the other device's screen *before* dialing.
    pub fn fingerprint(&self) -> ShortFingerprint {
        ShortFingerprint::from_public_key(&self.public_key)
    }

    /// Turn the sighting into a dialable descriptor.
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
    out.sort_by(|a, b| {
        a.display_name
            .cmp(&b.display_name)
            .then_with(|| a.peer_id.to_hex().cmp(&b.peer_id.to_hex()))
    });
    Ok(out)
}
