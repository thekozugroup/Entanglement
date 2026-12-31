//! Multi-transport routing for the scheduler (spec §6.1, §6.1.1, §6.7).
//!
//! A node can reach a peer over up to three transports at once:
//!
//! | Transport | Carried by | Dial targets from |
//! |---|---|---|
//! | `local` | the iroh endpoint, direct LAN addresses only | an mDNS sighting (public key + mesh port) |
//! | `tailscale` | TCP between tailnet IPs, sealed session ([`entangle_mesh_tailscale`]) | tailnet discovery candidates |
//! | `iroh` | the iroh endpoint (QUIC; hole punching, relays) | the address book: `[scheduler] peers` and the addresses from pairing |
//!
//! Each is a [`Link`]: it says whether it can carry traffic right now
//! ([`Link::availability`] — `tailscale` is down while the tailnet is not
//! `active`), where it would dial a given [`PeerId`] ([`Link::target`]), and
//! how to send one request or open one stream there. Every connection it
//! makes authenticates the remote `PeerId` (the iroh QUIC handshake, or the
//! tailnet transport's signed key exchange) and pins it to the key it
//! dialled.
//!
//! A [`TransportRouter`] holds the links and a [`RoutePolicy`] and, per
//! peer, builds the candidate list in the order of `[mesh] transports`, with
//! `[mesh] preferred` moved to the front, or exactly the per-peer override's
//! list. It tries the candidates in order:
//!
//! * a failure while **connecting** (dial, handshake, identity, the peer's
//!   ACL admission, protocol selection) delivered nothing, so the next
//!   candidate is tried;
//! * so does a candidate that has not connected by its **connect
//!   deadline**: every candidate but the last gets one
//!   ([`TransportRouter::with_connect_timeout`], shortened to an even share
//!   of what is left of the request's budget), so a dial that hangs — a
//!   stale or spoofed LAN address, a blackholed port — cannot use up the
//!   budget before the later transports are tried. A link reports when its
//!   connection is set up by asking for the frame to send ([`Outbound`]);
//!   the deadline never cuts short a request already sent. It only makes
//!   room for the later candidates: if they all fail too, a candidate it
//!   cut short is tried again without one, as the last candidate would have
//!   been;
//! * a candidate whose peer gets **another address** while it is dialled (a
//!   daemon that restarted on another port, a new DHCP lease) is dialled at
//!   that address at once, at most three times for one attempt;
//! * a candidate that failed to connect (or ran out its connect deadline)
//!   moves behind the peer's other candidates for a while
//!   ([`TransportRouter::with_connect_backoff`]), so a dead route is not
//!   dialled first, and waited on, by every request. It is demoted, not
//!   dropped: it is still tried when the others fail, and a success over it
//!   restores its place. A candidate on which the request only waited for
//!   one of this node's own places ([`IrohSlots`]) did not fail and is not
//!   moved;
//! * anything after that — an application-level answer, even a refusal, or
//!   a transport failure once the request may have been delivered — is
//!   final: it is never retried on another transport, so a request is
//!   carried at most once.
//!
//! A request's frame is built per attempt, when the attempt's link has
//! connected and immediately before the frame is written
//! ([`TransportRouter::request_tracked`], [`Outbound`]); a stream's `Open`
//! is built once its link has opened the stream. So a capability token is
//! attenuated for the attempt that carries it: time spent dialling,
//! including every fallback above, never counts against the token's 60 s,
//! and an attempt that is tried again carries a fresh nonce.
//!
//! The transport that carried the last successful request or stream to a
//! peer is recorded ([`TransportRouter::last_route`]) and shown by
//! `entangle diag mesh`; metrics label remote dispatch and stream opens
//! with it (`transport` ∈ [`TRANSPORT_LABELS`]).
//!
//! Inbound, both transports serve the same [`RemoteTaskServer`] and
//! [`StreamServer`] — the iroh endpoint per ALPN
//! ([`serve_tasks`](crate::serve_tasks), [`serve_streams`](crate::serve_streams)),
//! the tailnet listener per selected sub-protocol ([`serve_tailscale`]) —
//! behind the same peer allowlist, checked before a frame is decoded.
//!
//! [`RemoteTaskServer`]: crate::RemoteTaskServer
//! [`StreamServer`]: crate::StreamServer

mod error;
mod follow;
mod links;
mod serve;
mod stream_io;

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use entangle_mesh_iroh::{ExchangeLimits, IrohPeer, RefusalReason};
use entangle_mesh_tailscale::TailscalePeer;
use entangle_types::peer_id::PeerId;
use entangle_types::task::StreamingTask;
use parking_lot::{Mutex, RwLock};

pub use error::RouteError;
#[cfg(test)]
pub(crate) use links::iroh_error;
pub use links::{IrohLink, IrohSlots, TailscaleLink};
pub use serve::serve_tailscale;
pub use stream_io::{FrameError, FrameRecv, FrameSend, StreamIo};

use crate::stream::{
    check_executor_allowed, validate_submit, StreamError, StreamHandle, StreamOptions,
};

pub use entangle_observability::catalog::TRANSPORT_LABELS;

/// One of the three mesh transports (spec §6.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransportKind {
    /// `mesh.local`: LAN addresses from mDNS, over the iroh endpoint.
    Local,
    /// `mesh.tailscale`: the tailnet.
    Tailscale,
    /// `mesh.iroh`: QUIC over the internet (direct, hole-punched or relayed).
    Iroh,
}

impl TransportKind {
    /// The spec §6.1 negotiation order: cheapest first. Used where
    /// `[mesh] transports` gives no order.
    pub const NEGOTIATION_ORDER: [Self; 3] = [Self::Local, Self::Tailscale, Self::Iroh];

    /// Config and metric spelling: `local`, `tailscale` or `iroh`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Tailscale => "tailscale",
            Self::Iroh => "iroh",
        }
    }

    /// The metric label for an optional transport (`none` when absent).
    pub const fn label(kind: Option<Self>) -> &'static str {
        match kind {
            Some(k) => k.as_str(),
            None => "none",
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::Local => 1,
            Self::Tailscale => 2,
            Self::Iroh => 3,
        }
    }

    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Local),
            2 => Some(Self::Tailscale),
            3 => Some(Self::Iroh),
            _ => None,
        }
    }
}

impl std::fmt::Display for TransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TransportKind {
    type Err = RouteError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "local" => Ok(Self::Local),
            "tailscale" => Ok(Self::Tailscale),
            "iroh" => Ok(Self::Iroh),
            other => Err(RouteError::UnknownTransport(other.to_owned())),
        }
    }
}

/// Where a link would dial a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialTarget {
    /// An iroh endpoint: public key plus address hints.
    Iroh(IrohPeer),
    /// A tailnet node: public key plus tailnet `ip:port`.
    Tailscale(TailscalePeer),
}

impl DialTarget {
    /// The primary address, for logs and `entangle diag mesh`.
    pub fn address(&self) -> String {
        match self {
            Self::Iroh(p) => p.addr.to_string(),
            Self::Tailscale(p) => p.addr.to_string(),
        }
    }

    /// The peer the target names.
    pub const fn peer_id(&self) -> PeerId {
        match self {
            Self::Iroh(p) => p.peer_id,
            Self::Tailscale(p) => p.peer_id,
        }
    }
}

/// Whether a link can carry traffic right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    /// Usable.
    Ready,
    /// Not usable; the reason, for logs and diagnostics.
    Down(String),
}

/// How one attempt on one link failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// Connection setup failed (dial, handshake, identity, the peer's ACL
    /// admission, protocol selection): nothing was delivered, so another
    /// transport may be tried.
    Connect(String),
    /// The peer closed the connection right after the handshake and read
    /// nothing from it. Another transport may be tried, as after
    /// [`LinkError::Connect`].
    Refused {
        /// What the peer said.
        reason: RefusalReason,
        /// The transport's error.
        why: String,
    },
    /// A frame was over the transport's cap (refused from its header).
    FrameTooLarge {
        /// The declared length.
        declared: u64,
        /// The cap in force.
        max: usize,
    },
    /// The connection was up and the request may have reached the peer.
    /// Never retried elsewhere.
    Transport(String),
    /// The link's own per-request timeout ran out after the request was
    /// sent: the peer may well be alive and still running it (a task that
    /// is merely slow). Never retried elsewhere; a scheduler retry treats it
    /// as a timeout, not as a lost peer ([`crate::retry`]).
    TimedOut(String),
    /// The request was sent and then nothing was heard from the peer for the
    /// silence limit of the exchange ([`ExchangeLimits::silence`]). Never
    /// retried elsewhere; a scheduler retry treats the peer as lost.
    Silent(String),
    /// Every place this node allows itself for requests to the peer stayed
    /// taken for the time given here. Nothing was sent, and nothing is wrong
    /// with the peer or the transport.
    NoPlace(Duration),
}

/// Builds the bytes of one request for one attempt: called by the link
/// once its connection is set up, immediately before writing them (see
/// [`Outbound`]).
pub type BuildFrame<'a> = &'a (dyn Fn() -> Vec<u8> + Send + Sync);

/// One attempt's request, handed to [`Link::request`]. The link asks for the
/// bytes to send with [`Outbound::frame`] once its connection is set up
/// (dialled, authenticated, admitted, protocol selected), immediately before
/// writing them, and at most once.
///
/// **Built per attempt.** The frame is built at that moment, not when the
/// request was made: anything time-sensitive in it — the capability token's
/// expiry and nonce ([`crate::capability`]) — is minted for the attempt
/// that carries it, so connection setup, and the router's fallback from one
/// transport to the next, never use up a token's lifetime, and every
/// attempt is a new request to the peer's replay cache.
///
/// **The end of setup.** Asking for the frame is also the link's report that
/// setup is over. Until then the router may abandon the attempt at its
/// connect deadline — nothing was sent, so another transport may be tried.
/// After it the attempt runs to its end: a request that may have reached
/// the peer is never abandoned for another transport, nor retried on one.
pub struct Outbound<'a> {
    build: BuildFrame<'a>,
    connecting: Connecting,
    limits: Option<&'a ExchangeLimits>,
    attempt: Option<&'a AttemptCell>,
}

impl std::fmt::Debug for Outbound<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbound")
            .field("connected", &self.is_connected())
            .finish_non_exhaustive()
    }
}

impl<'a> Outbound<'a> {
    /// An attempt whose frame `build` makes.
    pub fn new(build: BuildFrame<'a>) -> Self {
        Self {
            build,
            connecting: Connecting::default(),
            limits: None,
            attempt: None,
        }
    }

    /// Note in `attempt` what this one is doing.
    #[must_use]
    fn noted_in(mut self, attempt: &'a AttemptCell) -> Self {
        self.attempt = Some(attempt);
        self
    }

    /// Run the exchange under `limits` once the connection is set up,
    /// instead of the link's default request timeout.
    #[must_use]
    pub fn within(mut self, limits: Option<&'a ExchangeLimits>) -> Self {
        self.limits = limits;
        self
    }

    /// The limits of the exchange; `None`: the link's default request
    /// timeout.
    pub const fn limits(&self) -> Option<&'a ExchangeLimits> {
        self.limits
    }

    /// Whether this is a task, whose answer can take long, and not a control
    /// frame, which is answered at once: a task expects progress frames.
    pub fn is_task(&self) -> bool {
        self.limits.is_some_and(|l| l.progress_frame.is_some())
    }

    /// The link starts (`true`) or stops waiting for one of the places this
    /// node allows itself for requests to the peer. An attempt that ends
    /// meanwhile is not a failure of the transport.
    pub fn waiting_for_place(&self, waiting: bool) {
        if let Some(attempt) = self.attempt {
            attempt.waiting.store(waiting, Ordering::Relaxed);
        }
    }

    /// The connection is set up and nothing has been sent: build the frame
    /// to send now.
    pub fn frame(&self) -> Vec<u8> {
        self.connecting.connected();
        (self.build)()
    }

    /// Whether the link has asked for the frame (its connection is set up).
    pub fn is_connected(&self) -> bool {
        self.connecting.is_connected()
    }
}

/// Whether an attempt is past connection setup (see [`Outbound`]).
#[derive(Debug, Default)]
struct Connecting(AtomicBool);

impl Connecting {
    /// The connection is set up; nothing has been sent yet.
    fn connected(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether [`Connecting::connected`] was called.
    fn is_connected(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// How long the router waits for a candidate that has a fallback after it to
/// connect before trying the next one; see
/// [`TransportRouter::with_connect_timeout`].
pub const DEFAULT_ATTEMPT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a candidate that failed to connect stays behind the peer's
/// other candidates; see [`TransportRouter::with_connect_backoff`].
pub const DEFAULT_CONNECT_BACKOFF: Duration = Duration::from_secs(30);

/// One transport, as the router uses it. See the module docs.
#[async_trait::async_trait]
pub trait Link: std::fmt::Debug + Send + Sync {
    /// Which transport this is.
    fn kind(&self) -> TransportKind;

    /// Whether the link can carry traffic now.
    fn availability(&self) -> Availability {
        Availability::Ready
    }

    /// Where this link would dial `peer`, if it knows.
    fn target(&self, peer: &PeerId) -> Option<DialTarget>;

    /// Connect to `target` and do one `entangle/scheduler/1`
    /// request/response, sending what `outbound.frame()` returns when called
    /// between the two (see [`Outbound`]).
    async fn request(
        &self,
        target: &DialTarget,
        outbound: &Outbound<'_>,
    ) -> Result<Vec<u8>, LinkError>;

    /// Connect to `target` and open one `entangle/stream/1` stream. Nothing
    /// is sent on it yet, so the whole call is connection setup.
    async fn open_stream(&self, target: &DialTarget) -> Result<StreamIo, LinkError>;
}

/// Which transports to try for a peer, in which order (spec §6.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutePolicy {
    /// The transports `[mesh] transports` lists, in its order.
    listed: Vec<TransportKind>,
    preferred: Option<TransportKind>,
    overrides: HashMap<PeerId, Vec<TransportKind>>,
}

impl RoutePolicy {
    /// The §6.1 order (`local`, `tailscale`, `iroh`) for every peer.
    pub fn new() -> Self {
        Self::default()
    }

    /// `[mesh] transports`: its order is the preference order (spec §9.4).
    /// Transports it does not name come after it, in §6.1 order; a name that
    /// is no transport is ignored.
    #[must_use]
    pub fn with_transports<'a>(mut self, names: impl IntoIterator<Item = &'a str>) -> Self {
        self.listed.clear();
        for kind in names.into_iter().filter_map(|n| n.parse().ok()) {
            if !self.listed.contains(&kind) {
                self.listed.push(kind);
            }
        }
        self
    }

    /// `[mesh] preferred`: try `kind` first for every peer without an
    /// override; the others stay as fallbacks in their order.
    #[must_use]
    pub fn with_preferred(mut self, kind: Option<TransportKind>) -> Self {
        self.preferred = kind;
        self
    }

    /// A per-peer override: exactly these transports, in this order (one
    /// transport forces it). Repeats are dropped; an empty list removes the
    /// override.
    #[must_use]
    pub fn with_override(mut self, peer: PeerId, order: Vec<TransportKind>) -> Self {
        let mut list: Vec<TransportKind> = Vec::with_capacity(order.len());
        for k in order {
            if !list.contains(&k) {
                list.push(k);
            }
        }
        if list.is_empty() {
            self.overrides.remove(&peer);
        } else {
            self.overrides.insert(peer, list);
        }
        self
    }

    /// The preferred transport, if any.
    pub const fn preferred(&self) -> Option<TransportKind> {
        self.preferred
    }

    /// The order transports are tried in for `peer`.
    pub fn order_for(&self, peer: &PeerId) -> Vec<TransportKind> {
        if let Some(list) = self.overrides.get(peer) {
            return list.clone();
        }
        let mut order = self.listed.clone();
        order.extend(
            TransportKind::NEGOTIATION_ORDER
                .into_iter()
                .filter(|k| !self.listed.contains(k)),
        );
        if let Some(p) = self.preferred {
            order.retain(|k| *k != p);
            order.insert(0, p);
        }
        order
    }

    /// Whether `peer` has an override.
    pub fn has_override(&self, peer: &PeerId) -> bool {
        self.overrides.contains_key(peer)
    }

    /// Parse one `[mesh.overrides]` entry: `key` must be a peer id (hex) and
    /// `names` a non-empty list of distinct transport names. This is the
    /// validation the daemon applies when it loads `config.toml`
    /// (`ENTANGLE-E0434` for an unknown name, `ENTANGLE-E0435` otherwise).
    pub fn parse_override(
        key: &str,
        names: &[&str],
    ) -> Result<(PeerId, Vec<TransportKind>), RouteError> {
        let bad = |reason: String| RouteError::BadOverride {
            key: key.to_owned(),
            reason,
        };
        let peer = PeerId::from_hex(key).map_err(|e| bad(format!("not a peer id ({e})")))?;
        if names.is_empty() {
            return Err(bad("the transport list is empty".into()));
        }
        let mut kinds = Vec::with_capacity(names.len());
        for name in names {
            let kind: TransportKind = name.parse()?;
            if kinds.contains(&kind) {
                return Err(bad(format!("{name:?} is listed twice")));
            }
            kinds.push(kind);
        }
        Ok((peer, kinds))
    }

    /// The policy `[mesh] transports`, `preferred` and `[mesh.overrides]`
    /// describe, given as transport names: `preferred` must name a
    /// transport, and each override passes [`RoutePolicy::parse_override`].
    pub fn from_names<'a>(
        transports: impl IntoIterator<Item = &'a str>,
        preferred: Option<&str>,
        overrides: impl IntoIterator<Item = (&'a str, Vec<&'a str>)>,
    ) -> Result<Self, RouteError> {
        let preferred = preferred.map(str::parse::<TransportKind>).transpose()?;
        let mut policy = Self::new()
            .with_transports(transports)
            .with_preferred(preferred);
        for (key, names) in overrides {
            let (peer, kinds) = Self::parse_override(key, &names)?;
            policy = policy.with_override(peer, kinds);
        }
        Ok(policy)
    }
}

/// What [`build_router`] wires together. Every part is optional: a link
/// exists only for a transport that is running. The daemon and
/// `entangle compute stream` build their routers through this one function,
/// so both pick transports the same way.
#[derive(Default)]
pub struct RouterInputs {
    /// The iroh endpoint (carries `local` and `iroh`).
    pub iroh: Option<Arc<entangle_mesh_iroh::MeshIroh>>,
    /// The address book of the `iroh` link: `[scheduler] peers` and the
    /// addresses that peers sent while pairing.
    pub iroh_directory: Option<crate::remote::PeerDirectory>,
    /// Trusted mDNS sightings, for the `local` link (`mesh.local` running).
    pub local_sightings: Option<crate::remote::PeerDirectory>,
    /// The tailnet transport and its liveness.
    pub tailscale: Option<(
        entangle_mesh_tailscale::MeshTailscale,
        tokio::sync::watch::Receiver<entangle_mesh_tailscale::LivenessSnapshot>,
    )>,
    /// `[mesh] preferred` / `[mesh.overrides]`.
    pub policy: RoutePolicy,
    /// Where stream opens are counted.
    pub metrics: Option<entangle_observability::Registry>,
    /// The capability tokens to present to peers (task frames and stream
    /// `Open`s), see [`crate::capability`].
    pub capability_tokens: Option<Arc<dyn crate::capability::CapabilityTokens>>,
    /// Who may be given work, see [`TransportRouter::with_allowlist`].
    pub allowlist: Option<Arc<dyn crate::remote::PeerAllowlist>>,
    /// Return a router even if no transport is running yet, because links
    /// will be added while it is in use ([`TransportRouter::add_link`]).
    pub await_links: bool,
}

/// The links an iroh endpoint gives: `local` to the peers in `sightings` and
/// `iroh` to the peers in `book`, each only when there is such an address
/// book. They share one set of connection places ([`IrohSlots`]).
pub fn iroh_links(
    iroh: &Arc<entangle_mesh_iroh::MeshIroh>,
    book: Option<crate::remote::PeerDirectory>,
    sightings: Option<crate::remote::PeerDirectory>,
) -> Vec<Arc<dyn Link>> {
    let transport = Arc::clone(iroh) as Arc<dyn entangle_mesh_iroh::MeshTransport>;
    let slots = IrohSlots::default();
    [
        sightings.map(|b| IrohLink::local(Arc::clone(&transport), Arc::new(b))),
        book.map(|b| IrohLink::new(Arc::clone(&transport), Arc::new(b))),
    ]
    .into_iter()
    .flatten()
    .map(|link| {
        Arc::new(
            link.with_streams(Arc::clone(iroh))
                .with_slots(slots.clone()),
        ) as Arc<dyn Link>
    })
    .collect()
}

/// The outbound router for `inputs`, or `None` when no transport is running
/// (a dispatcher then stays local-only) and none is awaited. The `local`
/// link exists only with the iroh endpoint (LAN addresses are dialled over
/// it).
pub fn build_router(local_peer_id: PeerId, inputs: RouterInputs) -> Option<TransportRouter> {
    let mut router = TransportRouter::new(local_peer_id).with_policy(inputs.policy);
    if let Some(registry) = inputs.metrics {
        router = router.with_metrics(registry);
    }
    if let Some(tokens) = inputs.capability_tokens {
        router = router.with_capability_tokens(tokens);
    }
    if let Some(allowlist) = inputs.allowlist {
        router = router.with_allowlist(allowlist);
    }
    if let Some(iroh) = &inputs.iroh {
        for link in iroh_links(iroh, inputs.iroh_directory, inputs.local_sightings) {
            router = router.with_link(link);
        }
    }
    if let Some((transport, liveness)) = inputs.tailscale {
        router = router.with_link(Arc::new(TailscaleLink::new(transport, liveness)));
    }
    (router.has_links() || inputs.await_links).then_some(router)
}

/// The transport that last carried traffic to a peer (the "chosen
/// transport" of §6.1, recorded on the peer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteRecord {
    /// The transport.
    pub transport: TransportKind,
    /// Where it dialled.
    pub address: String,
    /// When.
    pub at: SystemTime,
}

/// A candidate the router would try.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRoute {
    /// The transport.
    pub transport: TransportKind,
    /// Where it would dial.
    pub address: String,
}

/// A transport the router would not try for a peer, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedRoute {
    /// The transport.
    pub transport: TransportKind,
    /// Why (`tailnet stopped (NeedsLogin)`, `not in the address book`, ...).
    pub reason: String,
}

/// What the router would do for one peer right now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutePlan {
    /// Candidates, in the order they would be tried.
    pub candidates: Vec<PlannedRoute>,
    /// Transports that would not be tried.
    pub skipped: Vec<SkippedRoute>,
}

/// The transport an in-flight request is on, readable by its caller even if
/// the request is abandoned at a deadline.
#[derive(Debug, Default)]
pub struct AttemptCell {
    transport: AtomicU8,
    waiting: AtomicBool,
}

impl AttemptCell {
    fn set(&self, kind: TransportKind) {
        self.transport.store(kind.to_u8(), Ordering::Relaxed);
        self.waiting.store(false, Ordering::Relaxed);
    }

    /// The transport last attempted, if any.
    pub fn get(&self) -> Option<TransportKind> {
        TransportKind::from_u8(self.transport.load(Ordering::Relaxed))
    }

    /// Whether the request waits for one of this node's own places to the
    /// peer ([`Outbound::waiting_for_place`]), so that nothing is sent yet.
    pub fn waits_for_place(&self) -> bool {
        self.waiting.load(Ordering::Relaxed)
    }
}

type Candidates = (Vec<(Arc<dyn Link>, DialTarget)>, Vec<SkippedRoute>);

/// The transports of a router, and why others are missing.
#[derive(Debug, Default)]
struct Links {
    running: Vec<Arc<dyn Link>>,
    /// Shown for a transport without a link (`failed to start: ...`).
    missing: HashMap<TransportKind, String>,
}

/// Picks a transport per peer and carries requests and streams over it. See
/// the module docs.
pub struct TransportRouter {
    local_peer_id: PeerId,
    links: RwLock<Links>,
    policy: RoutePolicy,
    records: Mutex<HashMap<PeerId, RouteRecord>>,
    metrics: Option<entangle_observability::Registry>,
    connect_timeout: Duration,
    connect_backoff: Duration,
    /// When each (peer, transport) last failed to connect.
    connect_failures: Mutex<HashMap<(PeerId, TransportKind), tokio::time::Instant>>,
    /// The transports whose last try for a peer got no answer. Kept until a
    /// try over them is answered; it does not change the routing.
    unanswered: Mutex<HashSet<(PeerId, TransportKind)>>,
    /// The capability tokens presented on task frames and stream `Open`s.
    capability_tokens: Option<Arc<dyn crate::capability::CapabilityTokens>>,
    /// Who may be given work, asked for every request and stream.
    allowlist: Option<Arc<dyn crate::remote::PeerAllowlist>>,
}

impl std::fmt::Debug for TransportRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportRouter")
            .field("local_peer_id", &self.local_peer_id)
            .field("links", &self.links)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl TransportRouter {
    /// A router with no links (every peer is unreachable until links are
    /// added).
    pub fn new(local_peer_id: PeerId) -> Self {
        Self {
            local_peer_id,
            links: RwLock::default(),
            policy: RoutePolicy::default(),
            records: Mutex::new(HashMap::new()),
            metrics: None,
            connect_timeout: DEFAULT_ATTEMPT_CONNECT_TIMEOUT,
            connect_backoff: DEFAULT_CONNECT_BACKOFF,
            connect_failures: Mutex::new(HashMap::new()),
            unanswered: Mutex::new(HashSet::new()),
            capability_tokens: None,
            allowlist: None,
        }
    }

    /// Route only to peers `allowlist` admits at the moment of the request:
    /// any other peer has no candidate (`ENTANGLE-E0430`), whatever address
    /// a link still knows. Attempts restricted to one transport (`only`:
    /// diagnostics) are not affected, they carry no work.
    #[must_use]
    pub fn with_allowlist(mut self, allowlist: Arc<dyn crate::remote::PeerAllowlist>) -> Self {
        self.allowlist = Some(allowlist);
        self
    }

    /// Present capability tokens from `tokens`: every stream `Open` this
    /// router carries, and every task frame a
    /// [`RemoteDispatch`](crate::RemoteDispatch) over it sends, carries a
    /// per-request attenuation of the token held for its peer.
    #[must_use]
    pub fn with_capability_tokens(
        mut self,
        tokens: Arc<dyn crate::capability::CapabilityTokens>,
    ) -> Self {
        self.capability_tokens = Some(tokens);
        self
    }

    /// The token source, if any.
    pub fn capability_tokens(&self) -> Option<&Arc<dyn crate::capability::CapabilityTokens>> {
        self.capability_tokens.as_ref()
    }

    /// Add a transport.
    #[must_use]
    pub fn with_link(mut self, link: Arc<dyn Link>) -> Self {
        self.links.get_mut().running.push(link);
        self
    }

    /// Add a transport to a router in use, or replace the one of its kind.
    /// The next request may use it.
    pub fn add_link(&self, link: Arc<dyn Link>) {
        let kind = link.kind();
        let mut links = self.links.write();
        links.running.retain(|l| l.kind() != kind);
        links.running.push(link);
        links.missing.remove(&kind);
        drop(links);
        // Failures of the previous link say nothing about this one.
        self.connect_failures.lock().retain(|(_, k), _| *k != kind);
        self.unanswered.lock().retain(|(_, k)| *k != kind);
    }

    /// Take the `kind` transport out of a router in use, if it is there.
    /// `reason` is what `entangle diag mesh` and `ENTANGLE-E0430` say about
    /// it until it is added again. A request that already chose the link
    /// keeps it.
    pub fn remove_link(&self, kind: TransportKind, reason: impl Into<String>) {
        let mut links = self.links.write();
        links.running.retain(|l| l.kind() != kind);
        links.missing.insert(kind, reason.into());
    }

    /// Whether any transport is running.
    pub fn has_links(&self) -> bool {
        !self.links.read().running.is_empty()
    }

    /// Use `policy` to order the transports.
    #[must_use]
    pub fn with_policy(mut self, policy: RoutePolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Count stream opens into `registry`
    /// (`entangle_remote_stream_opens_total{outcome, transport}`).
    #[must_use]
    pub fn with_metrics(mut self, registry: entangle_observability::Registry) -> Self {
        self.metrics = Some(registry);
        self
    }

    /// How long a candidate with a fallback after it may take to connect
    /// before the next one is tried (default
    /// [`DEFAULT_ATTEMPT_CONNECT_TIMEOUT`]). A request with a budget gives
    /// each such candidate at most an even share of what is left of it. The
    /// last candidate has no router deadline: its transport's own timeouts
    /// and the caller's budget bound it.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// How long a candidate that failed to connect to a peer (or ran out
    /// its connect deadline) is tried after that peer's other candidates
    /// (default [`DEFAULT_CONNECT_BACKOFF`]). Attempts restricted to one
    /// transport (`only`: diagnostics) neither cause nor see the demotion.
    #[must_use]
    pub const fn with_connect_backoff(mut self, backoff: Duration) -> Self {
        self.connect_backoff = backoff;
        self
    }

    /// This node's peer id.
    pub const fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// The transports this router has, in the order they were added.
    pub fn transports(&self) -> Vec<TransportKind> {
        self.links.read().running.iter().map(|l| l.kind()).collect()
    }

    /// The policy in force.
    pub const fn policy(&self) -> &RoutePolicy {
        &self.policy
    }

    /// The transport that last carried traffic to `peer`.
    pub fn last_route(&self, peer: &PeerId) -> Option<RouteRecord> {
        self.records.lock().get(peer).cloned()
    }

    /// The transports whose last try for `peer` got no answer: no connection,
    /// or nothing came back after the request was sent. Attempts restricted to
    /// one transport (diagnostics) are not counted.
    pub fn unanswered(&self, peer: &PeerId) -> Vec<TransportKind> {
        let unanswered = self.unanswered.lock();
        TransportKind::NEGOTIATION_ORDER
            .into_iter()
            .filter(|kind| unanswered.contains(&(*peer, *kind)))
            .collect()
    }

    /// Note that the last try for `peer` over `kind` got no answer.
    pub(crate) fn note_no_answer(
        &self,
        peer: PeerId,
        kind: TransportKind,
        only: Option<TransportKind>,
    ) {
        if only.is_none() {
            self.unanswered.lock().insert((peer, kind));
        }
    }

    /// What the router would try for `peer` right now, and what it would
    /// skip.
    pub fn plan(&self, peer: &PeerId) -> RoutePlan {
        let (candidates, skipped) = self.candidates(peer, None);
        RoutePlan {
            candidates: candidates
                .iter()
                .map(|(link, target)| PlannedRoute {
                    transport: link.kind(),
                    address: target.address(),
                })
                .collect(),
            skipped,
        }
    }

    fn candidates(&self, peer: &PeerId, only: Option<TransportKind>) -> Candidates {
        let order = match only {
            Some(k) => vec![k],
            None => self.policy.order_for(peer),
        };
        let refused =
            only.is_none() && matches!(&self.allowlist, Some(a) if !a.is_authorized(peer));
        if refused {
            let skipped = order
                .into_iter()
                .map(|transport| SkippedRoute {
                    transport,
                    reason: "the peer is not trusted to run work (peers.toml)".into(),
                })
                .collect();
            return (Vec::new(), skipped);
        }
        let links = self.links.read();
        let mut out = Vec::new();
        let mut skipped = Vec::new();
        for kind in &order {
            let mut any = false;
            for link in links.running.iter().filter(|l| l.kind() == *kind) {
                any = true;
                if let Availability::Down(reason) = link.availability() {
                    skipped.push(SkippedRoute {
                        transport: *kind,
                        reason,
                    });
                    continue;
                }
                match link.target(peer) {
                    Some(target) if target.peer_id() == *peer => {
                        out.push((Arc::clone(link), target));
                    }
                    Some(_) => skipped.push(SkippedRoute {
                        transport: *kind,
                        reason: "address-book entry names another peer".into(),
                    }),
                    None => skipped.push(SkippedRoute {
                        transport: *kind,
                        reason: no_target_reason(*kind).into(),
                    }),
                }
            }
            if !any {
                skipped.push(SkippedRoute {
                    transport: *kind,
                    reason: links
                        .missing
                        .get(kind)
                        .map_or_else(|| "not running on this node".into(), Clone::clone),
                });
            }
        }
        if only.is_none() {
            // Stable: the demoted keep their relative order, after the rest.
            let failed = self.recently_failed(peer);
            if !failed.is_empty() {
                out.sort_by_key(|(link, _): &(Arc<dyn Link>, DialTarget)| {
                    failed.contains(&link.kind())
                });
            }
        }
        if only.is_none() && self.policy.has_override(peer) {
            for link in &links.running {
                let kind = link.kind();
                if !order.contains(&kind) && !skipped.iter().any(|s| s.transport == kind) {
                    skipped.push(SkippedRoute {
                        transport: kind,
                        reason: "not in this peer's [mesh.overrides] entry".into(),
                    });
                }
            }
        }
        (out, skipped)
    }

    /// The transports that failed to connect to `peer` within the back-off.
    fn recently_failed(&self, peer: &PeerId) -> Vec<TransportKind> {
        let failures = self.connect_failures.lock();
        TransportKind::NEGOTIATION_ORDER
            .into_iter()
            .filter(|kind| {
                failures
                    .get(&(*peer, *kind))
                    .is_some_and(|at| at.elapsed() < self.connect_backoff)
            })
            .collect()
    }

    /// Note a connect failure, or (`failed == false`) a success that
    /// clears one. Restricted (`only`) attempts are diagnostics and leave
    /// the routing memory alone.
    fn note_connect(
        &self,
        peer: PeerId,
        kind: TransportKind,
        failed: bool,
        only: Option<TransportKind>,
    ) {
        if only.is_some() {
            return;
        }
        if failed {
            self.note_no_answer(peer, kind, only);
        } else {
            self.unanswered.lock().remove(&(peer, kind));
        }
        let mut failures = self.connect_failures.lock();
        if failed {
            let backoff = self.connect_backoff;
            failures.retain(|_, at| at.elapsed() < backoff);
            failures.insert((peer, kind), tokio::time::Instant::now());
        } else {
            failures.remove(&(peer, kind));
        }
    }

    fn record(&self, peer: PeerId, kind: TransportKind, target: &DialTarget) {
        let address = target.address();
        let previous = self.records.lock().insert(
            peer,
            RouteRecord {
                transport: kind,
                address: address.clone(),
                at: SystemTime::now(),
            },
        );
        if previous.as_ref().map(|r| r.transport) != Some(kind) {
            tracing::info!(
                %peer,
                transport = kind.as_str(),
                %address,
                previous = previous.map_or("none", |r| r.transport.as_str()),
                "mesh: transport chosen for peer"
            );
        }
    }

    /// Send one `entangle/scheduler/1` request to `peer` over the first
    /// candidate that connects, returning the answer and the transport that
    /// carried it. `only` restricts the attempt to one transport.
    ///
    /// Every attempt sends `payload` as is; a request with something
    /// time-sensitive in it builds it per attempt instead
    /// ([`TransportRouter::request_tracked`]).
    pub async fn request(
        &self,
        peer: PeerId,
        payload: &[u8],
        only: Option<TransportKind>,
    ) -> Result<(Vec<u8>, TransportKind), RouteError> {
        self.request_tracked(
            peer,
            &|| payload.to_vec(),
            only,
            &AttemptCell::default(),
            None,
        )
        .await
    }

    /// [`TransportRouter::request`] with the frame built per attempt: each
    /// attempt calls `frame` once its link has connected, immediately before
    /// the frame is written (see [`Outbound`]), so connection setup and
    /// fallbacks never age what it contains. Each attempt's transport is
    /// noted in `attempt` as it starts. `budget` is how long the caller will
    /// wait for the whole request: candidates with a fallback after them
    /// share what is left of it for connecting (see
    /// [`TransportRouter::with_connect_timeout`]).
    pub async fn request_tracked(
        &self,
        peer: PeerId,
        frame: BuildFrame<'_>,
        only: Option<TransportKind>,
        attempt: &AttemptCell,
        budget: Option<Duration>,
    ) -> Result<(Vec<u8>, TransportKind), RouteError> {
        self.request_within(peer, frame, only, attempt, budget, None)
            .await
    }

    /// [`TransportRouter::request_tracked`], each attempt's exchange running
    /// under `limits` once its link has connected ([`Outbound::within`]).
    pub async fn request_within(
        &self,
        peer: PeerId,
        frame: BuildFrame<'_>,
        only: Option<TransportKind>,
        attempt: &AttemptCell,
        budget: Option<Duration>,
        limits: Option<&ExchangeLimits>,
    ) -> Result<(Vec<u8>, TransportKind), RouteError> {
        let started = tokio::time::Instant::now();
        let (candidates, skipped) = self.candidates(&peer, only);
        if candidates.is_empty() {
            return Err(RouteError::NoRoute {
                peer,
                detail: render_skipped(&skipped),
            });
        }
        let mut queue = queue(candidates);
        let mut failures = Vec::new();
        let mut no_place = None;
        let mut refusal = None;
        while let Some(next) = queue.pop_front() {
            let (link, mut target) = (next.link, next.target);
            let kind = link.kind();
            attempt.set(kind);
            let left = budget.map(|b| b.saturating_sub(started.elapsed()));
            let limit = self.connect_limit(next.retry, &queue, left);
            let outbound = Outbound::new(frame).within(limits).noted_in(attempt);
            let sent = follow::request(&*link, &mut target, &outbound);
            let result = match within_setup(sent, &outbound.connecting, limit).await {
                Attempted::Done(result) => result,
                Attempted::Cut(limit) => {
                    let why = if attempt.waits_for_place() {
                        format!("no free place within {}ms", limit.as_millis())
                    } else {
                        self.note_connect(peer, kind, true, only);
                        format!("not connected within {}ms", limit.as_millis())
                    };
                    tracing::debug!(%peer, transport = kind.as_str(), error = %why, "mesh: connect deadline passed, trying the next transport");
                    failures.push((kind, why));
                    queue.push_back(Next {
                        link,
                        target,
                        retry: true,
                    });
                    continue;
                }
            };
            if let Err(LinkError::Refused { reason, .. }) = &result {
                // Missing trust stays true on every path; a limit does not.
                if refusal != Some(RefusalReason::NotAllowed) {
                    refusal = Some(*reason);
                }
            }
            match result {
                Ok(answer) => {
                    self.note_connect(peer, kind, false, only);
                    // A restricted attempt (`diag mesh --probe`) says what
                    // one path can do, not what dispatch chose.
                    if only.is_none() {
                        self.record(peer, kind, &target);
                    }
                    return Ok((answer, kind));
                }
                Err(LinkError::Connect(why) | LinkError::Refused { why, .. }) => {
                    tracing::debug!(%peer, transport = kind.as_str(), error = %why, "mesh: connect failed, trying the next transport");
                    self.note_connect(peer, kind, true, only);
                    failures.push((kind, why));
                }
                Err(LinkError::NoPlace(waited)) => {
                    no_place = Some(RouteError::NoPlace {
                        peer,
                        transport: kind,
                        waited,
                    });
                }
                Err(LinkError::FrameTooLarge { declared, max }) => {
                    return Err(RouteError::FrameTooLarge {
                        peer,
                        transport: kind,
                        declared,
                        max,
                    })
                }
                Err(LinkError::Transport(reason)) => {
                    self.note_no_answer(peer, kind, only);
                    return Err(RouteError::Failed {
                        peer,
                        transport: kind,
                        reason,
                        timed_out: false,
                        silent: false,
                    });
                }
                Err(LinkError::Silent(reason)) => {
                    self.note_no_answer(peer, kind, only);
                    return Err(RouteError::Failed {
                        peer,
                        transport: kind,
                        reason,
                        timed_out: false,
                        silent: true,
                    });
                }
                Err(LinkError::TimedOut(reason)) => {
                    // A task that ran out of its time says nothing about the
                    // path; a control frame is answered at once.
                    if limits.is_none_or(|l| l.progress_frame.is_none()) {
                        self.note_no_answer(peer, kind, only);
                    }
                    return Err(RouteError::Failed {
                        peer,
                        transport: kind,
                        reason,
                        timed_out: true,
                        silent: false,
                    });
                }
            }
        }
        Err(no_place.unwrap_or_else(|| unreachable(peer, failures, refusal)))
    }

    /// Validate `task` (ATC-INT-4), check its policy trusts `peer`, and open
    /// it as a stream to `peer` over the first candidate that connects.
    ///
    /// Chunks verify against the key the chosen transport authenticated
    /// for `peer`. Nothing is dialled when validation fails.
    pub async fn open_stream(
        &self,
        peer: PeerId,
        task: &StreamingTask,
        mut options: StreamOptions,
    ) -> Result<StreamHandle, StreamError> {
        if options.capability.is_none() {
            options.capability = self.capability_tokens.clone();
        }
        if options.trust.is_none() {
            options.trust = self.allowlist.clone();
        }
        validate_submit(task)?;
        check_executor_allowed(&task.integrity, &peer)?;
        let (candidates, skipped) = self.candidates(&peer, None);
        if candidates.is_empty() {
            self.count_stream("no_route", None);
            return Err(StreamError::Transport(
                RouteError::NoRoute {
                    peer,
                    detail: render_skipped(&skipped),
                }
                .to_string(),
            ));
        }
        let mut queue = queue(candidates);
        let mut failures = Vec::new();
        let mut no_place = None;
        while let Some(next) = queue.pop_front() {
            let (link, mut target) = (next.link, next.target);
            let kind = link.kind();
            let limit = self.connect_limit(next.retry, &queue, None);
            let opening = follow::open_stream(&*link, &mut target);
            let result = match within_setup(opening, &Connecting::default(), limit).await {
                Attempted::Done(result) => result,
                Attempted::Cut(limit) => {
                    let why = format!("not connected within {}ms", limit.as_millis());
                    tracing::debug!(%peer, transport = kind.as_str(), error = %why, "mesh: stream connect deadline passed, trying the next transport");
                    self.note_connect(peer, kind, true, None);
                    failures.push((kind, why));
                    queue.push_back(Next {
                        link,
                        target,
                        retry: true,
                    });
                    continue;
                }
            };
            match result {
                Ok(io) => {
                    if io.remote_peer_id() != peer {
                        // Links pin the dialled key; this is a backstop.
                        self.count_stream("transport_error", Some(kind));
                        return Err(StreamError::Transport(format!(
                            "dialled {peer} over mesh.{kind} but the transport authenticated {}",
                            io.remote_peer_id()
                        )));
                    }
                    self.note_connect(peer, kind, false, None);
                    self.record(peer, kind, &target);
                    self.count_stream("ok", Some(kind));
                    return StreamHandle::start(io, task, options);
                }
                Err(LinkError::Connect(why) | LinkError::Refused { why, .. }) => {
                    tracing::debug!(%peer, transport = kind.as_str(), error = %why, "mesh: stream connect failed, trying the next transport");
                    self.note_connect(peer, kind, true, None);
                    failures.push((kind, why));
                }
                Err(LinkError::NoPlace(waited)) => {
                    no_place = Some(RouteError::NoPlace {
                        peer,
                        transport: kind,
                        waited,
                    });
                }
                Err(LinkError::FrameTooLarge { declared, max }) => {
                    self.count_stream("transport_error", Some(kind));
                    return Err(StreamError::Transport(
                        RouteError::FrameTooLarge {
                            peer,
                            transport: kind,
                            declared,
                            max,
                        }
                        .to_string(),
                    ));
                }
                Err(
                    LinkError::Transport(reason)
                    | LinkError::Silent(reason)
                    | LinkError::TimedOut(reason),
                ) => {
                    self.note_no_answer(peer, kind, None);
                    self.count_stream("transport_error", Some(kind));
                    return Err(StreamError::Transport(
                        RouteError::Failed {
                            peer,
                            transport: kind,
                            reason,
                            timed_out: false,
                            silent: false,
                        }
                        .to_string(),
                    ));
                }
            }
        }
        let err = no_place.unwrap_or_else(|| unreachable(peer, failures, None));
        self.count_stream("transport_error", err.transport());
        Err(StreamError::Transport(err.to_string()))
    }

    /// The connect deadline of the next attempt, with `queue` still to
    /// try after it: none for the last first-time candidate or for a
    /// second try; otherwise the router's cap, or an even share of `left`
    /// (what remains of the caller's budget) among the first-time
    /// candidates still to try, whichever is shorter.
    fn connect_limit(
        &self,
        retry: bool,
        queue: &VecDeque<Next>,
        left: Option<Duration>,
    ) -> Option<Duration> {
        let after = queue.iter().filter(|n| !n.retry).count();
        if retry || after == 0 {
            return None;
        }
        let still_to_try = after.saturating_add(1);
        let share = left.map_or(self.connect_timeout, |left| {
            left / u32::try_from(still_to_try).unwrap_or(u32::MAX)
        });
        Some(self.connect_timeout.min(share))
    }

    fn count_stream(&self, outcome: &str, kind: Option<TransportKind>) {
        if let Some(reg) = &self.metrics {
            entangle_observability::catalog::remote_stream_open(
                reg,
                outcome,
                TransportKind::label(kind),
            );
        }
    }
}

/// One candidate in the order it will be tried.
struct Next {
    link: Arc<dyn Link>,
    target: DialTarget,
    /// A second try of a candidate the connect deadline cut short: it runs
    /// without one, after every first-time candidate.
    retry: bool,
}

fn queue(candidates: Vec<(Arc<dyn Link>, DialTarget)>) -> VecDeque<Next> {
    candidates
        .into_iter()
        .map(|(link, target)| Next {
            link,
            target,
            retry: false,
        })
        .collect()
}

/// How one attempt ended.
enum Attempted<T> {
    /// The link's own result.
    Done(Result<T, LinkError>),
    /// The connect deadline (given here) passed before the link connected;
    /// nothing was sent.
    Cut(Duration),
}

/// Run one attempt, giving up at `limit` unless the link has reported its
/// connection set up by then: nothing was sent, so the next candidate may be
/// tried. Once set up, the attempt runs to its end.
async fn within_setup<T>(
    attempt: impl Future<Output = Result<T, LinkError>>,
    connecting: &Connecting,
    limit: Option<Duration>,
) -> Attempted<T> {
    let Some(limit) = limit else {
        return Attempted::Done(attempt.await);
    };
    tokio::pin!(attempt);
    tokio::select! {
        biased;
        result = &mut attempt => Attempted::Done(result),
        () = tokio::time::sleep(limit) => {
            if connecting.is_connected() {
                Attempted::Done(attempt.await)
            } else {
                Attempted::Cut(limit)
            }
        }
    }
}

fn no_target_reason(kind: TransportKind) -> &'static str {
    match kind {
        TransportKind::Local => "no mDNS sighting with a dialable address",
        TransportKind::Tailscale => "not a tailnet discovery candidate",
        TransportKind::Iroh => "not in the address book ([scheduler] peers or pairing)",
    }
}

fn render_skipped(skipped: &[SkippedRoute]) -> String {
    if skipped.is_empty() {
        return "no transport is configured".into();
    }
    skipped
        .iter()
        .map(|s| format!("{}: {}", s.transport, s.reason))
        .collect::<Vec<_>>()
        .join("; ")
}

fn unreachable(
    peer: PeerId,
    failures: Vec<(TransportKind, String)>,
    refusal: Option<RefusalReason>,
) -> RouteError {
    let last = failures.last().map_or(TransportKind::Iroh, |(k, _)| *k);
    RouteError::Unreachable {
        peer,
        attempts: failures
            .iter()
            .map(|(k, why)| format!("{k}: {why}"))
            .collect::<Vec<_>>()
            .join("; "),
        last,
        refusal,
    }
}

#[cfg(test)]
mod tests;
