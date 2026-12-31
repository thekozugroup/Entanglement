//! The two concrete links: the iroh endpoint (as `mesh.iroh` or
//! `mesh.local`) and the tailnet transport.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use entangle_mesh_iroh::{DynMeshTransport, MeshIroh, MeshIrohError, ALPN_SCHEDULER, ALPN_STREAM};
use entangle_mesh_tailscale::{
    LivenessSnapshot, MeshConn, MeshTailscale, MeshTailscaleError, TailnetState,
};
use entangle_types::peer_id::PeerId;
use parking_lot::Mutex;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use super::{
    Availability, DialTarget, FrameError, FrameRecv, FrameSend, Link, LinkError, Outbound,
    StreamIo, TransportKind,
};
use crate::remote::PeerAddressBook;

/// Classify an iroh error: failures while dialling or authenticating
/// delivered nothing, and neither did a connection the peer closed as not
/// allowed or busy, which it does before it reads anything.
fn iroh_error(e: MeshIrohError) -> LinkError {
    match e {
        MeshIrohError::Connect { .. }
        | MeshIrohError::ConnectTimeout { .. }
        | MeshIrohError::Identity(_)
        | MeshIrohError::Refused { .. }
        | MeshIrohError::BadNodeAddr(_) => LinkError::Connect(e.to_string()),
        MeshIrohError::FrameTooLarge { declared, max } => {
            LinkError::FrameTooLarge { declared, max }
        }
        // The request was sent and the endpoint's `request_timeout` ran
        // out: a slow answer, not a lost peer.
        MeshIrohError::RequestTimeout(_) => LinkError::TimedOut(e.to_string()),
        other => LinkError::Transport(other.to_string()),
    }
}

/// The iroh endpoint as a link.
///
/// As [`TransportKind::Iroh`] its targets come from the `[scheduler] peers`
/// address book; as [`TransportKind::Local`] ([`IrohLink::local`]) from mDNS
/// sightings — LAN addresses dialled directly over the same endpoint (spec
/// §6.1 `mesh.local`: "mDNS discovery + Iroh direct streams"). Either way
/// the QUIC handshake authenticates the key the target names.
///
/// The peer closes connections past its per-peer limits
/// ([`entangle_mesh_iroh::ServerLimits`]), so this link keeps under them
/// itself: see [`IrohSlots`].
pub struct IrohLink {
    kind: TransportKind,
    transport: DynMeshTransport,
    streams: Option<Arc<MeshIroh>>,
    book: Arc<dyn PeerAddressBook>,
    slots: IrohSlots,
}

/// The connections this node holds to each peer's iroh endpoint. A peer
/// counts them however they were dialled, so links that share an endpoint
/// share one of these ([`IrohLink::with_slots`]). Tasks and streams have
/// separate places, as they have at the peer.
#[derive(Clone, Debug)]
pub struct IrohSlots {
    tasks: SlotTable,
    streams: SlotTable,
}

impl Default for IrohSlots {
    fn default() -> Self {
        // Three quarters of what the peer allows (the default is the same on
        // every node). The rest is for connections the peer has not seen
        // closed yet and for other processes with this identity, such as
        // `entangle compute stream`.
        let open = entangle_mesh_iroh::ServerLimits::default().max_connections_per_peer * 3 / 4;
        Self {
            tasks: SlotTable::new(open),
            streams: SlotTable::new(open),
        }
    }
}

/// How long a request over iroh waits for one of its peer's places.
const IROH_SLOT_WAIT: Duration = entangle_mesh_iroh::DEFAULT_REQUEST_TIMEOUT;

impl std::fmt::Debug for IrohLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohLink")
            .field("kind", &self.kind)
            .field("local_peer_id", &self.transport.local_peer_id())
            .field("streams", &self.streams.is_some())
            .field("book", &self.book)
            .finish()
    }
}

impl IrohLink {
    /// `mesh.iroh` over `transport` (which must speak
    /// [`ALPN_SCHEDULER`]), dialling the addresses `book` knows.
    pub fn new(transport: DynMeshTransport, book: Arc<dyn PeerAddressBook>) -> Self {
        Self {
            kind: TransportKind::Iroh,
            transport,
            streams: None,
            book,
            slots: IrohSlots::default(),
        }
    }

    /// `mesh.local`: the same endpoint, dialling the LAN addresses of mDNS
    /// sightings that `sightings` holds.
    pub fn local(transport: DynMeshTransport, sightings: Arc<dyn PeerAddressBook>) -> Self {
        Self {
            kind: TransportKind::Local,
            ..Self::new(transport, sightings)
        }
    }

    /// Open streams through `endpoint` (dialled with [`ALPN_STREAM`]);
    /// without it this link carries one-shot requests only.
    #[must_use]
    pub fn with_streams(mut self, endpoint: Arc<MeshIroh>) -> Self {
        self.streams = Some(endpoint);
        self
    }

    /// Share `slots` with the other links over the same endpoint.
    #[must_use]
    pub fn with_slots(mut self, slots: IrohSlots) -> Self {
        self.slots = slots;
        self
    }
}

#[async_trait::async_trait]
impl Link for IrohLink {
    fn kind(&self) -> TransportKind {
        self.kind
    }

    fn target(&self, peer: &PeerId) -> Option<DialTarget> {
        self.book.lookup(peer).map(DialTarget::Iroh)
    }

    async fn request(
        &self,
        target: &DialTarget,
        outbound: &Outbound<'_>,
    ) -> Result<Vec<u8>, LinkError> {
        let DialTarget::Iroh(peer) = target else {
            return Err(LinkError::Connect("not an iroh dial target".into()));
        };
        let place = self.slots.tasks.take(peer.peer_id, IROH_SLOT_WAIT).await?;
        let setup = Mutex::new(Some(place.setup));
        // The transport asks for the frame once its QUIC connection is up.
        let frame = || {
            drop(setup.lock().take());
            outbound.frame()
        };
        let answer = match outbound.limits() {
            Some(limits) => self.transport.request_within(peer, &frame, limits).await,
            None => self.transport.request_with(peer, &frame).await,
        };
        drop(place.open);
        answer.map_err(iroh_error)
    }

    async fn open_stream(&self, target: &DialTarget) -> Result<StreamIo, LinkError> {
        let DialTarget::Iroh(peer) = target else {
            return Err(LinkError::Connect("not an iroh dial target".into()));
        };
        let Some(endpoint) = &self.streams else {
            return Err(LinkError::Connect(
                "this iroh link carries no streams".into(),
            ));
        };
        let place = self
            .slots
            .streams
            .take(peer.peer_id, IROH_SLOT_WAIT)
            .await?;
        let conn = endpoint
            .connect_alpn(peer, ALPN_STREAM)
            .await
            .map_err(iroh_error)?;
        drop(place.setup);
        let open = Arc::new(place.open);
        // A stream has no reply to its opening that would show a refusal, and
        // once it is handed out no other transport is tried.
        if let Some(refused) = conn.refused_early().await {
            return Err(iroh_error(refused));
        }
        match conn.open_stream().await {
            // Nothing has been sent yet: the peer learns of a QUIC stream
            // with its first frame.
            Ok(io) => {
                let key = io.remote_public_key();
                let (send, recv) = io.split();
                Ok(StreamIo::new(
                    Held::new(send, &open),
                    Held::new(recv, &open),
                    key,
                    self.kind,
                )
                .with_connection(conn))
            }
            Err(e) => {
                conn.close();
                Err(LinkError::Connect(e.to_string()))
            }
        }
    }
}

/// Connection setups (dial, handshake, protocol selection) one node runs at
/// once to one peer: half the listeners' per-source cap of 8, which leaves
/// room for handshakes the listener has not finished counting down.
const MAX_SETUPS_PER_PEER: usize = 4;

/// Places for connections to each peer, so that a burst of work waits here
/// instead of being refused by the peer's listener.
#[derive(Clone, Debug)]
struct SlotTable {
    /// Connections open at once per peer.
    open: usize,
    peers: Arc<Mutex<HashMap<PeerId, Arc<PeerSlots>>>>,
}

/// One peer's places.
#[derive(Debug)]
struct PeerSlots {
    setups: Arc<Semaphore>,
    open: Arc<Semaphore>,
}

/// What one connection holds: `setup` until it is set up, `open` until it is
/// closed.
struct Place {
    setup: OwnedSemaphorePermit,
    open: OwnedSemaphorePermit,
}

impl SlotTable {
    fn new(open: usize) -> Self {
        Self {
            open: open.max(1),
            peers: Arc::default(),
        }
    }

    /// `peer`'s places. One entry per peer ever dialled, i.e. trusted peers,
    /// so the map stays small.
    fn of(&self, peer: PeerId) -> Arc<PeerSlots> {
        Arc::clone(self.peers.lock().entry(peer).or_insert_with(|| {
            Arc::new(PeerSlots {
                setups: Arc::new(Semaphore::new(MAX_SETUPS_PER_PEER)),
                open: Arc::new(Semaphore::new(self.open)),
            })
        }))
    }

    /// Take a place, waiting for at most `wait` for each of its two parts.
    async fn take(&self, peer: PeerId, wait: Duration) -> Result<Place, LinkError> {
        let slots = self.of(peer);
        let acquire = |semaphore: &Arc<Semaphore>| {
            let permit = Arc::clone(semaphore).acquire_owned();
            async move {
                // The semaphores are never closed, so this fails only on
                // timeout.
                match tokio::time::timeout(wait, permit).await {
                    Ok(Ok(permit)) => Ok(permit),
                    _ => Err(LinkError::Connect(format!(
                        "every connection this node may hold to peer {peer} is in use, and none \
                         was freed within {}ms",
                        wait.as_millis()
                    ))),
                }
            }
        };
        let open = acquire(&slots.open).await?;
        let setup = acquire(&slots.setups).await?;
        Ok(Place { setup, open })
    }
}

/// The tailnet transport as a link.
///
/// Usable only while the liveness poller reports the tailnet `active` (spec
/// §6.1.1: a peer reachable only via `mesh.tailscale` is unreachable while
/// it is not); its targets are the candidates the last discovery round
/// found. Each request or stream is one connection: handshake (pinning the
/// candidate's key), then the sub-protocol selection, then the traffic.
///
/// The peer's listener caps what one node may hold there: 8 handshakes in
/// flight per source address (more are dropped unanswered) and
/// `max_connections_per_peer` established connections (more are refused
/// as `connection limit`). Since every request holds a connection until
/// its answer, and every stream for its life, a burst of concurrent work
/// to one peer would run into both. So the link keeps under them itself,
/// per peer: at most 4 connection setups at a time,
/// and at most this node's own `max_connections_per_peer` (the default is
/// the same on every node) connections open. Work beyond that waits for a
/// slot — up to the transport's request timeout; a running task can hold one
/// for longer — as connection setup, so the router's connect deadline
/// applies to the wait too.
#[derive(Debug, Clone)]
pub struct TailscaleLink {
    transport: MeshTailscale,
    liveness: watch::Receiver<LivenessSnapshot>,
    slots: SlotTable,
}

impl TailscaleLink {
    /// A link over `transport`, gated on `liveness`.
    pub fn new(transport: MeshTailscale, liveness: watch::Receiver<LivenessSnapshot>) -> Self {
        Self {
            slots: SlotTable::new(transport.config().max_connections_per_peer),
            transport,
            liveness,
        }
    }

    /// The transport.
    pub const fn transport(&self) -> &MeshTailscale {
        &self.transport
    }

    /// Take one of the peer's connection slots, then connect and select
    /// `protocol`. The connection holds the returned slot until both are
    /// dropped (connection first).
    async fn connect(
        &self,
        target: &DialTarget,
        protocol: &[u8],
    ) -> Result<(MeshConn, OwnedSemaphorePermit), LinkError> {
        let DialTarget::Tailscale(peer) = target else {
            return Err(LinkError::Connect("not a tailnet dial target".into()));
        };
        let place = self
            .slots
            .take(peer.peer_id, self.transport.config().request_timeout)
            .await?;
        // Every error before the selection is answered happens before any
        // application data is sent.
        let conn = self
            .transport
            .connect_protocol(peer, protocol)
            .await
            .map_err(|e| LinkError::Connect(e.to_string()))?;
        drop(place.setup);
        Ok((conn, place.open))
    }
}

/// A stream half that holds its connection's slot (see [`SlotTable`]):
/// the slot is freed once both halves, and so the connection, are gone.
struct Held<T> {
    // Dropped first: the connection closes before its slot is freed.
    inner: T,
    _slot: Arc<OwnedSemaphorePermit>,
}

impl<T> Held<T> {
    fn new(inner: T, slot: &Arc<OwnedSemaphorePermit>) -> Box<Self> {
        Box::new(Self {
            inner,
            _slot: Arc::clone(slot),
        })
    }
}

#[async_trait::async_trait]
impl<T: FrameSend> FrameSend for Held<T> {
    async fn send(&mut self, payload: &[u8]) -> Result<(), FrameError> {
        self.inner.send(payload).await
    }
    async fn finish(&mut self) -> Result<(), FrameError> {
        self.inner.finish().await
    }
}

#[async_trait::async_trait]
impl<T: FrameRecv> FrameRecv for Held<T> {
    async fn recv_capped(&mut self, cap: usize) -> Result<Option<Vec<u8>>, FrameError> {
        self.inner.recv_capped(cap).await
    }
    async fn recv_capped_by(
        &mut self,
        cap: usize,
        peek: usize,
        cap_for: &mut (dyn for<'p> FnMut(&'p [u8]) -> usize + Send),
    ) -> Result<Option<Vec<u8>>, FrameError> {
        self.inner.recv_capped_by(cap, peek, cap_for).await
    }
}

/// Classify a tailnet error on an established connection (connection
/// setup errors are [`LinkError::Connect`] in [`TailscaleLink::connect`]).
fn tailscale_error(e: MeshTailscaleError) -> LinkError {
    match e {
        MeshTailscaleError::FrameTooLarge { declared, max } => {
            LinkError::FrameTooLarge { declared, max }
        }
        // The request was sent and the connection's `request_timeout` ran
        // out: a slow answer, not a lost peer.
        other if other.is_request_timeout() => LinkError::TimedOut(other.to_string()),
        other => LinkError::Transport(other.to_string()),
    }
}

#[async_trait::async_trait]
impl Link for TailscaleLink {
    fn kind(&self) -> TransportKind {
        TransportKind::Tailscale
    }

    fn availability(&self) -> Availability {
        match &self.liveness.borrow().state {
            Some(TailnetState::Active) => Availability::Ready,
            Some(TailnetState::Stopped { reason }) => {
                Availability::Down(format!("tailnet stopped ({reason})"))
            }
            Some(TailnetState::Uninstalled) => {
                Availability::Down("tailscale is not installed".into())
            }
            None => Availability::Down("tailnet state not known yet".into()),
        }
    }

    fn target(&self, peer: &PeerId) -> Option<DialTarget> {
        self.transport.candidate(peer).map(DialTarget::Tailscale)
    }

    async fn request(
        &self,
        target: &DialTarget,
        outbound: &Outbound<'_>,
    ) -> Result<Vec<u8>, LinkError> {
        let (mut conn, slot) = self.connect(target, ALPN_SCHEDULER).await?;
        // Handshake done and protocol selected: build the frame now.
        let frame = outbound.frame();
        let answer = match outbound.limits() {
            Some(limits) => {
                let limits = entangle_mesh_tailscale::ExchangeLimits {
                    total: limits.total,
                    silence: limits.silence,
                    max_response_bytes: limits.max_response_bytes,
                    progress_frame: limits.progress_frame.clone(),
                };
                conn.request_within(&frame, &limits).await
            }
            None => conn.request(&frame).await,
        }
        .map_err(tailscale_error);
        // The connection closes before its slot is freed.
        drop(conn);
        drop(slot);
        answer
    }

    async fn open_stream(&self, target: &DialTarget) -> Result<StreamIo, LinkError> {
        let (conn, slot) = self.connect(target, ALPN_STREAM).await?;
        let io = conn
            .into_stream()
            .map_err(|e| LinkError::Connect(e.to_string()))?;
        let key = io.remote_public_key();
        let (send, recv) = io.split();
        let slot = Arc::new(slot);
        Ok(StreamIo::new(
            Held::new(send, &slot),
            Held::new(recv, &slot),
            key,
            TransportKind::Tailscale,
        ))
    }
}
