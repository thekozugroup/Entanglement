//! WAN Iroh-QUIC mesh transport for Entanglement.
//!
//! Spec §6.1 names `mesh.iroh` as the WAN-capable transport: QUIC over direct
//! UDP, hole-punched UDP, and relayed TCP. This crate is that transport, built
//! on [`iroh`] 1.0.
//!
//! # What it gives the rest of the workspace
//!
//! * [`MeshTransport`] — a transport-shaped trait in terms of [`PeerId`] and
//!   byte payloads. No iroh type appears in its signatures, so the dispatcher
//!   and the pairing flow depend on the *concept* of a peer transport, not on
//!   iroh. [`DynMeshTransport`] is the boxed alias for storing one.
//! * [`MeshIroh`] — the iroh implementation.
//! * [`MeshConn`] / [`MeshRequest`] — one connection and one inbound request.
//! * [`serve`] — the server-side accept loop, for callers that just want a
//!   handler.
//!
//! # Identity binding
//!
//! iroh derives its node identity (`EndpointId`) from an Ed25519 secret key.
//! [`MeshIroh::start`] hands it the daemon's own [`IdentityKeyPair`], so:
//!
//! ```text
//! iroh EndpointId bytes == IdentityPublicKey bytes
//! PeerId::from_public_key_bytes(EndpointId) == the daemon's PeerId
//! ```
//!
//! That equality is what lets a peer's QUIC-authenticated identity be fed
//! straight into the existing trust model — there is no second namespace of
//! network identifiers to reconcile. It is asserted mechanically in
//! `tests/loopback.rs::observed_peer_id_matches_ed25519_identity`.
//!
//! # Wire protocol
//!
//! ALPN selects the sub-protocol (spec §6.7): [`ALPN_CONTROL`],
//! [`ALPN_SCHEDULER`], [`ALPN_AGENT`], [`ALPN_BLOBS`], [`ALPN_DOCS`], and
//! [`ALPN_STREAM`] for streaming tasks. A transport instance serves one
//! primary ALPN ([`MeshIrohConfig::alpn`], returned by
//! [`MeshTransport::accept`]); it may additionally accept
//! [`MeshIrohConfig::extra_alpns`] on the **same endpoint and port**, each
//! picked up with [`MeshIroh::accept_alpn`]. A dialler chooses the ALPN per
//! connection with [`MeshIroh::connect_alpn`].
//!
//! On a stream, messages are length-prefixed — `u32` big-endian length then
//! payload — capped at [`MAX_FRAME_BYTES`]. The cap is enforced against the
//! header before any allocation; see the threat-model note on the framing
//! module. Request/response traffic carries one frame each way per QUIC
//! stream; [`FramedStream`] carries many (see the `stream` module). A server
//! whose answer takes long may send [`Progress`] frames before it, which a
//! client that knows them skips ([`MeshConn::request_within`]).
//!
//! # Example
//!
//! ```no_run
//! use std::sync::Arc;
//! use entangle_mesh_iroh::{MeshIroh, MeshIrohConfig, MeshTransport, parse_node_addr};
//! use entangle_signing::IdentityKeyPair;
//!
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! let identity = IdentityKeyPair::generate();
//! let transport = Arc::new(MeshIroh::start(MeshIrohConfig::default(), &identity).await?);
//!
//! // Server half: echo every request.
//! let server = Arc::clone(&transport);
//! tokio::spawn(entangle_mesh_iroh::serve(server, |_peer, bytes| async move { bytes }));
//!
//! // Client half.
//! let peer = parse_node_addr("00ff…@192.0.2.7:41641")?;
//! let reply = transport.request(&peer, b"ping").await?;
//! assert_eq!(reply, b"ping");
//! # Ok(())
//! # }
//! ```
//!
//! [`IdentityKeyPair`]: entangle_signing::IdentityKeyPair

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod admission;
mod error;
mod exchange;
mod framing;
mod interfaces;
mod peer;
mod stream;
mod transport;

use std::net::SocketAddr;
use std::time::Duration;

use entangle_types::peer_id::PeerId;
use entangle_types::task::OneShotTask;

pub use crate::admission::{
    PeerAdmission, RefusalReason, ServerLimits, CLOSE_BUSY, CLOSE_IDLE, CLOSE_NOT_ALLOWED,
    CLOSE_NO_LONGER_ALLOWED,
};
pub use crate::error::{MeshIrohError, REFUSED_CODE};
pub use crate::exchange::{ExchangeLimits, Progress, ProgressFor};
pub use crate::peer::{
    format_node_addr, parse_node_addr, parse_relay_url, public_relays, relay_allowed, HostAddr,
    IrohPeer,
};
pub use crate::stream::{
    duplex_pair, FramedRecv, FramedSend, FramedStream, DEFAULT_DUPLEX_BUFFER, STREAM_ABANDONED,
};
pub use crate::transport::{serve, serve_with_progress, MeshConn, MeshIroh, MeshRequest, Refuse};
pub use iroh::RelayUrl;

/// ALPN for mesh membership / control traffic (spec §6.7). The default.
pub const ALPN_CONTROL: &[u8] = b"entangle/control/1";
/// ALPN for scheduler work dispatch (spec §6.7).
pub const ALPN_SCHEDULER: &[u8] = b"entangle/scheduler/1";
/// ALPN for agent-to-agent traffic (spec §6.7).
pub const ALPN_AGENT: &[u8] = b"entangle/agent/1";
/// ALPN for blob transfer (spec §6.7).
pub const ALPN_BLOBS: &[u8] = b"entangle/blobs/1";
/// ALPN for shared-storage / docs traffic (spec §6.7).
pub const ALPN_DOCS: &[u8] = b"entangle/docs/1";
/// ALPN for streaming tasks (spec §7.1): long-lived bidirectional framed
/// streams carrying chunks, credit and heartbeat frames.
pub const ALPN_STREAM: &[u8] = b"entangle/stream/1";

/// Hard ceiling on a single frame's payload, in bytes: 16 MiB + 64 KiB.
///
/// Derived from the same reasoning as `entangle_bin::server::MAX_REQUEST_BYTES`
/// but *without* its 4x factor. That constant sizes a JSON-encoded request
/// line, where a byte array inflates to `[255,255,…]`; mesh frames carry the
/// bytes raw. So the ceiling is one maximum task input
/// ([`OneShotTask::DEFAULT_MAX_INPUT_BYTES`], 16 MiB) plus 64 KiB of envelope
/// headroom — the largest legal payload, and nothing more.
///
/// This is a remote attack surface: the length prefix is attacker-controlled,
/// so it is checked before allocation and a frame over the cap is rejected
/// rather than truncated.
pub const MAX_FRAME_BYTES: usize = OneShotTask::DEFAULT_MAX_INPUT_BYTES as usize + 64 * 1024;

/// Default deadline for establishing a connection.
///
/// iroh gives up on an unreachable direct address after roughly 10s; this sits
/// just outside that so a genuinely unreachable peer surfaces as
/// [`MeshIrohError::Connect`] where possible and
/// [`MeshIrohError::ConnectTimeout`] as the backstop. Either way the caller
/// gets a typed error instead of a hang.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default deadline for one request/response round-trip on a live connection.
///
/// For control traffic. A request whose answer may take longer brings its
/// own limits ([`MeshConn::request_within`]).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration for the `mesh.iroh` transport.
#[derive(Clone, Debug)]
pub struct MeshIrohConfig {
    /// Local endpoint to bind. `0` selects an ephemeral port. An IPv4
    /// address carries IPv4 only and an IPv6 address, also `[::]`, IPv6 only.
    pub bind: SocketAddr,
    /// A second address, of the other family, for an endpoint that uses both.
    /// Of the two, the IPv6 one is left out on a machine without IPv6. If
    /// both ports are `0`, one free port is chosen for both. `None` (the
    /// default): the endpoint uses the family of [`MeshIrohConfig::bind`]
    /// only.
    pub also_bind: Option<SocketAddr>,
    /// Whether relay servers may be used. The endpoint then keeps a
    /// connection to one relay, which carries the traffic of peers whose
    /// address names it ([`IrohPeer::relay`]) until a direct path is found,
    /// and all of it if none is. Off: no relay is ever contacted.
    ///
    /// Named for DERP, iroh's original relay protocol, because that is the
    /// name §6.1 uses.
    pub allow_derp_relay: bool,
    /// The relays the endpoint chooses its own from. Empty (the default):
    /// the public relays of n0, the company behind iroh.
    pub relay_urls: Vec<RelayUrl>,
    /// Whether to ask the router of the local network (UPnP, PCP, NAT-PMP)
    /// to forward a public UDP port to this endpoint, which makes it
    /// reachable from the internet. The router keeps the forwarding for up
    /// to two hours after the endpoint is gone. Off (the default): no such
    /// request, and no search for a router, is sent.
    pub port_mapping: bool,
    /// ALPN this transport speaks. One of the `ALPN_*` constants.
    pub alpn: Vec<u8>,
    /// Further ALPNs the endpoint accepts on the same socket, each taken
    /// with [`MeshIroh::accept_alpn`]. Empty (the default) means the
    /// endpoint accepts only [`MeshIrohConfig::alpn`].
    pub extra_alpns: Vec<Vec<u8>>,
    /// Deadline for [`MeshTransport::connect`].
    pub connect_timeout: Duration,
    /// Deadline for one [`MeshConn::request`] round-trip. Requests with their
    /// own limits ([`MeshConn::request_within`]) do not use it. Also how long
    /// a requester may take no byte of an answer ([`MeshRequest::respond`]).
    pub request_timeout: Duration,
    /// Per-frame payload cap. Clamped to [`MAX_FRAME_BYTES`]; a smaller value
    /// is honoured, a larger one is not.
    pub max_frame_bytes: usize,
    /// How many bytes one connection may have in flight to this endpoint or
    /// buffered here unread, on all its streams together, if that is to be
    /// less than the 5 MB (64 KiB before the peer is admitted) of every
    /// endpoint. For an endpoint that serves strangers and expects small
    /// messages.
    pub receive_window: Option<u32>,
    /// What inbound connections can hold: numbers and timeouts.
    pub limits: ServerLimits,
    /// Which peers may connect, asked right after the handshake and before
    /// anything the peer sent is read. `None` (the default) lets every
    /// authenticated peer connect, which only a listener that expects
    /// strangers, such as pairing, wants.
    pub admission: Option<std::sync::Arc<dyn PeerAdmission>>,
}

impl Default for MeshIrohConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:0".parse().expect("default bind parses"),
            also_bind: None,
            allow_derp_relay: true,
            relay_urls: Vec::new(),
            port_mapping: false,
            alpn: ALPN_CONTROL.to_vec(),
            extra_alpns: Vec::new(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_frame_bytes: MAX_FRAME_BYTES,
            receive_window: None,
            limits: ServerLimits::default(),
            admission: None,
        }
    }
}

impl MeshIrohConfig {
    /// A config for loopback-only use: no relay, no discovery, bound to
    /// `127.0.0.1:0`.
    ///
    /// This is what the in-process tests use, and what a single-machine
    /// integration harness wants: it never touches the public internet.
    pub fn loopback() -> Self {
        Self {
            bind: "127.0.0.1:0".parse().expect("loopback bind parses"),
            allow_derp_relay: false,
            ..Self::default()
        }
    }

    /// This config for both address families, if it is bound to every IPv4
    /// address: also to every IPv6 address, on the same port.
    #[must_use]
    pub fn with_ipv6(mut self) -> Self {
        if self.bind.ip() == std::net::Ipv4Addr::UNSPECIFIED {
            self.also_bind = Some((std::net::Ipv6Addr::UNSPECIFIED, self.bind.port()).into());
        }
        self
    }

    /// Return a copy with out-of-range values clamped into range.
    ///
    /// Applied by [`MeshIroh::start`], so a config that asks for a 1 GiB frame
    /// cap silently gets [`MAX_FRAME_BYTES`] instead of a remote-triggerable
    /// allocation.
    ///
    /// Also drops duplicate extra ALPNs and any extra ALPN equal to the
    /// primary one, so every accepted ALPN has exactly one consumer.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.max_frame_bytes = self.max_frame_bytes.clamp(1, MAX_FRAME_BYTES);
        let mut extras: Vec<Vec<u8>> = Vec::new();
        for alpn in std::mem::take(&mut self.extra_alpns) {
            if alpn != self.alpn && !extras.contains(&alpn) {
                extras.push(alpn);
            }
        }
        self.extra_alpns = extras;
        self
    }

    /// Every ALPN the endpoint accepts: the primary one first.
    pub fn accepted_alpns(&self) -> Vec<Vec<u8>> {
        std::iter::once(self.alpn.clone())
            .chain(self.extra_alpns.iter().cloned())
            .collect()
    }
}

/// A peer-to-peer transport, in terms the rest of the workspace can use.
///
/// Object-safe (via `async_trait`), so it can be stored as
/// [`DynMeshTransport`]. Implemented here by [`MeshIroh`]; a Tailscale or
/// in-memory-test transport can implement the same surface.
#[async_trait::async_trait]
pub trait MeshTransport: std::fmt::Debug + Send + Sync {
    /// This node's [`PeerId`].
    fn local_peer_id(&self) -> PeerId;

    /// This node's raw Ed25519 public key (equal to its iroh `EndpointId`).
    fn local_public_key(&self) -> [u8; 32];

    /// The socket addresses this node is actually bound to.
    fn local_addrs(&self) -> Vec<SocketAddr>;

    /// Dial `peer` and complete the handshake.
    async fn connect(&self, peer: &IrohPeer) -> Result<MeshConn, MeshIrohError>;

    /// Dial `peer`, send one framed request, return the framed response, and
    /// close the connection.
    ///
    /// The convenience path for one-shot cross-node dispatch. For repeated
    /// traffic to the same peer, hold a [`MeshConn`] from
    /// [`MeshTransport::connect`] instead.
    async fn request(&self, peer: &IrohPeer, payload: &[u8]) -> Result<Vec<u8>, MeshIrohError>;

    /// [`MeshTransport::request`] with the payload built late: `frame` is
    /// called exactly once, when the connection is set up (dialled,
    /// handshake done, identity checked) and immediately before the request
    /// is written, and what it returns is sent.
    ///
    /// Two things follow. A payload with something time-sensitive in it (a
    /// capability token with a short expiry) is minted after the dial, so
    /// the dial does not use up its lifetime. And the call to `frame` tells
    /// the caller that setup is over: it can bound connection setup on its
    /// own — give up on a dial that has not asked for its frame by some
    /// deadline, knowing nothing was sent — without cutting short a request
    /// that is already running.
    ///
    /// The default calls `frame` first and then [`MeshTransport::request`]:
    /// an implementation that cannot tell the two phases apart reports the
    /// whole request as past setup, so a caller never abandons a request it
    /// may already have sent.
    async fn request_with(
        &self,
        peer: &IrohPeer,
        frame: &(dyn Fn() -> Vec<u8> + Send + Sync),
    ) -> Result<Vec<u8>, MeshIrohError> {
        let payload = frame();
        self.request(peer, &payload).await
    }

    /// [`MeshTransport::request_with`] under `limits` instead of the
    /// transport's default request timeout.
    ///
    /// The default ignores `limits` and calls
    /// [`MeshTransport::request_with`]: the caller must still bound the
    /// request and check the size of the answer.
    async fn request_within(
        &self,
        peer: &IrohPeer,
        frame: &(dyn Fn() -> Vec<u8> + Send + Sync),
        limits: &ExchangeLimits,
    ) -> Result<Vec<u8>, MeshIrohError> {
        let _ = limits;
        self.request_with(peer, frame).await
    }

    /// Wait for the next inbound connection.
    ///
    /// Returns `Ok(None)` once the transport has been shut down, which is the
    /// signal for an accept loop to exit.
    async fn accept(&self) -> Result<Option<MeshConn>, MeshIrohError>;

    /// Close the endpoint, flushing connection-close frames to peers.
    async fn shutdown(&self);
}

/// Boxed [`MeshTransport`], for callers that store one without naming the
/// implementation.
pub type DynMeshTransport = std::sync::Arc<dyn MeshTransport>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_binds_wildcard_ephemeral() {
        let c = MeshIrohConfig::default();
        assert_eq!(c.bind.port(), 0);
        assert!(c.allow_derp_relay);
        assert!(!c.port_mapping, "only on request");
        assert_eq!(c.alpn, ALPN_CONTROL);
    }

    #[test]
    fn loopback_config_is_offline() {
        let c = MeshIrohConfig::loopback();
        assert!(c.bind.ip().is_loopback());
        assert_eq!(
            c.clone().with_ipv6().also_bind,
            None,
            "loopback stays loopback"
        );
        assert!(!c.allow_derp_relay, "loopback must not dial relays");
    }

    #[test]
    fn normalized_clamps_frame_cap() {
        let c = MeshIrohConfig {
            max_frame_bytes: usize::MAX,
            ..MeshIrohConfig::default()
        }
        .normalized();
        assert_eq!(c.max_frame_bytes, MAX_FRAME_BYTES);

        let small = MeshIrohConfig {
            max_frame_bytes: 128,
            ..MeshIrohConfig::default()
        }
        .normalized();
        assert_eq!(small.max_frame_bytes, 128, "smaller caps are honoured");

        let zero = MeshIrohConfig {
            max_frame_bytes: 0,
            ..MeshIrohConfig::default()
        }
        .normalized();
        assert_eq!(zero.max_frame_bytes, 1);
    }

    #[test]
    fn frame_cap_matches_documented_derivation() {
        assert_eq!(MAX_FRAME_BYTES, 16 * 1024 * 1024 + 64 * 1024);
    }

    /// The ALPN strings are wire-visible and must match spec §6.7 exactly;
    /// changing one silently partitions a mesh.
    #[test]
    fn alpn_strings_match_spec() {
        assert_eq!(ALPN_CONTROL, b"entangle/control/1");
        assert_eq!(ALPN_SCHEDULER, b"entangle/scheduler/1");
        assert_eq!(ALPN_AGENT, b"entangle/agent/1");
        assert_eq!(ALPN_BLOBS, b"entangle/blobs/1");
        assert_eq!(ALPN_DOCS, b"entangle/docs/1");
        assert_eq!(ALPN_STREAM, b"entangle/stream/1");
    }

    #[test]
    fn normalized_dedups_extra_alpns_and_drops_the_primary() {
        let c = MeshIrohConfig {
            alpn: ALPN_SCHEDULER.to_vec(),
            extra_alpns: vec![
                ALPN_STREAM.to_vec(),
                ALPN_SCHEDULER.to_vec(),
                ALPN_STREAM.to_vec(),
            ],
            ..MeshIrohConfig::default()
        }
        .normalized();
        assert_eq!(c.extra_alpns, vec![ALPN_STREAM.to_vec()]);
        assert_eq!(
            c.accepted_alpns(),
            vec![ALPN_SCHEDULER.to_vec(), ALPN_STREAM.to_vec()]
        );
    }

    /// `MeshTransport` must stay object-safe: the dispatcher stores one.
    #[test]
    fn transport_trait_is_object_safe() {
        fn assert_boxable(_: Option<DynMeshTransport>) {}
        assert_boxable(None);
    }
}
