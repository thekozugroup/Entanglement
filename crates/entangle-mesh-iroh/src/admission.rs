//! Who may hold a connection on this endpoint, and how many.
//!
//! An inbound connection passes these checks in this order:
//!
//! 1. **Handshake slots.** At most [`ServerLimits::max_handshakes`] run at
//!    once, and at most [`ServerLimits::max_handshakes_per_source`] for one
//!    source, each for at most [`ServerLimits::handshake_timeout`]. Past
//!    that the packet is refused before any handshake work.
//!
//!    The first packet of a handshake does not prove where it comes from. A
//!    source gets one slot on such a packet. While that slot is in use, or
//!    half of all slots are taken, further packets are not refused but
//!    answered with a request to prove that the sender receives packets at
//!    its address (a QUIC retry), which costs no slot. Handshakes with this
//!    proof are counted on their own. So packets with a forged source address
//!    take at most one slot of that address and half of all slots, and never
//!    those of a peer that proves the same address.
//! 2. **The allowlist.** Straight after the handshake, which authenticates
//!    the peer's key, [`PeerAdmission`] is asked. A peer it does not admit is
//!    closed with [`CLOSE_NOT_ALLOWED`]. Until then the endpoint takes at most
//!    64 KiB from it, and none of that is read by anything here.
//! 3. **Connection slots.** Each ALPN has its own budget of
//!    [`ServerLimits::max_connections`] connections, and
//!    [`ServerLimits::max_connections_per_peer`] of them for one peer. Past
//!    either, the connection is closed with [`CLOSE_BUSY`]. Only admitted
//!    peers reach this step, so nobody else can use the budget up.
//!
//! [`PeerAdmission`] is asked again for each stream the peer opens, before
//! anything on it is read, and every [`ServerLimits::admission_recheck`]
//! while the server waits for a stream or for the rest of a request. A
//! connection whose peer is not admitted any more is closed. Work that was
//! accepted before goes on, and the check comes after it.
//!
//! Not covered: hosts that complete handshakes from many different addresses
//! can still keep all handshake slots busy, which delays new connections of
//! admitted peers. It does not affect connections that are already up.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use entangle_types::peer_id::PeerId;
use iroh::endpoint::{Connection, ConnectionError, Incoming, IncomingAddr};
use tokio::time::timeout;
use tracing::debug;

use crate::MeshIrohConfig;

/// QUIC close code: the endpoint does not serve the negotiated ALPN.
pub(crate) const CLOSE_BAD_ALPN: u32 = 1;
/// QUIC close code: the peer (or the whole endpoint) is at its connection
/// limit. Nothing the peer sent was read.
pub const CLOSE_BUSY: u32 = 2;
/// QUIC close code: the peer is not on this node's allowlist. Nothing the
/// peer sent was read.
pub const CLOSE_NOT_ALLOWED: u32 = 3;
/// QUIC close code: no request within the opening or idle timeout.
pub const CLOSE_IDLE: u32 = 4;
/// QUIC close code: the peer lost its place on the allowlist while its
/// connection, which was used before, was idle. Unlike with
/// [`CLOSE_NOT_ALLOWED`], earlier requests on it were read, and an answer
/// may still have been on its way.
pub const CLOSE_NO_LONGER_ALLOWED: u32 = 5;

/// Decides which authenticated peers may hold a connection.
///
/// Asked right after the handshake and again while the connection is open
/// (see the module docs of `admission`), so an answer must be cheap. A server
/// must still check what each request may do.
pub trait PeerAdmission: std::fmt::Debug + Send + Sync {
    /// Whether `peer` may stay connected. Must be `false` for unknown and
    /// revoked peers and when the answer cannot be determined.
    fn may_connect(&self, peer: &PeerId) -> bool;
}

/// Limits on what inbound connections can hold. See the module docs of
/// `admission` for the order they apply in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerLimits {
    /// Established connections per ALPN.
    pub max_connections: usize,
    /// Established connections per ALPN from one peer.
    pub max_connections_per_peer: usize,
    /// Handshakes in flight.
    pub max_handshakes: usize,
    /// Handshakes in flight from one source that has proved its address: one
    /// IPv4 address, one IPv6 /64 network, or one endpoint id behind a relay.
    /// Without the proof it is one.
    pub max_handshakes_per_source: usize,
    /// How long one handshake may take.
    pub handshake_timeout: Duration,
    /// How long a new connection may wait before its first request, and how
    /// long the header of any request may take to arrive.
    pub opening_timeout: Duration,
    /// How long a connection may stay without a request after its first one.
    pub idle_timeout: Duration,
    /// How often [`PeerAdmission`] is asked again while a connection waits
    /// for its next request or for the rest of one.
    pub admission_recheck: Duration,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_connections: 256,
            max_connections_per_peer: 16,
            max_handshakes: 64,
            max_handshakes_per_source: 8,
            handshake_timeout: Duration::from_secs(10),
            opening_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            admission_recheck: Duration::from_secs(3),
        }
    }
}

/// Why the remote end closed a connection without reading from it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// This node is not on the peer's allowlist.
    NotAllowed,
    /// The peer is at its connection limit.
    Busy,
}

impl std::fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotAllowed => {
                "it does not trust this node (pair the two with `entangle pair`, or check \
                 `entangle mesh peers` there)"
            }
            Self::Busy => "it is at its connection limit; try again later",
        })
    }
}

/// The refusal `error` stands for, if it is one of this protocol's close
/// codes for connections that were never read from.
pub(crate) fn refusal(error: &ConnectionError) -> Option<RefusalReason> {
    let ConnectionError::ApplicationClosed(close) = error else {
        return None;
    };
    match u32::try_from(close.error_code.into_inner()).ok()? {
        CLOSE_BUSY => Some(RefusalReason::Busy),
        CLOSE_NOT_ALLOWED => Some(RefusalReason::NotAllowed),
        _ => None,
    }
}

/// Counts of something, in total and per key; [`Slot`] releases on drop.
struct Counts<K>(Mutex<CountsInner<K>>);

struct CountsInner<K> {
    total: usize,
    per_key: HashMap<K, usize>,
}

impl<K> Default for Counts<K> {
    fn default() -> Self {
        Self(Mutex::new(CountsInner {
            total: 0,
            per_key: HashMap::new(),
        }))
    }
}

impl<K: Copy + Eq + std::hash::Hash> Counts<K> {
    fn lock(&self) -> std::sync::MutexGuard<'_, CountsInner<K>> {
        // Every critical section leaves the counts consistent.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn try_take(self: &Arc<Self>, key: K, max_total: usize, max_per_key: usize) -> Option<Slot<K>> {
        let mut counts = self.lock();
        let held = counts.per_key.get(&key).copied().unwrap_or(0);
        if counts.total >= max_total || held >= max_per_key {
            return None;
        }
        counts.total += 1;
        counts.per_key.insert(key, held + 1);
        Some(Slot {
            table: Arc::clone(self),
            key,
        })
    }
}

/// One counted place; see [`Counts`].
pub(crate) struct Slot<K: Copy + Eq + std::hash::Hash> {
    table: Arc<Counts<K>>,
    key: K,
}

impl<K: Copy + Eq + std::hash::Hash> std::fmt::Debug for Slot<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Slot")
    }
}

impl<K: Copy + Eq + std::hash::Hash> Drop for Slot<K> {
    fn drop(&mut self) {
        let mut counts = self.table.lock();
        counts.total -= 1;
        if let Some(held) = counts.per_key.get_mut(&self.key) {
            *held -= 1;
            if *held == 0 {
                counts.per_key.remove(&self.key);
            }
        }
    }
}

/// Where a handshake comes from, as far as one host can choose it freely.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    V4([u8; 4]),
    /// One IPv6 host usually controls a whole /64.
    V6Net([u8; 8]),
    Relayed([u8; 32]),
    Other,
}

impl Source {
    fn of(addr: &IncomingAddr) -> Self {
        match addr {
            IncomingAddr::Ip(addr) => match addr.ip().to_canonical() {
                IpAddr::V4(ip) => Self::V4(ip.octets()),
                IpAddr::V6(ip) => {
                    let mut net = [0u8; 8];
                    net.copy_from_slice(&ip.octets()[..8]);
                    Self::V6Net(net)
                }
            },
            IncomingAddr::Relay { endpoint_id, .. } => Self::Relayed(*endpoint_id.as_bytes()),
            _ => Self::Other,
        }
    }
}

/// Handshakes that one source may run without having proved its address.
const UNVALIDATED_PER_SOURCE: usize = 1;

/// A source, and whether it has proved that it receives packets there.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Claim {
    source: Source,
    validated: bool,
}

/// An inbound connection whose handshake may run.
pub(crate) struct Opening {
    incoming: Incoming,
    slot: Slot<Claim>,
}

/// A connection that passed every check. Its slot is freed when the last
/// clone of the [`MeshConn`](crate::MeshConn) holding it is dropped.
pub(crate) struct Admitted {
    pub(crate) conn: Connection,
    pub(crate) slot: Slot<PeerId>,
}

/// The checks of the module docs, for one endpoint.
pub(crate) struct Gate {
    limits: ServerLimits,
    admission: Option<Arc<dyn PeerAdmission>>,
    /// [`MeshIrohConfig::receive_window`].
    receive_window: Option<u32>,
    handshakes: Arc<Counts<Claim>>,
    established: Vec<(Vec<u8>, Arc<Counts<PeerId>>)>,
}

impl Gate {
    pub(crate) fn new(config: &MeshIrohConfig) -> Self {
        Self {
            limits: config.limits,
            admission: config.admission.clone(),
            receive_window: config.receive_window,
            handshakes: Arc::default(),
            established: config
                .accepted_alpns()
                .into_iter()
                .map(|alpn| (alpn, Arc::default()))
                .collect(),
        }
    }

    fn admits(&self, peer: &PeerId) -> bool {
        self.admission.as_ref().is_none_or(|a| a.may_connect(peer))
    }

    /// Step 1: take a handshake slot, or answer the packet and return `None`.
    pub(crate) fn open(&self, incoming: Incoming) -> Option<Opening> {
        let from = incoming.remote_addr();
        if let IncomingAddr::Relay { endpoint_id, .. } = &from {
            // The relay names the sender, and the handshake proves it later.
            if !self.admits(&PeerId::from_public_key_bytes(endpoint_id.as_bytes())) {
                debug!(?from, "mesh.iroh: relayed peer is not allowed, refusing");
                incoming.refuse();
                return None;
            }
        }
        let validated = incoming.remote_addr_validated();
        let (max_total, max_per_claim) = if validated {
            (
                self.limits.max_handshakes,
                self.limits.max_handshakes_per_source,
            )
        } else {
            (self.limits.max_handshakes / 2, UNVALIDATED_PER_SOURCE)
        };
        let claim = Claim {
            source: Source::of(&from),
            validated,
        };
        let Some(slot) = self.handshakes.try_take(claim, max_total, max_per_claim) else {
            if validated {
                debug!(?from, "mesh.iroh: too many pending handshakes, refusing");
                incoming.refuse();
            } else {
                debug!(
                    ?from,
                    "mesh.iroh: handshakes pending, asking for address validation"
                );
                // Fails only for an address that is validated already.
                let _ = incoming.retry();
            }
            return None;
        };
        Some(Opening { incoming, slot })
    }

    /// Steps 2 and 3: run the handshake, then admit the peer or close the
    /// connection and return `None`.
    pub(crate) async fn admit(&self, opening: Opening) -> Option<Admitted> {
        let Opening { incoming, slot } = opening;
        let conn = match timeout(self.limits.handshake_timeout, incoming).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => {
                debug!(error = %e, "mesh.iroh: inbound handshake failed");
                return None;
            }
            Err(_) => {
                debug!("mesh.iroh: inbound handshake timed out");
                return None;
            }
        };
        drop(slot);
        let peer = PeerId::from_public_key_bytes(conn.remote_id().as_bytes());
        if !self.admits(&peer) {
            debug!(%peer, "mesh.iroh: peer is not allowed, closing");
            conn.close(CLOSE_NOT_ALLOWED.into(), b"entangle: peer not allowed");
            return None;
        }
        let Some((_, established)) = self.established.iter().find(|(a, _)| a == conn.alpn()) else {
            // The TLS layer only negotiates configured ALPNs, so this is
            // unreachable in practice; close, never guess.
            conn.close(CLOSE_BAD_ALPN.into(), b"entangle: unsupported alpn");
            return None;
        };
        let slot = established.try_take(
            peer,
            self.limits.max_connections,
            self.limits.max_connections_per_peer,
        );
        let Some(slot) = slot else {
            debug!(
                %peer,
                alpn = %String::from_utf8_lossy(conn.alpn()),
                "mesh.iroh: connection limit reached, closing"
            );
            conn.close(CLOSE_BUSY.into(), b"entangle: busy");
            return None;
        };
        crate::transport::open_window(&conn, self.receive_window);
        Some(Admitted { conn, slot })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_count_in_total_and_per_key_and_return_on_drop() {
        let counts: Arc<Counts<u8>> = Arc::default();
        let first = counts.try_take(1, 3, 2).expect("first");
        let _second = counts.try_take(1, 3, 2).expect("second");
        assert!(counts.try_take(1, 3, 2).is_none(), "per-key limit");
        let _other = counts.try_take(2, 3, 2).expect("another key");
        assert!(counts.try_take(3, 3, 2).is_none(), "total limit");
        drop(first);
        assert_eq!(counts.lock().total, 2);
        assert!(counts.try_take(3, 3, 2).is_some(), "a freed slot is usable");
    }

    #[test]
    fn one_ipv6_network_is_one_source_and_mapped_v4_is_v4() {
        let of = |s: &str| Source::of(&IncomingAddr::Ip(s.parse().expect("addr")));
        assert!(of("[2001:db8:1:2::1]:1") == of("[2001:db8:1:2:ffff::9]:2"));
        assert!(of("[2001:db8:1:2::1]:1") != of("[2001:db8:1:3::1]:1"));
        assert!(of("192.0.2.1:1") == of("[::ffff:192.0.2.1]:2"));
        assert!(of("192.0.2.1:1") != of("192.0.2.2:1"));
    }
}
