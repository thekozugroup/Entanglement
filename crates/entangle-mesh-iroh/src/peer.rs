//! Peer descriptors and the operator-facing "long address" format.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use entangle_types::peer_id::PeerId;
use iroh::{RelayMode, RelayUrl};

use crate::error::MeshIrohError;

/// How long the lookup of one host name may delay a dial that has another
/// address to try.
const LOOKUP_LIMIT: Duration = Duration::from_secs(3);

/// Where a peer listens: an IP address, or a host name that is looked up each
/// time the peer is dialled, so it may change its address.
///
/// The name decides only where the packets go. Who answers is checked against
/// the peer's public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostAddr {
    /// An IPv4 or IPv6 address and a port.
    Ip(SocketAddr),
    /// A host name and a port.
    Name {
        /// The name, as written.
        host: String,
        /// The UDP port.
        port: u16,
    },
}

impl HostAddr {
    /// The port.
    pub const fn port(&self) -> u16 {
        match self {
            Self::Ip(a) => a.port(),
            Self::Name { port, .. } => *port,
        }
    }

    /// The IP addresses to dial. Fails if a name does not resolve.
    pub async fn resolve(&self) -> std::io::Result<Vec<SocketAddr>> {
        match self {
            Self::Ip(a) => Ok(vec![*a]),
            Self::Name { host, port } => {
                let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                    .await?
                    .collect();
                if found.is_empty() {
                    return Err(std::io::Error::other("the name has no address"));
                }
                Ok(found)
            }
        }
    }
}

impl From<SocketAddr> for HostAddr {
    fn from(addr: SocketAddr) -> Self {
        Self::Ip(addr)
    }
}

impl fmt::Display for HostAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(a) => a.fmt(f),
            Self::Name { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

impl std::str::FromStr for HostAddr {
    type Err = MeshIrohError;

    /// `192.0.2.7:41641`, `[2001:db8::7]:41641` or `host.example:41641`.
    fn from_str(s: &str) -> Result<Self, MeshIrohError> {
        if let Ok(addr) = s.parse::<SocketAddr>() {
            return Ok(Self::Ip(addr));
        }
        let bad = || {
            MeshIrohError::BadNodeAddr(
                "addr must be host:port (an IPv4 address, an IPv6 address in [brackets] or a \
                 host name)",
            )
        };
        let (host, port) = s.rsplit_once(':').ok_or_else(bad)?;
        let port: u16 = port.parse().map_err(|_| bad())?;
        if !is_host_name(host) {
            return Err(bad());
        }
        Ok(Self::Name {
            host: host.to_owned(),
            port,
        })
    }
}

/// Whether `s` can be looked up as a host name. A name that ends in a number
/// is a mistyped IPv4 address (`192.0.2.300`), not a name.
fn is_host_name(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let last = s.rsplit('.').next().unwrap_or_default();
    s.len() <= 253 && s.split('.').all(label) && !last.bytes().all(|b| b.is_ascii_digit())
}

/// A dialable peer: cryptographic identity plus reachability hints.
///
/// # Why the raw public key is carried
///
/// [`PeerId`] is `BLAKE3(pubkey)[..16]` — a *fingerprint*, and therefore not
/// invertible. QUIC needs the actual 32-byte Ed25519 public key to
/// authenticate the peer, so a descriptor that carried only the `PeerId`
/// could be compared but never dialled. Both are kept, and `peer_id` is
/// always derived from `public_key` (see [`IrohPeer::new`]) so they cannot
/// disagree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrohPeer {
    /// Entanglement peer id, derived from `public_key`.
    pub peer_id: PeerId,
    /// The peer's raw Ed25519 public key — also its iroh `EndpointId`.
    pub public_key: [u8; 32],
    /// Last-known reachable address.
    pub addr: HostAddr,
    /// Further address hints (other interfaces, previously seen paths).
    pub extra_addrs: Vec<HostAddr>,
    /// The relay the peer is connected to. It carries the traffic while no
    /// direct path works. `None`: direct paths only.
    pub relay: Option<RelayUrl>,
}

impl IrohPeer {
    /// Build a descriptor from a public key and a reachability hint.
    pub fn new(public_key: [u8; 32], addr: SocketAddr) -> Self {
        Self {
            peer_id: PeerId::from_public_key_bytes(&public_key),
            public_key,
            addr: addr.into(),
            extra_addrs: Vec::new(),
            relay: None,
        }
    }

    /// The address `sent` that the device `peer_id` gave as its own, if this
    /// node may use it: it has the key of that device, names an IP address and
    /// not a host that this node would look up, and names a relay that
    /// `relay_urls` allows ([`relay_allowed`]).
    ///
    /// An address that the operator wrote needs none of this.
    pub fn sent_by(peer_id: PeerId, sent: &str, relay_urls: &[RelayUrl]) -> Option<Self> {
        let given = parse_node_addr(sent).ok()?;
        let usable = given.peer_id == peer_id
            && matches!(given.addr, HostAddr::Ip(_))
            && relay_allowed(relay_urls, given.relay.as_ref()?);
        usable.then_some(given)
    }

    /// Say which relay the peer is connected to.
    #[must_use]
    pub fn with_relay(mut self, relay: RelayUrl) -> Self {
        self.relay = Some(relay);
        self
    }

    /// Add another address hint. All hints are raced when dialling.
    #[must_use]
    pub fn with_addr(mut self, addr: impl Into<HostAddr>) -> Self {
        self.add_addr(addr.into());
        self
    }

    fn add_addr(&mut self, addr: HostAddr) {
        if addr != self.addr && !self.extra_addrs.contains(&addr) {
            self.extra_addrs.push(addr);
        }
    }

    /// Add what `other`, another address of the same peer, says. A relay
    /// that is already known stays.
    pub fn merge(&mut self, other: Self) {
        self.add_addr(other.addr);
        for addr in other.extra_addrs {
            self.add_addr(addr);
        }
        if self.relay.is_none() {
            self.relay = other.relay;
        }
    }

    /// The addresses that are IP addresses, primary first. A host name is left
    /// out; [`IrohPeer::resolve_addrs`] looks it up.
    pub fn addrs(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        std::iter::once(&self.addr)
            .chain(&self.extra_addrs)
            .filter_map(|a| match a {
                HostAddr::Ip(a) => Some(*a),
                HostAddr::Name { .. } => None,
            })
    }

    /// The IP addresses to dial, primary first. A host name that does not
    /// resolve is an error only if there is no other address; with another
    /// one its lookup may take 3 s.
    pub async fn resolve_addrs(&self) -> std::io::Result<Vec<SocketAddr>> {
        if self.extra_addrs.is_empty() {
            return self.addr.resolve().await;
        }
        let mut out = Vec::new();
        let mut failed = None;
        for addr in std::iter::once(&self.addr).chain(&self.extra_addrs) {
            match tokio::time::timeout(LOOKUP_LIMIT, addr.resolve()).await {
                Ok(Ok(found)) => out.extend(found),
                Ok(Err(e)) => failed = Some(e),
                Err(_) => failed = Some(std::io::ErrorKind::TimedOut.into()),
            }
        }
        match failed {
            Some(e) if out.is_empty() => Err(e),
            _ => Ok(out),
        }
    }

    /// Render as `<pubkey-hex>@<host>:<port>[?relay=<url>]` using the primary
    /// address.
    pub fn to_node_addr(&self) -> String {
        let address = format!("{}@{}", hex::encode(self.public_key), self.addr);
        match &self.relay {
            Some(relay) => add_relay(&address, relay),
            None => address,
        }
    }
}

/// `address` with the relay its owner is connected to:
/// `<address>?relay=<url>`.
pub(crate) fn add_relay(address: &str, relay: &RelayUrl) -> String {
    format!("{address}?relay={relay}")
}

/// Parse the URL of a relay server: `https://`, or `http://` for one without
/// a certificate. The URL is shown and passed on as part of an address, so
/// one that carries credentials is refused.
pub fn parse_relay_url(s: &str) -> Result<RelayUrl, MeshIrohError> {
    let url: RelayUrl = s
        .parse()
        .map_err(|_| MeshIrohError::BadNodeAddr("the relay is not a URL"))?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        return Err(MeshIrohError::BadNodeAddr(
            "the relay URL must start with https:// (or http://) and name a host",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(MeshIrohError::BadNodeAddr(
            "the relay URL must not contain a user name or password",
        ));
    }
    Ok(url)
}

/// The public relays of n0, the company behind iroh: what
/// [`crate::MeshIrohConfig::relay_urls`] means when it is empty.
pub fn public_relays() -> Vec<RelayUrl> {
    RelayMode::Default.relay_map().urls()
}

/// Whether a node with these `relay_urls` may use `relay`, which another
/// device named: it is one of them or, if there are none, one of
/// [`public_relays`]. The whole URL is compared.
pub fn relay_allowed(relay_urls: &[RelayUrl], relay: &RelayUrl) -> bool {
    if relay_urls.is_empty() {
        return RelayMode::Default.relay_map().contains(relay);
    }
    relay_urls.contains(relay)
}

/// Render a `<pubkey-hex>@<host>:<port>` long address.
///
/// [`parse_node_addr`] reads it back.
pub fn format_node_addr(public_key: &[u8; 32], addr: SocketAddr) -> String {
    format!("{}@{}", hex::encode(public_key), addr)
}

/// Parse a `<pubkey_hex>@<host>:<port>` reference into an [`IrohPeer`].
/// `host` is an IPv4 address, an IPv6 address in brackets or a host name.
/// `?relay=<url>` may follow, for a peer that is connected to a relay.
///
/// This is the operator-facing form printed by `entangle mesh peers` and
/// accepted by `entangle mesh trust <node-addr>`. Spec §6.1 calls it the
/// "long address" — it bundles the cryptographic identity (the full Ed25519
/// public key, which is also the iroh `EndpointId`) with a reachability hint.
pub fn parse_node_addr(s: &str) -> Result<IrohPeer, MeshIrohError> {
    let (id_hex, addr_str) = s
        .split_once('@')
        .ok_or(MeshIrohError::BadNodeAddr("missing '@' separator"))?;
    if id_hex.len() != 64 {
        return Err(MeshIrohError::BadNodeAddr(
            "peer id hex must be 64 chars (32 bytes)",
        ));
    }
    let mut bytes = [0u8; 32];
    for (i, chunk) in id_hex.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| MeshIrohError::BadNodeAddr("non-ASCII in peer id"))?;
        bytes[i] = u8::from_str_radix(pair, 16)
            .map_err(|_| MeshIrohError::BadNodeAddr("invalid hex digit in peer id"))?;
    }
    let (addr_str, relay) = match addr_str.split_once('?') {
        None => (addr_str, None),
        Some((addr, option)) => {
            let url = option
                .strip_prefix("relay=")
                .ok_or(MeshIrohError::BadNodeAddr(
                    "after '?' only relay=<url> is known",
                ))?;
            (addr, Some(parse_relay_url(url)?))
        }
    };
    let addr: HostAddr = addr_str.parse()?;
    Ok(IrohPeer {
        peer_id: PeerId::from_public_key_bytes(&bytes),
        public_key: bytes,
        addr,
        extra_addrs: Vec::new(),
        relay,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_descriptor_round_trips_equality() {
        let a = IrohPeer::new([1; 32], "127.0.0.1:1000".parse().unwrap());
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn peer_id_is_derived_from_public_key() {
        let peer = IrohPeer::new([9; 32], "127.0.0.1:1".parse().unwrap());
        assert_eq!(peer.peer_id, PeerId::from_public_key_bytes(&[9; 32]));
    }

    #[test]
    fn parse_node_addr_round_trips_well_formed() {
        let hex = "a".repeat(64);
        let s = format!("{hex}@10.0.0.1:7777");
        let peer = parse_node_addr(&s).expect("parse must succeed");
        assert_eq!(peer.addr.port(), 7777);
        assert_eq!(peer.public_key, [0xaa; 32], "every nibble 'a' = byte 0xaa");
        assert_eq!(
            peer.peer_id,
            PeerId::from_public_key_bytes(&[0xaa; 32]),
            "peer id must be the BLAKE3-16 of the parsed key"
        );
    }

    #[test]
    fn format_and_parse_are_inverses() {
        let key = [0x3c; 32];
        let addr: SocketAddr = "192.168.1.9:41641".parse().unwrap();
        let rendered = format_node_addr(&key, addr);
        let parsed = parse_node_addr(&rendered).expect("must round-trip");
        assert_eq!(parsed.public_key, key);
        assert_eq!(parsed.addr, addr.into());
        assert_eq!(parsed.to_node_addr(), rendered);
    }

    #[test]
    fn ipv6_long_address_round_trips() {
        let key = [0x11; 32];
        let addr: SocketAddr = "[::1]:4242".parse().unwrap();
        let parsed = parse_node_addr(&format_node_addr(&key, addr)).expect("must round-trip");
        assert_eq!(parsed.addr, addr.into());
    }

    #[test]
    fn a_host_name_is_kept_as_written() {
        let key = "3c".repeat(32);
        for host in ["studio.example", "studio", "studio.local.", "my_box-2.lan"] {
            let text = format!("{key}@{host}:41641");
            let peer = parse_node_addr(&text).unwrap_or_else(|e| panic!("{host}: {e}"));
            assert_eq!(
                peer.addr,
                HostAddr::Name {
                    host: host.into(),
                    port: 41641
                }
            );
            assert_eq!(peer.addr.port(), 41641);
            assert_eq!(peer.to_node_addr(), text);
        }
    }

    #[test]
    fn what_is_neither_an_address_nor_a_host_name_is_refused() {
        let key = "3c".repeat(32);
        for host in [
            "192.0.2.300:1",
            "192.0.2:1",
            "::1:4242",
            "studio.example",
            "studio.example:",
            "studio.example:70000",
            ":41641",
            "a..b:1",
            "-a:1",
            "a b:1",
            "http://studio:1",
            "user@studio:1",
        ] {
            let err = parse_node_addr(&format!("{key}@{host}")).expect_err(host);
            assert!(matches!(err, MeshIrohError::BadNodeAddr(_)), "{host}");
        }
    }

    #[test]
    fn a_long_address_can_name_a_relay() {
        let text = format!(
            "{}@studio.example:41641?relay=https://relay.example/",
            "3c".repeat(32)
        );
        let peer = parse_node_addr(&text).unwrap();
        assert_eq!(
            peer.relay,
            Some(parse_relay_url("https://relay.example").unwrap())
        );
        assert_eq!(peer.to_node_addr(), text);

        for bad in [
            "?relay=",
            "?relay=relay.example",
            "?relay=ftp://relay.example",
            "?relay=https://user:secret@relay.example",
            "?other=https://relay.example",
            "?",
        ] {
            let text = format!("{}@192.0.2.7:41641{bad}", "3c".repeat(32));
            let err = parse_node_addr(&text).expect_err(bad);
            assert!(matches!(err, MeshIrohError::BadNodeAddr(_)), "{bad}");
            assert!(!err.to_string().contains("secret"));
        }
    }

    #[tokio::test]
    async fn extra_addrs_are_deduped_and_ordered() {
        let base: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let peer = IrohPeer::new([2; 32], base)
            .with_addr(other)
            .with_addr(other)
            .with_addr(base);
        assert_eq!(peer.resolve_addrs().await.unwrap(), [base, other]);
    }

    /// Without `relay_urls` only the public relays may be used, whatever
    /// another device names.
    #[test]
    fn an_address_that_a_device_sent_names_an_allowed_relay_and_an_ip() {
        let key = [7u8; 32];
        let id = PeerId::from_public_key_bytes(&key);
        let own = [parse_relay_url("https://relay.example").unwrap()];
        let public = public_relays();
        assert!(!public.is_empty());
        let sent =
            |host: &str, relay: &str| format!("{}@{host}:41641?relay={relay}", hex::encode(key));
        let used = |sent: &str, urls: &[RelayUrl]| IrohPeer::sent_by(id, sent, urls).is_some();
        for relay in &public {
            let sent = sent("192.0.2.1", relay.as_str());
            assert!(used(&sent, &[]), "{relay}");
            assert!(!used(&sent, &own), "{relay}");
            assert_eq!(
                IrohPeer::sent_by(id, &sent, &[]).unwrap().to_node_addr(),
                sent
            );
            let http = sent.replace("https://", "http://");
            assert!(!used(&http, &[]), "{http}");
            let port = format!("{}:444/", sent.trim_end_matches('/'));
            assert!(!used(&port, &[]), "{port}");
        }
        for relay in [
            "https://relay.example/",
            "http://relay.example/",
            "http://127.0.0.1:8080/",
            "http://169.254.169.254/",
            "https://192.168.1.1/",
        ] {
            assert!(!used(&sent("192.0.2.1", relay), &[]), "{relay}");
        }
        let listed = sent("192.0.2.1", "https://relay.example/");
        assert!(used(&listed, &own));
        assert!(!used(&sent("host.example", "https://relay.example/"), &own));
        assert!(!used(listed.split('?').next().unwrap(), &own), "no relay");
        let other = PeerId::from_public_key_bytes(&[8; 32]);
        assert_eq!(IrohPeer::sent_by(other, &listed, &own), None);
        assert_eq!(IrohPeer::sent_by(id, "nonsense", &own), None);
    }

    #[tokio::test]
    async fn another_entry_for_a_peer_adds_its_address_and_relay() {
        let entry = |rest: &str| parse_node_addr(&format!("{}@{rest}", "3c".repeat(32))).unwrap();
        let mut peer = entry("nothing.invalid:1");
        assert!(peer.resolve_addrs().await.is_err());
        peer.merge(entry("127.0.0.1:2?relay=https://relay.example"));
        peer.merge(entry("127.0.0.1:2?relay=https://other.example"));
        assert_eq!(peer.extra_addrs, ["127.0.0.1:2".parse().unwrap()]);
        assert_eq!(
            peer.relay,
            entry("127.0.0.1:2?relay=https://relay.example").relay
        );
        assert_eq!(
            peer.resolve_addrs().await.unwrap(),
            ["127.0.0.1:2".parse().unwrap()],
            "a name without an address does not stop the dial"
        );
    }

    #[test]
    fn parse_node_addr_rejects_missing_at() {
        let err = parse_node_addr("abcdef").expect_err("must error");
        assert!(matches!(err, MeshIrohError::BadNodeAddr(_)));
        assert!(err.to_string().contains("ENTANGLE-E0631"));
    }

    #[test]
    fn parse_node_addr_rejects_short_hex() {
        let err = parse_node_addr("abcd@127.0.0.1:1").expect_err("must error");
        assert!(matches!(err, MeshIrohError::BadNodeAddr(_)));
    }

    #[test]
    fn parse_node_addr_rejects_bad_addr() {
        let hex = "0".repeat(64);
        let err = parse_node_addr(&format!("{hex}@not-an-addr")).expect_err("must error");
        assert!(matches!(err, MeshIrohError::BadNodeAddr(_)));
    }

    #[test]
    fn parse_node_addr_rejects_non_hex() {
        let err =
            parse_node_addr(&format!("{}@127.0.0.1:1", "z".repeat(64))).expect_err("must error");
        assert!(matches!(err, MeshIrohError::BadNodeAddr(_)));
    }
}
