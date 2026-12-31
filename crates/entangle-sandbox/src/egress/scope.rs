//! Which destinations a subprocess may reach, and what was refused.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use entangle_types::capability::NetHost;

use super::EgressError;
use crate::net::{canonical, classify, is_own_address, AddrClass};

/// The destinations a subprocess was granted. Empty by default: nothing is
/// reachable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressScope {
    /// Addresses in private networks (`net.lan`). Allows IP addresses, never
    /// a name by itself.
    pub lan: bool,
    /// Names and addresses.
    pub hosts: Vec<EgressHost>,
}

/// One allowed host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressHost {
    /// Name, address or wildcard, with an optional port.
    pub host: NetHost,
    /// Whether the host may have an address in a private network. Set only
    /// for a name or address that the user wrote out: whoever controls the
    /// DNS of a wildcard's domain could point it at any host of the LAN.
    pub allow_private: bool,
}

impl EgressHost {
    /// A host that must have a public address.
    pub fn public(host: NetHost) -> Self {
        Self {
            host,
            allow_private: false,
        }
    }

    /// An entry that the user wrote (`--allow-host`, `[agent] allow_hosts`):
    /// `host[:port]`, without a port for every port. The host is a name, an
    /// address or `*.<name>`.
    pub fn for_user(entry: &str) -> Result<Self, EgressError> {
        let refuse = |reason: &str| {
            Err(EgressError::InvalidEntry {
                entry: entry.to_owned(),
                reason: reason.to_owned(),
            })
        };
        if entry.contains('/') {
            return refuse("write the host alone, without a scheme or a path");
        }
        // `u16` parses a leading plus sign.
        if entry.contains('+') {
            return refuse("port must be a number in 1..=65535");
        }
        let host: NetHost = match entry.parse() {
            Ok(host) => host,
            Err(e) => {
                let e: entangle_types::capability::NetHostError = e;
                return refuse(&e.reason);
            }
        };
        if host.host() == "*" {
            return refuse("it would allow every host; use `--net open` for that");
        }
        let name = host.host();
        if let Some(ip) = host.ip() {
            return match judge(ip, classify) {
                Ok(_) => Ok(Self {
                    host,
                    allow_private: true,
                }),
                Err(reason) => refuse(&format!("{reason}; such an address is never allowed")),
            };
        }
        if is_localhost(name) {
            return refuse(
                "the sandbox has its own loopback interface, so services of this machine are \
                 not reachable by that name",
            );
        }
        if last_label_is_numeric(name) {
            return refuse("this is neither a name nor a complete address");
        }
        Ok(Self {
            allow_private: !host.is_wildcard(),
            host,
        })
    }
}

fn is_localhost(name: &str) -> bool {
    name == "localhost" || name.ends_with(".localhost")
}

/// `127.1` and `10.0.0` are addresses to the C library.
fn last_label_is_numeric(name: &str) -> bool {
    name.rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}

/// Why a destination was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusalReason {
    /// The host or the port is not in the scope.
    NotAllowed,
    /// An allowed name has an address in a private network.
    Private,
    /// A loopback address or `localhost`.
    Loopback,
    /// One of this host's own addresses.
    OwnAddress,
    /// A link-local address.
    LinkLocal,
    /// The metadata service of a cloud provider.
    Metadata,
    /// An unspecified, multicast or otherwise reserved address.
    Reserved,
    /// Not a host name or address with a port.
    Malformed,
}

impl std::fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotAllowed => "not on the list of allowed hosts",
            Self::Private => "the name has an address in a private network",
            Self::Loopback => "a loopback address",
            Self::OwnAddress => "an address of this machine",
            Self::LinkLocal => "a link-local address",
            Self::Metadata => "a cloud metadata address",
            Self::Reserved => "a reserved address",
            Self::Malformed => "not a host name or address with a port",
        })
    }
}

/// The best-known metadata addresses, only to name the reason of a refusal.
/// [`classify`] refuses these and the ranges around them.
const METADATA_V4: [Ipv4Addr; 5] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 169, 253),
    Ipv4Addr::new(169, 254, 169, 123),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
];

/// See [`METADATA_V4`].
const METADATA_V6: [Ipv6Addr; 4] = [
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x253),
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x123),
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23),
];

/// `Lan` or `Wan`, or why the address is refused whatever the scope says.
fn judge(ip: IpAddr, classify: fn(IpAddr) -> AddrClass) -> Result<AddrClass, RefusalReason> {
    let ip = canonical(ip);
    let (metadata, link_local) = match ip {
        IpAddr::V4(v4) => (METADATA_V4.contains(&v4), v4.is_link_local()),
        IpAddr::V6(v6) => (METADATA_V6.contains(&v6), v6.is_unicast_link_local()),
    };
    if metadata {
        return Err(RefusalReason::Metadata);
    }
    if link_local {
        return Err(RefusalReason::LinkLocal);
    }
    match classify(ip) {
        AddrClass::Loopback => Err(RefusalReason::Loopback),
        AddrClass::Other => Err(RefusalReason::Reserved),
        class @ (AddrClass::Lan | AddrClass::Wan) => Ok(class),
    }
}

/// A destination that a client of the proxy asked for: a complete name or
/// an address, and a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Destination(NetHost);

impl Destination {
    /// Parse `host:port`; without a port `default_port` applies. One trailing
    /// dot of a name is dropped. `None` for anything else, also for user
    /// information, wildcards, names with `_` and incomplete addresses.
    pub(super) fn parse(authority: &str, default_port: Option<u16>) -> Option<Self> {
        if authority.contains('+') {
            return None;
        }
        let undotted = match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => {
                format!("{}:{port}", host.strip_suffix('.').unwrap_or(host))
            }
            Some(_) => authority.to_owned(),
            None => authority.strip_suffix('.').unwrap_or(authority).to_owned(),
        };
        let mut host: NetHost = undotted.parse().ok()?;
        if host.port().is_none() {
            // Without brackets the last group of an IPv6 address and a port
            // look the same.
            if authority.contains(':') && !authority.starts_with('[') {
                return None;
            }
            host = with_port(host.host(), default_port?)?;
        }
        if host.is_wildcard() || (host.ip().is_none() && last_label_is_numeric(host.host())) {
            return None;
        }
        Some(Self(host))
    }

    pub(super) fn from_ip(ip: IpAddr, port: u16) -> Option<Self> {
        with_port(&ip.to_string(), port).map(Self)
    }

    /// Lowercase name or address, IPv6 without brackets.
    pub(super) fn host(&self) -> &str {
        self.0.host()
    }

    pub(super) fn port(&self) -> u16 {
        self.0.port().unwrap_or_default()
    }

    pub(super) fn ip(&self) -> Option<IpAddr> {
        self.0.ip()
    }

    /// The value of a `Host` header for an `http://` request.
    pub(super) fn http_host(&self) -> String {
        let text = self.0.to_string();
        match text.strip_suffix(":80") {
            Some(host) if self.port() == 80 => host.to_owned(),
            _ => text,
        }
    }
}

fn with_port(host: &str, port: u16) -> Option<NetHost> {
    let text = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    text.parse().ok()
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// How an allowed destination is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Allowed {
    /// The address that was asked for.
    Address(IpAddr),
    /// A name, to be resolved; `private` allows an address in a private
    /// network.
    Name {
        /// See [`EgressHost::allow_private`].
        private: bool,
    },
}

impl EgressScope {
    /// Decide about a destination without any lookup, so that a name that is
    /// not allowed cannot carry data out in a DNS query.
    pub(super) fn check(
        &self,
        dest: &Destination,
        classify: fn(IpAddr) -> AddrClass,
    ) -> Result<Allowed, RefusalReason> {
        let port = dest.port();
        if let Some(ip) = dest.ip() {
            let class = judge(ip, classify)?;
            let listed = self
                .hosts
                .iter()
                .filter(|h| h.host.allows_port(port))
                .any(|h| match (h.host.ip(), h.host.host()) {
                    (Some(entry), _) => {
                        canonical(entry) == canonical(ip)
                            && (class == AddrClass::Wan || h.allow_private)
                    }
                    (None, "*") => class == AddrClass::Wan,
                    _ => false,
                });
            return if listed || (class == AddrClass::Lan && self.lan) {
                Ok(Allowed::Address(ip))
            } else {
                Err(RefusalReason::NotAllowed)
            };
        }
        if is_localhost(dest.host()) {
            return Err(RefusalReason::Loopback);
        }
        let mut entries = self
            .hosts
            .iter()
            .filter(|h| h.host.allows_port(port) && matches_name(h.host.host(), dest.host()))
            .peekable();
        if entries.peek().is_none() {
            return Err(RefusalReason::NotAllowed);
        }
        Ok(Allowed::Name {
            // With `net.lan` the address itself could be asked for.
            private: self.lan || entries.any(|h| h.allow_private && !h.host.is_wildcard()),
        })
    }
}

fn matches_name(entry: &str, name: &str) -> bool {
    match entry.strip_prefix('*') {
        Some(suffix) => name
            .strip_suffix(suffix)
            .is_some_and(|before| !before.is_empty()),
        None => entry == name,
    }
}

/// Resolves a name on the host; blocking.
pub type Resolver = Arc<dyn Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync>;

/// How addresses are judged and names are resolved; replaced in tests only.
#[derive(Clone)]
pub(crate) struct Rules {
    pub(super) classify: fn(IpAddr) -> AddrClass,
    pub(super) own_address: fn(SocketAddr) -> bool,
    pub(super) resolver: Resolver,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            classify,
            own_address: is_own_address,
            resolver: Arc::new(|name| {
                use std::net::ToSocketAddrs as _;
                Ok((name, 0).to_socket_addrs()?.map(|a| a.ip()).collect())
            }),
        }
    }
}

impl std::fmt::Debug for Rules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rules").finish_non_exhaustive()
    }
}

impl Rules {
    /// Whether an address that an allowed name was resolved to may be used.
    pub(super) fn check_resolved(&self, ip: IpAddr, private: bool) -> Result<(), RefusalReason> {
        match judge(ip, self.classify)? {
            AddrClass::Lan if !private => Err(RefusalReason::Private),
            _ => Ok(()),
        }
    }
}

/// A destination that was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// `host:port`, or `<malformed>`.
    pub destination: String,
    /// The reason of the first refusal.
    pub reason: RefusalReason,
    /// How often.
    pub count: u64,
}

impl Refused {
    /// The entry with which the user can allow this destination, if there is
    /// one.
    pub fn remedy(&self) -> Option<&str> {
        (self.reason == RefusalReason::NotAllowed
            && EgressHost::for_user(&self.destination).is_ok())
        .then_some(self.destination.as_str())
    }
}

/// What a proxy refused so far.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refusals {
    /// The destinations in the order of their first refusal, at most
    /// [`Refusals::MAX_ENTRIES`].
    pub entries: Vec<Refused>,
    /// All refusals, also those of destinations that are not in the list.
    pub total: u64,
}

impl Refusals {
    /// Destinations that are remembered one by one.
    pub const MAX_ENTRIES: usize = 100;

    /// `true` when destinations were refused that are not in the list.
    pub fn truncated(&self) -> bool {
        self.entries.iter().map(|e| e.count).sum::<u64>() < self.total
    }

    /// Count one refusal; `true` when it is the first of a destination that
    /// is now in the list.
    pub(super) fn record(&mut self, destination: String, reason: RefusalReason) -> bool {
        self.total += 1;
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.destination == destination)
        {
            e.count += 1;
            return false;
        }
        if self.entries.len() >= Self::MAX_ENTRIES {
            return false;
        }
        self.entries.push(Refused {
            destination,
            reason,
            count: 1,
        });
        true
    }
}
