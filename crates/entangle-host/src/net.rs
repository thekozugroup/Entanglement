//! Network rules a wasm plugin's `net.*` grants realise (`wasi:sockets`).
//!
//! The wasm host enforces them through wasmtime-wasi's `socket_addr_check`,
//! which sees every address a guest binds, connects or sends to:
//!
//! - **`net.lan`** — destinations whose address is on the LAN:
//!   RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), IPv6 unique-local
//!   (`fc00::/7`), IPv6 link-local (`fe80::/10`) and the deprecated
//!   site-local `fec0::/10`. **Loopback is
//!   not LAN**: a plugin never reaches the daemon's own services
//!   (`127.0.0.0/8`, `::1`) through a network grant — **nor the host's own
//!   addresses** ([`is_own_address`]: any address assigned to one of its
//!   interfaces, so a service bound to every interface is not reachable
//!   through the host's LAN address either), **nor the ranges in which
//!   clouds serve instance metadata**, which hands out the machine's cloud
//!   credentials: all of IPv4 link-local (`169.254/16`) and the IPv6 ranges
//!   that [`entangle_types::net`] names. Tailscale's `fd7a:115c:a1e0::/48` is
//!   refused like its IPv4 range, which is part of CGNAT.
//! - **`net.wan`** — destinations in the grant's allowlist only. Hostnames
//!   are resolved by the host when the instance is created (see
//!   [`crate::capability`]) and the instance may connect to exactly those
//!   addresses, on the listed port (or any port when the entry has none).
//!   An allowlisted name that resolves to a LAN, loopback or other
//!   non-public address is **not** reachable through `net.wan` (that is
//!   what DNS rebinding / SSRF would exploit); reaching LAN hosts needs
//!   `net.lan`.
//! - Everything else is refused: unspecified, multicast, broadcast,
//!   CGNAT (`100.64/10`), documentation and other special-purpose ranges.
//!   IPv4-mapped (`::ffff:a.b.c.d`) and NAT64 (`64:ff9b::/96`) IPv6
//!   addresses are judged by the IPv4 address they carry. Other forms that
//!   carry one (6to4, Teredo, NAT64 for local use) are refused. A NAT64
//!   prefix from an operator's own global range cannot be recognised.
//!
//! Plugins are clients: a TCP `bind` (listening) is always refused; a UDP
//! socket may bind only an ephemeral port on the unspecified address, which
//! WASI requires before sending, and receives only datagrams whose source
//! these rules would let it send to (see `crate::udp_inbound`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use wasmtime_wasi::sockets::SocketAddrUse;

pub use entangle_types::net::{canonical, classify, AddrClass};

/// The function the rules use to classify an address. Production always
/// uses [`classify`]; see
/// [`CapabilityContext::with_address_classifier`](crate::capability::CapabilityContext::with_address_classifier).
pub type Classifier = fn(IpAddr) -> AddrClass;

/// `true` when `addr`'s IP is one of this host's own non-loopback
/// addresses — assigned to one of its interfaces, so a connection to it
/// reaches the daemon's host (over loopback, past any inbound firewall)
/// rather than another machine.
///
/// Decided by asking the kernel which source address it would use to reach
/// `addr`: a UDP `connect`, which sends nothing. For one of the host's own
/// addresses that is the address itself (or a loopback address); for any
/// other host it is the address of the outgoing interface. Loopback
/// destinations return `false` — they are [`AddrClass::Loopback`] and never
/// reachable anyway. Fails closed: when no socket can be opened to ask, the
/// address counts as the host's own — except an IPv6 address on a host with
/// no IPv6 stack, which cannot be one of its addresses.
pub fn is_own_address(addr: SocketAddr) -> bool {
    let ip = canonical(addr.ip());
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    let port = addr.port().max(1);
    let (to, bind): (SocketAddr, SocketAddr) = match (ip, addr) {
        (IpAddr::V6(v6), SocketAddr::V6(orig)) => (
            SocketAddr::V6(std::net::SocketAddrV6::new(
                v6,
                port,
                orig.flowinfo(),
                orig.scope_id(),
            )),
            (Ipv6Addr::UNSPECIFIED, 0).into(),
        ),
        (IpAddr::V6(v6), _) => (
            SocketAddr::new(IpAddr::V6(v6), port),
            (Ipv6Addr::UNSPECIFIED, 0).into(),
        ),
        (IpAddr::V4(v4), _) => (
            SocketAddr::new(IpAddr::V4(v4), port),
            (Ipv4Addr::UNSPECIFIED, 0).into(),
        ),
    };
    let probe = match std::net::UdpSocket::bind(bind) {
        Ok(probe) => probe,
        // An IPv6 socket cannot be opened but an IPv4 one can: the host has
        // no IPv6 stack, so no IPv6 address of its own (and the guest's
        // connect fails the same way).
        Err(_) if to.is_ipv6() && std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).is_ok() => {
            return false;
        }
        Err(_) => return true,
    };
    if probe.connect(to).is_err() {
        // No route to it: certainly not one of this host's addresses.
        return false;
    }
    match probe.local_addr() {
        Ok(src) => {
            let src = canonical(src.ip());
            src == ip || src.is_loopback()
        }
        Err(_) => true,
    }
}

/// One resolved `net.wan` allowlist entry: an exact address and an optional
/// port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WanTarget {
    /// The allowed address (canonical form, see [`canonical`]).
    pub ip: IpAddr,
    /// The allowed port; `None` allows every port.
    pub port: Option<u16>,
}

/// The socket rules realised from a plugin's `net.*` grants.
#[derive(Debug, Clone)]
pub struct NetRules {
    /// `net.lan` granted.
    pub lan: bool,
    /// `net.wan` granted (even if no allowlisted name resolved).
    pub wan: bool,
    /// The resolved `net.wan` allowlist.
    pub wan_targets: Vec<WanTarget>,
    /// Address classification; [`classify`] outside tests.
    pub classify: Classifier,
    /// Whether a destination is one of this host's own addresses (refused
    /// whatever its class); [`is_own_address`] outside tests.
    pub own_address: fn(SocketAddr) -> bool,
}

impl Default for NetRules {
    fn default() -> Self {
        Self {
            lan: false,
            wan: false,
            wan_targets: Vec::new(),
            classify,
            own_address: is_own_address,
        }
    }
}

/// Which grant justified an allowed socket address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// Allowed by `net.lan`.
    Lan,
    /// Allowed by `net.wan`.
    Wan,
    /// A local ephemeral UDP bind, needed by either grant.
    LocalBind,
}

impl NetRules {
    /// `true` when any network grant exists: TCP, UDP and DNS are enabled
    /// only then.
    pub fn any(&self) -> bool {
        self.lan || self.wan
    }

    /// Decide one socket use. `Some(via)` names the grant that allows it;
    /// `None` refuses it.
    pub fn check(&self, addr: SocketAddr, use_: SocketAddrUse) -> Option<Via> {
        if !self.any() {
            return None;
        }
        match use_ {
            // Plugins are clients: no listening sockets.
            SocketAddrUse::TcpBind => None,
            // WASI requires an explicit UDP bind before sending; allow only
            // an ephemeral port on the unspecified address.
            SocketAddrUse::UdpBind => {
                (addr.ip().is_unspecified() && addr.port() == 0).then_some(Via::LocalBind)
            }
            SocketAddrUse::TcpConnect
            | SocketAddrUse::UdpConnect
            | SocketAddrUse::UdpOutgoingDatagram => {
                if addr.port() == 0 {
                    return None;
                }
                let ip = canonical(addr.ip());
                let via = match (self.classify)(ip) {
                    AddrClass::Lan if self.lan => Some(Via::Lan),
                    AddrClass::Wan if self.wan => self
                        .wan_targets
                        .iter()
                        .any(|t| t.ip == ip && t.port.is_none_or(|p| p == addr.port()))
                        .then_some(Via::Wan),
                    _ => None,
                };
                // Whatever the class says, never the daemon's own host.
                via.filter(|_| !(self.own_address)(addr))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn no_grant_refuses_everything() {
        let r = NetRules::default();
        for (a, u) in [
            ("10.0.0.1:80", SocketAddrUse::TcpConnect),
            ("0.0.0.0:0", SocketAddrUse::UdpBind),
            ("8.8.8.8:53", SocketAddrUse::UdpOutgoingDatagram),
        ] {
            assert_eq!(r.check(sa(a), u), None, "{a}");
        }
    }

    #[test]
    fn lan_grant_allows_lan_only_and_never_loopback() {
        let r = NetRules {
            lan: true,
            ..NetRules::default()
        };
        let connect = SocketAddrUse::TcpConnect;
        assert_eq!(r.check(sa("192.168.1.2:22"), connect), Some(Via::Lan));
        assert_eq!(r.check(sa("[fe80::1]:22"), connect), Some(Via::Lan));
        assert_eq!(
            r.check(sa("10.1.2.3:53"), SocketAddrUse::UdpOutgoingDatagram),
            Some(Via::Lan)
        );
        for a in [
            "127.0.0.1:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "8.8.8.8:53",
            "203.0.113.1:80",
            "100.100.100.100:53",
            "192.168.1.2:0",
        ] {
            assert_eq!(r.check(sa(a), connect), None, "{a}");
        }
        // Clients only.
        assert_eq!(r.check(sa("0.0.0.0:8080"), SocketAddrUse::TcpBind), None);
        assert_eq!(r.check(sa("0.0.0.0:0"), SocketAddrUse::TcpBind), None);
        assert_eq!(
            r.check(sa("0.0.0.0:0"), SocketAddrUse::UdpBind),
            Some(Via::LocalBind)
        );
        assert_eq!(r.check(sa("0.0.0.0:5353"), SocketAddrUse::UdpBind), None);
        assert_eq!(r.check(sa("192.168.1.9:0"), SocketAddrUse::UdpBind), None);
    }

    #[test]
    fn wan_grant_allows_exactly_the_allowlist() {
        let r = NetRules {
            wan: true,
            wan_targets: vec![
                WanTarget {
                    ip: ip("8.8.8.8"),
                    port: Some(443),
                },
                WanTarget {
                    ip: ip("2606:4700:4700::1111"),
                    port: None,
                },
            ],
            ..NetRules::default()
        };
        let c = SocketAddrUse::TcpConnect;
        assert_eq!(r.check(sa("8.8.8.8:443"), c), Some(Via::Wan));
        assert_eq!(r.check(sa("[::ffff:8.8.8.8]:443"), c), Some(Via::Wan));
        assert_eq!(r.check(sa("8.8.8.8:80"), c), None);
        assert_eq!(r.check(sa("8.8.4.4:443"), c), None);
        assert_eq!(r.check(sa("[2606:4700:4700::1111]:853"), c), Some(Via::Wan));
        // No LAN through a WAN grant, even if (hypothetically) allowlisted.
        let r = NetRules {
            wan: true,
            wan_targets: vec![WanTarget {
                ip: ip("10.0.0.5"),
                port: None,
            }],
            ..NetRules::default()
        };
        assert_eq!(r.check(sa("10.0.0.5:443"), c), None);
    }
}
