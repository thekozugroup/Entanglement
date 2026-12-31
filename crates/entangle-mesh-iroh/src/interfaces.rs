//! The addresses at which other hosts can reach a socket that is bound to the
//! wildcard address.

use std::net::{IpAddr, SocketAddr, UdpSocket};

/// Most addresses named for one socket. A host with many container bridges
/// would otherwise fill the pairing screen.
const MAX_ADDRESSES: usize = 8;

/// The addresses another host may dial for a socket bound to `addr`.
///
/// `0.0.0.0` / `::` mean "listen on every interface"; nobody can dial them.
/// They are replaced by, in this order: the address this host uses towards the
/// internet, the tailnet addresses, the addresses of the other interfaces that
/// are up, and loopback for another process on this host. A concrete address
/// is returned unchanged.
///
/// Link-local addresses are left out: IPv6 ones need an interface scope that an
/// address string does not carry.
pub(crate) fn dialable(addr: SocketAddr) -> Vec<SocketAddr> {
    if !addr.ip().is_unspecified() {
        return vec![addr];
    }
    let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
    let up = interfaces
        .iter()
        .filter(|i| i.is_oper_up())
        .map(if_addrs::Interface::ip);
    expand(addr, default_source(addr.is_ipv6()), up)
}

fn expand(
    wildcard: SocketAddr,
    default: Option<IpAddr>,
    interfaces: impl Iterator<Item = IpAddr>,
) -> Vec<SocketAddr> {
    let mut others: Vec<IpAddr> = interfaces
        .filter(|ip| ip.is_ipv6() == wildcard.is_ipv6() && reaches_other_hosts(ip))
        .collect();
    others.sort_by_key(|ip| !is_tailnet(ip));

    let mut out: Vec<IpAddr> = Vec::new();
    for ip in default.into_iter().chain(others) {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out.truncate(MAX_ADDRESSES - 1);
    let loopback = if wildcard.is_ipv6() {
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    };
    if !out.contains(&loopback) {
        out.push(loopback);
    }
    out.into_iter()
        .map(|ip| SocketAddr::new(ip, wildcard.port()))
        .collect()
}

fn reaches_other_hosts(ip: &IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && match ip {
            IpAddr::V4(v4) => !v4.is_link_local(),
            IpAddr::V6(v6) => !v6.is_unicast_link_local(),
        }
}

/// Whether Tailscale gives out addresses like `ip`: `100.64.0.0/10` and
/// `fd7a:115c:a1e0::/48`. Used for the order only, because carriers use the
/// first range too.
fn is_tailnet(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(v4.octets(), [100, 64..=127, ..]),
        IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// The source address this host uses towards the internet, or `None` without a
/// default route.
///
/// `connect` on a UDP socket sends no packet: it asks the kernel which source
/// address it would use, so this needs no network access and cannot block.
fn default_source(want_v6: bool) -> Option<IpAddr> {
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
mod tests {
    use super::*;

    fn expanded(wildcard: &str, default: Option<&str>, interfaces: &[&str]) -> Vec<String> {
        expand(
            wildcard.parse().unwrap(),
            default.map(|ip| ip.parse().unwrap()),
            interfaces.iter().map(|ip| ip.parse().unwrap()),
        )
        .iter()
        .map(ToString::to_string)
        .collect()
    }

    #[test]
    fn the_tailnet_address_is_named_beside_the_default_route() {
        let interfaces = [
            "127.0.0.1",
            "172.17.0.1",
            "192.168.1.5",
            "100.101.102.103",
            "fd7a:115c:a1e0::5",
        ];
        assert_eq!(
            expanded("0.0.0.0:7", Some("192.168.1.5"), &interfaces),
            [
                "192.168.1.5:7",
                "100.101.102.103:7",
                "172.17.0.1:7",
                "127.0.0.1:7"
            ]
        );
        assert_eq!(
            expanded("[::]:7", None, &["2001:db8::5", "fd7a:115c:a1e0::5", "::1"]),
            ["[fd7a:115c:a1e0::5]:7", "[2001:db8::5]:7", "[::1]:7"]
        );
    }

    #[test]
    fn a_host_without_a_default_route_names_its_interfaces() {
        assert_eq!(
            expanded("0.0.0.0:7", None, &["10.0.0.4"]),
            ["10.0.0.4:7", "127.0.0.1:7"]
        );
        assert_eq!(expanded("0.0.0.0:7", None, &[]), ["127.0.0.1:7"]);
    }

    #[test]
    fn addresses_nobody_can_dial_are_left_out() {
        assert_eq!(
            expanded("0.0.0.0:7", None, &["0.0.0.0", "169.254.3.4", "127.0.0.2"]),
            ["127.0.0.1:7"]
        );
        assert_eq!(expanded("[::]:7", None, &["fe80::1", "::"]), ["[::1]:7"]);
    }

    #[test]
    fn the_number_of_addresses_is_limited_and_loopback_stays() {
        let bridges: Vec<String> = (0..40).map(|n| format!("172.18.{n}.1")).collect();
        let mut interfaces: Vec<&str> = bridges.iter().map(String::as_str).collect();
        interfaces.push("100.64.0.9");
        let out = expanded("0.0.0.0:7", Some("192.0.2.1"), &interfaces);
        assert_eq!(out.len(), MAX_ADDRESSES);
        assert_eq!(out[..2], ["192.0.2.1:7", "100.64.0.9:7"]);
        assert_eq!(out.last().unwrap(), "127.0.0.1:7");
    }

    #[test]
    fn tailnet_ranges_end_where_tailscale_says() {
        let tailnet = |ip: &str| is_tailnet(&ip.parse().unwrap());
        assert!(tailnet("100.64.0.0") && tailnet("100.127.255.255"));
        assert!(!tailnet("100.63.255.255") && !tailnet("100.128.0.0"));
        assert!(tailnet("fd7a:115c:a1e0::1") && !tailnet("fd7a:115c:a1e1::1"));
    }

    #[test]
    fn a_concrete_bind_is_unchanged() {
        let a: SocketAddr = "192.168.1.5:41641".parse().unwrap();
        assert_eq!(dialable(a), vec![a]);
    }

    #[test]
    fn a_wildcard_bind_names_addresses_of_this_host() {
        for wildcard in ["0.0.0.0:41641", "[::]:41641"] {
            let wildcard: SocketAddr = wildcard.parse().unwrap();
            let out = dialable(wildcard);
            assert!(out.last().unwrap().ip().is_loopback(), "{out:?}");
            for a in &out {
                assert!(!a.ip().is_unspecified(), "nobody can dial {a}");
                assert_eq!(a.is_ipv6(), wildcard.is_ipv6());
                assert_eq!(a.port(), 41641);
                // The kernel binds a socket only to an address of this host.
                // Loopback is named also where IPv6 is switched off.
                assert!(a.ip().is_loopback() || UdpSocket::bind((a.ip(), 0)).is_ok());
            }
        }
    }
}
