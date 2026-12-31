//! Addresses, as the network rules of plugins and agents see them: the
//! classes of [`entangle_types::net`] and [`is_own_address`], which needs a
//! socket and therefore cannot live there. The wasm host and the egress proxy
//! of subprocesses use the same functions.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub use entangle_types::net::{canonical, classify, AddrClass, METADATA_V4, METADATA_V6};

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
