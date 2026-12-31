//! The networks this host is attached to, to tell which announced addresses
//! belong to the LAN a record came from.

use std::net::IpAddr;
use std::time::{Duration, Instant};

/// How long the interface list is reused. A list per record would let a flood
/// of records cause as many system calls.
const REUSE: Duration = Duration::from_secs(1);

/// An address of an interface with the length of its network prefix.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Net {
    pub(crate) index: u32,
    pub(crate) ip: IpAddr,
    pub(crate) prefix: u8,
}

impl Net {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.ip, ip) {
            (IpAddr::V4(own), IpAddr::V4(other)) => {
                let shift = 32 - u32::from(self.prefix.min(32));
                (u32::from(own) ^ u32::from(other))
                    .checked_shr(shift)
                    .unwrap_or(0)
                    == 0
            }
            (IpAddr::V6(own), IpAddr::V6(other)) => {
                // DHCPv6 gives addresses with a /128, although the network of
                // the LAN is the /64 around them.
                let shift = 128 - u32::from(self.prefix.min(64));
                (u128::from(own) ^ u128::from(other))
                    .checked_shr(shift)
                    .unwrap_or(0)
                    == 0
            }
            _ => false,
        }
    }
}

/// The addresses of this host's interfaces, read again when they are old.
#[derive(Debug, Default)]
pub(crate) struct LocalNets {
    nets: Vec<Net>,
    read_at: Option<Instant>,
}

impl LocalNets {
    /// Read the interfaces unless that was done a moment ago and every
    /// interface in `wanted` is known.
    pub(crate) fn refresh(&mut self, wanted: impl IntoIterator<Item = u32>) {
        let recent = self.read_at.is_some_and(|at| at.elapsed() < REUSE);
        let known = |index| self.nets.iter().any(|net| net.index == index);
        if recent && wanted.into_iter().all(known) {
            return;
        }
        self.read_at = Some(Instant::now());
        // Without a list only the address ranges decide.
        self.nets = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .map(|intf| Net {
                index: intf.index.unwrap_or(0), // as the mDNS library does
                ip: intf.ip(),
                prefix: match &intf.addr {
                    if_addrs::IfAddr::V4(v4) => v4.prefixlen,
                    if_addrs::IfAddr::V6(v6) => v6.prefixlen,
                },
            })
            .collect();
    }

    /// Whether one of the interfaces is a loopback interface.
    pub(crate) fn any_loopback(&self, interfaces: &[u32]) -> bool {
        self.nets
            .iter()
            .any(|net| net.ip.is_loopback() && interfaces.contains(&net.index))
    }

    /// Whether `ip` is in a network of one of the interfaces.
    pub(crate) fn on_link(&self, interfaces: &[u32], ip: IpAddr) -> bool {
        self.nets
            .iter()
            .any(|net| interfaces.contains(&net.index) && net.contains(ip))
    }
}

#[cfg(test)]
impl From<Vec<Net>> for LocalNets {
    fn from(nets: Vec<Net>) -> Self {
        Self {
            nets,
            read_at: None,
        }
    }
}

/// Whether `ip` is in a range that is not routed on the internet: RFC 1918,
/// IPv4 link-local, or IPv6 unique local.
pub(crate) fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(ip: &str, prefix: u8) -> Net {
        Net {
            index: 2,
            ip: ip.parse().unwrap(),
            prefix,
        }
    }

    #[test]
    fn a_network_contains_the_addresses_of_its_prefix() {
        for (own, prefix, other, inside) in [
            ("203.0.113.9", 24, "203.0.113.200", true),
            ("203.0.113.9", 24, "203.0.114.9", false),
            ("203.0.113.9", 32, "203.0.113.9", true),
            ("203.0.113.9", 32, "203.0.113.8", false),
            ("203.0.113.9", 0, "8.8.8.8", true),
            ("2001:db8::1", 64, "2001:db8::ffff:1", true),
            ("2001:db8::1", 64, "2001:db8:0:1::1", false),
            ("2001:db8::1", 128, "2001:db8::2", true),
            ("203.0.113.9", 0, "2001:db8::1", false),
        ] {
            let got = net(own, prefix).contains(other.parse().unwrap());
            assert_eq!(got, inside, "{other} in {own}/{prefix}");
        }
    }

    #[test]
    fn an_unknown_interface_makes_a_recent_list_old() {
        let mut nets = LocalNets::from(vec![net("203.0.113.9", 24)]);
        nets.read_at = Some(Instant::now());
        nets.refresh([2]);
        assert_eq!(nets.nets.len(), 1, "recent and complete: not read again");
        assert!(nets.on_link(&[2], "203.0.113.1".parse().unwrap()));
        nets.refresh([u32::MAX]);
        assert!(!nets.on_link(&[2], "203.0.113.1".parse().unwrap()));
    }
}
