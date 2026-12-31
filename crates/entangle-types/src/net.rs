//! Address classes: what kind of network an IP address belongs to.
//!
//! The network rules of plugins and agents decide by these classes, and the
//! manifest check uses them too, so the classification exists once and does
//! no I/O. Whether an address belongs to this host itself needs a socket and
//! is not decided here: see `entangle_sandbox::net::is_own_address`.
//!
//! Loopback is not LAN, and neither are the cloud instance-metadata
//! endpoints ([`METADATA_V4`], [`METADATA_V6`]), which hand out the machine's
//! cloud credentials. IPv4-mapped (`::ffff:a.b.c.d`) and NAT64
//! (`64:ff9b::/96`) IPv6 addresses are judged by the IPv4 address they carry
//! ([`canonical`]), so they cannot hide a loopback or LAN destination.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// How the network rules classify a destination address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrClass {
    /// `127.0.0.0/8`, `::1`. Never reachable through a network grant.
    Loopback,
    /// RFC 1918, link-local, unique-local: reachable with `net.lan`.
    Lan,
    /// Globally routable unicast: reachable with `net.wan` when allowlisted.
    Wan,
    /// Unspecified, multicast, broadcast, CGNAT, documentation and other
    /// special-purpose ranges: never reachable.
    Other,
}

/// Strip IPv4-mapped (`::ffff:a.b.c.d`) and NAT64 (`64:ff9b::a.b.c.d`)
/// IPv6 addresses down to the IPv4 address they carry.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                return IpAddr::V4(Ipv4Addr::new(a, b, c, d));
            }
            IpAddr::V6(v6)
        }
        v4 => v4,
    }
}

/// The class of `ip`, judged by its [`canonical`] form.
pub fn classify(ip: IpAddr) -> AddrClass {
    match canonical(ip) {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

/// Cloud instance-metadata and provider-service endpoints in IPv4
/// link-local space: never reachable ([`AddrClass::Other`]), although the
/// rest of `169.254/16` is LAN.
///
/// Assumption (from published provider documentation as known when this
/// was written, not looked up at build time): `169.254.169.254` is the
/// instance-metadata service on AWS, GCP, Azure, Oracle Cloud, DigitalOcean,
/// OpenStack and others; AWS also serves its DNS resolver (`.253`) and time
/// sync (`.123`) there, ECS task credentials at `169.254.170.2` and EKS Pod
/// Identity credentials at `169.254.170.23`.
pub const METADATA_V4: [Ipv4Addr; 5] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 169, 253),
    Ipv4Addr::new(169, 254, 169, 123),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
];

/// The IPv6 forms of [`METADATA_V4`] (AWS Nitro instances serve the same
/// services at `fd00:ec2::254`, `::253`, `::123` and `::23`), inside the
/// unique-local range that is otherwise LAN. Same assumption as
/// [`METADATA_V4`].
pub const METADATA_V6: [Ipv6Addr; 4] = [
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x253),
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x123),
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23),
];

fn classify_v4(ip: Ipv4Addr) -> AddrClass {
    if ip.is_loopback() {
        return AddrClass::Loopback;
    }
    if METADATA_V4.contains(&ip) {
        return AddrClass::Other;
    }
    const LAN: &[([u8; 4], u32)] = &[
        ([10, 0, 0, 0], 8),
        ([172, 16, 0, 0], 12),
        ([192, 168, 0, 0], 16),
        ([169, 254, 0, 0], 16),
    ];
    if LAN.iter().any(|(n, p)| in_v4(ip, *n, *p)) {
        return AddrClass::Lan;
    }
    const SPECIAL: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),       // "this network", unspecified
        ([100, 64, 0, 0], 10),   // CGNAT shared address space
        ([192, 0, 0, 0], 24),    // IETF protocol assignments
        ([192, 0, 2, 0], 24),    // TEST-NET-1
        ([198, 18, 0, 0], 15),   // benchmarking
        ([198, 51, 100, 0], 24), // TEST-NET-2
        ([203, 0, 113, 0], 24),  // TEST-NET-3
        ([224, 0, 0, 0], 4),     // multicast
        ([240, 0, 0, 0], 4),     // reserved + broadcast
    ];
    if SPECIAL.iter().any(|(n, p)| in_v4(ip, *n, *p)) {
        return AddrClass::Other;
    }
    AddrClass::Wan
}

fn in_v6(ip: Ipv6Addr, net: Ipv6Addr, prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

fn classify_v6(ip: Ipv6Addr) -> AddrClass {
    if ip.is_loopback() {
        return AddrClass::Loopback;
    }
    if ip.is_unspecified() || METADATA_V6.contains(&ip) {
        return AddrClass::Other;
    }
    const LAN: &[(Ipv6Addr, u32)] = &[
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7), // unique local
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), // link-local
        (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10), // site-local (deprecated)
    ];
    if LAN.iter().any(|(n, p)| in_v6(ip, *n, *p)) {
        return AddrClass::Lan;
    }
    const SPECIAL: &[(Ipv6Addr, u32)] = &[
        (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 96), // IPv4-compatible (deprecated)
        (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64), // discard-only
        (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32), // documentation
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8), // multicast
    ];
    if SPECIAL.iter().any(|(n, p)| in_v6(ip, *n, *p)) {
        return AddrClass::Other;
    }
    AddrClass::Wan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classification_table() {
        let cases: &[(&str, AddrClass)] = &[
            ("127.0.0.1", AddrClass::Loopback),
            ("127.255.255.254", AddrClass::Loopback),
            ("::1", AddrClass::Loopback),
            ("::ffff:127.0.0.1", AddrClass::Loopback),
            ("64:ff9b::7f00:1", AddrClass::Loopback),
            ("10.0.0.1", AddrClass::Lan),
            ("10.255.255.255", AddrClass::Lan),
            ("172.16.0.1", AddrClass::Lan),
            ("172.31.255.254", AddrClass::Lan),
            ("192.168.1.10", AddrClass::Lan),
            ("169.254.10.10", AddrClass::Lan),
            ("169.254.169.254", AddrClass::Other),
            ("169.254.170.2", AddrClass::Other),
            ("fd00:ec2::254", AddrClass::Other),
            ("::ffff:169.254.169.254", AddrClass::Other),
            ("fd12:3456::1", AddrClass::Lan),
            ("fc00::1", AddrClass::Lan),
            ("fe80::1", AddrClass::Lan),
            ("::ffff:192.168.1.10", AddrClass::Lan),
            ("64:ff9b::a00:1", AddrClass::Lan),
            ("172.15.255.255", AddrClass::Wan),
            ("172.32.0.1", AddrClass::Wan),
            ("8.8.8.8", AddrClass::Wan),
            ("1.1.1.1", AddrClass::Wan),
            ("2606:4700:4700::1111", AddrClass::Wan),
            ("::ffff:8.8.8.8", AddrClass::Wan),
            ("0.0.0.0", AddrClass::Other),
            ("::", AddrClass::Other),
            ("100.64.0.1", AddrClass::Other),
            ("100.100.100.100", AddrClass::Other),
            ("203.0.113.5", AddrClass::Other),
            ("198.51.100.5", AddrClass::Other),
            ("192.0.2.5", AddrClass::Other),
            ("224.0.0.251", AddrClass::Other),
            ("255.255.255.255", AddrClass::Other),
            ("ff02::fb", AddrClass::Other),
            ("2001:db8::1", AddrClass::Other),
            ("::10.0.0.1", AddrClass::Other),
        ];
        for (addr, want) in cases {
            assert_eq!(classify(ip(addr)), *want, "{addr}");
        }
    }

    #[test]
    fn canonical_table() {
        for (addr, want) in [
            ("10.0.0.1", "10.0.0.1"),
            ("::ffff:10.0.0.1", "10.0.0.1"),
            ("::ffff:a00:1", "10.0.0.1"),
            ("64:ff9b::a00:1", "10.0.0.1"),
            ("::1", "::1"),
            ("2606:4700:4700::1111", "2606:4700:4700::1111"),
            // Not the two forms above: left alone.
            ("::10.0.0.1", "::10.0.0.1"),
            ("::fffe:a00:1", "::fffe:a00:1"),
            ("64:ff9b:1::a00:1", "64:ff9b:1::a00:1"),
            ("64:ff9b::1:a00:1", "64:ff9b::1:a00:1"),
        ] {
            assert_eq!(canonical(ip(addr)), ip(want), "{addr}");
        }
    }

    #[test]
    fn metadata_addresses_are_never_lan_or_wan() {
        for v4 in METADATA_V4 {
            assert_eq!(classify(IpAddr::V4(v4)), AddrClass::Other, "{v4}");
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            assert_eq!(classify(mapped), AddrClass::Other, "{mapped}");
        }
        for v6 in METADATA_V6 {
            assert_eq!(classify(IpAddr::V6(v6)), AddrClass::Other, "{v6}");
        }
    }
}
