//! Address classes: what kind of network an IP address belongs to.
//!
//! The network rules of plugins and agents decide by these classes, and the
//! manifest check uses them too, so the classification exists once and does
//! no I/O. Whether an address belongs to this host itself needs a socket and
//! is not decided here: see `entangle_sandbox::net::is_own_address`.
//!
//! Loopback is not LAN, and neither are the ranges in which cloud providers
//! serve instance metadata, which hands out the machine's cloud credentials.
//! A list of these addresses is never complete, so whole ranges are left out:
//! all of IPv4 link-local (`169.254.0.0/16`), and the unique-local prefixes
//! that AWS, Google, Scaleway, Oracle and Linode use. OpenStack's IPv6
//! link-local address and Azure's host agent are left out one by one. A
//! provider that uses another private address is not recognised.
//!
//! IPv4-mapped (`::ffff:a.b.c.d`) and NAT64 (`64:ff9b::/96`) IPv6 addresses
//! are judged by the IPv4 address they carry ([`canonical`]). The other forms
//! that carry one (6to4, Teredo, IPv4-translated, and the NAT64 prefix for
//! local use `64:ff9b:1::/48`) are never reachable. A NAT64 prefix that a
//! network operator took from its own global range looks like any public
//! address and cannot be recognised.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// How the network rules classify a destination address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrClass {
    /// `127.0.0.0/8`, `::1`. Never reachable through a network grant.
    Loopback,
    /// RFC 1918, IPv6 link-local and unique-local, without the ranges of
    /// cloud metadata services and of Tailscale: reachable with `net.lan`.
    Lan,
    /// Globally routable unicast: reachable with `net.wan` when allowlisted.
    Wan,
    /// Everything else: unspecified, multicast, broadcast, IPv4 link-local,
    /// CGNAT, documentation and other special-purpose ranges. Never
    /// reachable.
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

fn classify_v4(ip: Ipv4Addr) -> AddrClass {
    if ip.is_loopback() {
        return AddrClass::Loopback;
    }
    const LAN: &[([u8; 4], u32)] = &[
        ([10, 0, 0, 0], 8),
        ([172, 16, 0, 0], 12),
        ([192, 168, 0, 0], 16),
    ];
    if LAN.iter().any(|(n, p)| in_v4(ip, *n, *p)) {
        return AddrClass::Lan;
    }
    const SPECIAL: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),     // "this network", unspecified
        ([100, 64, 0, 0], 10), // CGNAT shared address space, Tailscale
        // Host agent of Azure, reachable only from inside a machine there.
        ([168, 63, 129, 16], 32),
        // Link-local. Clouds serve metadata and credentials at many of
        // these addresses (169.254.169.254, 169.254.170.2, ...).
        ([169, 254, 0, 0], 16),
        ([192, 0, 0, 0], 24),    // IETF protocol assignments
        ([192, 0, 2, 0], 24),    // TEST-NET-1
        ([192, 88, 99, 0], 24),  // 6to4 relays (deprecated)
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
    const fn net(a: u16, b: u16, c: u16) -> Ipv6Addr {
        Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0)
    }
    let within = |nets: &[(Ipv6Addr, u32)]| nets.iter().any(|(n, p)| in_v6(ip, *n, *p));

    const LINK_LOCAL: (Ipv6Addr, u32) = (net(0xfe80, 0, 0), 10);
    const LAN: &[(Ipv6Addr, u32)] = &[
        (net(0xfc00, 0, 0), 7), // unique local
        LINK_LOCAL,
        (net(0xfec0, 0, 0), 10), // site-local (deprecated)
    ];
    // Inside the unique-local range, but not somebody's LAN.
    const NOT_LAN: &[(Ipv6Addr, u32)] = &[
        // Tailscale: node addresses, its DNS resolver and its device
        // management. The IPv4 side is 100.64.0.0/10.
        (net(0xfd7a, 0x115c, 0xa1e0), 48),
        // Metadata services of clouds.
        (net(0xfd00, 0xec2, 0), 32), // AWS: fd00:ec2::254 and others
        (net(0xfd20, 0xce, 0), 32),  // Google: fd20:ce::254
        (net(0xfd00, 0x42, 0), 32),  // Scaleway: fd00:42::42
        (net(0xfd00, 0xc1, 0), 32),  // Oracle: fd00:c1::a9fe:a9fe
        (net(0xfd00, 0xa9fe, 0xa9fe), 48), // Linode: fd00:a9fe:a9fe::1
    ];
    if within(LAN) {
        // OpenStack serves metadata at fe80::a9fe:a9fe, which is
        // 169.254.169.254 in the last 32 bits.
        let metadata = within(&[LINK_LOCAL]) && ip.segments()[6..] == [0xa9fe, 0xa9fe];
        return if metadata || within(NOT_LAN) {
            AddrClass::Other
        } else {
            AddrClass::Lan
        };
    }

    // The only range from which global unicast addresses are assigned.
    const GLOBAL: &[(Ipv6Addr, u32)] = &[(net(0x2000, 0, 0), 3)];
    const SPECIAL: &[(Ipv6Addr, u32)] = &[
        // IETF protocol assignments: Teredo, benchmarking, ORCHID. The few
        // global ranges inside are refused too.
        (net(0x2001, 0, 0), 23),
        (net(0x2001, 0xdb8, 0), 32), // documentation
        (net(0x2002, 0, 0), 16),     // 6to4
        (net(0x3fff, 0, 0), 20),     // documentation
    ];
    if within(GLOBAL) && !within(SPECIAL) {
        AddrClass::Wan
    } else {
        AddrClass::Other
    }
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
            ("169.254.169.254", AddrClass::Other),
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

    /// Both address spaces, divided at every point where a range starts or
    /// ends: each row goes to the start of the next one. The first and the
    /// last address of every row are checked, so a range that is removed,
    /// moved, narrowed or widened is noticed.
    #[test]
    fn every_range_starts_and_ends_where_it_should() {
        use AddrClass::{Lan, Loopback, Other, Wan};
        let v4: &[(&str, AddrClass)] = &[
            ("0.0.0.0", Other),
            ("1.0.0.0", Wan),
            ("10.0.0.0", Lan),
            ("11.0.0.0", Wan),
            ("100.64.0.0", Other),
            ("100.128.0.0", Wan),
            ("127.0.0.0", Loopback),
            ("128.0.0.0", Wan),
            ("168.63.129.16", Other),
            ("168.63.129.17", Wan),
            ("169.254.0.0", Other),
            ("169.255.0.0", Wan),
            ("172.16.0.0", Lan),
            ("172.32.0.0", Wan),
            ("192.0.0.0", Other),
            ("192.0.1.0", Wan),
            ("192.0.2.0", Other),
            ("192.0.3.0", Wan),
            ("192.88.99.0", Other),
            ("192.88.100.0", Wan),
            ("192.168.0.0", Lan),
            ("192.169.0.0", Wan),
            ("198.18.0.0", Other),
            ("198.20.0.0", Wan),
            ("198.51.100.0", Other),
            ("198.51.101.0", Wan),
            ("203.0.113.0", Other),
            ("203.0.114.0", Wan),
            ("224.0.0.0", Other),
            ("240.0.0.0", Other),
        ];
        let v6: &[(&str, AddrClass)] = &[
            ("::", Other),
            ("::1", Loopback),
            ("::2", Other),
            // IPv4-mapped: 0.0.0.0 to 255.255.255.255.
            ("::ffff:0:0", Other),
            ("::1:0:0:0", Other),
            // IPv4-translated.
            ("::ffff:0:0:0", Other),
            ("::ffff:1:0:0", Other),
            // NAT64, again 0.0.0.0 to 255.255.255.255, and for local use.
            ("64:ff9b::", Other),
            ("64:ff9b::1:0:0", Other),
            ("64:ff9b:1::", Other),
            ("64:ff9b:2::", Other),
            ("100::", Other),
            ("100:0:0:1::", Other),
            ("100:0:0:2::", Other),
            ("2000::", Wan),
            ("2001::", Other),
            ("2001:200::", Wan),
            ("2001:db8::", Other),
            ("2001:db9::", Wan),
            ("2002::", Other),
            ("2003::", Wan),
            ("3fff::", Other),
            ("3fff:1000::", Wan),
            ("4000::", Other),
            ("5f00::", Other),
            ("5f01::", Other),
            ("fc00::", Lan),
            ("fd00:42::", Other),
            ("fd00:43::", Lan),
            ("fd00:c1::", Other),
            ("fd00:c2::", Lan),
            ("fd00:ec2::", Other),
            ("fd00:ec3::", Lan),
            ("fd00:a9fe:a9fe::", Other),
            ("fd00:a9fe:a9ff::", Lan),
            ("fd20:ce::", Other),
            ("fd20:cf::", Lan),
            ("fd7a:115c:a1e0::", Other),
            ("fd7a:115c:a1e1::", Lan),
            ("fe00::", Other),
            ("fe80::", Lan),
            ("fec0::", Lan),
            ("ff00::", Other),
        ];
        let number = |a: &str| match ip(a) {
            IpAddr::V4(a) => u128::from(u32::from(a)),
            IpAddr::V6(a) => u128::from(a),
        };
        let v4_address = |n| IpAddr::from(Ipv4Addr::from(u32::try_from(n).unwrap()));
        let v6_address = |n| IpAddr::from(Ipv6Addr::from(n));
        let check = |rows: &[(&str, AddrClass)], max: u128, address: &dyn Fn(u128) -> IpAddr| {
            assert_eq!(number(rows[0].0), 0);
            for (i, (first, want)) in rows.iter().enumerate() {
                let last = rows.get(i + 1).map_or(max, |next| number(next.0) - 1);
                assert!(number(first) <= last, "{first} is not in order");
                assert_eq!(classify(ip(first)), *want, "{first}");
                assert_eq!(classify(address(last)), *want, "{}", address(last));
            }
        };
        check(v4, u32::MAX.into(), &v4_address);
        check(v6, u128::MAX, &v6_address);
    }

    /// An IPv6 address that carries the IPv4 address of a loopback, LAN or
    /// metadata destination is never public.
    #[test]
    fn a_carried_ipv4_address_is_judged_or_refused() {
        for v4 in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(168, 63, 129, 16),
            Ipv4Addr::new(100, 100, 100, 100),
            Ipv4Addr::new(8, 8, 8, 8),
        ] {
            let [a, b, c, d] = v4.octets();
            let (hi, lo) = (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
            for judged in [
                Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, hi, lo),
                Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, hi, lo),
            ] {
                assert_eq!(classify(judged.into()), classify(v4.into()), "{judged}");
            }
            for refused in [
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo),
                Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, hi, lo),
                Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, hi, lo),
                Ipv6Addr::new(0x2002, hi, lo, 0, 0, 0, 0, 1),
                // Teredo: the server, and the client with inverted bits.
                Ipv6Addr::new(0x2001, 0, hi, lo, 0x8000, 0x63bf, 0x3fff, 0xfdd2),
                Ipv6Addr::new(0x2001, 0, 0x4136, 0xe378, 0x8000, 0x63bf, !hi, !lo),
            ] {
                assert_eq!(classify(refused.into()), AddrClass::Other, "{refused}");
            }
        }
    }

    /// The documented endpoints one by one, so that a mistyped range is
    /// noticed.
    #[test]
    fn metadata_services_and_the_tailnet_are_never_reachable() {
        for addr in [
            // AWS: metadata, DNS, time, ECS and EKS credentials.
            "169.254.169.254",
            "169.254.169.253",
            "169.254.169.123",
            "169.254.170.2",
            "169.254.170.23",
            "fd00:ec2::254",
            "fd00:ec2::253",
            "fd00:ec2::123",
            "fd00:ec2::23",
            // Google, OpenStack, Scaleway, Oracle, Linode.
            "fd20:ce::254",
            "fe80::a9fe:a9fe",
            "169.254.42.42",
            "fd00:42::42",
            "fd00:c1::a9fe:a9fe",
            "fd00:a9fe:a9fe::1",
            // Tencent, Alibaba, Azure.
            "169.254.0.23",
            "100.100.100.200",
            "168.63.129.16",
            // Tailscale: a node, the local service on both families.
            "100.64.0.1",
            "100.100.100.100",
            "fd7a:115c:a1e0::53",
            "fd7a:115c:a1e0:ab12:4843:cd96:6258:b240",
        ] {
            assert_eq!(classify(ip(addr)), AddrClass::Other, "{addr}");
        }
        // The neighbours of the one address that is no range.
        for addr in ["fe80::a9fe:a9fd", "fe80::a9fe:a9ff", "fe80::a9fd:a9fe"] {
            assert_eq!(classify(ip(addr)), AddrClass::Lan, "{addr}");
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
}
