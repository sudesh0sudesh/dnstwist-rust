//! The default resolvers (deviation 25, user decision U-D1): Cloudflare
//! and Google, IPv4 always and IPv6 when the host has a usable IPv6 route.
//!
//! **The IPv6 rule.** Once per scanner, an unbound UDP socket on `[::]:0`
//! is `connect`ed to `[2606:4700:4700::1111]:53`. A UDP connect sends
//! nothing: the kernel only picks a route and a source address. IPv6 is
//! usable when that succeeds and the source address is global unicast,
//! that is, not unspecified, loopback, link-local (`fe80::/10`),
//! unique-local (`fc00::/7`), site-local (`fec0::/10`), IPv4-mapped,
//! documentation (`2001:db8::/32`), multicast, 6to4 (`2002::/16`) or
//! Teredo (`2001::/32`). Those last two tunnel IPv6 over IPv4 through
//! relays, most of which are gone, and the IPv4 addresses reach the same
//! providers. A host with only such addresses, no default IPv6 route, or
//! IPv6 turned off gets the four IPv4 addresses. A route that exists but drops packets is
//! not detected here: the DNS health layer (deviation 20) marks those
//! resolvers down after their probe fails, and the scan carries on with
//! the rest.

use super::transport::NsAddr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};

/// Cloudflare (`1.1.1.1`, `1.0.0.1`) and Google (`8.8.8.8`, `8.8.4.4`).
pub(crate) const PUBLIC_V4: [Ipv4Addr; 4] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
];

/// Their IPv6 addresses, in the same order.
pub(crate) const PUBLIC_V6: [Ipv6Addr; 4] = [
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
];

/// The public resolvers as Do53 nameservers: the IPv4 four, then the IPv6
/// four when `ipv6`.
pub(crate) fn public_nameservers(ipv6: bool) -> Vec<NsAddr> {
    let v4 = PUBLIC_V4.iter().map(|ip| SocketAddr::from((*ip, 53)));
    let v6 = PUBLIC_V6
        .iter()
        .filter(|_| ipv6)
        .map(|ip| SocketAddr::V6(SocketAddrV6::new(*ip, 53, 0, 0)));
    v4.chain(v6).map(NsAddr::Udp).collect()
}

/// Whether the host has a usable IPv6 route (see the module notes). Sends
/// no packet.
pub(crate) fn host_has_ipv6_route() -> bool {
    let source = || -> std::io::Result<SocketAddr> {
        let sock = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
        sock.connect((PUBLIC_V6[0], 53))?;
        sock.local_addr()
    };
    match source() {
        Ok(SocketAddr::V6(local)) => global_ipv6_source(local.ip()),
        _ => false,
    }
}

/// Whether `addr`, the source address the kernel picked, can reach the
/// public internet without an IPv6-over-IPv4 tunnel.
pub(crate) fn global_ipv6_source(addr: &Ipv6Addr) -> bool {
    let [first, second, ..] = addr.segments();
    !(addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.to_ipv4_mapped().is_some()
        || (first & 0xffc0) == 0xfe80 // link-local
        || (first & 0xffc0) == 0xfec0 // site-local (deprecated)
        || (first & 0xfe00) == 0xfc00 // unique-local
        || (first == 0x2001 && second == 0x0db8) // documentation
        || first == 0x2002 // 6to4
        || (first == 0x2001 && second == 0)) // Teredo
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_sources_only() {
        for (text, want) in [
            ("2a00:23c6:1234::5", true),
            ("2001:4860:4860::8888", true),
            ("2606:4700::1", true),
            ("::", false),
            ("::1", false),
            ("fe80::1", false),
            ("febf::1", false),
            ("fec0::1", false),
            ("fc00::1", false),
            ("fd12:3456::1", false),
            ("ff02::1", false),
            ("::ffff:192.0.2.1", false),
            ("2001:db8::1", false),
            // 6to4, over a public IPv4 address, and Teredo.
            ("2002:808:808::1", false),
            ("2002:808:808:1:2:3:4:5", false),
            ("2001:0:4136:e378:8000:63bf:3fff:fdd2", false),
            ("2003::1", true),
            ("2001:1::1", true),
        ] {
            let addr: Ipv6Addr = text.parse().unwrap();
            assert_eq!(global_ipv6_source(&addr), want, "{text}");
        }
    }

    #[test]
    fn public_order_is_v4_then_v6() {
        let v4 = public_nameservers(false);
        assert_eq!(v4.len(), 4);
        let all = public_nameservers(true);
        assert_eq!(&all[..4], &v4[..]);
        assert_eq!(
            all[4],
            NsAddr::Udp("[2606:4700:4700::1111]:53".parse().unwrap())
        );
        assert_eq!(
            all[7],
            NsAddr::Udp("[2001:4860:4860::8844]:53".parse().unwrap())
        );
    }
}
