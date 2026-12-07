use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// A compact representation of an IP and port pair (18 bytes, alignment 2, no packing needed).
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr {
    port: u16,
    ip: [u8; 16],
}

impl From<&SocketAddr> for PeerAddr {
    fn from(peer: &SocketAddr) -> Self {
        let ip = match peer.ip() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        };

        Self {
            port: peer.port(),
            ip,
        }
    }
}

impl From<&PeerAddr> for SocketAddr {
    fn from(peer: &PeerAddr) -> Self {
        let ip = Ipv6Addr::from(peer.ip);
        let ip = ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or_else(|| IpAddr::V6(ip));

        SocketAddr::new(ip, peer.port)
    }
}

impl From<SocketAddr> for PeerAddr {
    fn from(peer: SocketAddr) -> Self {
        Self::from(&peer)
    }
}

impl From<PeerAddr> for SocketAddr {
    fn from(peer: PeerAddr) -> Self {
        Self::from(&peer)
    }
}

impl fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        SocketAddr::from(self).fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    quickcheck::quickcheck! {
        fn prop_peeraddr(addr: SocketAddr) -> bool {
            SocketAddr::from(PeerAddr::from(addr)) == addr
        }
    }

    #[test]
    fn ipv6_loopback_and_unspecified_roundtrip() {
        for s in ["[::1]:2301", "[::]:22", "127.0.0.1:2299", "0.0.0.1:22"] {
            let addr: SocketAddr = s.parse().unwrap();
            assert_eq!(SocketAddr::from(PeerAddr::from(addr)), addr);
        }
        // Dual-stack IPv4-mapped IPv6 addresses normalize cleanly to IPv4.
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:2222".parse().unwrap();
        let expected: SocketAddr = "192.0.2.1:2222".parse().unwrap();
        assert_eq!(SocketAddr::from(PeerAddr::from(mapped)), expected);
    }

    #[test]
    fn compact_layout_without_packed() {
        assert_eq!(std::mem::size_of::<PeerAddr>(), 18);
        assert_eq!(std::mem::align_of::<PeerAddr>(), 2);
    }
}
