use anyhow::{anyhow, Result};
use rand::seq::{IteratorRandom, SliceRandom};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::{fmt, io};

/// Address represents a network destination - either a domain name or IP address with port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Address {
    Domain(String, u16),
    Ip(SocketAddr),
}

impl Address {
    pub fn domain(host: &str, port: u16) -> Self {
        Address::Domain(host.to_string(), port)
    }

    pub fn ip(addr: SocketAddr) -> Self {
        Address::Ip(addr)
    }

    /// The address a URL or a client names by `host`: an IP literal, which is
    /// in brackets if it is an IPv6 one, or a domain.
    ///
    /// mihomo compat: adapter/inbound/util.go — without the dot a full name
    /// may end with, which no rule would match.
    pub fn of_host(host: &str, port: u16) -> Self {
        let host = host.trim_end_matches('.');
        match host.trim_matches(['[', ']']).parse() {
            Ok(ip) => Address::Ip(SocketAddr::new(ip, port)),
            Err(_) => Address::domain(host, port),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Address::Domain(_, port) => *port,
            Address::Ip(addr) => addr.port(),
        }
    }

    pub fn host(&self) -> String {
        match self {
            Address::Domain(host, _) => host.clone(),
            Address::Ip(addr) => addr.ip().to_string(),
        }
    }

    pub fn ip_addr(&self) -> Option<IpAddr> {
        match self {
            Address::Domain(_, _) => None,
            Address::Ip(addr) => Some(addr.ip()),
        }
    }

    pub fn is_domain(&self) -> bool {
        matches!(self, Address::Domain(_, _))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Domain(host, port) => write!(f, "{host}:{port}"),
            Address::Ip(addr) => write!(f, "{addr}"),
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Address::Ip(addr)
    }
}

/// One of the addresses of a host, an IPv4 one if it has any.
///
/// mihomo compat: component/resolver/resolver.go ResolveIPWithResolver.
pub fn any_of(ips: &[IpAddr]) -> Option<IpAddr> {
    let mut rng = rand::thread_rng();
    let ipv4 = ips.iter().filter(|ip| ip.is_ipv4()).choose(&mut rng);
    ipv4.or_else(|| ips.choose(&mut rng)).copied()
}

/// mihomo compat: Go's `netip.Addr.IsGlobalUnicast` — everything except the
/// unspecified address, the IPv4 broadcast address, loopback, multicast and
/// link-local unicast. RFC1918 private addresses ARE global unicast in Go.
pub fn is_global_unicast(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                // fe80::/10 — `is_unicast_link_local` is still unstable
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// The addresses the interfaces of this machine have.
#[cfg(target_os = "linux")]
pub fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    Ok(nix::ifaddrs::getifaddrs()?
        .filter_map(|interface| {
            let address = interface.address?;
            match address.as_sockaddr_in() {
                Some(v4) => Some(IpAddr::V4(v4.ip())),
                None => Some(IpAddr::V6(address.as_sockaddr_in6()?.ip())),
            }
        })
        .collect())
}

#[cfg(not(target_os = "linux"))]
pub fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    Err(io::ErrorKind::Unsupported.into())
}

/// SOCKS5 address types (RFC 1928 section 5). mihomo:
/// `transport/socks5/socks5.go:36-38`.
pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// VMess/VLESS address types. Distinct numbering from SOCKS5 — domain is 2 and
/// IPv6 is 3. mihomo: `transport/vmess/conn.go`, `transport/vless/conn.go`.
pub const VMESS_ATYP_IPV4: u8 = 0x01;
pub const VMESS_ATYP_DOMAIN: u8 = 0x02;
pub const VMESS_ATYP_IPV6: u8 = 0x03;

/// Encode an address in SOCKS5 framing — `ATYP · ADDR · PORT` — into `buf`.
///
/// mihomo compat: `adapter/outbound/util.go serializesSocksAddr`. Used by
/// SOCKS5 itself, Shadowsocks/SSR, Trojan, and anytls. The ATYP numbering is
/// SOCKS5's (1/3/4) and differs from VMess/VLESS's (1/2/3) — mixing them up
/// makes a compliant server read a domain target as IPv6.
pub fn encode_socks5_into(addr: &Address, buf: &mut Vec<u8>) {
    match addr {
        Address::Ip(sockaddr) => match sockaddr.ip() {
            IpAddr::V4(ipv4) => {
                buf.push(SOCKS5_ATYP_IPV4);
                buf.extend_from_slice(&ipv4.octets());
            }
            IpAddr::V6(ipv6) => {
                buf.push(SOCKS5_ATYP_IPV6);
                buf.extend_from_slice(&ipv6.octets());
            }
        },
        Address::Domain(domain, _) => {
            buf.push(SOCKS5_ATYP_DOMAIN);
            let domain_bytes = domain.as_bytes();
            buf.push(domain_bytes.len() as u8);
            buf.extend_from_slice(domain_bytes);
        }
    }
    buf.extend_from_slice(&addr.port().to_be_bytes());
}

/// Encode an address in SOCKS5 framing into a fresh, exactly-sized buffer.
pub fn encode_socks5(addr: &Address) -> Vec<u8> {
    let mut buf = Vec::with_capacity(socks5_encoded_len(addr));
    encode_socks5_into(addr, &mut buf);
    buf
}

/// Parse an address in SOCKS5 framing at the beginning of `data`.
/// Returns `(Address, bytes_consumed)`.
///
/// Format: `[addr_type(1)][addr_data][port(2 BE)]`
pub fn decode_socks5(data: &[u8]) -> Result<(Address, usize)> {
    if data.is_empty() {
        return Err(anyhow!("empty address data"));
    }

    match data[0] {
        0x01 => {
            // IPv4: 1 + 4 + 2 = 7 bytes
            if data.len() < 7 {
                return Err(anyhow!("truncated IPv4 address"));
            }
            let ip = std::net::Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Ok((Address::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        0x03 => {
            // Domain: 1 + 1(len) + domain + 2(port)
            if data.len() < 2 {
                return Err(anyhow!("truncated domain address"));
            }
            let domain_len = data[1] as usize;
            let total = 1 + 1 + domain_len + 2;
            if data.len() < total {
                return Err(anyhow!("truncated domain address data"));
            }
            let domain = String::from_utf8(data[2..2 + domain_len].to_vec())
                .map_err(|_| anyhow!("invalid domain encoding"))?;
            let port = u16::from_be_bytes([data[2 + domain_len], data[3 + domain_len]]);
            Ok((Address::Domain(domain, port), total))
        }
        0x04 => {
            // IPv6: 1 + 16 + 2 = 19 bytes
            if data.len() < 19 {
                return Err(anyhow!("truncated IPv6 address"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            let ip = std::net::Ipv6Addr::from(octets);
            // mihomo compat: sing reports an IPv4-mapped source as IPv4
            // (`Socksaddr.Unwrap`).
            let ip = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Ok((Address::Ip(SocketAddr::new(ip, port)), 19))
        }
        other => Err(anyhow!("unknown address type 0x{other:02x}")),
    }
}

/// Encode an address in VMess/VLESS framing — `PORT · ATYP · ADDR` — into `buf`.
///
/// mihomo compat: `transport/vless/conn.go` writes
/// `command · BigEndian(port) · addrType · addr` — the port comes BEFORE the
/// address type, unlike the SOCKS5 order. Getting this wrong makes the server
/// read the address bytes as the port and hang.
pub fn encode_vmess_into(addr: &Address, buf: &mut Vec<u8>) {
    buf.extend_from_slice(&addr.port().to_be_bytes());
    match addr {
        Address::Ip(sockaddr) => match sockaddr.ip() {
            IpAddr::V4(ipv4) => {
                buf.push(VMESS_ATYP_IPV4);
                buf.extend_from_slice(&ipv4.octets());
            }
            IpAddr::V6(ipv6) => {
                buf.push(VMESS_ATYP_IPV6);
                buf.extend_from_slice(&ipv6.octets());
            }
        },
        Address::Domain(domain, _) => {
            buf.push(VMESS_ATYP_DOMAIN);
            let domain_bytes = domain.as_bytes();
            buf.push(domain_bytes.len() as u8);
            buf.extend_from_slice(domain_bytes);
        }
    }
}

/// Encode an address in VMess/VLESS framing into a fresh, exactly-sized buffer.
pub fn encode_vmess(addr: &Address) -> Vec<u8> {
    let mut buf = Vec::with_capacity(socks5_encoded_len(addr));
    encode_vmess_into(addr, &mut buf);
    buf
}

/// The address in VMess/VLESS framing that `bytes` begin with.
pub fn decode_vmess(bytes: &[u8]) -> Option<Address> {
    let (port, bytes) = bytes.split_first_chunk()?;
    let port = u16::from_be_bytes(*port);
    let (atyp, bytes) = bytes.split_first()?;
    let ip = match *atyp {
        VMESS_ATYP_IPV4 => IpAddr::from(*bytes.first_chunk::<4>()?),
        VMESS_ATYP_IPV6 => IpAddr::from(*bytes.first_chunk::<16>()?),
        VMESS_ATYP_DOMAIN => {
            let (len, bytes) = bytes.split_first()?;
            let domain = std::str::from_utf8(bytes.get(..usize::from(*len))?).ok()?;
            return Some(Address::domain(domain, port));
        }
        _ => return None,
    };
    Some(Address::ip(SocketAddr::new(ip.to_canonical(), port)))
}

/// Encoded byte length — identical for both framings (they differ only in
/// field order and the ATYP value).
fn socks5_encoded_len(addr: &Address) -> usize {
    match addr {
        // atyp + 4 + port
        Address::Ip(sa) if sa.is_ipv4() => 7,
        // atyp + 16 + port
        Address::Ip(_) => 19,
        // atyp + len + domain + port
        Address::Domain(d, _) => 4 + d.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    #[test]
    fn decode_socks5_ipv4() {
        // addr_type=1, ip=1.2.3.4, port=443
        let data = [0x01, 1, 2, 3, 4, 0x01, 0xBB];
        let (addr, len) = decode_socks5(&data).unwrap();
        assert_eq!(len, 7);
        match addr {
            Address::Ip(sa) => {
                assert_eq!(
                    sa.ip(),
                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))
                );
                assert_eq!(sa.port(), 443);
            }
            _ => panic!("expected IP address"),
        }
    }

    #[test]
    fn decode_socks5_domain() {
        // addr_type=3, len=11, "example.com", port=8080
        let mut data = vec![0x03, 11];
        data.extend_from_slice(b"example.com");
        data.extend_from_slice(&8080u16.to_be_bytes());
        let (addr, len) = decode_socks5(&data).unwrap();
        assert_eq!(len, 15);
        match addr {
            Address::Domain(d, p) => {
                assert_eq!(d, "example.com");
                assert_eq!(p, 8080);
            }
            _ => panic!("expected domain address"),
        }
    }

    #[test]
    fn decode_socks5_ipv6() {
        let mut data = vec![0x04];
        data.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // ::1
        data.extend_from_slice(&80u16.to_be_bytes());
        let (addr, len) = decode_socks5(&data).unwrap();
        assert_eq!(len, 19);
        match addr {
            Address::Ip(sa) => {
                assert_eq!(sa.port(), 80);
            }
            _ => panic!("expected IP address"),
        }
    }

    /// Regression: any address was as good as another, so a server pinned to
    /// addresses of both families was asked at random over IPv6, which many
    /// lines do not have.
    #[test]
    fn an_ipv4_address_is_preferred() {
        let ips =
            |list: &[&str]| -> Vec<IpAddr> { list.iter().map(|ip| ip.parse().unwrap()).collect() };
        let both = ips(&["2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"]);
        assert!((0..50).all(|_| any_of(&both).unwrap().is_ipv4()));
        assert_eq!(any_of(&both[..1]), Some(both[0]));
        assert_eq!(any_of(&[]), None);
    }

    #[test]
    fn create_domain_variant() {
        let addr = Address::domain("example.com", 443);
        assert!(matches!(addr, Address::Domain(ref h, 443) if h == "example.com"));
    }

    #[test]
    fn create_ip_variant() {
        let sock = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 8080));
        let addr = Address::ip(sock);
        assert!(matches!(addr, Address::Ip(s) if s.port() == 8080));
    }

    #[test]
    fn of_host_tells_literals_from_names() {
        for (host, expected) in [
            ("example.com", Address::domain("example.com", 53)),
            ("example.com.", Address::domain("example.com", 53)),
            ("192.0.2.1", Address::ip("192.0.2.1:53".parse().unwrap())),
            (
                "[2001:db8::1]",
                Address::ip("[2001:db8::1]:53".parse().unwrap()),
            ),
            (
                "2001:db8::1",
                Address::ip("[2001:db8::1]:53".parse().unwrap()),
            ),
        ] {
            assert_eq!(Address::of_host(host, 53), expected);
        }
    }

    #[test]
    fn port_domain() {
        let addr = Address::domain("example.com", 9090);
        assert_eq!(addr.port(), 9090);
    }

    #[test]
    fn port_ip() {
        let sock = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3000));
        let addr = Address::ip(sock);
        assert_eq!(addr.port(), 3000);
    }

    #[test]
    fn host_domain() {
        let addr = Address::domain("foo.bar", 80);
        assert_eq!(addr.host(), "foo.bar");
    }

    #[test]
    fn host_ip() {
        let sock = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 80));
        let addr = Address::ip(sock);
        assert_eq!(addr.host(), "10.0.0.1");
    }

    #[test]
    fn ip_addr_returns_some_for_ip() {
        let sock = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 443));
        let addr = Address::ip(sock);
        assert_eq!(
            addr.ip_addr(),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
    }

    #[test]
    fn ip_addr_returns_none_for_domain() {
        let addr = Address::domain("example.com", 443);
        assert_eq!(addr.ip_addr(), None);
    }

    #[test]
    fn is_domain_true() {
        let addr = Address::domain("example.com", 80);
        assert!(addr.is_domain());
    }

    #[test]
    fn is_domain_false() {
        let sock = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80));
        let addr = Address::ip(sock);
        assert!(!addr.is_domain());
    }

    #[test]
    fn display_domain() {
        let addr = Address::domain("example.com", 443);
        assert_eq!(format!("{addr}"), "example.com:443");
    }

    #[test]
    fn display_ipv4() {
        let sock = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 80));
        let addr = Address::ip(sock);
        assert_eq!(format!("{addr}"), "1.2.3.4:80");
    }

    #[test]
    fn display_ipv6() {
        let sock = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0));
        let addr = Address::ip(sock);
        assert_eq!(format!("{addr}"), "[::1]:443");
    }

    #[test]
    fn from_socket_addr() {
        let sock = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 8080));
        let addr: Address = sock.into();
        assert_eq!(addr, Address::Ip(sock));
    }

    // --- SOCKS5 framing (adapter/outbound/util.go serializesSocksAddr) ---

    #[test]
    fn encode_socks5_ipv4() {
        let addr = Address::Ip(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(10, 0, 0, 1),
            443,
        )));
        assert_eq!(encode_socks5(&addr), vec![0x01, 10, 0, 0, 1, 0x01, 0xbb]);
    }

    #[test]
    fn encode_socks5_ipv6() {
        let addr = Address::Ip(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            80,
            0,
            0,
        )));
        let encoded = encode_socks5(&addr);
        // socks5.AtypIPv6 == 4, NOT 3 (that is VMess's IPv6 tag).
        assert_eq!(encoded[0], 0x04);
        assert_eq!(&encoded[1..17], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&encoded[17..19], &80u16.to_be_bytes());
        assert_eq!(encoded.len(), 19);
    }

    #[test]
    fn encode_socks5_domain() {
        let addr = Address::Domain("test.com".to_string(), 8443);
        let encoded = encode_socks5(&addr);
        // socks5.AtypDomainName == 3, NOT 2 (that is VMess's domain tag).
        assert_eq!(encoded[0], 0x03);
        assert_eq!(encoded[1], 8);
        assert_eq!(&encoded[2..10], b"test.com");
        assert_eq!(&encoded[10..12], &8443u16.to_be_bytes());
        assert_eq!(encoded.len(), 12);
    }

    #[test]
    fn encode_socks5_into_appends() {
        let mut buf = vec![0xff];
        encode_socks5_into(&Address::Domain("a.b".to_string(), 1), &mut buf);
        assert_eq!(buf, vec![0xff, 0x03, 3, b'a', b'.', b'b', 0x00, 0x01]);
    }

    // --- VMess/VLESS framing (transport/vless/conn.go) ---

    #[test]
    fn encode_vmess_ipv4() {
        let addr = Address::Ip(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(1, 2, 3, 4),
            443,
        )));
        // port first, then atyp.
        assert_eq!(encode_vmess(&addr), vec![0x01, 0xbb, 0x01, 1, 2, 3, 4]);
    }

    #[test]
    fn encode_vmess_ipv6() {
        let addr = Address::Ip(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            80,
            0,
            0,
        )));
        let encoded = encode_vmess(&addr);
        assert_eq!(&encoded[0..2], &80u16.to_be_bytes());
        assert_eq!(encoded[2], 0x03); // VMess IPv6 tag is 3.
        assert_eq!(&encoded[3..19], &Ipv6Addr::LOCALHOST.octets());
    }

    #[test]
    fn encode_vmess_domain() {
        let addr = Address::Domain("example.com".to_string(), 443);
        let encoded = encode_vmess(&addr);
        assert_eq!(&encoded[0..2], &443u16.to_be_bytes());
        assert_eq!(encoded[2], 0x02); // VMess domain tag is 2.
        assert_eq!(encoded[3], 11);
        assert_eq!(&encoded[4..15], b"example.com");
        assert_eq!(encoded.len(), 15);
    }

    #[test]
    fn socks5_and_vmess_framings_differ() {
        let addr = Address::Domain("example.com".to_string(), 443);
        assert_ne!(encode_socks5(&addr), encode_vmess(&addr));
    }

    #[test]
    fn encoded_len_matches_capacity() {
        for addr in [
            Address::Domain("a-longer-domain.example".to_string(), 443),
            Address::Ip(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1))),
            Address::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                1,
                0,
                0,
            ))),
        ] {
            let s = encode_socks5(&addr);
            let v = encode_vmess(&addr);
            assert_eq!(s.len(), s.capacity(), "socks5 capacity for {addr}");
            assert_eq!(v.len(), v.capacity(), "vmess capacity for {addr}");
        }
    }
}
