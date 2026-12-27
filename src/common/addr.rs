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

    /// mihomo compat: adapter/outbound/util.go serializesSocksAddr. VMess and
    /// VLESS (transport/vless/conn.go) want the port first, and have other
    /// numbers for a domain and an IPv6 address.
    #[test]
    fn socks5_and_vmess_frame_an_address_in_their_own_way() {
        let ip = |text: &str| Address::ip(text.parse().unwrap());
        for (address, socks5, vmess) in [
            (
                ip("1.2.3.4:443"),
                &b"\x01\x01\x02\x03\x04\x01\xbb"[..],
                &b"\x01\xbb\x01\x01\x02\x03\x04"[..],
            ),
            (
                ip("[2001:db8::1]:80"),
                b"\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01\0\x50",
                b"\0\x50\x03\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01",
            ),
            (
                Address::domain("a.example", 8443),
                b"\x03\x09a.example\x20\xfb",
                b"\x20\xfb\x02\x09a.example",
            ),
        ] {
            assert_eq!(encode_socks5(&address), socks5, "{address}");
            assert_eq!(encode_vmess(&address), vmess, "{address}");
            let decoded = decode_socks5(socks5).unwrap();
            assert_eq!(decoded, (address.clone(), socks5.len()));
            assert_eq!(decode_vmess(vmess).as_ref(), Some(&address));
            for len in 0..socks5.len() {
                assert!(decode_socks5(&socks5[..len]).is_err(), "{address}: {len}");
                assert_eq!(decode_vmess(&vmess[..len]), None, "{address}: {len}");
            }
        }

        // An IPv4-mapped address is an IPv4 one.
        let mapped = b"\x04\0\0\0\0\0\0\0\0\0\0\xff\xff\x01\x02\x03\x04\x01\xbb";
        assert_eq!(decode_socks5(mapped).unwrap().0, ip("1.2.3.4:443"));
        let mapped = b"\x01\xbb\x03\0\0\0\0\0\0\0\0\0\0\xff\xff\x01\x02\x03\x04";
        assert_eq!(decode_vmess(mapped), Some(ip("1.2.3.4:443")));

        // A type of the other framing, and a name that is not UTF-8.
        for (socks5, vmess) in [
            (
                &b"\x02\x01a\x01\xbb"[..],
                &b"\x01\xbb\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01"[..],
            ),
            (b"\x03\x01\xff\x01\xbb", b"\x01\xbb\x02\x01\xff"),
        ] {
            assert!(decode_socks5(socks5).is_err(), "{socks5:x?}");
            assert_eq!(decode_vmess(vmess), None, "{vmess:x?}");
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
            let address = Address::of_host(host, 53);
            assert_eq!(address, expected, "{host}");
            assert_eq!(address.ip_addr().is_none(), address.is_domain(), "{host}");
        }
    }
}
