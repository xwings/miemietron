//! SOCKS proxy inbound.
//!
//! Implements SOCKS4 and SOCKS4a, and RFC 1928 (SOCKS5) with no-auth and
//! username/password (RFC 1929) authentication methods. Supports CONNECT (TCP)
//! and, for SOCKS5, UDP ASSOCIATE. UDP datagrams are routed through the
//! ConnectionManager's rule engine.

use anyhow::{anyhow, bail, Context, Result};
use dashmap::DashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::debug;

use crate::common::addr::Address;
use crate::conn::{
    udp::{self, UdpPacket},
    ConnectionManager, Inbound, InboundType,
};
use tokio::sync::mpsc;

pub const VERSION_4: u8 = 0x04;
pub const VERSION_5: u8 = 0x05;

// SOCKS5 constants
const AUTH_NONE: u8 = 0x00;
const AUTH_USER_PASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REP_SUCCESS: u8 = 0x00;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;

// SOCKS4 replies
const GRANTED: u8 = 90;
const USER_MISMATCH: u8 = 93;

/// Serve a SOCKS4 or SOCKS4a client, who has to be one of `users`, if there
/// are any. It can only give a name, so the password has to be empty.
///
/// mihomo compat: transport/socks4 ServerHandshake.
pub async fn serve_v4(
    mut stream: TcpStream,
    mut inbound: Inbound,
    users: &[String],
    conn_manager: &ConnectionManager,
) -> Result<()> {
    let mut request = [0; 8];
    stream.read_exact(&mut request).await?;
    let [_, command, port @ .., _, _, _, _] = request;
    let ip: [u8; 4] = request[4..].try_into()?;
    if command != CMD_CONNECT {
        bail!("unsupported SOCKS4 command: {command}");
    }
    inbound.user = read_until_null(&mut stream).await?;
    let port = u16::from_be_bytes(port);
    let target = match ip {
        // SOCKS4a: the client leaves it to us to look the host up.
        [0, 0, 0, 1..=255] => Address::of_host(&read_until_null(&mut stream).await?, port),
        _ => Address::Ip((ip, port).into()),
    };

    let is_known = users.is_empty() || users.contains(&format!("{}:", inbound.user));
    request[0] = 0;
    request[1] = if is_known { GRANTED } else { USER_MISMATCH };
    stream.write_all(&request).await?;
    if !is_known {
        bail!("SOCKS4 auth failed for user '{}'", inbound.user);
    }
    conn_manager.handle_tcp(inbound, target, stream).await
}

/// A string of a SOCKS4 request.
async fn read_until_null(stream: &mut TcpStream) -> Result<String> {
    const MAX_LEN: usize = 256;
    let mut bytes = Vec::new();
    loop {
        match stream.read_u8().await? {
            0 => return Ok(String::from_utf8(bytes)?),
            _ if bytes.len() == MAX_LEN => bail!("SOCKS4 request too long"),
            byte => bytes.push(byte),
        }
    }
}

/// Serve a SOCKS5 client, who has to authenticate as one of `users`, if there
/// are any.
pub async fn serve_v5(
    mut stream: TcpStream,
    mut inbound: Inbound,
    users: &[String],
    conn_manager: &ConnectionManager,
) -> Result<()> {
    let require_auth = !users.is_empty();

    let version = stream.read_u8().await?;
    if version != VERSION_5 {
        return Err(anyhow!("unsupported SOCKS version: {version}"));
    }

    let n_methods = stream.read_u8().await? as usize;
    let mut methods = vec![0u8; n_methods];
    stream.read_exact(&mut methods).await?;

    let chosen = if require_auth {
        // When authentication is configured, require username/password
        if methods.contains(&AUTH_USER_PASS) {
            AUTH_USER_PASS
        } else {
            stream.write_all(&[VERSION_5, AUTH_NO_ACCEPTABLE]).await?;
            return Err(anyhow!("client does not support required auth method"));
        }
    } else {
        // No authentication configured: prefer no-auth, fall back to user/pass
        if methods.contains(&AUTH_NONE) {
            AUTH_NONE
        } else if methods.contains(&AUTH_USER_PASS) {
            AUTH_USER_PASS
        } else {
            stream.write_all(&[VERSION_5, AUTH_NO_ACCEPTABLE]).await?;
            return Err(anyhow!("no acceptable auth method"));
        }
    };

    stream.write_all(&[VERSION_5, chosen]).await?;

    // Handle username/password sub-negotiation (RFC 1929)
    if chosen == AUTH_USER_PASS {
        let sub_ver = stream.read_u8().await?;
        if sub_ver != 0x01 {
            return Err(anyhow!("bad user/pass sub-negotiation version"));
        }
        let ulen = stream.read_u8().await? as usize;
        let mut uname = vec![0u8; ulen];
        stream.read_exact(&mut uname).await?;
        let plen = stream.read_u8().await? as usize;
        let mut passwd = vec![0u8; plen];
        stream.read_exact(&mut passwd).await?;

        let username = String::from_utf8_lossy(&uname);
        let password = String::from_utf8_lossy(&passwd);

        if require_auth {
            // Validate against the configured authentication list
            // Each entry is "username:password"
            let credential = format!("{username}:{password}");
            if !users.contains(&credential) {
                stream.write_all(&[0x01, 0x01]).await?; // failure
                return Err(anyhow!("SOCKS5 auth failed for user '{username}'"));
            }
        }
        inbound.user = username.to_string();

        stream.write_all(&[0x01, 0x00]).await?; // success
    }

    let ver = stream.read_u8().await?;
    if ver != VERSION_5 {
        return Err(anyhow!("unexpected version in request: {ver}"));
    }
    let cmd = stream.read_u8().await?;
    let _rsv = stream.read_u8().await?; // reserved
    let atyp = stream.read_u8().await?;

    let target = read_address(&mut stream, atyp).await?;

    // mihomo compat: transport/socks5 ServerHandshake — BND.ADDR is the
    // address this connection was accepted on, for CONNECT and for UDP
    // ASSOCIATE alike. The UDP relay listens on the same port.
    let bound = stream.local_addr()?;
    let bound = SocketAddr::new(bound.ip().to_canonical(), bound.port());

    match cmd {
        CMD_CONNECT => {
            send_reply(&mut stream, REP_SUCCESS, &bound).await?;

            conn_manager.handle_tcp(inbound, target, stream).await?;
        }
        CMD_UDP_ASSOCIATE => {
            send_reply(&mut stream, REP_SUCCESS, &bound).await?;
            // mihomo compat: listener/socks/tcp.go — the connection is only
            // held open until the client closes it. The UDP sessions do not
            // depend on it; they end when they go idle.
            let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
        }
        _ => {
            send_reply(&mut stream, REP_CMD_NOT_SUPPORTED, &bound).await?;
            return Err(anyhow!("unsupported SOCKS5 command: {cmd}"));
        }
    }

    Ok(())
}

/// The UDP side of a SOCKS5 or mixed listener at `addr`. The socket is closed
/// with it, although there may be sessions that go on for a while.
///
/// mihomo compat: listener/socks/udp.go — one socket on the listener's own
/// address serves every client. A session belongs to the address a client
/// sends from (the NAT key), not to the TCP connection that asked for the
/// association.
pub async fn relay_udp(socket: UdpSocket, addr: SocketAddr, conn_manager: Arc<ConnectionManager>) {
    let socket = Arc::new(socket);
    let nat_table: Arc<DashMap<SocketAddr, mpsc::Sender<UdpPacket>>> = Arc::new(DashMap::new());
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, src) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                debug!("SOCKS5 UDP receive error: {}", e);
                continue;
            }
        };
        let Some(packet) = decode_udp_packet(&buf[..n]) else {
            continue;
        };
        let Some((tx, rx)) = udp::enqueue(&nat_table, src, packet) else {
            continue;
        };
        let cm = conn_manager.clone();
        let nat = nat_table.clone();
        let socket = Arc::downgrade(&socket);
        // mihomo compat: listener/socks/udp.go NewUDPWithConfig — the name is
        // the same on the mixed port.
        let inbound = Inbound::new(InboundType::Socks5, "DEFAULT-SOCKS", src).at(addr);
        tokio::spawn(async move {
            let session = cm.handle_udp(inbound, rx, |data, from| {
                let socket = socket.upgrade();
                async move {
                    let socket = socket.context("the listener was closed")?;
                    socket.send_to(&encode_udp_packet(from, &data), src).await?;
                    Ok(())
                }
            });
            if let Err(error) = session.await {
                debug!("SOCKS5 UDP session {} error: {}", src, error);
            }
            nat.remove_if(&src, |_, existing| existing.same_channel(&tx));
        });
    }
}

/// mihomo compat: transport/socks5 `DecodeUDPPacket` — RSV(2) FRAG(1)
/// ATYP(1) DST.ADDR DST.PORT(2) DATA. Reserved bytes must be zero and
/// fragments are discarded.
fn decode_udp_packet(packet: &[u8]) -> Option<UdpPacket> {
    if packet.len() < 5 || packet[..3] != [0, 0, 0] {
        return None;
    }
    let body = &packet[3..];
    let port_at = match body[0] {
        ATYP_IPV4 => 1 + 4,
        ATYP_DOMAIN => 1 + 1 + body[1] as usize,
        ATYP_IPV6 => 1 + 16,
        _ => return None,
    };
    let port = u16::from_be_bytes(body.get(port_at..port_at + 2)?.try_into().ok()?);
    let (ip, host) = match body[0] {
        ATYP_IPV4 => {
            let octets: [u8; 4] = body[1..5].try_into().ok()?;
            (IpAddr::from(octets), None)
        }
        ATYP_IPV6 => {
            let octets: [u8; 16] = body[1..17].try_into().ok()?;
            (IpAddr::from(octets), None)
        }
        // mihomo compat: tunnel.go fixMetadata — an address written as a name
        // is an address.
        _ => match Address::of_host(&String::from_utf8_lossy(&body[2..port_at]), port) {
            Address::Ip(addr) => (addr.ip(), None),
            Address::Domain(host, _) => (Ipv4Addr::UNSPECIFIED.into(), Some(host)),
        },
    };
    Some(UdpPacket {
        dst: SocketAddr::new(ip.to_canonical(), port),
        host,
        data: body[port_at + 2..].to_vec(),
    })
}

/// mihomo compat: listener/socks/utils.go `WriteBack` — the header names the
/// address the datagram came from.
fn encode_udp_packet(from: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(3 + 19 + data.len());
    packet.extend_from_slice(&[0, 0, 0]);
    match from.ip() {
        IpAddr::V4(ip) => {
            packet.push(ATYP_IPV4);
            packet.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            packet.push(ATYP_IPV6);
            packet.extend_from_slice(&ip.octets());
        }
    }
    packet.extend_from_slice(&from.port().to_be_bytes());
    packet.extend_from_slice(data);
    packet
}

/// Read a SOCKS5 address (ATYP + addr + port).
async fn read_address(stream: &mut TcpStream, atyp: u8) -> Result<Address> {
    match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await?;
            Ok(Address::Ip((buf, stream.read_u16().await?).into()))
        }
        ATYP_DOMAIN => {
            let len = stream.read_u8().await? as usize;
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await?;
            let domain = String::from_utf8(buf)?;
            Ok(Address::of_host(&domain, stream.read_u16().await?))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 16];
            stream.read_exact(&mut buf).await?;
            Ok(Address::Ip((buf, stream.read_u16().await?).into()))
        }
        _ => Err(anyhow!("unsupported SOCKS5 address type: {atyp}")),
    }
}

/// Send a SOCKS5 reply.
async fn send_reply<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    rep: u8,
    bind_addr: &SocketAddr,
) -> Result<()> {
    let mut buf = Vec::with_capacity(32);
    buf.push(VERSION_5);
    buf.push(rep);
    buf.push(0x00); // reserved

    match bind_addr {
        SocketAddr::V4(v4) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
    }

    stream.write_all(&buf).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::test_support::start;
    use super::super::Listener;
    use super::*;
    use crate::common::listen::test_support::free_addr;
    use std::net::Ipv6Addr;
    use tokio::net::TcpListener;

    /// RFC 1928 and RFC 1929.
    #[tokio::test]
    async fn socks5_clients_have_to_log_in() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port().to_be_bytes();
        tokio::spawn(async move {
            let (mut accepted, _) = server.accept().await.unwrap();
            accepted.write_all(b"hi").await.unwrap();
        });
        let config =
            "authentication: ['me:secret']\nrules: ['IN-USER,me,DIRECT', 'MATCH,REJECT']\n";
        let (proxy, _manager) = start(Listener::Socks, config).await;
        let bound = proxy.port().to_be_bytes();
        let login = &b"\x05\x02\0\x02\x01\x02me\x06secret"[..];
        for (sent, answer) in [
            (&[&b"\x05\x01\0"[..]][..], &[&b"\x05\xff"[..]][..]),
            (
                &[b"\x05\x02\0\x02\x01\x02me\x06public"],
                &[b"\x05\x02\x01\x01"],
            ),
            // There is no BIND.
            (
                &[login, b"\x05\x02\0\x01\x7f\0\0\x01", &port],
                &[b"\x05\x02\x01\0\x05\x07\0\x01\x7f\0\0\x01", &bound],
            ),
            (
                &[login, b"\x05\x01\0\x01\x7f\0\0\x01", &port],
                &[b"\x05\x02\x01\0\x05\0\0\x01\x7f\0\0\x01", &bound, b"hi"],
            ),
        ] {
            let mut client = TcpStream::connect(proxy).await.unwrap();
            client.write_all(&sent.concat()).await.unwrap();
            let mut received = Vec::new();
            let end = client.read_to_end(&mut received);
            let end = tokio::time::timeout(std::time::Duration::from_secs(5), end).await;
            assert_eq!(received, answer.concat(), "{sent:?}");
            assert!(matches!(end, Ok(Ok(_))), "{sent:?}: {end:?}");
        }
    }

    #[test]
    fn udp_packets_are_decoded_like_mihomo() {
        // transport/socks5 DecodeUDPPacket.
        let v4 = [0, 0, 0, 1, 8, 8, 4, 4, 0, 53, b'h', b'i'];
        assert_eq!(
            decode_udp_packet(&v4),
            Some(UdpPacket::new(
                "8.8.4.4:53".parse().unwrap(),
                b"hi".to_vec()
            ))
        );

        let mut v6 = vec![0, 0, 0, 4];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&[0x01, 0xbb, 1, 2, 3]);
        assert_eq!(
            decode_udp_packet(&v6),
            Some(UdpPacket::new("[::1]:443".parse().unwrap(), vec![1, 2, 3]))
        );

        let mut named = vec![0, 0, 0, 3, 11];
        named.extend_from_slice(b"example.com");
        named.extend_from_slice(&[0, 80]);
        assert_eq!(
            decode_udp_packet(&named),
            Some(UdpPacket {
                dst: "0.0.0.0:80".parse().unwrap(),
                host: Some("example.com".to_string()),
                data: Vec::new(),
            })
        );

        // tunnel.go fixMetadata: an address spelled as a name is an address.
        let mut literal = vec![0, 0, 0, 3, 7];
        literal.extend_from_slice(b"1.2.3.4");
        literal.extend_from_slice(&[0, 80, 9]);
        assert_eq!(
            decode_udp_packet(&literal),
            Some(UdpPacket::new("1.2.3.4:80".parse().unwrap(), vec![9]))
        );

        // Reserved bytes must be zero, fragments are discarded, and a header
        // that does not fit is no packet.
        assert_eq!(decode_udp_packet(&[0, 1, 0, 1, 8, 8, 4, 4, 0, 53]), None);
        assert_eq!(decode_udp_packet(&[0, 0, 1, 1, 8, 8, 4, 4, 0, 53]), None);
        assert_eq!(decode_udp_packet(&[0, 0, 0, 1, 8, 8, 4, 4, 0]), None);
        assert_eq!(decode_udp_packet(&[0, 0, 0, 9, 8, 8, 4, 4, 0, 53]), None);
        assert_eq!(decode_udp_packet(&[0, 0, 0, 3, 200, b'a', 0, 53]), None);
    }

    /// Run the SOCKS5 greeting and a UDP ASSOCIATE on `control`, returning
    /// BND.ADDR:BND.PORT.
    async fn associate(control: &mut TcpStream) -> SocketAddr {
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut choice = [0u8; 2];
        control.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [5, 0]);
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        SocketAddr::from((
            [reply[4], reply[5], reply[6], reply[7]],
            u16::from_be_bytes([reply[8], reply[9]]),
        ))
    }

    #[tokio::test]
    async fn udp_associate_relays_on_the_listener_port_with_real_reply_sources() {
        // mihomo: `socks.NewUDP` on the listener's address; BND is the TCP
        // connection's local address; replies name where they came from; the
        // association outlives nothing but itself.
        let listen = free_addr();
        let cm = Arc::new(crate::conn::test_support::manager("rules: ['MATCH,DIRECT']\n").await);
        let server = tokio::spawn(Listener::Socks.run(listen, cm));

        let mut control = loop {
            match TcpStream::connect(listen).await {
                Ok(stream) => break stream,
                Err(_) => tokio::task::yield_now().await,
            }
        };
        assert_eq!(associate(&mut control).await, listen);

        let echo_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 256];
        let mut outbound = None;
        for (echo, by_name) in [(&echo_a, false), (&echo_b, true)] {
            let mut request = vec![0, 0, 0];
            if by_name {
                request.extend_from_slice(&[3, 9]);
                request.extend_from_slice(b"localhost");
            } else {
                request.extend_from_slice(&[1, 127, 0, 0, 1]);
            }
            let port = echo.local_addr().unwrap().port().to_be_bytes();
            request.extend_from_slice(&port);
            request.extend_from_slice(b"ping");
            client.send_to(&request, listen).await.unwrap();

            let (n, from) =
                tokio::time::timeout(std::time::Duration::from_secs(5), echo.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], b"ping");
            // One outbound socket for the client, whatever it sends to.
            assert_eq!(*outbound.get_or_insert(from), from);

            echo.send_to(b"pong", from).await.unwrap();
            let (n, relay) = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(relay, listen);
            // The reply names the address it came from, also when the
            // request named a host.
            let reply = [&[0, 0, 0, 1, 127, 0, 0, 1][..], &port, b"pong"].concat();
            assert_eq!(&buf[..n], reply);
        }
        server.abort();
    }

    #[tokio::test]
    async fn send_reply_ipv6_format() {
        let (mut client, mut server) = tokio::io::duplex(64);

        let bind = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 9090);
        send_reply(&mut server, REP_SUCCESS, &bind).await.unwrap();

        let mut buf = vec![0u8; 32];
        let n = client.read(&mut buf).await.unwrap();
        let expected = b"\x05\0\0\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x23\x82";
        assert_eq!(&buf[..n], expected);
    }

    /// mihomo compat: transport/socks4 ServerHandshake, and listener/mixed for
    /// where it is spoken.
    #[tokio::test]
    async fn socks4_clients_are_served_as_well() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port().to_be_bytes();
        let config = "authentication: ['me:', 'you:secret']\nhosts: {a.test: 127.0.0.1}\nrules: ['AND,((IN-TYPE,SOCKS4),(IN-USER,me)),DIRECT', 'MATCH,REJECT']\n";
        for (ip, rest, reply) in [
            ([127, 0, 0, 1], &b"me\0"[..], 90),
            ([0, 0, 0, 7], b"me\0a.test\0", 90),
            // Without a password in SOCKS4, a user that has one is nobody.
            ([127, 0, 0, 1], b"you\0", 93),
        ] {
            let (proxy, _manager) = start(Listener::Mixed, config).await;
            let mut client = TcpStream::connect(proxy).await.unwrap();
            // It ends with a reset if nobody wants that, and Windows forgets the
            // answer then.
            let early = if reply == 90 { &b"hi"[..] } else { b"" };
            let request = [&[4, 1], &port[..], &ip, rest, early].concat();
            client.write_all(&request).await.unwrap();
            let mut answer = [0; 8];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer[..2], [0, reply]);
            if reply == 90 {
                let mut received = [0; 2];
                let (mut accepted, _) = server.accept().await.unwrap();
                accepted.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"hi");
            }
        }
    }
}
