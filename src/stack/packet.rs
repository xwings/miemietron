//! TCP segments, UDP datagrams and pings as the IP packets that carry them.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    Icmpv4Packet, Icmpv6Packet, IpProtocol, IpRepr, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
    TcpPacket, TcpRepr, UdpPacket, UdpRepr,
};

/// The hop limit of packets that don't pass one on.
pub const HOP_LIMIT: u8 = 64;
const UDP_HEADER_LEN: usize = 8;

/// An IP packet, by what is in it.
#[derive(Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    Datagram(Datagram),
    Echo(Echo),
    Tcp {
        src: SocketAddr,
        dst: SocketAddr,
        segment: TcpRepr<'a>,
    },
    Other,
}

/// A UDP datagram.
#[derive(Debug, PartialEq, Eq)]
pub struct Datagram {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub data: Vec<u8>,
}

/// A ping, or the reply to one.
#[derive(Debug, PartialEq, Eq)]
pub struct Echo {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub hop_limit: u8,
    message: Vec<u8>,
}

/// Take an IP packet apart. `None` for one nobody is to see: a broken one, a
/// lone fragment, or one that is not from one host to another.
pub fn parse(packet: &[u8]) -> Option<Packet<'_>> {
    let checksums = ChecksumCapabilities::default();
    let (ip, payload) = match packet.first()? >> 4 {
        4 => {
            let packet = Ipv4Packet::new_checked(packet).ok()?;
            let ip = Ipv4Repr::parse(&packet, &checksums).ok()?;
            (IpRepr::Ipv4(ip), packet.payload())
        }
        6 => {
            let packet = Ipv6Packet::new_checked(packet).ok()?;
            let ip = Ipv6Repr::parse(&packet).ok()?;
            (IpRepr::Ipv6(ip), packet.payload())
        }
        _ => return None,
    };
    if !ip.src_addr().is_unicast() || !ip.dst_addr().is_unicast() {
        return None;
    }

    let (src, dst) = (ip.src_addr().into(), ip.dst_addr().into());
    // Note: IPv6 extension headers are not walked.
    match ip.next_header() {
        IpProtocol::Tcp => {
            let packet = TcpPacket::new_checked(payload).ok()?;
            let segment = TcpRepr::parse(&packet, &ip.src_addr(), &ip.dst_addr(), &checksums);
            let segment = segment.ok()?;
            Some(Packet::Tcp {
                src: SocketAddr::new(src, segment.src_port),
                dst: SocketAddr::new(dst, segment.dst_port),
                segment,
            })
        }
        IpProtocol::Udp => {
            let packet = UdpPacket::new_checked(payload).ok()?;
            let udp = UdpRepr::parse(&packet, &ip.src_addr(), &ip.dst_addr(), &checksums).ok()?;
            Some(Packet::Datagram(Datagram {
                src: SocketAddr::new(src, udp.src_port),
                dst: SocketAddr::new(dst, udp.dst_port),
                data: packet.payload().to_vec(),
            }))
        }
        IpProtocol::Icmp | IpProtocol::Icmpv6 => {
            let intact = match (src, dst) {
                (IpAddr::V6(src), IpAddr::V6(dst)) => Icmpv6Packet::new_checked(payload)
                    .is_ok_and(|icmp| icmp.verify_checksum(&src, &dst)),
                _ => Icmpv4Packet::new_checked(payload).is_ok_and(|icmp| icmp.verify_checksum()),
            };
            let echo = Echo::new(src, dst, ip.hop_limit(), payload);
            Some(match echo.filter(|_| intact) {
                Some(echo) => Packet::Echo(echo),
                None => Packet::Other,
            })
        }
        _ => Some(Packet::Other),
    }
}

/// An IP packet whose payload, of `len` bytes, is still to be written.
/// `None` if there is no such packet.
fn ip_packet(
    src: IpAddr,
    dst: IpAddr,
    protocol: IpProtocol,
    hop_limit: u8,
    len: usize,
) -> Option<(IpRepr, Vec<u8>)> {
    if src.is_ipv4() != dst.is_ipv4() {
        return None;
    }
    let ip = IpRepr::new(src.into(), dst.into(), protocol, len, hop_limit);
    u16::try_from(ip.buffer_len()).ok()?;
    let mut packet = vec![0; ip.buffer_len()];
    ip.emit(&mut packet[..], &ChecksumCapabilities::default());
    if src.is_ipv4() {
        // mihomo compat: gVisor allows fragments, smoltcp does not. The
        // kernel makes them of what is too long for the client's network.
        static NEXT_ID: AtomicU16 = AtomicU16::new(0);
        let mut header = Ipv4Packet::new_unchecked(&mut packet[..]);
        header.set_dont_frag(false);
        header.set_ident(NEXT_ID.fetch_add(1, Ordering::Relaxed));
        header.fill_checksum();
    }
    Some((ip, packet))
}

/// The IP packet of a TCP segment: `header` with the ports of `src` and `dst`,
/// and a payload in two parts. `None` if no packet can carry it.
pub fn segment(
    src: SocketAddr,
    dst: SocketAddr,
    header: TcpRepr<'_>,
    payload: [&[u8]; 2],
) -> Option<Vec<u8>> {
    let header = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        ..header
    };
    let len = header.buffer_len() + payload[0].len() + payload[1].len();
    let (ip, mut packet) = ip_packet(src.ip(), dst.ip(), IpProtocol::Tcp, HOP_LIMIT, len)?;
    let (src, dst) = (ip.src_addr(), ip.dst_addr());
    let mut segment = TcpPacket::new_unchecked(&mut packet[ip.header_len()..]);
    header.emit(&mut segment, &src, &dst, &ChecksumCapabilities::ignored());
    let (front, back) = segment.payload_mut().split_at_mut(payload[0].len());
    front.copy_from_slice(payload[0]);
    back.copy_from_slice(payload[1]);
    segment.fill_checksum(&src, &dst);
    Some(packet)
}

impl Datagram {
    /// The IP packet of this datagram; `None` if no packet can carry it.
    pub fn into_packet(self) -> Option<Vec<u8>> {
        let src = match (self.src.ip(), self.dst.ip()) {
            // mihomo compat: sing-tun UDPBackWriter.WritePacket.
            (IpAddr::V4(src), IpAddr::V6(_)) => src.to_ipv6_mapped().into(),
            (src, _) => src,
        };
        let len = UDP_HEADER_LEN + self.data.len();
        let (ip, mut packet) = ip_packet(src, self.dst.ip(), IpProtocol::Udp, HOP_LIMIT, len)?;
        let udp = UdpRepr {
            src_port: self.src.port(),
            dst_port: self.dst.port(),
        };
        udp.emit(
            &mut UdpPacket::new_unchecked(&mut packet[ip.header_len()..]),
            &ip.src_addr(),
            &ip.dst_addr(),
            self.data.len(),
            |payload| payload.copy_from_slice(&self.data),
            &ChecksumCapabilities::default(),
        );
        Some(packet)
    }
}

// The messages of ICMP and ICMPv6 have the same layout: type, code, checksum,
// identifier, sequence number, data. Only the types differ.
impl Echo {
    const HEADER_LEN: usize = 8;

    /// `None` if the ICMP message is something else.
    pub fn new(src: IpAddr, dst: IpAddr, hop_limit: u8, message: &[u8]) -> Option<Self> {
        let echo = Self {
            src,
            dst,
            hop_limit,
            message: message.to_vec(),
        };
        let known = message.len() >= Self::HEADER_LEN
            && message[1] == 0
            && (echo.is_request() || message[0] == echo.reply_type());
        known.then_some(echo)
    }

    pub fn is_request(&self) -> bool {
        self.message[0] == if self.dst.is_ipv4() { 8 } else { 128 }
    }

    fn reply_type(&self) -> u8 {
        if self.dst.is_ipv4() {
            0
        } else {
            129
        }
    }

    /// The ICMP message.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// The number a program tells the replies to its pings by.
    pub fn identifier(&self) -> u16 {
        u16::from_be_bytes([self.message[4], self.message[5]])
    }

    pub fn set_identifier(&mut self, identifier: u16) {
        self.message[4..6].copy_from_slice(&identifier.to_be_bytes());
        self.fill_checksum();
    }

    /// The reply to this request.
    pub fn into_reply(mut self) -> Self {
        self.message[0] = self.reply_type();
        std::mem::swap(&mut self.src, &mut self.dst);
        self.fill_checksum();
        self
    }

    fn fill_checksum(&mut self) {
        match (self.src, self.dst) {
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                Icmpv6Packet::new_unchecked(&mut self.message[..]).fill_checksum(&src, &dst)
            }
            _ => Icmpv4Packet::new_unchecked(&mut self.message[..]).fill_checksum(),
        }
    }

    /// The IP packet of this message; `None` if no packet can carry it.
    pub fn into_packet(self) -> Option<Vec<u8>> {
        let protocol = if self.dst.is_ipv4() {
            IpProtocol::Icmp
        } else {
            IpProtocol::Icmpv6
        };
        let len = self.message.len();
        let (ip, mut packet) = ip_packet(self.src, self.dst, protocol, self.hop_limit, len)?;
        packet[ip.header_len()..].copy_from_slice(&self.message);
        Some(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram(src: &str, dst: &str, data: &[u8]) -> Datagram {
        Datagram {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            data: data.to_vec(),
        }
    }

    /// A ping with the identifier 0x1234 and the sequence number 1.
    fn ping(src: &str, dst: &str) -> Echo {
        let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        let request = if dst.is_ipv4() { 8 } else { 128 };
        let message = [request, 0, 0, 0, 0x12, 0x34, 0, 1, b'h', b'i'];
        let mut ping = Echo::new(src, dst, 57, &message).unwrap();
        ping.fill_checksum();
        ping
    }

    #[test]
    fn datagrams_survive_the_way_through_a_packet() {
        for (src, dst) in [
            ("192.168.1.100:50000", "8.8.8.8:53"),
            ("[fd00::100]:50000", "[2001:4860:4860::8888]:53"),
        ] {
            for data in [&b""[..], b"x", &[7; 4000]] {
                let packet = datagram(src, dst, data).into_packet().unwrap();
                let expected = datagram(src, dst, data);
                assert_eq!(parse(&packet), Some(Packet::Datagram(expected)));
            }
        }
    }

    #[test]
    fn long_datagrams_may_be_fragmented_on_their_way() {
        let packet = || {
            let datagram = datagram("8.8.8.8:53", "192.168.1.100:50000", &[7; 4000]);
            datagram.into_packet().unwrap()
        };
        let (one, two) = (packet(), packet());
        let (one, two) = (
            Ipv4Packet::new_checked(&one[..]).unwrap(),
            Ipv4Packet::new_checked(&two[..]).unwrap(),
        );
        assert!(!one.dont_frag());
        assert_ne!(one.ident(), two.ident(), "fragments must not get mixed up");
    }

    #[test]
    fn some_datagrams_fit_no_packet() {
        let to = |dst: &str, len| {
            let datagram = datagram("8.8.8.8:53", dst, &vec![0; len]);
            datagram.into_packet().map(|packet| packet.len())
        };
        assert_eq!(to("192.168.1.100:50000", 65507), Some(65535));
        assert_eq!(to("192.168.1.100:50000", 65508), None);
        // A client that speaks IPv6 is told the address in its IPv6 form.
        assert_eq!(to("[fd00::100]:50000", 1), Some(49));
        let from_v6 = datagram("[2001:4860:4860::8888]:53", "192.168.1.100:50000", b"x");
        assert_eq!(from_v6.into_packet(), None);
    }

    #[test]
    fn pings_are_answered_with_what_they_carried() {
        for (client, server) in [("192.168.1.100", "8.8.8.8"), ("fd00::100", "2001:db8::1")] {
            let packet = ping(client, server).into_packet().unwrap();
            let Some(Packet::Echo(request)) = parse(&packet) else {
                panic!("not a ping");
            };
            assert!(request.is_request());
            assert_eq!(request.identifier(), 0x1234);

            let mut reply = request.into_reply();
            reply.set_identifier(0x4321);
            let packet = reply.into_packet().unwrap();
            let Some(Packet::Echo(reply)) = parse(&packet) else {
                panic!("not an echo message");
            };
            assert!(!reply.is_request());
            assert_eq!(
                (reply.src, reply.dst),
                (server.parse().unwrap(), client.parse().unwrap())
            );
            assert_eq!(reply.hop_limit, 57);
            assert_eq!(reply.message()[4..], [0x43, 0x21, 0, 1, b'h', b'i']);
        }
    }

    #[test]
    fn unusable_packets_are_dropped() {
        let packet = |src, dst| datagram(src, dst, b"query").into_packet().unwrap();
        let (client, server) = ("192.168.1.100:50000", "8.8.8.8:53");
        assert!(parse(&packet(client, server)).is_some());
        assert_eq!(parse(&packet(client, "8.8.8.8:0")), None);
        assert_eq!(parse(&packet(client, "224.0.0.251:5353")), None);
        assert_eq!(parse(&packet("0.0.0.0:68", server)), None);

        let after = |change: fn(&mut Vec<u8>)| {
            let mut packet = packet(client, server);
            change(&mut packet);
            Ipv4Packet::new_unchecked(&mut packet[..]).fill_checksum();
            parse(&packet).is_some()
        };
        assert!(after(|_| ()));
        assert!(!after(|packet| packet[28] ^= 1), "wrong checksum");
        assert!(!after(|packet| packet.truncate(30)), "cut short");
        assert!(!after(|packet| packet[6] |= 0x20), "fragment");
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&[0x50; 40]), None);
    }

    #[test]
    fn other_icmp_messages_are_no_pings() {
        let after = |change: fn(&mut Echo)| {
            let mut message = ping("192.168.1.100", "8.8.8.8");
            change(&mut message);
            let packet = message.into_packet().unwrap();
            matches!(parse(&packet), Some(Packet::Echo(_)))
        };
        assert!(after(|_| ()));
        assert!(!after(|echo| echo.message[9] ^= 1), "wrong checksum");
        for change in [
            |echo: &mut Echo| echo.message[0] = 3,
            |echo: &mut Echo| echo.message[0] = 13,
            |echo: &mut Echo| echo.message[1] = 1,
        ] {
            let mut message = ping("192.168.1.100", "8.8.8.8");
            change(&mut message);
            message.fill_checksum();
            let packet = message.into_packet().unwrap();
            assert_eq!(parse(&packet), Some(Packet::Other));
        }
    }
}
