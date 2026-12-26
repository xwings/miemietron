//! Datagrams over a VLESS stream, which has the length of each before it.

use anyhow::Result;
use bytes::{Buf, BytesMut};

use crate::common::addr::Address;
use crate::proxy::datagrams::{end_of, length_of, packet_addr, Decoded, Framing};

/// `packet-encoding: packetaddr`.
///
/// mihomo compat: transport/vless/packet.go.
pub struct PacketAddr;

impl Framing for PacketAddr {
    fn encode(&mut self, data: &[u8], target: &Address) -> Result<Vec<u8>> {
        let datagram = packet_addr::encode(data, target)?;
        Ok([&length_of(&datagram)?[..], &datagram].concat())
    }

    fn decode(unread: &mut BytesMut) -> Result<Decoded> {
        let end = end_of(unread, 0).unwrap_or(2);
        if unread.len() < end {
            return Ok(Decoded::Incomplete(end));
        }
        let mut datagram = unread.split_to(end);
        datagram.advance(2);
        packet_addr::decode(datagram)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::datagrams::test_support::decode_in_pieces;

    /// mihomo compat: github.com/metacubex/sing-vmess packetaddr/conn.go.
    #[test]
    fn packet_addr_puts_the_destination_first() {
        for (data, target, frame) in [
            (
                &b"hello"[..],
                "1.2.3.4:443",
                &b"\0\x0c\x01\x01\x02\x03\x04\x01\xbbhello"[..],
            ),
            (
                b"",
                "[2001:db8::7]:53",
                b"\0\x13\x02\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x07\0\x35",
            ),
        ] {
            let address = Address::ip(target.parse().unwrap());
            assert_eq!(PacketAddr.encode(data, &address).unwrap(), frame);
            let expected = [(data.to_vec(), Some(target.to_string()))];
            assert_eq!(decode_in_pieces::<PacketAddr>(frame).unwrap(), expected);
        }
        // An IPv4 address written as an IPv6 one.
        let mapped = b"\0\x14\x02\0\0\0\0\0\0\0\0\0\0\xff\xff\x09\x09\x09\x09\0\x35x";
        let expected = [(b"x".to_vec(), Some("9.9.9.9:53".to_string()))];
        assert_eq!(decode_in_pieces::<PacketAddr>(mapped).unwrap(), expected);

        let named = Address::domain("a.example", 53);
        assert!(PacketAddr.encode(b"x", &named).is_err());
        for nonsense in [
            &b"\0\0"[..],
            b"\0\x01\x03",
            b"\0\x05\x01\x08\x08\x08\x08",
            b"\0\x06\x01\x08\x08\x08\x08\0",
        ] {
            assert!(decode_in_pieces::<PacketAddr>(nonsense).is_err());
        }
    }
}
