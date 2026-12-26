//! Datagrams over a Trojan stream.

use anyhow::{bail, Result};
use bytes::{Buf, BytesMut};

use crate::common::addr::{
    decode_socks5, encode_socks5, Address, SOCKS5_ATYP_DOMAIN, SOCKS5_ATYP_IPV4, SOCKS5_ATYP_IPV6,
};
use crate::proxy::datagrams::{length_of, Decoded, Framing};

/// The most of a datagram that a frame has.
const MAX_LENGTH: usize = 8192;

/// Each datagram after its address, its length and a line break.
///
/// mihomo compat: transport/trojan/trojan.go WritePacket, which cuts up those
/// that are longer than a frame, and ReadPacket.
pub struct TrojanPackets;

impl Framing for TrojanPackets {
    fn encode(&mut self, mut data: &[u8], target: &Address) -> Result<Vec<u8>> {
        let address = encode_socks5(target);
        let mut frames = Vec::with_capacity(address.len() + 4 + data.len());
        loop {
            let (frame, rest) = data.split_at(data.len().min(MAX_LENGTH));
            frames.extend_from_slice(&address);
            frames.extend_from_slice(&length_of(frame)?);
            frames.extend_from_slice(b"\r\n");
            frames.extend_from_slice(frame);
            if rest.is_empty() {
                return Ok(frames);
            }
            data = rest;
        }
    }

    fn decode(unread: &mut BytesMut) -> Result<Decoded> {
        let address = match unread[..] {
            [SOCKS5_ATYP_IPV4, ..] => 1 + 4 + 2,
            [SOCKS5_ATYP_IPV6, ..] => 1 + 16 + 2,
            [SOCKS5_ATYP_DOMAIN, len, ..] => 1 + 1 + usize::from(len) + 2,
            [] | [SOCKS5_ATYP_DOMAIN] => return Ok(Decoded::Incomplete(2)),
            _ => bail!("read addr error"),
        };
        let header = address + 4;
        if unread.len() < header {
            return Ok(Decoded::Incomplete(header));
        }
        let length = u16::from_be_bytes([unread[address], unread[address + 1]]);
        let length = usize::from(length);
        if length > MAX_LENGTH {
            bail!("packet invalid");
        }
        if unread.len() < header + length {
            return Ok(Decoded::Incomplete(header + length));
        }
        let mut datagram = unread.split_to(header + length);
        let (from, _) = decode_socks5(&datagram)?;
        datagram.advance(header);
        Ok(Decoded::Datagram(Some(from), datagram))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::datagrams::test_support::decode_in_pieces;

    /// mihomo compat: transport/trojan/trojan.go.
    #[test]
    fn datagrams_follow_their_address() {
        let target = |address: &str| Address::ip(address.parse().unwrap());
        for (data, target, frame) in [
            (
                &b"hello"[..],
                target("1.2.3.4:443"),
                &b"\x01\x01\x02\x03\x04\x01\xbb\0\x05\r\nhello"[..],
            ),
            (
                b"",
                target("[2001:db8::7]:53"),
                b"\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x07\0\x35\0\0\r\n",
            ),
            (
                b"x",
                Address::domain("a.example", 53),
                b"\x03\x09a.example\0\x35\0\x01\r\nx",
            ),
        ] {
            assert_eq!(TrojanPackets.encode(data, &target).unwrap(), frame);
            let expected = [(data.to_vec(), Some(target.to_string()))];
            assert_eq!(decode_in_pieces::<TrojanPackets>(frame).unwrap(), expected);
        }

        // Longer ones come in several frames.
        let (data, target) = (vec![7; 20_000], target("1.2.3.4:443"));
        let frames = TrojanPackets.encode(&data, &target).unwrap();
        let datagrams = decode_in_pieces::<TrojanPackets>(&frames).unwrap();
        let lengths: Vec<_> = datagrams.iter().map(|(data, _)| data.len()).collect();
        assert_eq!(lengths, [8192, 8192, 3616]);

        for nonsense in [&b"\x02"[..], b"\x01\x01\x02\x03\x04\x01\xbb\x20\x01\r\n"] {
            assert!(decode_in_pieces::<TrojanPackets>(nonsense).is_err());
        }
    }
}
