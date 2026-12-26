//! Datagrams over a VMess stream that has a chunk for each of them.
//!
//! A read gives what is left of one chunk at most, and `decode` leaves nothing
//! behind, so a datagram begins and ends with its chunk.

use anyhow::{bail, Result};
use bytes::BytesMut;

use super::crypto::{MAX_CHUNK_SIZE, READ_SIZE};
use crate::common::addr::Address;
use crate::proxy::datagrams::{packet_addr, Decoded, Framing};

/// Those for a single destination, which the request names.
///
/// mihomo compat: adapter/outbound/vmess.go `vmessPacketConn`.
pub struct Plain(pub Address);

impl Framing for Plain {
    fn encode(&mut self, data: &[u8], target: &Address) -> Result<Vec<u8>> {
        if *target != self.0 {
            bail!("udp packet dropped due to mismatched remote address");
        }
        chunk(data.to_vec())
    }

    fn decode(unread: &mut BytesMut) -> Result<Decoded> {
        if unread.is_empty() {
            return Ok(Decoded::Incomplete(READ_SIZE));
        }
        Ok(Decoded::Datagram(None, unread.split()))
    }
}

/// `packet-encoding: packetaddr`.
pub struct PacketAddr;

impl Framing for PacketAddr {
    fn encode(&mut self, data: &[u8], target: &Address) -> Result<Vec<u8>> {
        chunk(packet_addr::encode(data, target)?)
    }

    fn decode(unread: &mut BytesMut) -> Result<Decoded> {
        if unread.is_empty() {
            return Ok(Decoded::Incomplete(READ_SIZE));
        }
        packet_addr::decode(unread.split())
    }
}

fn chunk(datagram: Vec<u8>) -> Result<Vec<u8>> {
    if datagram.len() > MAX_CHUNK_SIZE {
        bail!("datagram too large");
    }
    Ok(datagram)
}

#[cfg(test)]
mod tests {
    use super::super::crypto::VmessStream;
    use super::super::header::{VmessHeaderResult, VmessSecurity, OPT_CHUNK_STREAM};
    use super::*;
    use crate::proxy::datagrams::StreamPacketConn;
    use crate::proxy::OutboundPacketConn;
    use tokio::io::{AsyncReadExt, DuplexStream};

    fn address(address: &str) -> Address {
        Address::ip(address.parse().unwrap())
    }

    /// A connection without encryption, whose first datagram goes to
    /// 1.2.3.4:443, and its server.
    fn connection<F: Framing>(
        framing: F,
    ) -> (StreamPacketConn<VmessStream<DuplexStream>, F>, DuplexStream) {
        let (client, server) = tokio::io::duplex(256);
        let request = VmessHeaderResult {
            header_bytes: b"request".to_vec(),
            body_key: [0; 16],
            body_iv: [0; 16],
            response_auth: 0,
            security: VmessSecurity::None,
            options: OPT_CHUNK_STREAM,
        };
        let stream = VmessStream::new(client, request);
        let connection = StreamPacketConn::new(stream, framing, address("1.2.3.4:443"));
        (connection, server)
    }

    #[tokio::test]
    async fn a_chunk_is_a_datagram() {
        let (first, other) = (address("1.2.3.4:443"), address("8.8.8.8:53"));

        let (plain, mut server) = connection(Plain(first.clone()));
        plain.send_to(b"hello", &first).await.unwrap();
        // An empty chunk would be the end of the stream.
        plain.send_to(b"", &first).await.unwrap();
        plain.send_to(b"next", &first).await.unwrap();
        let mismatch = plain.send_to(b"other", &other).await.unwrap_err();
        assert!(mismatch.to_string().contains("mismatched remote address"));
        assert!(plain.send_to(&[0; 16385], &first).await.is_err());
        plain.close().await.unwrap();
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, b"request\0\x05hello\0\x04next");

        let (packet_addr, mut server) = connection(PacketAddr);
        packet_addr.send_to(b"hello", &other).await.unwrap();
        packet_addr.close().await.unwrap();
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, b"request\0\x0c\x01\x08\x08\x08\x08\0\x35hello");
    }
}
