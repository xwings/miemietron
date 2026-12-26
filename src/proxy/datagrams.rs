//! Datagrams over a stream: the connection all protocols share that carry
//! them so, and the two formats that VLESS and VMess have in common.

use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use super::OutboundPacketConn;
use crate::common::addr::{decode_vmess, encode_vmess_into, Address};

/// How datagrams are told apart in a stream, and where each goes to or comes
/// from.
pub trait Framing: Send {
    /// What goes into the stream for a datagram to `target`.
    fn encode(&mut self, data: &[u8], target: &Address) -> Result<Vec<u8>>;

    /// Take the next datagram out of `unread`, what has arrived so far.
    fn decode(unread: &mut BytesMut) -> Result<Decoded>;
}

pub enum Decoded {
    /// A datagram, after its sender's address if the stream names that.
    Datagram(Option<Address>, BytesMut),
    /// There have to be so many bytes for a datagram, or to know more.
    Incomplete(usize),
}

/// The datagrams of one client socket in a stream of an outbound.
pub struct StreamPacketConn<S, F> {
    reader: Mutex<(ReadHalf<S>, BytesMut)>,
    writer: Mutex<(WriteHalf<S>, F)>,
    /// The first datagram's destination, for an answer that names no address.
    remote: Address,
}

impl<S: AsyncRead + AsyncWrite, F> StreamPacketConn<S, F> {
    pub fn new(stream: S, framing: F, remote: Address) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new((reader, BytesMut::new())),
            writer: Mutex::new((writer, framing)),
            remote,
        }
    }
}

#[async_trait]
impl<S, F> OutboundPacketConn for StreamPacketConn<S, F>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Framing,
{
    async fn send_to(&self, data: &[u8], target: &Address) -> Result<usize> {
        let (stream, framing) = &mut *self.writer.lock().await;
        let frame = framing.encode(data, target)?;
        stream.write_all(&frame).await?;
        stream.flush().await?;
        Ok(data.len())
    }

    /// Whoever stops waiting loses nothing: what has arrived is kept.
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Address)> {
        let (stream, unread) = &mut *self.reader.lock().await;
        let (from, datagram) = loop {
            match F::decode(unread)? {
                Decoded::Datagram(from, datagram) => break (from, datagram),
                Decoded::Incomplete(needed) => {
                    unread.reserve(needed.saturating_sub(unread.len()));
                    if stream.read_buf(unread).await? == 0 {
                        bail!(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                }
            }
        };
        let Some(buf) = buf.get_mut(..datagram.len()) else {
            bail!("receive buffer too small for a datagram");
        };
        buf.copy_from_slice(&datagram);
        Ok((datagram.len(), from.unwrap_or_else(|| self.remote.clone())))
    }

    async fn close(&self) -> Result<()> {
        self.writer.lock().await.0.shutdown().await?;
        Ok(())
    }
}

/// The length of a datagram as it goes over the wire.
pub fn length_of(data: &[u8]) -> Result<[u8; 2]> {
    match u16::try_from(data.len()) {
        Ok(length) => Ok(length.to_be_bytes()),
        Err(_) => bail!("datagram too large"),
    }
}

/// The end of what has its length at `at` in `unread`, if that is there.
pub fn end_of(unread: &[u8], at: usize) -> Option<usize> {
    let length = unread.get(at..at + 2)?;
    Some(at + 2 + usize::from(u16::from_be_bytes([length[0], length[1]])))
}

/// Take an address off the front of `datagram`: an IPv4 or an IPv6 one, as the
/// first byte says with one of `kinds`.
pub fn split_address(datagram: &mut BytesMut, kinds: [u8; 2]) -> Result<Address> {
    let (kind, rest) = datagram
        .split_first()
        .ok_or_else(|| anyhow!("address missing"))?;
    let (ip, len) = match kinds.iter().position(|known| known == kind) {
        Some(0) => (rest.first_chunk::<4>().map(|ip| IpAddr::from(*ip)), 4),
        Some(_) => (rest.first_chunk::<16>().map(|ip| IpAddr::from(*ip)), 16),
        None => bail!("unknown kind of address: {kind}"),
    };
    let ip = ip.filter(|_| rest.len() >= len + 2);
    let ip = ip.ok_or_else(|| anyhow!("address truncated"))?;
    datagram.advance(1 + len);
    let port = datagram.get_u16();
    Ok(Address::ip(SocketAddr::new(ip.to_canonical(), port)))
}

/// What a server knows a client socket by, so that it finds its session again
/// over another stream.
///
/// mihomo compat: common/utils/global_id.go.
fn global_id(source: SocketAddr) -> [u8; 8] {
    static SEED: OnceLock<RandomState> = OnceLock::new();
    let seed = SEED.get_or_init(RandomState::new);
    seed.hash_one(source).to_ne_bytes()
}

/// Frames of the one session of a mux stream.
///
/// mihomo compat: github.com/metacubex/sing-vmess xudp.go.
pub struct Xudp {
    global_id: Option<[u8; 8]>,
    is_new: bool,
}

impl Xudp {
    /// For the datagrams of the client socket at `source`.
    pub fn new(source: Option<SocketAddr>) -> Self {
        Self {
            global_id: source.map(global_id),
            is_new: true,
        }
    }

    /// The length of the metadata, the session, the status and the options.
    const HEADER: usize = 6;

    const NEW: u8 = 1;
    const KEEP: u8 = 2;
    const END: u8 = 3;
    const KEEP_ALIVE: u8 = 4;

    const HAS_DATA: u8 = 1;
    const HAS_ERROR: u8 = 2;

    const NETWORK_UDP: u8 = 2;
}

impl Framing for Xudp {
    fn encode(&mut self, data: &[u8], target: &Address) -> Result<Vec<u8>> {
        let length = length_of(data)?;
        let status = if self.is_new { Self::NEW } else { Self::KEEP };
        let mut frame = vec![0, 0, 0, 0, status, Self::HAS_DATA, Self::NETWORK_UDP];
        encode_vmess_into(target, &mut frame);
        if let (true, Some(id)) = (self.is_new, self.global_id) {
            frame.extend_from_slice(&id);
        }
        let metadata = length_of(&frame[2..])?;
        frame[..2].copy_from_slice(&metadata);
        frame.extend_from_slice(&length);
        frame.extend_from_slice(data);
        self.is_new = false;
        Ok(frame)
    }

    fn decode(unread: &mut BytesMut) -> Result<Decoded> {
        loop {
            let metadata = end_of(unread, 0).unwrap_or(Self::HEADER);
            if metadata < Self::HEADER {
                bail!("XUDP frame truncated");
            }
            if unread.len() < metadata {
                return Ok(Decoded::Incomplete(metadata));
            }
            let (status, options) = (unread[4], unread[5]);
            match status {
                Self::KEEP | Self::KEEP_ALIVE => {}
                Self::END => bail!("EOF"),
                status => bail!("unexpected frame: {status}"),
            }
            if options & Self::HAS_ERROR != 0 {
                bail!("remote closed");
            }
            let end = match options & Self::HAS_DATA != 0 {
                true => end_of(unread, metadata).unwrap_or(metadata + 2),
                false => metadata,
            };
            if unread.len() < end {
                return Ok(Decoded::Incomplete(end));
            }
            let mut datagram = unread.split_to(end);
            if status != Self::KEEP || end == metadata {
                continue;
            }
            // The network comes before the address.
            let from = match datagram[..metadata].get(Self::HEADER + 1..) {
                Some(from) => {
                    Some(decode_vmess(from).ok_or_else(|| anyhow!("XUDP address malformed"))?)
                }
                None => None,
            };
            datagram.advance(metadata + 2);
            return Ok(Decoded::Datagram(from, datagram));
        }
    }
}

/// Datagrams that begin with an address and travel on a UDP stream of the
/// protocol, one for a single destination by itself.
///
/// mihomo compat: github.com/metacubex/sing-vmess packetaddr/packetaddr.go,
/// conn.go.
pub mod packet_addr {
    use super::*;

    /// The destination of the stream.
    pub fn destination() -> Address {
        Address::domain("sp.packet-addr.v2fly.arpa", 443)
    }

    /// `data` after the address of its destination.
    pub fn encode(data: &[u8], target: &Address) -> Result<Vec<u8>> {
        let Address::Ip(target) = target else {
            bail!("packetaddr: fqdn unsupported");
        };
        let mut datagram = Vec::with_capacity(1 + 16 + 2 + data.len());
        match target.ip() {
            IpAddr::V4(ip) => {
                datagram.push(1);
                datagram.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                datagram.push(2);
                datagram.extend_from_slice(&ip.octets());
            }
        }
        datagram.extend_from_slice(&target.port().to_be_bytes());
        datagram.extend_from_slice(data);
        Ok(datagram)
    }

    /// The address and the data of a datagram.
    pub fn decode(mut datagram: BytesMut) -> Result<Decoded> {
        let from = split_address(&mut datagram, [1, 2])?;
        Ok(Decoded::Datagram(Some(from), datagram))
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;

    /// The datagrams in `stream` with their senders, when it arrives byte by
    /// byte.
    pub fn decode_in_pieces<F: Framing>(stream: &[u8]) -> Result<Vec<(Vec<u8>, Option<String>)>> {
        let mut unread = BytesMut::new();
        let mut datagrams = Vec::new();
        for byte in stream {
            unread.extend_from_slice(&[*byte]);
            match F::decode(&mut unread)? {
                Decoded::Datagram(from, data) => {
                    datagrams.push((data.to_vec(), from.map(|from| from.to_string())));
                }
                Decoded::Incomplete(needed) => assert!(needed > unread.len()),
            }
        }
        assert!(unread.is_empty());
        Ok(datagrams)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::decode_in_pieces;
    use super::*;
    use futures_util::FutureExt;

    fn address(address: &str) -> Address {
        Address::ip(address.parse().unwrap())
    }

    /// Regression: datagrams to any destination but the first were dropped.
    ///
    /// mihomo compat: github.com/metacubex/sing-vmess xudp.go WritePacket.
    #[test]
    fn xudp_frames_name_the_destination() {
        let (first, other) = (address("1.2.3.4:443"), address("[2001:db8::7]:53"));
        let source = "192.168.1.2:5000".parse().unwrap();
        let id = global_id(source);
        assert_eq!(id, global_id(source));
        assert_ne!(id, global_id("192.168.1.2:5001".parse().unwrap()));
        for (source, length, id) in [(None, 12, &[][..]), (Some(source), 20, &id)] {
            let mut framing = Xudp::new(source);
            // Metadata length, session, new, data, UDP, port, address.
            let metadata = [0, length, 0, 0, 1, 1, 2, 1, 0xbb, 1, 1, 2, 3, 4];
            assert_eq!(
                framing.encode(b"hello", &first).unwrap(),
                [&metadata, id, b"\0\x05hello"].concat()
            );
            // The same of a frame that is not the first.
            assert_eq!(
                framing.encode(b"next", &other).unwrap(),
                b"\0\x18\0\0\x02\x01\x02\0\x35\x03\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x07\0\x04next"
            );
        }
        assert!(Xudp::new(None).encode(&[0; 65536], &first).is_err());
    }

    #[tokio::test]
    async fn a_connection_has_room_for_every_destination() {
        let (first, other) = (address("1.2.3.4:443"), address("5.6.7.8:53"));
        let (client, mut server) = tokio::io::duplex(64);
        let connection = StreamPacketConn::new(client, Xudp::new(None), first.clone());
        let mut framing = Xudp::new(None);
        for target in [&first, &other, &first] {
            connection.send_to(b"hello", target).await.unwrap();
            let expected = framing.encode(b"hello", target).unwrap();
            let mut frame = vec![0; expected.len()];
            let arrived = server.read_exact(&mut frame).now_or_never();
            arrived.expect("a whole frame").unwrap();
            assert_eq!(frame, expected);
        }
    }

    /// mihomo compat: github.com/metacubex/sing-vmess xudp.go ReadPacket.
    #[test]
    fn xudp_answers_come_from_their_sender() {
        let frames = [
            &b"\0\x0c\0\0\x02\x01\x02\0\x35\x01\x08\x08\x08\x08\0\x02ok"[..],
            // An IPv4 address written as an IPv6 one.
            b"\0\x18\0\0\x02\x01\x02\0\x35\x03\0\0\0\0\0\0\0\0\0\0\xff\xff\x09\x09\x09\x09\0\x03yes",
            // Nothing but signs of life, one of them with padding.
            b"\0\x04\0\0\x04\0",
            b"\0\x04\0\0\x04\x01\0\x03pad",
            b"\0\x04\0\0\x02\0",
            b"\0\x04\0\0\x02\x01\0\x04none",
            b"\0\x12\0\0\x02\x01\x02\0\x35\x02\x09a.example\0\0",
        ];
        let answers = decode_in_pieces::<Xudp>(&frames.concat()).unwrap();
        let answers: Vec<_> = answers
            .iter()
            .map(|(data, from)| (&data[..], from.as_deref()))
            .collect();
        let expected = [
            (&b"ok"[..], Some("8.8.8.8:53")),
            (b"yes", Some("9.9.9.9:53")),
            (b"none", None),
            (b"", Some("a.example:53")),
        ];
        assert_eq!(answers, expected);

        for (frame, expected) in [
            (&b"\0\x04\0\0\x03\0"[..], "EOF"),
            (b"\0\x04\0\0\x02\x02", "remote closed"),
            (b"\0\x04\0\0\x01\x01", "unexpected frame: 1"),
            (b"\0\x03\0\0\x02", "truncated"),
            (b"\0\x07\0\0\x02\x01\x02\0\x35\0\0", "malformed"),
        ] {
            let error = decode_in_pieces::<Xudp>(frame).unwrap_err();
            assert!(error.to_string().contains(expected), "{expected}: {error}");
        }
    }

    /// The relay stops waiting for a datagram whenever there is something else
    /// to do.
    #[tokio::test]
    async fn a_receiver_that_gives_up_loses_nothing() {
        let (client, mut server) = tokio::io::duplex(64);
        let first = address("1.2.3.4:443");
        let connection = StreamPacketConn::new(client, Xudp::new(None), first.clone());
        let mut buf = [0; 64];
        let frames = b"\0\x04\0\0\x02\x01\0\x04none\0\x04\0\0\x02\x01\0\x04next";
        let (frame, next) = frames.split_at(frames.len() / 2 + 3);
        for byte in &frame[..11] {
            server.write_all(&[*byte]).await.unwrap();
            let mut receiving = Box::pin(connection.recv_from(&mut buf));
            assert!(futures_util::poll!(receiving.as_mut()).is_pending());
        }
        server.write_all(&frame[11..]).await.unwrap();
        server.write_all(next).await.unwrap();
        // An answer without an address is of the first destination.
        for answer in [b"none", b"next"] {
            let (len, from) = connection.recv_from(&mut buf).await.unwrap();
            assert_eq!((&buf[..len], from), (&answer[..], first.clone()));
        }

        server.write_all(&frame[..12]).await.unwrap();
        assert!(connection.recv_from(&mut buf[..3]).await.is_err());
        drop(server);
        assert!(connection.recv_from(&mut buf).await.is_err());
    }
}
