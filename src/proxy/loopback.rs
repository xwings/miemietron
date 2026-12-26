//! Connections of the core that come back in to the core.
//!
//! A client that connects to a redirect or TPROXY port itself has the core
//! for its destination. Dialed directly the core would connect to itself, and
//! then again for that connection, until it runs out of ports or memory.
//!
//! mihomo compat: component/loopback/detector.go.

use std::hash::Hash;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{bail, Result};
use dashmap::DashSet;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};

use crate::common::addr::{interface_addresses, Address};

/// The sockets of an outbound, by the end they have on this machine.
#[derive(Default)]
pub(super) struct Detector {
    streams: Arc<DashSet<SocketAddr>>,
    /// The ports alone: these sockets are not bound to an address.
    datagrams: Arc<DashSet<u16>>,
}

impl Detector {
    /// Refuse to dial `target` for the stream that `source` opened, if that
    /// is one of these sockets.
    pub(super) fn check_stream(&self, source: SocketAddr, target: &Address) -> Result<()> {
        if self.streams.contains(&source) {
            bail!("reject loopback connection to: {target}");
        }
        Ok(())
    }

    /// The same for datagrams from `source`.
    pub(super) fn check_datagrams(&self, source: SocketAddr, target: &Address) -> Result<()> {
        if self.datagrams.contains(&source.port())
            && (source.ip().is_loopback() || interface_addresses()?.contains(&source.ip()))
        {
            bail!("reject loopback connection to: {target}");
        }
        Ok(())
    }

    /// Recognize `stream` for as long as it is open.
    pub(super) fn watch(&self, stream: TcpStream) -> io::Result<WatchedStream> {
        let end = stream.local_addr()?;
        Ok(WatchedStream {
            stream,
            _entry: Entry::new(&self.streams, end),
        })
    }

    /// Recognize `socket` for as long as the entry is kept.
    pub(super) fn watch_datagrams(&self, socket: &UdpSocket) -> io::Result<Entry<u16>> {
        Ok(Entry::new(&self.datagrams, socket.local_addr()?.port()))
    }
}

/// Something in a set, until it is dropped.
pub(super) struct Entry<K: Eq + Hash> {
    set: Arc<DashSet<K>>,
    key: K,
}

impl<K: Eq + Hash + Copy> Entry<K> {
    fn new(set: &Arc<DashSet<K>>, key: K) -> Self {
        set.insert(key);
        Self {
            set: set.clone(),
            key,
        }
    }
}

impl<K: Eq + Hash> Drop for Entry<K> {
    fn drop(&mut self) {
        self.set.remove(&self.key);
    }
}

pub(super) struct WatchedStream {
    stream: TcpStream,
    _entry: Entry<SocketAddr>,
}

impl AsyncRead for WatchedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for WatchedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::super::direct::DirectOutbound;
    use super::super::OutboundHandler;
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn an_outbound_knows_its_sockets_while_they_are_open() {
        let dns = crate::conn::test_support::app_state("").await;
        let dns = dns.dns_resolver();
        let direct = DirectOutbound::default();

        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Address::ip(server.local_addr().unwrap());
        let stream = direct.connect_stream(&target, &dns).await.unwrap();
        let (_accepted, source) = server.accept().await.unwrap();
        let from = |port| Some(SocketAddr::new(source.ip(), port));
        let again = direct.connect_stream_from(from(source.port()), &target, &dns);
        assert_eq!(
            again.await.err().unwrap().to_string(),
            format!("reject loopback connection to: {target}")
        );
        let other = direct.connect_stream_from(from(1), &target, &dns).await;
        assert!(other.is_ok());
        drop(stream);
        let later = direct.connect_stream_from(from(source.port()), &target, &dns);
        assert!(later.await.is_ok());

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Address::ip(server.local_addr().unwrap());
        let datagrams = direct.connect_datagram(&target, dns.clone()).await.unwrap();
        datagrams.send_to(b"x", &target).await.unwrap();
        let (_, source) = server.recv_from(&mut [0; 1]).await.unwrap();
        for (ip, port, is_accepted) in [
            (source.ip(), source.port(), false),
            (source.ip(), 1, true),
            // Someone else's port of the same number.
            ("192.0.2.1".parse().unwrap(), source.port(), true),
        ] {
            let source = Some(SocketAddr::new(ip, port));
            let again = direct.connect_datagram_from(source, &target, dns.clone());
            assert_eq!(again.await.is_ok(), is_accepted, "{source:?}");
        }
        drop(datagrams);
        let later = direct.connect_datagram_from(Some(source), &target, dns);
        assert!(later.await.is_ok());
    }
}
