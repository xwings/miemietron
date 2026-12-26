use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::net::UdpSocket;

use super::loopback::{Detector, Entry};
use super::{OutboundHandler, OutboundPacketConn, ProxyStream};
use crate::common::addr::{any_of, Address};
use crate::dns::DnsResolver;
use crate::transport::tcp::{self, ConnectOpts};

/// Connects to the destination itself: `DIRECT`, `COMPATIBLE`, and proxies of
/// `type: direct`, which have a name and socket options of their own.
///
/// mihomo compat: adapter/outbound/direct.go.
pub struct DirectOutbound {
    name: String,
    proto: &'static str,
    connect_opts: ConnectOpts,
    own: Detector,
}

impl DirectOutbound {
    pub fn new(name: &str, connect_opts: ConnectOpts) -> Self {
        Self {
            name: name.to_string(),
            proto: "Direct",
            connect_opts,
            own: Detector::default(),
        }
    }

    /// `COMPATIBLE`, which a group may name as well as `DIRECT`.
    pub fn compatible() -> Self {
        Self {
            proto: "Compatible",
            ..Self::new("COMPATIBLE", ConnectOpts::default())
        }
    }
}

impl Default for DirectOutbound {
    fn default() -> Self {
        Self::new("DIRECT", ConnectOpts::default())
    }
}

#[async_trait]
impl OutboundHandler for DirectOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto(&self) -> &str {
        self.proto
    }

    fn supports_udp(&self) -> bool {
        true
    }

    /// mihomo compat: adapter/outbound/direct.go DialContext — a destination
    /// with a name is resolved here, by `DirectHostResolver`, and every
    /// address it has is tried.
    async fn connect_stream(
        &self,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>> {
        let stream = match target {
            Address::Ip(addr) => tcp::connect(*addr, &self.connect_opts).await?,
            Address::Domain(host, port) => {
                let ips = dns.resolve_direct(host).await?;
                tcp::connect_any(&ips, *port, &self.connect_opts).await?
            }
        };
        Ok(Box::new(self.own.watch(stream)?))
    }

    async fn connect_stream_from(
        &self,
        source: Option<SocketAddr>,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>> {
        if let Some(source) = source {
            self.own.check_stream(source, target)?;
        }
        self.connect_stream(target, dns).await
    }

    async fn connect_datagram(
        &self,
        target: &Address,
        dns: Arc<DnsResolver>,
    ) -> Result<Box<dyn OutboundPacketConn>> {
        let remote = resolve(target, &dns).await?;
        let (socket, is_ipv6) = tcp::dual_stack_udp_socket(remote.ip(), &self.connect_opts)?;
        let _entry = self.own.watch_datagrams(&socket)?;
        Ok(Box::new(DirectPacketConn {
            socket,
            is_ipv6,
            dns,
            _entry,
        }))
    }

    async fn connect_datagram_from(
        &self,
        source: Option<SocketAddr>,
        target: &Address,
        dns: Arc<DnsResolver>,
    ) -> Result<Box<dyn OutboundPacketConn>> {
        if let Some(source) = source {
            self.own.check_datagrams(source, target)?;
        }
        self.connect_datagram(target, dns).await
    }

    /// mihomo compat: adapter/outbound/direct.go ResolveUDP — nameservers of
    /// DIRECT's own are asked even when the host's address is known.
    async fn resolve_udp(
        &self,
        host: &str,
        known: Option<IpAddr>,
        dns: &DnsResolver,
    ) -> Result<IpAddr> {
        match known {
            Some(ip) if !dns.has_direct_nameserver() => Ok(ip),
            _ => resolve_host(host, dns).await,
        }
    }
}

async fn resolve_host(host: &str, dns: &DnsResolver) -> Result<IpAddr> {
    let ips = dns
        .resolve_direct(host)
        .await
        .map_err(|e| anyhow!("can't resolve ip: {e:#}"))?;
    any_of(&ips).ok_or_else(|| anyhow!("can't resolve ip: {host}"))
}

async fn resolve(target: &Address, dns: &DnsResolver) -> Result<SocketAddr> {
    match target {
        Address::Ip(addr) => Ok(*addr),
        Address::Domain(host, port) => Ok(SocketAddr::new(resolve_host(host, dns).await?, *port)),
    }
}

/// Direct UDP packet connection — wraps a plain UdpSocket with DNS resolution.
pub struct DirectPacketConn {
    socket: UdpSocket,
    /// See [`tcp::dual_stack_udp_socket`].
    is_ipv6: bool,
    dns: Arc<DnsResolver>,
    _entry: Entry<u16>,
}

#[async_trait]
impl OutboundPacketConn for DirectPacketConn {
    async fn send_to(&self, data: &[u8], target: &Address) -> Result<usize> {
        let mut addr = resolve(target, &self.dns).await?;
        if let (true, IpAddr::V4(ip)) = (self.is_ipv6, addr.ip()) {
            addr.set_ip(ip.to_ipv6_mapped().into());
        }
        Ok(self.socket.send_to(data, addr).await?)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Address)> {
        let (n, addr) = self.socket.recv_from(buf).await?;
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        Ok((n, Address::Ip(addr)))
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::upstream::test_support::counting_nameserver;

    /// Regression: DIRECT connections asked `nameserver` whatever
    /// `direct-nameserver` said.
    #[tokio::test]
    async fn direct_connections_have_nameservers_of_their_own() {
        let (main, asked) = counting_nameserver([192, 0, 2, 1]).await;
        let (own, _) = counting_nameserver([127, 0, 0, 1]).await;
        let config =
            format!("dns: {{enable: true, nameserver: ['{main}'], direct-nameserver: ['{own}']}}");
        let app = crate::conn::test_support::app_state(&config).await;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Address::domain("www.example", server.local_addr().unwrap().port());
        let (dns, direct) = (app.dns_resolver(), DirectOutbound::default());
        let connected = direct.connect_stream(&target, &dns);
        let connected = tokio::time::timeout(std::time::Duration::from_secs(5), connected).await;
        assert!(connected.is_ok_and(|connected| connected.is_ok()));
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Regression: a client's port reached only destinations of the same
    /// address family as the first one.
    ///
    /// mihomo compat: adapter/outbound/direct.go ListenPacketContext.
    #[tokio::test]
    async fn datagrams_reach_both_address_families() {
        let dns = crate::conn::test_support::app_state("")
            .await
            .dns_resolver();
        let ipv4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let Ok(ipv6) = UdpSocket::bind("[::1]:0").await else {
            return; // no IPv6 on this machine
        };
        for servers in [[&ipv4, &ipv6], [&ipv6, &ipv4]] {
            let addresses = servers.map(|server| Address::ip(server.local_addr().unwrap()));
            let direct = DirectOutbound::default();
            let session = direct.connect_datagram(&addresses[0], dns.clone()).await;
            let session = session.unwrap();
            for (server, address) in servers.iter().zip(&addresses) {
                let mut buf = [0; 8];
                session.send_to(b"ping", address).await.unwrap();
                let (_, client) = server.recv_from(&mut buf).await.unwrap();
                server.send_to(b"pong", client).await.unwrap();
                let (_, from) = session.recv_from(&mut buf).await.unwrap();
                assert_eq!(from.to_string(), address.to_string());
            }
        }
    }
}
