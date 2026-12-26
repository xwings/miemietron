//! Connections to nameservers: made directly, through an outbound, or
//! wherever the rules lead.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock, Weak};

use anyhow::{anyhow, Result};
use tokio::net::UdpSocket;

use super::hosts::Hosts;
use super::upstream::{Matchers, Upstream};
use crate::common::addr::{any_of, Address};
use crate::conn::nameserver::NameserverDatagrams;
use crate::conn::ConnectionManager;
use crate::proxy::ProxyStream;
use crate::transport::tcp::{self, ConnectOpts};

/// The tunnel, from when there is one. It outlives every resolver, and owns
/// the current one.
pub type Tunnel = Arc<OnceLock<Weak<ConnectionManager>>>;

/// How the connections to a nameserver are made.
#[derive(Clone, Default)]
pub enum Via {
    /// Straight, past the rules.
    #[default]
    Direct,
    /// Wherever the rules lead: `respect-rules`.
    Rules,
    /// The way its entry names after a `#`: an outbound or a group or, if
    /// there is none of that name, a network interface.
    Named(String),
}

/// Makes the connections to a nameserver.
///
/// mihomo compat: tunnel/dns_dialer.go `DNSDialer`.
#[derive(Clone, Default)]
pub struct Dialer {
    pub via: Via,
    /// Finds the address of a server given by name.
    pub bootstrap: Option<Arc<Bootstrap>>,
    pub tunnel: Tunnel,
}

/// Finds the addresses of nameservers that are given by name: `hosts`, then
/// `default-nameserver`. The system's resolver is not an option on a router,
/// where it leads back to us.
///
/// mihomo compat: dns/resolver.go NewResolver — `defaultResolver` is what
/// every other nameserver dials with.
pub struct Bootstrap {
    pub hosts: Arc<Hosts>,
    pub resolver: Arc<Upstream>,
}

impl Bootstrap {
    async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Some(ips) = self.hosts.ips(host) {
            return Ok(ips);
        }
        self.resolver.lookup(host, &Matchers::default(), None).await
    }
}

/// [`Via`] with the name looked up.
enum Way<'a> {
    Direct(ConnectOpts),
    /// Through the outbound of that name, if there is one.
    Tunnel(Arc<ConnectionManager>, Option<&'a str>),
}

impl Dialer {
    /// A stream to `server`.
    pub async fn connect(&self, server: &Address) -> Result<Box<dyn ProxyStream>> {
        match self.way()? {
            Way::Direct(options) => {
                let ips = self.addresses(server).await?;
                let stream = tcp::connect_any(&ips, server.port(), &options).await?;
                Ok(Box::new(stream))
            }
            Way::Tunnel(tunnel, proxy) => {
                let address = self.address(server);
                tunnel.dial_nameserver(server, proxy, address).await
            }
        }
    }

    /// Something that exchanges datagrams with `server`.
    pub async fn datagrams(&self, server: &Address) -> Result<Datagrams> {
        let way = self.way()?;
        let ip = self.address(server).await?;
        Ok(match way {
            Way::Direct(options) => {
                let socket = tcp::udp_socket(ip, &options)?;
                socket.connect((ip, server.port())).await?;
                Datagrams::Direct(socket)
            }
            Way::Tunnel(tunnel, proxy) => {
                Datagrams::Tunnel(tunnel.dial_nameserver_udp(server, ip, proxy).await?)
            }
        })
    }

    fn way(&self) -> Result<Way<'_>> {
        let proxy = match &self.via {
            Via::Direct => return Ok(Way::Direct(ConnectOpts::default())),
            Via::Rules => None,
            Via::Named(name) => Some(name.as_str()),
        };
        let tunnel = self.tunnel.get().and_then(Weak::upgrade);
        let tunnel = tunnel.ok_or_else(|| anyhow!("there is no tunnel yet"))?;
        if let Some(name) = proxy.filter(|name| !tunnel.has_outbound(name)) {
            return Ok(Way::Direct(ConnectOpts {
                interface: Some(name.to_string()),
                ..Default::default()
            }));
        }
        Ok(Way::Tunnel(tunnel, proxy))
    }

    /// The addresses of `server`, at least one.
    async fn addresses(&self, server: &Address) -> Result<Vec<IpAddr>> {
        match (server, &self.bootstrap) {
            (Address::Ip(addr), _) => Ok(vec![addr.ip()]),
            (Address::Domain(host, _), Some(bootstrap)) => bootstrap.lookup(host).await,
            (Address::Domain(host, _), None) => Err(anyhow!("nobody to ask for {host}")),
        }
    }

    /// Any one of them.
    async fn address(&self, server: &Address) -> Result<IpAddr> {
        let ip = any_of(&self.addresses(server).await?);
        ip.ok_or_else(|| anyhow!("couldn't find ip: {server}"))
    }
}

/// Datagrams to and from one nameserver.
pub enum Datagrams {
    /// A connected socket.
    Direct(UdpSocket),
    Tunnel(NameserverDatagrams),
}

impl Datagrams {
    pub async fn send(&self, data: &[u8]) -> Result<()> {
        match self {
            Self::Direct(socket) => {
                socket.send(data).await?;
                Ok(())
            }
            Self::Tunnel(datagrams) => datagrams.send(data).await,
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::Direct(socket) => Ok(socket.recv(buf).await?),
            Self::Tunnel(datagrams) => datagrams.recv(buf).await,
        }
    }

    pub async fn close(self) {
        if let Self::Tunnel(datagrams) = self {
            datagrams.close().await;
        }
    }
}
