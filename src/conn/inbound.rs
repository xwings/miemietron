//! Where connections and UDP sessions come from.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// mihomo compat: constant/metadata.go `Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundType {
    /// A plain request to the HTTP proxy.
    Http,
    /// A tunnel through the HTTP proxy, asked for with CONNECT.
    Https,
    Socks4,
    Socks5,
    Redir,
    Tproxy,
    Tun,
    /// The core itself.
    Inner,
}

impl InboundType {
    /// The name for `IN-TYPE` rules and in the list of connections.
    ///
    /// mihomo compat: `Type.String()`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Socks4 => "Socks4",
            Self::Socks5 => "Socks5",
            Self::Redir => "Redir",
            Self::Tproxy => "TProxy",
            Self::Tun => "Tun",
            Self::Inner => "Inner",
        }
    }
}

/// Who opened a connection or a UDP session, and how it came in.
///
/// mihomo compat: the source and the `In…` fields of constant/metadata.go
/// `Metadata`, as adapter/inbound sets them.
#[derive(Debug, Clone)]
pub struct Inbound {
    pub kind: InboundType,
    pub src: SocketAddr,
    /// The address it came in at, whose port `IN-PORT` is about.
    pub address: Option<SocketAddr>,
    /// The name of the listener.
    pub name: &'static str,
    /// Who the client logged in as.
    pub user: String,
    /// The class of service a datagram asks for in its IP header, if TPROXY
    /// brought it; otherwise 0, as for most.
    pub dscp: u8,
}

impl Inbound {
    pub fn new(kind: InboundType, name: &'static str, src: SocketAddr) -> Self {
        Self {
            kind,
            src: canonical(src),
            address: None,
            name,
            user: String::new(),
            dscp: 0,
        }
    }

    /// Something of the core itself, which has no address.
    ///
    /// mihomo compat: listener/inner/tcp.go.
    pub fn of_the_core() -> Self {
        let nowhere = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
        Self::new(InboundType::Inner, "", nowhere)
    }

    pub fn at(mut self, address: SocketAddr) -> Self {
        self.address = Some(canonical(address));
        self
    }

    pub fn is_the_core(&self) -> bool {
        self.kind == InboundType::Inner
    }

    /// The source, unless it is the core.
    pub fn client(&self) -> Option<SocketAddr> {
        (!self.is_the_core()).then_some(self.src)
    }

    pub fn src_ip(&self) -> Option<IpAddr> {
        self.client().map(|client| client.ip())
    }
}

/// The source, for the log.
///
/// mihomo compat: constant/metadata.go SourceDetail.
impl fmt::Display for Inbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.is_the_core() {
            true => f.write_str("mihomo"),
            false => self.src.fmt(f),
        }
    }
}

/// An IPv4 client of a listener for both families has an IPv4 address.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_those_the_client_uses() {
        let mapped = |port| SocketAddr::new("::ffff:192.0.2.1".parse().unwrap(), port);
        let inbound = Inbound::new(InboundType::Redir, "DEFAULT-REDIR", mapped(1)).at(mapped(2));
        assert_eq!(inbound.src, "192.0.2.1:1".parse().unwrap());
        assert_eq!(inbound.address, Some("192.0.2.1:2".parse().unwrap()));
        assert_eq!(inbound.src_ip(), Some("192.0.2.1".parse().unwrap()));
        assert_eq!(inbound.to_string(), "192.0.2.1:1");
        assert_eq!(Inbound::of_the_core().src_ip(), None);
    }
}
