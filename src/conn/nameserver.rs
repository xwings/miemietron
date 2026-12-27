//! Connections to nameservers that the rules or an outbound carry.
//!
//! mihomo compat: tunnel/dns_dialer.go `DNSDialer`. These are no clients of the
//! tunnel: nothing is sniffed, and a failed dial is not repeated, since a
//! lookup usually has another nameserver to turn to.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::warn;

use super::destination::Destination;
use super::{
    flow_of, format_dial_error, log_connection, resolve_route, rule_metadata, ConnectionInfo,
    ConnectionManager, CountingStream, Inbound, Route, Tracked,
};
use crate::common::addr::Address;
use crate::dns::DnsResolver;
use crate::proxy::{OutboundPacketConn, ProxyStream, ResolvedPath};
use crate::rules::Action;

/// The way to a nameserver.
struct Way<'a> {
    network: &'static str,
    destination: Destination,
    /// The outbound the nameserver's entry names, if it names one.
    proxy: Option<&'a str>,
    route: Route,
    path: ResolvedPath,
    mode: String,
    dns: Arc<DnsResolver>,
}

impl ConnectionManager {
    /// Whether there is an outbound or a group called `name`.
    pub fn has_outbound(&self, name: &str) -> bool {
        let proxies = self.app.proxy_manager();
        proxies.get_group(name).is_some() || proxies.get(name).is_some()
    }

    /// Connect to `server` through the outbound called `proxy` or, without
    /// one, wherever the rules lead. `address` looks the server up. It is only
    /// waited for if somebody has to know: the rules do, and DIRECT.
    pub async fn dial_nameserver(
        self: &Arc<Self>,
        server: &Address,
        proxy: Option<&str>,
        address: impl Future<Output = Result<IpAddr>>,
    ) -> Result<Box<dyn ProxyStream>> {
        tokio::pin!(address);
        let mut ip = None;
        if proxy.is_none() {
            ip = Some(address.as_mut().await?);
        }
        let mut way = self.way_to("tcp", server, ip, proxy).await?;
        // mihomo compat: direct.go IsL3Protocol — "tell DNSDialer don't send
        // domain to DialContext, avoid lookback to DefaultResolver".
        if way.path.handler.proto() == "Direct" {
            if way.destination.ip.is_none() {
                way.destination.ip = Some(address.await?);
            }
            way.destination.host = None;
        }
        let target = way.destination.stream_target();
        let dialed = way.path.handler.connect_stream(&target, &way.dns).await;
        if dialed.is_ok() {
            way.path.on_dial_success();
        }
        let (stream, tracked) = self.take_over(&way, dialed)?;
        Ok(Box::new(TrackedStream {
            stream: CountingStream::new(stream, tracked.traffic.clone()),
            tracked,
        }))
    }

    /// The same for datagrams, for which the address `ip` of `server` has to
    /// be known.
    pub async fn dial_nameserver_udp(
        self: &Arc<Self>,
        server: &Address,
        ip: IpAddr,
        proxy: Option<&str>,
    ) -> Result<NameserverDatagrams> {
        let way = self.way_to("udp", server, Some(ip), proxy).await?;
        let handler = &way.path.handler;
        if !handler.supports_udp() {
            bail!("proxy adapter [{}] UDP is not supported", handler.name());
        }
        let server = Address::ip((ip, server.port()).into());
        let dialed = handler
            .connect_datagram_from(None, &server, way.dns.clone())
            .await;
        let (conn, tracked) = self.take_over(&way, dialed)?;
        Ok(NameserverDatagrams {
            conn,
            server,
            tracked,
        })
    }

    async fn way_to<'a>(
        &self,
        network: &'static str,
        server: &Address,
        ip: Option<IpAddr>,
        proxy: Option<&'a str>,
    ) -> Result<Way<'a>> {
        let dns = self.app.dns_resolver();
        let (rules, proxies) = (self.app.rule_engine(), self.app.proxy_manager());
        let mode = self.app.runtime_config.read().mode.clone();

        let core = Inbound::of_the_core();
        let mut destination = Destination::of(server);
        destination.ip = destination.ip.or(ip);
        let mut route = match proxy {
            Some(name) => Route::without_rule(Action::Proxy(name.to_string())),
            None => {
                let metadata = rule_metadata(network, &core, &destination);
                resolve_route(&rules, &proxies, &dns, metadata, &mut destination, &mode).await
            }
        };
        // The list that fills the group is on a server that has to be looked
        // up first; see `carry`.
        if proxies.is_empty_group(&route.action) {
            route.action = Action::Direct;
        }
        let flow = flow_of(&core, &destination);
        let path = proxies.resolve_action_path(&route.action, &flow)?;
        path.touch();
        Ok(Way {
            network,
            destination,
            proxy,
            route,
            path,
            mode,
            dns,
        })
    }

    /// Log how a dial went, and list the connection it made.
    fn take_over<T>(
        self: &Arc<Self>,
        way: &Way<'_>,
        dialed: Result<T>,
    ) -> Result<(T, Tracked<Arc<Self>>)> {
        let core = Inbound::of_the_core();
        let connection = dialed.inspect_err(|error| {
            way.path.on_dial_failed(way.network, error);
            let network = way.network.to_uppercase();
            warn!(
                "{}",
                format_dial_error(&network, &way.route, &core, &way.destination, error)
            );
        })?;
        let mut info = ConnectionInfo::new(
            way.network,
            &core,
            &way.destination,
            &way.route,
            way.path.chains(),
        );
        info.metadata.special_proxy = way.proxy.unwrap_or_default().to_string();
        log_connection(&core, &way.destination, &way.mode, &way.route, &info);
        Ok((connection, Tracked::new(self.clone(), info)))
    }
}

/// Datagrams to and from one nameserver.
///
/// mihomo compat: common/net/bind.go `bindPacketConn`.
pub struct NameserverDatagrams {
    conn: Box<dyn OutboundPacketConn>,
    server: Address,
    tracked: Tracked<Arc<ConnectionManager>>,
}

impl NameserverDatagrams {
    pub async fn send(&self, data: &[u8]) -> Result<()> {
        self.conn.send_to(data, &self.server).await?;
        self.tracked.traffic.uploaded(data.len() as u64);
        Ok(())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let (len, _) = self.conn.recv_from(buf).await?;
        self.tracked.traffic.downloaded(len as u64);
        Ok(len)
    }

    /// End the session, of which some proxies want to be told.
    pub async fn close(self) {
        let _ = self.conn.close().await;
    }
}

/// A stream that is listed in `/connections` and closed from there.
struct TrackedStream {
    stream: CountingStream<Box<dyn ProxyStream>>,
    tracked: Tracked<Arc<ConnectionManager>>,
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.tracked.poll_closed(cx) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.tracked.poll_closed(cx) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::manager;
    use super::*;
    use crate::dns::upstream::test_support::{
        address, counting_nameserver, doh_server, dot_server, read_framed, write_framed,
    };
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, UdpSocket};

    /// What the canned nameservers answer.
    const ANSWER: [u8; 4] = [203, 0, 113, 9];

    const OUTBOUNDS: &str = "
proxies:
  - {name: node, type: direct}
  - {name: no-udp, type: http, server: 127.0.0.1, port: 1}
proxy-providers: {later: {type: http, url: 'http://127.0.0.1:1/'}}
proxy-groups:
  - {name: Pick, type: select, proxies: [node]}
  - {name: Empty, type: select, use: [later]}
";

    /// A tunnel whose resolver uses it, and asks one query per name. `dns` are
    /// entries of that section, in which `dns.example` is this host.
    async fn tunnel(dns: &str, rules: &str) -> Arc<ConnectionManager> {
        let (bootstrap, _) = counting_nameserver([127, 0, 0, 1]).await;
        let dns = format!("dns: {{enable: true, default-nameserver: ['{bootstrap}'], {dns}}}");
        connected(&format!(
            "ipv6: false\n{dns}\nrules: [{rules}]\n{OUTBOUNDS}"
        ))
        .await
    }

    async fn connected(yaml: &str) -> Arc<ConnectionManager> {
        let tunnel = Arc::new(manager(yaml).await);
        tunnel.app.dns_resolver().connect_to(&tunnel);
        tunnel
    }

    async fn within<T>(what: impl Future<Output = T>) -> T {
        let limit = Duration::from_secs(3);
        tokio::time::timeout(limit, what).await.expect("in time")
    }

    async fn lookup(tunnel: Arc<ConnectionManager>, host: &'static str) -> Result<IpAddr> {
        within(tunnel.app.dns_resolver().resolve_real_ip(host)).await
    }

    /// Regression: `respect-rules` was ignored, and a nameserver with a `#name`
    /// was asked past the outbound it names.
    ///
    /// mihomo compat: tunnel/dns_dialer.go DialContext — which way the
    /// connections go, and how `/connections` lists them.
    #[tokio::test]
    async fn nameservers_are_reached_the_way_the_config_says() {
        for respect_rules in [false, true] {
            let start = |scheme: &'static str, port: u16| async move {
                let way = if respect_rules { "" } else { "#Pick" };
                let dns = format!("nameserver: ['{scheme}://dns.example:{port}{way}'], respect-rules: {respect_rules}, proxy-server-nameserver: [192.0.2.1]");
                tunnel(&dns, "'DOMAIN,dns.example,Pick', 'MATCH,REJECT'").await
            };
            let check_listing = |tunnel: &ConnectionManager, network, host| {
                let listed = tunnel.snapshot().connections;
                assert_eq!(listed.len(), 1);
                assert_eq!(listed[0].chains, ["node", "Pick"]);
                let rule = (&listed[0].rule[..], &listed[0].rule_payload[..]);
                let (expected_rule, special_proxy) = match respect_rules {
                    true => (("Domain", "dns.example"), ""),
                    false => (("", ""), "Pick"),
                };
                assert_eq!(rule, expected_rule);
                let metadata = serde_json::to_value(&listed[0].metadata).unwrap();
                for (field, expected) in [
                    ("network", network),
                    ("type", "Inner"),
                    ("sourceIP", ""),
                    ("destinationIP", "127.0.0.1"),
                    ("host", host),
                    ("specialProxy", special_proxy),
                ] {
                    assert_eq!(metadata[field], expected, "{network} {field}");
                }
            };

            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let tunnel = start("udp", server.local_addr().unwrap().port()).await;
            let asking = tokio::spawn(lookup(tunnel.clone(), "www.example.com"));
            let mut query = [0; 512];
            let (len, client) = within(server.recv_from(&mut query)).await.unwrap();
            check_listing(&tunnel, "udp", "dns.example");
            let reply = address(&query[..len], ANSWER);
            server.send_to(&reply, client).await.unwrap();
            assert_eq!(asking.await.unwrap().unwrap(), IpAddr::from(ANSWER));
            assert!(tunnel.snapshot().connections.is_empty());

            let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tunnel = start("tcp", server.local_addr().unwrap().port()).await;
            let asking = tokio::spawn(lookup(tunnel.clone(), "www.example.com"));
            let (mut client, _) = within(server.accept()).await.unwrap();
            let query = within(read_framed(&mut client)).await.unwrap();
            // DIRECT is not told the host.
            check_listing(&tunnel, "tcp", "");
            write_framed(&mut client, &address(&query, ANSWER)).await;
            assert_eq!(asking.await.unwrap().unwrap(), IpAddr::from(ANSWER));
            assert!(tunnel.snapshot().connections.is_empty());
        }
    }

    /// A proxy may be there because lookups on this side are lied to, so the
    /// host of the nameserver is for it to resolve.
    #[tokio::test]
    async fn a_proxy_is_told_the_host_of_the_nameserver() {
        for (respect_rules, expected) in [(false, 0), (true, 1)] {
            let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = server.local_addr().unwrap().port();
            let (bootstrap, asked) = counting_nameserver([192, 0, 2, 66]).await;
            let way = if respect_rules { "" } else { "#far" };
            let tunnel = connected(&format!(
                "
dns:
  enable: true
  respect-rules: {respect_rules}
  default-nameserver: ['{bootstrap}']
  proxy-server-nameserver: ['{bootstrap}']
  nameserver: ['tcp://dns.example{way}']
proxies: [{{name: far, type: vless, server: 127.0.0.1, port: {port}, uuid: 11111111-2222-3333-4444-555555555555}}]
rules: ['MATCH,far']
"
            ))
            .await;
            let asking = tokio::spawn(lookup(tunnel, "www.example.com"));
            let (mut client, _) = within(server.accept()).await.unwrap();
            // Version, UUID, no addons, TCP, port 53, domain.
            let mut request = [0; 34];
            within(client.read_exact(&mut request)).await.unwrap();
            assert_eq!(&request[17..], b"\0\x01\0\x35\x02\x0bdns.example");
            assert_eq!(asked.load(Ordering::SeqCst), expected);
            asking.abort();
        }
    }

    /// A dashboard closes the connections after another proxy was chosen. The
    /// ones kept for later queries would go on through the old one.
    #[tokio::test]
    async fn kept_connections_can_be_closed() {
        let (dot, dot_accepted) = dot_server(usize::MAX).await;
        let (doh, doh_accepted) = doh_server().await;
        for (entry, accepted) in [
            (
                format!("tls://{dot}#skip-cert-verify=true&Pick"),
                dot_accepted,
            ),
            (format!("http://{doh}/dns-query#Pick"), doh_accepted),
        ] {
            let tunnel = tunnel(&format!("nameserver: ['{entry}']"), "").await;
            for host in ["a.example", "b.example"] {
                lookup(tunnel.clone(), host).await.unwrap();
            }
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "{entry}");
            assert_eq!(tunnel.snapshot().connections.len(), 1, "{entry}");

            tunnel.close_all();
            // The HTTP client notices by itself.
            tokio::time::sleep(Duration::from_millis(50)).await;
            lookup(tunnel.clone(), "c.example").await.unwrap();
            assert_eq!(accepted.load(Ordering::SeqCst), 2, "{entry}");
            assert_eq!(tunnel.snapshot().connections.len(), 1, "{entry}");
        }
    }

    #[tokio::test]
    async fn a_way_that_leads_nowhere_is_an_error() {
        let no_interface = match cfg!(windows) {
            true => "interface not found",
            false => "os error",
        };
        for (entry, expected) in [
            (
                "192.0.2.1#no-udp",
                "proxy adapter [no-udp] UDP is not supported",
            ),
            // There is no such outbound, so it must be an interface.
            ("192.0.2.1#no-such-dev0", no_interface),
            ("tcp://192.0.2.1#no-such-dev0", no_interface),
        ] {
            let tunnel = tunnel(&format!("nameserver: ['{entry}']"), "").await;
            let error = lookup(tunnel, "www.example.com").await.unwrap_err();
            assert!(error.to_string().contains(expected), "{entry}: {error}");
        }
    }

    /// mihomo compat: config.go parseDNS — `respect-rules` is not for the
    /// nameservers that make the proxies reachable. tunnel.go match() — a rule
    /// is passed over if its outbound does not take datagrams. groupbase.go
    /// GetProxies — an empty group is DIRECT.
    #[tokio::test]
    async fn rules_apply_to_some_nameservers() {
        let (server, _) = counting_nameserver(ANSWER).await;
        let dns = format!(
            "nameserver: ['{server}'], respect-rules: true, proxy-server-nameserver: ['{server}']"
        );
        for (rules, reached) in [
            ("'MATCH,REJECT'", false),
            ("'MATCH,Empty'", true),
            ("'IP-CIDR,127.0.0.1/32,no-udp', 'MATCH,DIRECT'", true),
        ] {
            let tunnel = tunnel(&dns, rules).await;
            let dns = tunnel.app.dns_resolver();
            let node = within(dns.resolve_proxy_server("node.example")).await;
            assert_eq!(node.unwrap(), [IpAddr::from(ANSWER)], "{rules}");
            let site = lookup(tunnel, "www.example.com").await;
            assert_eq!(site.is_ok(), reached, "{rules}");
        }
    }
}
