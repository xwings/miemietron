//! The nameservers and the choice between them: transports, racing,
//! `nameserver-policy`, `fallback`, and the replies they gave.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use futures_util::future::{select, Either};
use parking_lot::Mutex;
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at, Instant};
use tokio_rustls::client::TlsStream;
use tracing::{debug, warn};
use url::{ParseError, Url};

use super::cache::{Cached, DnsCache};
use super::dialer::{Bootstrap, Dialer, Tunnel, Via};
use super::doh::DohClient;
use super::hosts::Hosts;
use super::message::{
    Message, Query, RCODE_REFUSED, RCODE_SERVER_FAILURE, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_HTTPS,
    TYPE_SVCB, TYPE_TXT,
};
use crate::common::addr::Address;
use crate::common::domain_set::{DomainSet, DomainSetBuilder};
use crate::common::trie::DomainTrie;
use crate::config::{string_list, DnsConfig};
use crate::conn::ConnectionManager;
use crate::proxy::ProxyStream;
use crate::rules::filter::FilterEntry;
use crate::rules::geodata::Lookups;
use crate::transport::tls::{wrap_tls, TlsOptions};

/// What one lookup may take, whichever nameservers it asks (mihomo
/// `resolver.DefaultDNSTimeout`).
pub const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a nameserver has for a reply over UDP before the query is sent to
/// it again; the wait doubles each time.
///
/// Unlike mihomo, which sends it once: a datagram lost on the way would cost
/// the lookup, and whoever asks for the name meanwhile, all of
/// [`DNS_TIMEOUT`].
const UDP_RESEND_AFTER: Duration = Duration::from_secs(1);
/// Idle connections kept per DoT server (mihomo dns/dot.go `maxOldDotConns`).
const MAX_IDLE_DOT: usize = 8;
/// The nameservers of a system that names none (mihomo dns/system.go
/// `defaultNS`).
const DEFAULT_SYSTEM_SERVERS: [&str; 2] = ["114.114.114.114:53", "8.8.8.8:53"];

type DomainChecker = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;
type GeoipChecker = Arc<dyn Fn(&IpAddr, &str) -> bool + Send + Sync>;

/// What the rule engine knows about names and addresses; empty until it is
/// built.
#[derive(Clone, Default)]
pub struct Matchers {
    /// Whether (domain, GeoSite code) match.
    pub geosite: Option<DomainChecker>,
    /// Whether (domain, rule-provider name) match.
    pub ruleset: Option<DomainChecker>,
    /// Whether (address, GeoIP code) match; `lan` is a code.
    pub geoip: Option<GeoipChecker>,
}

impl Matchers {
    pub fn in_geosite(&self, domain: &str, code: &str) -> bool {
        self.geosite.as_ref().is_some_and(|m| m(domain, code))
    }

    pub fn in_ruleset(&self, domain: &str, name: &str) -> bool {
        self.ruleset.as_ref().is_some_and(|m| m(domain, name))
    }
}

enum Transport {
    Udp(Address),
    Tcp(Address),
    Tls(DotClient),
    Https(DohClient),
    /// The nameservers of /etc/resolv.conf, or these when it names none.
    System(Vec<SocketAddr>),
    /// No server: every query gets this response code.
    Rcode(u8),
    /// Valid for mihomo, not available here: asking it fails with this text.
    Unsupported(String),
}

/// A nameserver of the config.
pub struct NameServer {
    /// The entry as configured, for the logs.
    entry: String,
    transport: Transport,
    /// Query types it answers with nothing (`#disable-ipv6=true`, ...).
    disabled_types: Vec<u16>,
    dialer: Dialer,
}

impl NameServer {
    /// The nameserver of an entry, which `dialer` connects to unless the
    /// entry itself names a way.
    ///
    /// mihomo compat: config/config.go parsePureDNSServer, parseNameServer.
    fn parse(entry: &str, mut dialer: Dialer) -> Result<Self> {
        // OpenClash leaves the quotes of an interface name (dhcp://"eth1").
        let entry = entry.trim().trim_matches(['"', '\'']);
        let url: Cow<str> = if entry == "system" {
            "system://".into()
        } else if let Ok(IpAddr::V6(v6)) = entry.parse() {
            format!("udp://[{v6}]").into()
        } else if entry.contains("://") {
            entry.into()
        } else {
            format!("udp://{entry}").into()
        };
        let (scheme, rest) = url.split_once("://").unwrap_or_default();
        let scheme = scheme.to_ascii_lowercase();
        let format_error = |e: &dyn std::fmt::Display| anyhow!("format error: {e}");

        let mut skip_cert_verify = false;
        let mut disabled_types = Vec::new();
        let options = rest.split_once('#').map_or("", |(_, options)| options);
        for param in percent_decode_str(options).decode_utf8_lossy().split('&') {
            let Some((key, value)) = param.split_once('=') else {
                dialer.via = match param {
                    "" => dialer.via,
                    "RULES" => Via::Rules,
                    name => Via::Named(name.to_string()),
                };
                continue;
            };
            let disabled_type = match key {
                "disable-ipv4" => Some(TYPE_A),
                "disable-ipv6" => Some(TYPE_AAAA),
                _ => key
                    .strip_prefix("disable-qtype-")
                    .and_then(|qtype| qtype.parse().ok()),
            };
            match (key, value, disabled_type) {
                (_, "false", _) => {}
                (_, "true", Some(qtype)) => disabled_types.push(qtype),
                ("skip-cert-verify", "true", _) => skip_cert_verify = true,
                ("h3", ..) => warn!("DNS server {entry}: no HTTP/3 support, using HTTP/2"),
                _ => warn!("DNS server {entry}: option {key:?} is not supported"),
            }
        }

        let url = Url::parse(&url);
        // mihomo compat: hostWithDefaultPort in config/config.go lets these
        // pass; they are noticed when the server is asked.
        let is_nowhere = match &url {
            Ok(url) => url.host_str().unwrap_or_default().is_empty(),
            Err(ParseError::EmptyHost) => true,
            Err(ParseError::InvalidPort) => {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
                let port = authority.rsplit(':').next().unwrap_or_default();
                port.bytes().all(|byte| byte.is_ascii_digit())
            }
            Err(_) => false,
        };
        let server = |default_port| -> Result<Address> {
            let url = url.as_ref().map_err(|e| format_error(e))?;
            let host = url.host_str().unwrap_or_default();
            Ok(Address::of_host(host, url.port().unwrap_or(default_port)))
        };
        let unsupported = |why: &str| Transport::Unsupported(format!("{entry}: {why}"));
        let transport = match scheme.as_str() {
            "udp" | "tcp" | "tls" | "http" | "https" if is_nowhere => {
                Transport::Unsupported(format!("{entry:?} has no usable address"))
            }
            "udp" => Transport::Udp(server(53)?),
            "tcp" => Transport::Tcp(server(53)?),
            "tls" => Transport::Tls(DotClient {
                server: server(853)?,
                skip_cert_verify,
                idle: Mutex::default(),
            }),
            "http" | "https" => {
                let url = url.map_err(|e| format_error(&e))?;
                Transport::Https(DohClient::new(url, skip_cert_verify))
            }
            "rcode" => {
                let codes = [
                    "success",
                    "format_error",
                    "server_failure",
                    "name_error",
                    "not_implemented",
                    "refused",
                ];
                let name = rest.split('#').next().unwrap_or_default();
                let code = codes
                    .iter()
                    .position(|code| *code == name)
                    .ok_or_else(|| format_error(&format!("unsupported RCode type: {name}")))?;
                Transport::Rcode(code as u8)
            }
            "system" => Transport::System(Vec::new()),
            "dhcp" if rest == "system" => Transport::System(Vec::new()),
            "dhcp" | "quic" | "ts" | "tailscale" | "et" | "easytier" => {
                unsupported(&format!("{scheme} nameservers are not supported"))
            }
            _ => return Err(anyhow!("unsupport scheme: {scheme}")),
        };
        if let Transport::Unsupported(reason) = &transport {
            warn!("DNS server {reason}");
        }
        Ok(Self {
            entry: entry.to_string(),
            transport,
            disabled_types,
            dialer,
        })
    }

    /// The nameservers of the system, for a config that turns DNS off.
    ///
    /// mihomo compat: dns/system.go init, `resolver.SystemResolver`.
    fn system() -> Self {
        let servers = DEFAULT_SYSTEM_SERVERS.map(|server| server.parse().unwrap());
        Self {
            entry: "system".to_string(),
            transport: Transport::System(servers.to_vec()),
            disabled_types: Vec::new(),
            dialer: Dialer::default(),
        }
    }

    /// Whether its address is known without asking another nameserver.
    fn is_pure_ip(&self) -> bool {
        match &self.transport {
            Transport::Udp(server) | Transport::Tcp(server) => !server.is_domain(),
            Transport::Tls(client) => !client.server.is_domain(),
            Transport::Https(client) => {
                let host = client.url().host_str().unwrap_or_default();
                !Address::of_host(host, 0).is_domain()
            }
            Transport::System(_) | Transport::Unsupported(_) => true,
            Transport::Rcode(_) => false,
        }
    }

    /// Put `query` to the server.
    ///
    /// mihomo compat: dns/util.go batchExchange — a SERVFAIL or REFUSED reply
    /// is a failed exchange; any other one, NXDOMAIN and empty ones included,
    /// is the server's answer.
    async fn exchange(self: Arc<Self>, query: Arc<Query>) -> Result<Message> {
        if self.disabled_types.contains(&query.qtype) {
            return Ok(Message::empty(&query));
        }
        let (domain, qtype) = (&query.domain, type_name(query.qtype));
        debug!("[DNS] resolve {domain} {qtype} from {}", self.entry);

        let reply = match &self.transport {
            Transport::Udp(server) => exchange_udp(&self.dialer, server, &query).await?,
            Transport::Tcp(server) => exchange_tcp(&self.dialer, server, &query).await?,
            // mihomo compat: dns/dot.go, dns/doh.go — losing the race against
            // another server must not cost the connection, neither one being
            // dialed nor one that waits for the reply: both go on in the
            // background and serve the next query.
            Transport::Tls(_) | Transport::Https(_) => {
                let (this, query) = (self.clone(), query.clone());
                tokio::spawn(async move { this.exchange_pooled(&query).await }).await??
            }
            Transport::System(default) => {
                let mut servers = JoinSet::new();
                for server in system_nameservers(default).await {
                    let (this, query) = (self.clone(), query.clone());
                    servers.spawn(async move {
                        exchange_udp(&this.dialer, &server.into(), &query).await
                    });
                }
                first_ok(servers).await?
            }
            Transport::Rcode(rcode) => return Ok(Message::new(&query, *rcode, &[], 0)),
            Transport::Unsupported(reason) => return Err(anyhow!("{reason}")),
        };

        let reply = Message::parse(reply, &query)?;
        match reply.rcode() {
            RCODE_SERVER_FAILURE => Err(anyhow!("server failure: SERVFAIL")),
            RCODE_REFUSED => Err(anyhow!("server failure: REFUSED")),
            _ => {
                debug!(
                    "[DNS] {domain} --> {:?} {qtype} from {}",
                    reply.ips(),
                    self.entry
                );
                Ok(reply)
            }
        }
    }

    /// The exchanges that keep connections for later queries.
    async fn exchange_pooled(&self, query: &Query) -> Result<Vec<u8>> {
        match &self.transport {
            Transport::Tls(client) => client.exchange(&self.dialer, query).await,
            Transport::Https(client) => client.exchange(&self.dialer, query).await,
            _ => unreachable!("only DoT and DoH keep connections"),
        }
    }
}

/// DNS over TLS (RFC 7858).
struct DotClient {
    server: Address,
    skip_cert_verify: bool,
    /// Connections waiting for the next query, the one used last at the end.
    idle: Mutex<Vec<DotConnection>>,
}

type DotConnection = TlsStream<Box<dyn ProxyStream>>;

impl DotClient {
    /// mihomo compat: dns/dot.go ExchangeContext — each exchange has a
    /// connection to itself; one that turns out dead after waiting is
    /// replaced, a new one that fails is the end.
    async fn exchange(&self, dialer: &Dialer, query: &Query) -> Result<Vec<u8>> {
        let exchange = async {
            while let Some(mut connection) = self.take_idle() {
                if let Ok(reply) = exchange_on_stream(&mut connection, query).await {
                    self.keep(connection);
                    return Ok(reply);
                }
            }
            let mut connection = self.dial(dialer).await?;
            let reply = exchange_on_stream(&mut connection, query).await?;
            self.keep(connection);
            Ok(reply)
        };
        match tokio::time::timeout(DNS_TIMEOUT, exchange).await {
            Ok(result) => result,
            Err(elapsed) => {
                // Silence, as after a change of the network: the connections
                // still waiting would have the next queries time out as well.
                self.idle.lock().clear();
                Err(elapsed.into())
            }
        }
    }

    async fn dial(&self, dialer: &Dialer) -> Result<DotConnection> {
        let stream = dialer.connect(&self.server).await?;
        let tls_opts = TlsOptions {
            sni: self.server.host(),
            skip_cert_verify: self.skip_cert_verify,
            ..Default::default()
        };
        wrap_tls(stream, &tls_opts).await
    }

    fn take_idle(&self) -> Option<DotConnection> {
        self.idle.lock().pop()
    }

    fn keep(&self, connection: DotConnection) {
        let mut idle = self.idle.lock();
        if idle.len() >= MAX_IDLE_DOT {
            idle.remove(0);
        }
        idle.push(connection);
    }
}

/// The nameservers /etc/resolv.conf names, or `default` when it names none.
///
/// mihomo compat: dns/system.go, dns/system_posix.go dnsReadConfig.
async fn system_nameservers(default: &[SocketAddr]) -> Vec<SocketAddr> {
    let config = tokio::fs::read_to_string("/etc/resolv.conf").await;
    let servers = parse_resolv_conf(&config.unwrap_or_default());
    if servers.is_empty() {
        return default.to_vec();
    }
    servers
}

fn parse_resolv_conf(config: &str) -> Vec<SocketAddr> {
    config
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "nameserver" {
                return None;
            }
            Some(SocketAddr::new(fields.next()?.parse().ok()?, 53))
        })
        .collect()
}

/// Exchange one message with a nameserver over UDP.
///
/// The socket is an ordinary outbound one, see `tcp::udp_socket`; there is no
/// hardcoded SO_MARK, which would interfere with OpenClash's GID bypass.
async fn exchange_udp(dialer: &Dialer, server: &Address, query: &Query) -> Result<Vec<u8>> {
    let datagrams = dialer.datagrams(server).await?;
    let message = query.with_id(rand::random());
    let mut buf = vec![0u8; query.max_udp_reply()];
    let mut patience = UDP_RESEND_AFTER;
    let len = loop {
        datagrams.send(&message).await?;
        let reply = async {
            loop {
                let len = datagrams.recv(&mut buf).await?;
                // mihomo compat: miekg/dns ExchangeWithConn — "Ignore replies
                // with mismatched IDs because they might be responses to
                // earlier queries".
                if buf[..len].starts_with(&message[..2]) {
                    return Ok::<_, anyhow::Error>(len);
                }
            }
        };
        match tokio::time::timeout(patience, reply).await {
            Ok(len) => break len?,
            Err(_elapsed) => patience *= 2,
        }
    };
    datagrams.close().await;
    buf.truncate(len);
    // mihomo compat: dns/client.go — "Resolvers MUST resend queries over TCP
    // if they receive a truncated UDP response (with TC=1 set)!"
    if buf.get(2).is_some_and(|flags| flags & 0x02 != 0) {
        debug!(
            "[DNS] Truncated reply from {} for {} over UDP, retrying over TCP",
            server, query.domain
        );
        return exchange_tcp(dialer, server, query).await;
    }
    Ok(buf)
}

/// Exchange one message with a nameserver over TCP.
async fn exchange_tcp(dialer: &Dialer, server: &Address, query: &Query) -> Result<Vec<u8>> {
    let mut stream = dialer.connect(server).await?;
    exchange_on_stream(&mut stream, query).await
}

/// Exchange one message on a stream: a 2-byte length precedes each message
/// (RFC 1035 section 4.2.2).
async fn exchange_on_stream<S>(stream: &mut S, query: &Query) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let message = query.with_id(rand::random());
    let mut framed = (message.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&message);
    stream.write_all(&framed).await?;
    stream.flush().await?;

    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut reply).await?;
    if !reply.starts_with(&message[..2]) {
        return Err(anyhow!("dns: id mismatch"));
    }
    Ok(reply)
}

/// The first success of a race, which ends it for the others.
async fn first_ok<T: 'static>(mut racers: JoinSet<Result<T>>) -> Result<T> {
    let mut first_err = None;
    while let Some(result) = racers.join_next().await {
        match result
            .map_err(anyhow::Error::from)
            .and_then(|result| result)
        {
            Ok(value) => return Ok(value),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    Err(match first_err {
        Some(e) => anyhow!("all DNS requests failed, first error: {e:#}"),
        None => anyhow!("all DNS requests failed"),
    })
}

/// Ask all of `servers` at once; the first usable reply wins.
///
/// mihomo compat: dns/util.go batchExchange.
async fn race(servers: Servers, query: Arc<Query>, deadline: Instant) -> Result<Message> {
    let mut racers = JoinSet::new();
    for server in servers.iter() {
        racers.spawn(server.clone().exchange(query.clone()));
    }
    timeout_at(deadline, first_ok(racers))
        .await
        .unwrap_or_else(|_| {
            Err(anyhow!(
                "all DNS requests failed, first error: context deadline exceeded"
            ))
        })
}

fn type_name(qtype: u16) -> Cow<'static, str> {
    match qtype {
        TYPE_A => "A".into(),
        TYPE_CNAME => "CNAME".into(),
        TYPE_TXT => "TXT".into(),
        TYPE_AAAA => "AAAA".into(),
        TYPE_SVCB => "SVCB".into(),
        TYPE_HTTPS => "HTTPS".into(),
        other => format!("TYPE{other}").into(),
    }
}

type Servers = Arc<[Arc<NameServer>]>;

/// Which nameservers a name belongs to (`nameserver-policy`).
enum Policy {
    Domains(DomainTrie<Servers>),
    Geosite(String, Servers),
    RuleSet(String, Servers),
}

/// The second opinion on addresses the main servers give (`fallback`).
struct Fallback {
    servers: Servers,
    /// Ask only when the main servers' answer does not do.
    lazy: bool,
    /// Names only the fallback servers are asked for.
    domains: DomainSet,
    geosites: Vec<String>,
    /// The country main answers are trusted for.
    country: Option<String>,
    /// Ranges they are not trusted for.
    ip_cidrs: Vec<ipnet::IpNet>,
}

impl Fallback {
    fn new(config: &DnsConfig, servers: Servers) -> Result<Self> {
        let filter = &config.fallback_filter;
        let mut domains = DomainSetBuilder::default();
        for (idx, domain) in filter.domain.iter().enumerate() {
            domains
                .insert(domain)
                .map_err(|e| anyhow!("DNS FallbackDomain[{idx}] format error: {e}"))?;
        }
        let ip_cidrs = filter
            .ipcidr
            .iter()
            .enumerate()
            .map(|(idx, cidr)| {
                cidr.parse()
                    .map_err(|e| anyhow!("DNS FallbackIP[{idx}] format error: {e}"))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            servers,
            lazy: config.fallback_lazy_query,
            domains: domains.build(),
            geosites: filter.geosite.iter().map(|g| g.to_lowercase()).collect(),
            country: filter.geoip.then(|| filter.geoip_code.to_lowercase()),
            ip_cidrs,
        })
    }

    /// mihomo compat: dns/resolver.go shouldOnlyQueryFallback.
    fn is_exclusive_for(&self, domain: &str, matchers: &Matchers) -> bool {
        self.domains.has(domain)
            || self
                .geosites
                .iter()
                .any(|code| matchers.in_geosite(domain, code))
    }

    /// Whether an address of the main servers is not to be trusted.
    ///
    /// mihomo compat: dns/resolver.go shouldIPFallback with the filters of
    /// `fallback-filter`: rules/common/geoip.go `dnsFallbackFilter.MatchIp` —
    /// any country but the configured one, LAN addresses excepted — and the
    /// CIDR set.
    fn distrusts(&self, ip: &IpAddr, geoip: Option<&GeoipChecker>) -> bool {
        let is_in = |code: &str| geoip.is_some_and(|is_in| is_in(ip, code));
        let is_home = |country: &String| is_in("lan") || is_in(country);
        let is_foreign = self
            .country
            .as_ref()
            .is_some_and(|country| !is_home(country));
        is_foreign || self.ip_cidrs.iter().any(|cidr| cidr.contains(ip))
    }
}

/// Who gets asked for a name.
enum Plan {
    Only(Servers),
    MainOrFallback {
        main: Servers,
        fallback: Arc<Fallback>,
        geoip: Option<GeoipChecker>,
    },
}

impl Plan {
    /// mihomo compat: dns/resolver.go ipExchange.
    async fn carry_out(&self, query: Arc<Query>) -> Result<Message> {
        let deadline = Instant::now() + DNS_TIMEOUT;
        let (main, fallback, geoip) = match self {
            Self::Only(servers) => return race(servers.clone(), query, deadline).await,
            Self::MainOrFallback {
                main,
                fallback,
                geoip,
            } => (main, fallback, geoip.as_ref()),
        };
        let ask_fallback = || tokio::spawn(race(fallback.servers.clone(), query.clone(), deadline));
        let early = (!fallback.lazy).then(ask_fallback);
        if let Ok(reply) = race(main.clone(), query.clone(), deadline).await {
            let ips = reply.ips();
            if !ips.is_empty() && !ips.iter().any(|ip| fallback.distrusts(ip, geoip)) {
                if let Some(fallback) = early {
                    fallback.abort();
                }
                return Ok(reply);
            }
            debug!(
                "[DNS] {} --> {:?} does not pass the fallback filter",
                query.domain, ips
            );
        }
        early.unwrap_or_else(ask_fallback).await?
    }
}

/// What came of a lookup: every caller waiting for it gets a copy.
type Outcome = Result<Message, Arc<str>>;
type Flight = watch::Receiver<Option<Outcome>>;

/// A set of nameservers with the replies they gave and the questions they
/// are being asked right now.
///
/// mihomo compat: dns/resolver.go `Resolver`.
pub struct Upstream {
    main: Servers,
    fallback: Option<Arc<Fallback>>,
    policies: Vec<Policy>,
    cache: DnsCache,
    flights: Mutex<HashMap<Arc<[u8]>, Flight>>,
}

/// The resolvers of a config (mihomo dns/resolver.go `Resolvers`).
pub struct Upstreams {
    pub main: Arc<Upstream>,
    /// For the hosts of proxy servers, when `proxy-server-nameserver` is set.
    pub proxy_server: Option<Arc<Upstream>>,
    /// For what DIRECT dials, when `direct-nameserver` is set.
    pub direct: Option<Arc<Upstream>>,
    tunnel: Tunnel,
}

impl Upstreams {
    /// mihomo compat: config/config.go parseDNS, hub/executor/executor.go
    /// updateDNS, dns/resolver.go NewResolver.
    pub fn new(config: &DnsConfig, hosts: &Arc<Hosts>) -> Result<Self> {
        let cache_size = config.cache_max_size as usize;
        if !config.enable {
            let system: Servers = [Arc::new(NameServer::system())].into();
            return Ok(Self {
                main: Arc::new(Upstream::new(system, cache_size)),
                proxy_server: None,
                direct: None,
                tunnel: Tunnel::default(),
            });
        }
        if config.nameserver.is_empty() {
            return Err(anyhow!(
                "if DNS configuration is turned on, NameServer cannot be empty"
            ));
        }
        if config.respect_rules && config.proxy_server_nameserver.is_empty() {
            return Err(anyhow!(
                "if “respect-rules” is turned on, “proxy-server-nameserver” cannot be empty"
            ));
        }
        if !config.proxy_server_nameserver_policy.is_empty()
            && config.proxy_server_nameserver.is_empty()
        {
            return Err(anyhow!("disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set"));
        }
        if config.default_nameserver.is_empty() {
            return Err(anyhow!(
                "default nameserver should have at least one nameserver"
            ));
        }

        let mut servers = ServerPool::default();
        let tunnel = servers.dialer.tunnel.clone();
        let default = servers.parse(&config.default_nameserver, false)?;
        if !default.iter().all(|server| server.is_pure_ip()) {
            return Err(anyhow!("default nameserver should be pure IP"));
        }
        // From here on servers may be given by name; the ones so far cannot
        // stand in for them, not knowing whom to ask for it.
        servers = ServerPool {
            dialer: Dialer {
                bootstrap: Some(Arc::new(Bootstrap {
                    hosts: hosts.clone(),
                    resolver: Arc::new(Upstream::new(default, cache_size)),
                })),
                ..servers.dialer
            },
            known: HashMap::new(),
        };

        let by_rules = config.respect_rules;
        let mut main = Upstream::new(servers.parse(&config.nameserver, by_rules)?, cache_size);
        main.policies = servers.parse_policies(&config.nameserver_policy, by_rules)?;
        if !config.fallback.is_empty() {
            let fallback = servers.parse(&config.fallback, by_rules)?;
            main.fallback = Some(Arc::new(Fallback::new(config, fallback)?));
        }
        let mut proxy_server = None;
        if !config.proxy_server_nameserver.is_empty() {
            let nameserver = servers.parse(&config.proxy_server_nameserver, false)?;
            let mut upstream = Upstream::new(nameserver, cache_size);
            upstream.policies =
                servers.parse_policies(&config.proxy_server_nameserver_policy, false)?;
            proxy_server = Some(Arc::new(upstream));
        }
        let mut direct = None;
        if !config.direct_nameserver.is_empty() {
            let nameserver = servers.parse(&config.direct_nameserver, false)?;
            let mut upstream = Upstream::new(nameserver, cache_size);
            if config.direct_nameserver_follow_policy {
                upstream.policies = servers.parse_policies(&config.nameserver_policy, by_rules)?;
            }
            direct = Some(Arc::new(upstream));
        }
        Ok(Self {
            main: Arc::new(main),
            proxy_server,
            direct,
            tunnel,
        })
    }

    /// Have `tunnel` carry the connections to nameservers that are not to be
    /// dialed directly.
    pub fn connect_to(&self, tunnel: &Arc<ConnectionManager>) {
        let _ = self.tunnel.set(Arc::downgrade(tunnel));
    }

    fn all(&self) -> impl Iterator<Item = &Arc<Upstream>> {
        let dedicated = [&self.proxy_server, &self.direct];
        std::iter::once(&self.main).chain(dedicated.into_iter().flatten())
    }

    /// The rule providers the nameserver policies refer to.
    pub fn rule_sets(&self) -> impl Iterator<Item = &str> {
        let policies = self.all().flat_map(|upstream| &upstream.policies);
        policies.filter_map(|policy| match policy {
            Policy::RuleSet(name, _) => Some(name.as_str()),
            _ => None,
        })
    }

    /// What the nameserver policies and the fallback filter look up in the geo
    /// databases.
    pub fn geo_lookups(&self) -> Lookups {
        let mut lookups = Lookups::default();
        for upstream in self.all() {
            for policy in &upstream.policies {
                if let Policy::Geosite(code, _) = policy {
                    lookups.sites.insert(code.clone());
                }
            }
            if let Some(filter) = &upstream.fallback {
                lookups.sites.extend(filter.geosites.iter().cloned());
                let country = filter.country.iter().filter(|name| *name != "lan");
                lookups.countries.extend(country.cloned());
            }
        }
        lookups
    }

    pub fn clear_cache(&self) {
        self.all().for_each(|upstream| upstream.cache.clear());
    }
}

/// Parses nameserver lists; an entry that appears again is the same server,
/// connections included (mihomo dns/resolver.go `cacheTransform`).
#[derive(Default)]
struct ServerPool {
    /// Connects to the servers whose lists leave the rules out of it.
    dialer: Dialer,
    /// By entry, and whether the rules decide on the way to it.
    known: HashMap<(String, bool), Arc<NameServer>>,
}

impl ServerPool {
    fn parse(&mut self, entries: &[String], by_rules: bool) -> Result<Servers> {
        let mut servers: Vec<Arc<NameServer>> = Vec::new();
        for (idx, entry) in entries.iter().enumerate() {
            let key = (entry.clone(), by_rules);
            let server = match self.known.get(&key) {
                Some(server) => server.clone(),
                None => {
                    let mut dialer = self.dialer.clone();
                    if by_rules {
                        dialer.via = Via::Rules;
                    }
                    let server = NameServer::parse(entry, dialer)
                        .map_err(|e| anyhow!("DNS NameServer[{idx}] {e}"))?;
                    let server = Arc::new(server);
                    self.known.insert(key, server.clone());
                    server
                }
            };
            if !servers.iter().any(|known| Arc::ptr_eq(known, &server)) {
                servers.push(server);
            }
        }
        Ok(servers.into())
    }

    /// mihomo compat: config/config.go parseNameServerPolicy — a key is a
    /// domain pattern, `geosite:`, `rule-set:` or a comma-separated list of
    /// one of them; a value one server or a list. dns/resolver.go makePolicy:
    /// they are tried in order, except that neighbouring domain patterns form
    /// one trie, in which the most specific pattern wins.
    fn parse_policies(
        &mut self,
        policy: &serde_yaml::Mapping,
        by_rules: bool,
    ) -> Result<Vec<Policy>> {
        let mut policies = Vec::new();
        for (key, value) in policy {
            let servers = self.parse(&string_list(value)?, by_rules)?;
            if servers.is_empty() {
                continue;
            }
            match FilterEntry::parse(key.as_str().unwrap_or_default()) {
                FilterEntry::Domain(patterns) => {
                    for pattern in patterns.split(',') {
                        add_policy(&mut policies, FilterEntry::parse(pattern), &servers)?;
                    }
                }
                entry => add_policy(&mut policies, entry, &servers)?,
            }
        }
        Ok(policies)
    }
}

fn add_policy(policies: &mut Vec<Policy>, entry: FilterEntry, servers: &Servers) -> Result<()> {
    match entry {
        FilterEntry::Geosite(codes) => policies.extend(
            codes
                .iter()
                .map(|code| Policy::Geosite(code.to_lowercase(), servers.clone())),
        ),
        FilterEntry::RuleSet(names) => policies.extend(
            names
                .iter()
                .map(|name| Policy::RuleSet(name.to_string(), servers.clone())),
        ),
        FilterEntry::Domain(pattern) => {
            if !matches!(policies.last(), Some(Policy::Domains(_))) {
                policies.push(Policy::Domains(DomainTrie::default()));
            }
            if let Some(Policy::Domains(trie)) = policies.last_mut() {
                trie.insert(pattern, servers.clone())?;
            }
        }
    }
    Ok(())
}

impl Upstream {
    fn new(main: Servers, cache_size: usize) -> Self {
        Self {
            main,
            fallback: None,
            policies: Vec::new(),
            cache: DnsCache::new(cache_size),
            flights: Mutex::default(),
        }
    }

    /// The addresses of `host`, or mihomo's `resolver.ErrIPNotFound`. IPv6
    /// ones are asked for if there is an `ipv6_timeout`: the time they may take
    /// longer than the IPv4 ones.
    ///
    /// mihomo compat: dns/resolver.go LookupIP, LookupIPv4. An IPv6 address is
    /// waited for longer than there if it is the only one.
    pub async fn lookup(
        self: &Arc<Self>,
        host: &str,
        matchers: &Matchers,
        ipv6_timeout: Option<Duration>,
    ) -> Result<Vec<IpAddr>> {
        let ask = |qtype| async move {
            let reply = self.exchange(&Query::new(host, qtype)?, matchers).await?;
            anyhow::Ok(reply.ips())
        };
        let ipv4 = ask(TYPE_A);
        let ips = match ipv6_timeout {
            None => ipv4.await?,
            Some(patience) => {
                let (ipv4, ipv6) = match select(pin!(ipv4), pin!(ask(TYPE_AAAA))).await {
                    Either::Right((ipv6, ipv4)) => (ipv4.await, ipv6),
                    Either::Left((ipv4, ipv6)) => match &ipv4 {
                        Ok(ips) if !ips.is_empty() => {
                            let ipv6 = timeout(patience, ipv6).await;
                            (ipv4, ipv6.unwrap_or_else(|_| Ok(Vec::new())))
                        }
                        _ => (ipv4, ipv6.await),
                    },
                };
                match (ipv4, ipv6.unwrap_or_default()) {
                    (Err(e), ipv6) if ipv6.is_empty() => return Err(e),
                    (ipv4, ipv6) => [ipv4.unwrap_or_default(), ipv6].concat(),
                }
            }
        };
        if ips.is_empty() {
            return Err(anyhow!("couldn't find ip: {host}"));
        }
        Ok(ips)
    }

    /// The reply to `query`: from the cache, or from the nameservers.
    ///
    /// mihomo compat: dns/resolver.go ExchangeContext.
    pub async fn exchange(self: &Arc<Self>, query: &Query, matchers: &Matchers) -> Result<Message> {
        let cached = self.cache.get(&query.key());
        if let Some(Cached::Fresh(message) | Cached::Stale(message)) = &cached {
            debug!(
                "[DNS] cache hit {} --> {:?} {}",
                query.domain,
                message.ips(),
                type_name(query.qtype)
            );
        }
        let mut flight = match cached {
            Some(Cached::Fresh(message)) => return Ok(message),
            Some(Cached::Stale(message)) => {
                self.fetch(Arc::new(query.clone()), matchers.clone(), true);
                return Ok(message);
            }
            None => self.fetch(Arc::new(query.clone()), matchers.clone(), true),
        };
        let outcome = flight.wait_for(Option::is_some).await;
        match outcome.as_deref() {
            Ok(Some(Ok(message))) => Ok(message.clone()),
            Ok(Some(Err(e))) => Err(anyhow!("{e:#}")),
            _ => Err(anyhow!("DNS lookup aborted")),
        }
    }

    /// Ask the nameservers, or join the lookup that is asking them already.
    /// It goes on when nobody waits for it any more, for the sake of the
    /// cache. With `retry`, a failure starts another one in the background,
    /// which answers the client's next attempt.
    ///
    /// mihomo compat: dns/resolver.go exchangeWithoutCache.
    fn fetch(self: &Arc<Self>, query: Arc<Query>, matchers: Matchers, retry: bool) -> Flight {
        let key = query.key();
        let mut flights = self.flights.lock();
        if let Some(flight) = flights.get(&key) {
            return flight.clone();
        }
        let (landing, flight) = watch::channel(None);
        flights.insert(key.clone(), flight.clone());

        let this = self.clone();
        tokio::spawn(async move {
            let plan = this.plan(&query, &matchers);
            let outcome = plan.carry_out(query.clone()).await;
            if let Ok(message) = &outcome {
                this.cache.insert(&query, message);
            }
            this.flights.lock().remove(&key);
            if outcome.is_err() && retry {
                this.fetch(query, matchers, false);
            }
            let _ = landing.send(Some(outcome.map_err(|e| e.to_string().into())));
        });
        flight
    }

    /// mihomo compat: dns/resolver.go ipExchange, matchPolicy.
    fn plan(&self, query: &Query, matchers: &Matchers) -> Plan {
        let domain = query.domain.to_lowercase();
        let policy = self.policies.iter().find_map(|policy| match policy {
            Policy::Domains(trie) => trie.search(&domain),
            Policy::Geosite(code, servers) => matchers.in_geosite(&domain, code).then_some(servers),
            Policy::RuleSet(name, servers) => matchers.in_ruleset(&domain, name).then_some(servers),
        });
        if let Some(servers) = policy {
            return Plan::Only(servers.clone());
        }
        match &self.fallback {
            Some(fallback) if query.is_ip_request() => {
                if fallback.is_exclusive_for(&domain, matchers) {
                    return Plan::Only(fallback.servers.clone());
                }
                Plan::MainOrFallback {
                    main: self.main.clone(),
                    fallback: fallback.clone(),
                    geoip: matchers.geoip.clone(),
                }
            }
            _ => Plan::Only(self.main.clone()),
        }
    }

    /// Let every cached reply expire now.
    #[cfg(test)]
    pub fn expire_cache(&self) {
        self.cache.expire();
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Resolvers over the YAML `dns` section, which is turned on.
    fn upstreams(yaml: &str) -> Result<Upstreams> {
        upstreams_with_hosts(yaml, "{}")
    }

    fn upstreams_with_hosts(yaml: &str, hosts: &str) -> Result<Upstreams> {
        let config = DnsConfig {
            enable: true,
            ..serde_yaml::from_str(yaml).unwrap()
        };
        let hosts = Hosts::new(&serde_yaml::from_str(hosts).unwrap(), false)?;
        Upstreams::new(&config, &Arc::new(hosts))
    }

    /// The main resolver over `nameserver`.
    fn main_of(nameserver: &str) -> Arc<Upstream> {
        upstreams(&format!("nameserver: ['{nameserver}']"))
            .unwrap()
            .main
    }

    async fn lookup(upstream: &Arc<Upstream>, host: &str) -> Result<Vec<IpAddr>> {
        upstream.lookup(host, &Matchers::default(), None).await
    }

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    /// Wait until `condition` holds.
    async fn until(what: &str, condition: impl Fn() -> bool) {
        for _ in 0..500 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what} did not happen");
    }

    /// Time enough for a query that should not be sent to arrive.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    /// mihomo compat: config/config.go parsePureDNSServer, parseNameServer.
    #[test]
    fn nameserver_entries() {
        let parse = |entry: &str| NameServer::parse(entry, Dialer::default()).unwrap();
        let at = |net: &str, server: &Address| format!("{net} {} {}", server.host(), server.port());
        let parsed = |entry: &str| match parse(entry).transport {
            Transport::Udp(server) => at("udp", &server),
            Transport::Tcp(server) => at("tcp", &server),
            Transport::Tls(client) => {
                format!("{} {}", at("tls", &client.server), client.skip_cert_verify)
            }
            Transport::Https(client) => {
                format!("doh {} {}", client.url(), client.skips_cert_verify())
            }
            Transport::System(_) => "system".to_string(),
            Transport::Rcode(code) => format!("rcode {code}"),
            Transport::Unsupported(reason) => reason,
        };
        for (entry, expected) in [
            ("223.5.5.5", "udp 223.5.5.5 53"),
            (" '223.5.5.5' ", "udp 223.5.5.5 53"),
            ("223.5.5.5:5353", "udp 223.5.5.5 5353"),
            ("2400:3200::1", "udp 2400:3200::1 53"),
            ("[2400:3200::1]:5353", "udp 2400:3200::1 5353"),
            ("udp://dns.example", "udp dns.example 53"),
            ("tcp://8.8.8.8", "tcp 8.8.8.8 53"),
            ("tls://dns.google", "tls dns.google 853 false"),
            (
                "TLS://1.1.1.1:8853#skip-cert-verify=true",
                "tls 1.1.1.1 8853 true",
            ),
            (
                "https://doh.pub/dns-query",
                "doh https://doh.pub/dns-query false",
            ),
            (
                "https://1.1.1.1/dns-query#h3=true&skip-cert-verify=true",
                "doh https://1.1.1.1/dns-query true",
            ),
            ("system", "system"),
            ("dhcp://system", "system"),
            ("rcode://success", "rcode 0"),
            ("rcode://name_error", "rcode 3"),
            ("rcode://refused", "rcode 5"),
            (
                "dhcp://eth1",
                "dhcp://eth1: dhcp nameservers are not supported",
            ),
            ("", "\"\" has no usable address"),
            ("udp://", "\"udp://\" has no usable address"),
            ("tls://", "\"tls://\" has no usable address"),
            ("https://", "\"https://\" has no usable address"),
            ("1.1.1.1:99999", "\"1.1.1.1:99999\" has no usable address"),
            (
                "https://a.example:99999/x:y",
                "\"https://a.example:99999/x:y\" has no usable address",
            ),
        ] {
            assert_eq!(parsed(entry), expected, "{entry}");
        }

        for (entry, expected) in [
            ("8.8.8.8", "direct"),
            ("8.8.8.8#Proxy", "Proxy"),
            (
                "https://dns.google/dns-query#h3=true&My Proxy&skip-cert-verify=true",
                "My Proxy",
            ),
            ("tls://8.8.8.8#RULES", "by the rules"),
            // mihomo compat: Go's url.Parse decodes the fragment.
            ("8.8.8.8#My%20Proxy", "My Proxy"),
        ] {
            let via = match parse(entry).dialer.via {
                Via::Direct => "direct".to_string(),
                Via::Rules => "by the rules".to_string(),
                Via::Named(name) => name,
            };
            assert_eq!(via, expected, "{entry}");
        }

        let types = |entry| parse(entry).disabled_types;
        assert_eq!(
            types("8.8.8.8#disable-ipv4=true&disable-ipv6=true&disable-qtype-65=true"),
            [TYPE_A, TYPE_AAAA, TYPE_HTTPS]
        );
        assert!(types("8.8.8.8#disable-ipv6=false").is_empty());
    }

    /// mihomo compat: config/config.go parseDNS — these fail the config load.
    #[test]
    fn invalid_nameserver_configs() {
        for (yaml, expected) in [
            (
                "nameserver: []",
                "if DNS configuration is turned on, NameServer cannot be empty",
            ),
            (
                "default-nameserver: []",
                "default nameserver should have at least one nameserver",
            ),
            (
                "default-nameserver: [dns.google]",
                "default nameserver should be pure IP",
            ),
            (
                "nameserver: [1.1.1.1, 'ftp://1.1.1.1']",
                "DNS NameServer[1] unsupport scheme: ftp",
            ),
            (
                "nameserver: ['1.1.1.1:abc']",
                "DNS NameServer[0] format error: invalid port number",
            ),
            (
                "nameserver: ['rcode://nope']",
                "DNS NameServer[0] format error: unsupported RCode type: nope",
            ),
            (
                "respect-rules: true",
                "if “respect-rules” is turned on, “proxy-server-nameserver” cannot be empty",
            ),
            (
                "proxy-server-nameserver-policy: {a.example: 1.1.1.1}",
                "disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set",
            ),
            (
                "{fallback: [1.1.1.1], fallback-filter: {ipcidr: [nope]}}",
                "DNS FallbackIP[0] format error: invalid IP address syntax",
            ),
        ] {
            let error = upstreams(yaml).err().expect(yaml);
            assert_eq!(error.to_string(), expected);
        }
    }

    /// mihomo compat: dns/util.go batchExchange — SERVFAIL and REFUSED fail
    /// the server that sent them; an NXDOMAIN from another one wins the race.
    #[tokio::test]
    async fn race_relays_nxdomain_and_fails_on_servfail_and_refused() {
        let servfail = nameserver(|q| reply(q, 2, &[], &[])).await;
        let refused = nameserver(|q| reply(q, 5, &[], &[])).await;
        let nxdomain = nameserver(|q| reply(q, 3, &[], &[(6, 600, vec![0u8; 22])])).await;
        let query = Query::new("missing.example.com", TYPE_A).unwrap();

        let all = format!("nameserver: ['{servfail}', '{refused}', '{nxdomain}']");
        let all = upstreams(&all).unwrap().main;
        let answer = all.exchange(&query, &Matchers::default()).await.unwrap();
        assert_eq!(answer.rcode(), 3);
        assert!(answer.ips().is_empty());
        assert_eq!(answer.ttl(), 600);

        for (server, code) in [(servfail, "SERVFAIL"), (refused, "REFUSED")] {
            let failing = main_of(&server);
            let result = failing.exchange(&query, &Matchers::default()).await;
            assert_eq!(
                result.unwrap_err().to_string(),
                format!("all DNS requests failed, first error: server failure: {code}")
            );
        }
    }

    /// mihomo compat: dns/client.go — a truncated UDP reply (TC=1) is asked
    /// again over TCP, and the TCP reply is the answer.
    #[tokio::test]
    async fn truncated_udp_reply_is_retried_over_tcp() {
        let server = truncating_nameserver(|q| address(q, [203, 0, 113, 9])).await;
        for entry in [server.clone(), format!("tcp://{server}")] {
            let ips = lookup(&main_of(&entry), "big.example.com").await.unwrap();
            assert_eq!(ips, [ip("203.0.113.9")], "{entry}");
        }
    }

    /// A datagram lost on the way costs a second, not the lookup.
    #[tokio::test]
    async fn an_unanswered_query_is_sent_again() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let times = asked.clone();
        let server = nameserver(move |q| {
            let mut times = times.lock();
            times.push(Instant::now());
            match times.len() {
                1 => Vec::new(), // No reply at all
                _ => address(q, [203, 0, 113, 9]),
            }
        })
        .await;
        let ips = lookup(&main_of(&server), "lossy.example.com")
            .await
            .unwrap();
        assert_eq!(ips, [ip("203.0.113.9")]);
        let asked = asked.lock();
        assert!(asked[1] - asked[0] < UDP_RESEND_AFTER * 2);
    }

    /// Regression: any datagram that came back was taken for the reply.
    ///
    /// mihomo compat: miekg/dns ExchangeWithConn.
    #[tokio::test]
    async fn a_reply_with_another_id_is_ignored() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let mut stray = address(&buf[..n], [192, 0, 2, 66]);
            stray[0] ^= 0xff;
            socket.send_to(&stray, peer).await.unwrap();
            let genuine = address(&buf[..n], [203, 0, 113, 9]);
            socket.send_to(&genuine, peer).await.unwrap();
        });
        let ips = lookup(&main_of(&server), "www.example.com").await.unwrap();
        assert_eq!(ips, [ip("203.0.113.9")]);
    }

    /// Regression: a nameserver given by its IPv6 address was asked from an
    /// IPv4 socket.
    #[tokio::test]
    async fn ipv6_nameserver() {
        let Ok(socket) = tokio::net::UdpSocket::bind("[::1]:0").await else {
            eprintln!("skipped: no IPv6 on this machine");
            return;
        };
        let server = serve_on(socket, |q| address(q, [203, 0, 113, 9]));
        let ips = lookup(&main_of(&server), "www.example.com").await.unwrap();
        assert_eq!(ips, [ip("203.0.113.9")]);
    }

    /// Regression: once a record had expired, whoever asked for the name next
    /// waited for a nameserver.
    ///
    /// mihomo compat: dns/resolver.go ExchangeContext.
    #[tokio::test]
    async fn an_expired_reply_answers_while_a_new_one_is_fetched() {
        let mut asked = 0u8;
        let server = nameserver(move |q| {
            asked += 1;
            address(q, [203, 0, 113, asked])
        })
        .await;
        let main = main_of(&server);
        assert_eq!(
            lookup(&main, "a.example").await.unwrap(),
            [ip("203.0.113.1")]
        );
        main.expire_cache();

        // Answered on the first poll, without waiting for anyone.
        let stale = futures_util::FutureExt::now_or_never(lookup(&main, "a.example"));
        assert_eq!(stale.unwrap().unwrap(), [ip("203.0.113.1")]);

        let key = Query::new("a.example", TYPE_A).unwrap().key();
        until("the refresh", || {
            matches!(main.cache.get(&key), Some(Cached::Fresh(m)) if m.ips() == [ip("203.0.113.2")])
        })
        .await;
    }

    /// Regression: clients that asked for the same name at the same time each
    /// had it looked up.
    ///
    /// mihomo compat: dns/resolver.go exchangeWithoutCache, `singleflight`.
    #[tokio::test]
    async fn lookups_of_one_name_share_one_exchange() {
        let (server, asked) = counting_nameserver([203, 0, 113, 9]).await;
        let main = main_of(&server);
        let lookups = (0..20).map(|i| {
            let host = ["www.example.com", "WWW.example.com"][i % 2];
            lookup(&main, host)
        });
        for result in futures_util::future::join_all(lookups).await {
            assert_eq!(result.unwrap(), [ip("203.0.113.9")]);
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    /// The nameserver may be slower than the client is patient. Its reply
    /// still makes it into the cache, for the client's next attempt.
    #[tokio::test]
    async fn a_lookup_outlives_its_caller() {
        let (server, asked) = counting_nameserver([203, 0, 113, 9]).await;
        let main = main_of(&server);
        let impatient = timeout_at(Instant::now(), lookup(&main, "www.example.com"));
        assert!(impatient.await.is_err());

        until("the reply", || main.flights.lock().is_empty()).await;
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        let cached = futures_util::FutureExt::now_or_never(lookup(&main, "www.example.com"));
        assert_eq!(cached.unwrap().unwrap(), [ip("203.0.113.9")]);
    }

    /// mihomo compat: dns/resolver.go exchangeWithoutCache, "retry" — once,
    /// in the background.
    #[tokio::test]
    async fn a_failed_lookup_is_repeated_once_for_the_next_caller() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let server = nameserver(move |q| {
            let failing = counter.fetch_add(1, Ordering::SeqCst) == 0 || q[13] == b'd';
            match failing {
                true => reply(q, 2, &[], &[]),
                false => address(q, [203, 0, 113, 9]),
            }
        })
        .await;
        let main = main_of(&server);
        assert!(lookup(&main, "flaky.example").await.is_err());
        until("the second attempt", || main.flights.lock().is_empty()).await;
        let cached = futures_util::FutureExt::now_or_never(lookup(&main, "flaky.example"));
        assert_eq!(cached.unwrap().unwrap(), [ip("203.0.113.9")]);

        assert!(lookup(&main, "down.example").await.is_err());
        settle().await;
        assert_eq!(asked.load(Ordering::SeqCst), 4);
    }

    /// Regression: only A replies were cached, so every HTTPS or TXT query of
    /// a client cost a round trip.
    #[tokio::test]
    async fn replies_to_every_query_type_are_cached() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let server = nameserver(move |q| {
            counter.fetch_add(1, Ordering::SeqCst);
            let qtype = q[q.len() - 3] as u16;
            reply(q, 0, &[(qtype, 60, vec![2, b'h', b'i'])], &[])
        })
        .await;
        let main = main_of(&server);
        let types = [TYPE_HTTPS, TYPE_SVCB, TYPE_TXT, 15];
        for qtype in types.into_iter().chain(types) {
            let query = Query::new("www.example.com", qtype).unwrap();
            let reply = main.exchange(&query, &Matchers::default()).await.unwrap();
            let ttl = reply.ttl();
            assert!((50..=60).contains(&ttl), "type {qtype}: {ttl}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), types.len());
    }

    /// Which of main and fallback servers answers for the address the main
    /// servers give. "cn" is 203.0.113.0/24, "lan" 192.168.0.0/16.
    ///
    /// mihomo compat: dns/resolver.go ipExchange, shouldIPFallback;
    /// rules/common/geoip.go `dnsFallbackFilter.MatchIp`.
    #[tokio::test]
    async fn fallback_answers_for_addresses_main_is_not_trusted_with() {
        let main = nameserver(|q| match q[13] {
            b'c' => address(q, [203, 0, 113, 1]),
            b'f' => address(q, [8, 8, 8, 8]),
            b'l' => address(q, [192, 168, 1, 1]),
            b'p' => address(q, [203, 0, 113, 66]),
            b'e' => reply(q, 0, &[], &[]),
            _ => reply(q, 2, &[], &[]),
        })
        .await;
        let (fallback, _) = counting_nameserver([198, 51, 100, 1]).await;
        let yaml = |filter: &str| {
            format!(
                "{{nameserver: ['{main}'], fallback: ['{fallback}'], fallback-filter: {filter}}}"
            )
        };
        let with_geoip = Matchers {
            geoip: Some(Arc::new(|ip, code| match code {
                "lan" => ip.to_string().starts_with("192.168."),
                "cn" => ip.to_string().starts_with("203.0.113."),
                _ => unreachable!("{code}"),
            })),
            ..Default::default()
        };
        let without_geoip = Matchers::default();
        let filtered = "{ipcidr: [203.0.113.66/32]}";
        let trusting = "{geoip: false}";

        for (filter, matchers, host, answer) in [
            (filtered, &with_geoip, "cn.example", "203.0.113.1"),
            (filtered, &with_geoip, "foreign.example", "198.51.100.1"),
            (filtered, &with_geoip, "lan.example", "192.168.1.1"),
            (filtered, &with_geoip, "poisoned.example", "198.51.100.1"),
            (filtered, &with_geoip, "empty.example", "198.51.100.1"),
            (filtered, &with_geoip, "servfail.example", "198.51.100.1"),
            (trusting, &with_geoip, "foreign.example", "8.8.8.8"),
            // Whoever cannot tell the countries apart trusts none. (LAN
            // addresses need no database.)
            (filtered, &without_geoip, "foreign.example", "198.51.100.1"),
            (filtered, &without_geoip, "cn.example", "198.51.100.1"),
        ] {
            let main = upstreams(&yaml(filter)).unwrap().main;
            let ips = main.lookup(host, matchers, None).await.unwrap();
            assert_eq!(ips, [ip(answer)], "{host} {filter}");
        }
    }

    /// Regression: the fallback servers were asked only after the main
    /// servers had answered, one round trip late.
    ///
    /// mihomo compat: dns/resolver.go ipExchange; `fallback-lazy-query`.
    #[tokio::test]
    async fn fallback_is_asked_along_with_main_unless_lazy() {
        for (lazy, expected) in [(false, 1), (true, 0)] {
            let (main, _) = counting_nameserver([203, 0, 113, 1]).await;
            let (fallback, asked) = counting_nameserver([198, 51, 100, 1]).await;
            let main = upstreams(&format!(
                "{{nameserver: ['{main}'], fallback: ['{fallback}'], fallback-lazy-query: {lazy}, fallback-filter: {{geoip: false}}}}"
            ))
            .unwrap()
            .main;
            assert_eq!(
                lookup(&main, "www.example.com").await.unwrap(),
                [ip("203.0.113.1")]
            );
            settle().await;
            assert_eq!(asked.load(Ordering::SeqCst), expected, "lazy: {lazy}");
        }
    }

    /// mihomo compat: dns/resolver.go ipExchange — main's reply was turned
    /// down, so the fallback's is the one that counts, an error included.
    /// shouldOnlyQueryFallback — main is not asked at all for some names.
    /// exchangeWithoutCache — and fallback for no query but address ones.
    #[tokio::test]
    async fn fallback_has_the_last_word() {
        let (main, main_asked) = counting_nameserver([8, 8, 8, 8]).await;
        let failing = nameserver(|q| reply(q, 2, &[], &[])).await;
        let upstream = upstreams(&format!(
            "{{nameserver: ['{main}'], fallback: ['{failing}'], fallback-filter: {{ipcidr: [8.0.0.0/8], domain: [+.only.example], geosite: [GFW]}}}}"
        ))
        .unwrap()
        .main;
        let matchers = Matchers {
            geosite: Some(Arc::new(|domain, code| {
                (domain, code) == ("blocked.example", "gfw")
            })),
            ..Default::default()
        };
        let servfail = "all DNS requests failed, first error: server failure: SERVFAIL";
        for (host, main_queries) in [
            ("www.example.com", 1),
            ("www.only.example", 0),
            ("blocked.example", 0),
        ] {
            main_asked.store(0, Ordering::SeqCst);
            let error = upstream.lookup(host, &matchers, None).await.unwrap_err();
            assert_eq!(error.to_string(), servfail, "{host}");
            assert_eq!(main_asked.load(Ordering::SeqCst), main_queries, "{host}");
            until("the retry", || upstream.flights.lock().is_empty()).await;
        }
        let txt = Query::new("www.only.example", TYPE_TXT).unwrap();
        assert!(upstream.exchange(&txt, &matchers).await.is_ok());
    }

    /// mihomo compat: resolver.go ipExchange — without fallback servers the
    /// main answer is returned directly; the fallback filters are not
    /// consulted.
    #[tokio::test]
    async fn no_fallback_servers_means_no_fallback_filtering() {
        let (server, _) = counting_nameserver([8, 8, 8, 8]).await;
        let matchers = Matchers {
            geoip: Some(Arc::new(|_, _| unreachable!("the filter was consulted"))),
            ..Default::default()
        };
        let ips = main_of(&server)
            .lookup("example.com", &matchers, None)
            .await;
        assert_eq!(ips.unwrap(), [ip("8.8.8.8")]);
    }

    /// mihomo compat: config/config.go parseNameServerPolicy, dns/resolver.go
    /// makePolicy and matchPolicy.
    #[tokio::test]
    async fn policies_pick_the_nameservers() {
        let mut servers = Vec::new();
        for last in 0..6 {
            servers.push(counting_nameserver([192, 0, 2, last]).await.0);
        }
        let main = upstreams(&format!(
            "
            nameserver: ['{}']
            nameserver-policy:
              '+.example.com': '{}'
              'www.example.com': ['{}']
              'GEOSITE:cn,private': '{}'
              '+.corp,+.example.org': '{}'
              'rule-set:lan': '{}'
              '*.ads.example': 'rcode://name_error'
              'unused.example': []
            ",
            servers[0], servers[1], servers[2], servers[3], servers[4], servers[5]
        ))
        .unwrap()
        .main;
        let matchers = Matchers {
            geosite: Some(Arc::new(|domain, code| {
                code == "private" && domain.starts_with("geo.")
            })),
            ruleset: Some(Arc::new(|domain, name| {
                name == "lan" && domain.starts_with("set.")
            })),
            geoip: None,
        };
        for (host, server) in [
            ("other.example", 0),
            ("unused.example", 0),
            ("a.b.example.com", 1),
            // Of neighbouring patterns, the most specific one.
            ("WWW.example.com", 2),
            // Otherwise the first entry that matches.
            ("geo.example.net", 3),
            ("geo.example.org", 3),
            ("geo.example.com", 1),
            ("host.corp", 4),
            ("www.example.org", 4),
            ("set.example.net", 5),
        ] {
            let ips = main.lookup(host, &matchers, None).await.unwrap();
            assert_eq!(ips, [ip(&format!("192.0.2.{server}"))], "{host}");
        }

        let blocked = Query::new("banner.ads.example", TYPE_A).unwrap();
        let blocked = main.exchange(&blocked, &matchers).await.unwrap();
        assert_eq!((blocked.rcode(), blocked.ips().len()), (3, 0));
    }

    /// mihomo compat: dns/resolver.go NewResolver — hosts of nameservers are
    /// looked up in `hosts`, then through `default-nameserver`.
    #[tokio::test]
    async fn a_nameserver_given_by_name_is_bootstrapped() {
        let (server, _) = counting_nameserver([203, 0, 113, 9]).await;
        let port = server.rsplit(':').next().unwrap();
        let (bootstrap, asked) = counting_nameserver([127, 0, 0, 1]).await;
        let yaml =
            format!("{{nameserver: ['dns.example:{port}'], default-nameserver: ['{bootstrap}']}}");
        for (hosts, expected) in [("{}", 1), ("{dns.example: 127.0.0.1}", 0)] {
            asked.store(0, Ordering::SeqCst);
            let main = upstreams_with_hosts(&yaml, hosts).unwrap().main;
            let ips = lookup(&main, "www.example.com").await.unwrap();
            assert_eq!(ips, [ip("203.0.113.9")]);
            assert_eq!(asked.load(Ordering::SeqCst), expected, "hosts: {hosts}");
        }
    }

    /// Regression: every DoT query paid for a TCP and a TLS handshake.
    ///
    /// mihomo compat: dns/dot.go.
    #[tokio::test]
    async fn dot_queries_share_a_connection() {
        let (server, accepted) = dot_server(usize::MAX).await;
        let main = main_of(&format!("tls://{server}#skip-cert-verify=true"));
        for host in ["a.example", "b.example", "c.example"] {
            assert_eq!(lookup(&main, host).await.unwrap(), [ip("203.0.113.9")]);
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        // One the server closed meanwhile is replaced without an error.
        let (server, accepted) = dot_server(1).await;
        let main = main_of(&format!("tls://{server}#skip-cert-verify=true"));
        for host in ["a.example", "b.example"] {
            assert_eq!(lookup(&main, host).await.unwrap(), [ip("203.0.113.9")]);
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 2);

        // Its certificate is checked unless told otherwise.
        let error = lookup(&main_of(&format!("tls://{server}")), "a.example").await;
        let error = error.unwrap_err().to_string();
        assert!(error.contains("invalid peer certificate"), "{error}");
    }

    /// After a change of the network a connection may be dead without either
    /// end knowing. It costs one query, whose repetition dials.
    #[tokio::test]
    async fn dot_connections_are_dropped_when_one_goes_silent() {
        let (server, accepted) = dot_server(2).await;
        let (host, port) = server.rsplit_once(':').unwrap();
        let client = DotClient {
            server: Address::of_host(host, port.parse().unwrap()),
            skip_cert_verify: true,
            idle: Mutex::default(),
        };
        let query = Query::new("a.example", TYPE_A).unwrap();
        let dialer = Dialer::default();
        // Two connections, both with one reply left in them.
        let (first, second) = tokio::join!(
            client.exchange(&dialer, &query),
            client.exchange(&dialer, &query)
        );
        assert!(first.is_ok() && second.is_ok());
        assert_eq!(client.idle.lock().len(), 2);

        let silent = Query::new("silent.example", TYPE_A).unwrap();
        tokio::time::pause(); // Nobody but the timeout has anything to do now.
        assert!(client.exchange(&dialer, &silent).await.is_err());
        tokio::time::resume();
        assert!(client.idle.lock().is_empty());

        client.exchange(&dialer, &query).await.unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
    }

    /// mihomo compat: dns/doh.go — a status other than 200 is an error, the
    /// message ID is 0 and the connection is kept.
    #[tokio::test]
    async fn doh_exchanges() {
        let (server, accepted) = doh_server().await;
        let main = main_of(&format!("http://{server}/dns-query"));
        for host in ["a.example", "b.example"] {
            assert_eq!(lookup(&main, host).await.unwrap(), [ip("203.0.113.9")]);
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        let error = lookup(&main, "missing.example").await.unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "all DNS requests failed, first error: expected status 200, got 404 from http://{server}/dns-query"
            )
        );
    }

    /// What the big public servers speak.
    #[tokio::test]
    async fn doh_queries_share_an_http2_connection() {
        let (server, accepted) = doh_h2_server().await;
        let main = main_of(&format!("https://{server}/dns-query#skip-cert-verify=true"));
        assert_eq!(
            lookup(&main, "a.example").await.unwrap(),
            [ip("203.0.113.9")]
        );
        let together = ["b.example", "c.example", "d.example"].map(|host| lookup(&main, host));
        for ips in futures_util::future::join_all(together).await {
            assert_eq!(ips.unwrap(), [ip("203.0.113.9")]);
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        // Its certificate is checked unless told otherwise.
        let error = lookup(
            &main_of(&format!("https://{server}/dns-query")),
            "a.example",
        )
        .await;
        let error = error.unwrap_err().to_string();
        assert!(error.contains("invalid peer certificate"), "{error}");
    }

    /// Regression: a server that retires a connection leaves the queries that
    /// were on their way unanswered, and so did we.
    ///
    /// mihomo compat: net/http repeats them on a new connection.
    #[tokio::test]
    async fn doh_queries_a_retiring_connection_did_not_take_are_repeated() {
        let (server, accepted) = retiring_doh_server(2).await;
        let main = main_of(&format!("https://{server}/dns-query#skip-cert-verify=true"));
        lookup(&main, "a.example").await.unwrap();
        // Only one of these gets its reply on the first connection.
        let together = ["b.example", "c.example", "d.example"].map(|host| lookup(&main, host));
        for ips in futures_util::future::join_all(together).await {
            assert_eq!(ips.unwrap(), [ip("203.0.113.9")]);
        }
        assert!(accepted.load(Ordering::SeqCst) > 1);
    }

    /// Regression: queries went on over a connection that led to nothing but
    /// errors, for as long as there were queries.
    ///
    /// mihomo compat: dns/doh.go ExchangeContext.
    #[tokio::test]
    async fn a_doh_server_that_fails_is_connected_to_anew() {
        let (server, accepted) = doh_server().await;
        let main = main_of(&format!("http://{server}/dns-query"));
        for (host, connections) in [("a.example", 1), ("missing.example", 1), ("b.example", 2)] {
            let _ = lookup(&main, host).await;
            settle().await; // The failure is followed by another attempt.
            assert!(accepted.load(Ordering::SeqCst) >= connections, "{host}");
        }
    }

    /// mihomo compat: Go's http.Client sends the credentials of a URL, and
    /// follows redirects.
    #[tokio::test]
    async fn doh_servers_may_ask_for_credentials_or_send_us_elsewhere() {
        use crate::resource::http::test_support::Server;
        use base64::Engine;

        let query = Query::new("a.example", TYPE_A).unwrap().with_id(0);
        let query = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query);
        let (server, _) = doh_server().await;
        let front = Server::start("").await;
        front.redirect_to(&format!("http://{server}/dns-query?dns={query}"));
        let host = format!("127.0.0.1:{}", front.port());

        let main = main_of(&format!("http://user:p%40ss@{host}/private"));
        assert_eq!(
            lookup(&main, "a.example").await.unwrap(),
            [ip("203.0.113.9")]
        );
        let request = &front.requests()[0];
        assert_eq!(request.uri, format!("/private?dns={query}")[..]);
        for (header, expected) in [
            ("host", &host[..]),
            ("accept", "application/dns-message"),
            ("authorization", "Basic dXNlcjpwQHNz"),
        ] {
            assert_eq!(request.headers[header], expected);
        }
    }

    #[test]
    fn resolv_conf_nameservers() {
        let config = "# made by netifd\nsearch lan\nnameserver 192.0.2.1\n nameserver ::1 \nnameserver nonsense\nnameserver\n";
        let expected: Vec<SocketAddr> =
            vec!["192.0.2.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()];
        assert_eq!(parse_resolv_conf(config), expected);
    }
}

/// Canned nameservers for the resolver tests.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use base64::Engine;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::time::timeout;

    use super::super::message::{skip_name, TYPE_A};
    use crate::transport::tls;

    /// A record owned by the question name: (type, TTL, RDATA).
    pub type Record = (u16, u32, Vec<u8>);

    /// The reply to `query` with the given header flags (the response code is
    /// their low nibble), answer records and authority records.
    pub fn reply(query: &[u8], flags: u16, answers: &[Record], authority: &[Record]) -> Vec<u8> {
        let question_end = skip_name(query, 12).unwrap() + 4;
        let mut message = query[..2].to_vec();
        message.extend_from_slice(&(0x8000 | flags).to_be_bytes());
        message.extend_from_slice(&[0, 1]);
        message.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        message.extend_from_slice(&(authority.len() as u16).to_be_bytes());
        message.extend_from_slice(&[0, 0]);
        message.extend_from_slice(&query[12..question_end]);
        for (rtype, ttl, rdata) in answers.iter().chain(authority) {
            message.extend_from_slice(&[0xc0, 0x0c]);
            message.extend_from_slice(&rtype.to_be_bytes());
            message.extend_from_slice(&[0, 1]);
            message.extend_from_slice(&ttl.to_be_bytes());
            message.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            message.extend_from_slice(rdata);
        }
        message
    }

    /// The reply to `query` with one address, good for a minute.
    pub fn address(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
        reply(query, 0, &[(TYPE_A, 60, ip.to_vec())], &[])
    }

    /// Answer each query that arrives on `socket` with `answer(query)`, or
    /// not at all if that is empty; returns its `ip:port`.
    pub fn serve_on(
        socket: UdpSocket,
        mut answer: impl FnMut(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> String {
        let addr = socket.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let reply = answer(&buf[..n]);
                if !reply.is_empty() {
                    let _ = socket.send_to(&reply, peer).await;
                }
            }
        });
        addr
    }

    /// Start a loopback UDP nameserver, see [`serve_on`].
    pub async fn nameserver(answer: impl FnMut(&[u8]) -> Vec<u8> + Send + 'static) -> String {
        serve_on(UdpSocket::bind("127.0.0.1:0").await.unwrap(), answer)
    }

    /// A [`nameserver`] that knows one address, and how often it was asked.
    pub async fn counting_nameserver(ip: [u8; 4]) -> (String, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let server = nameserver(move |q| {
            counter.fetch_add(1, Ordering::SeqCst);
            address(q, ip)
        })
        .await;
        (server, asked)
    }

    /// Start a loopback nameserver that truncates over UDP — its reply there
    /// is the TC bit and nothing else — and answers a query over TCP with
    /// `answer(query)`; returns its `ip:port`.
    pub async fn truncating_nameserver(
        answer: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> String {
        let (tcp, udp) = crate::common::listen::test_support::tcp_and_udp();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let query = read_framed(&mut stream).await.unwrap();
                write_framed(&mut stream, &answer(&query)).await;
            }
        });
        serve_on(udp, |q| reply(q, 0x0200, &[], &[]))
    }

    pub async fn read_framed(stream: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<Vec<u8>> {
        let mut message = vec![0u8; stream.read_u16().await? as usize];
        stream.read_exact(&mut message).await?;
        Ok(message)
    }

    pub async fn write_framed(stream: &mut (impl AsyncWriteExt + Unpin), message: &[u8]) {
        let len = (message.len() as u16).to_be_bytes();
        stream.write_all(&[&len, message].concat()).await.unwrap();
        stream.flush().await.unwrap();
    }

    /// Start a DNS-over-TLS server answering 203.0.113.9 for every name but
    /// `silent.…`, which it leaves unanswered. It closes a connection after
    /// `replies` replies. Returns its `ip:port` and the number of connections
    /// it accepted.
    pub async fn dot_server(replies: usize) -> (String, Arc<AtomicUsize>) {
        let acceptor = tls::test_support::acceptor(&[]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    for _ in 0..replies {
                        let Ok(query) = read_framed(&mut stream).await else {
                            return;
                        };
                        if query[13..].starts_with(b"silent") {
                            std::future::pending::<()>().await;
                        }
                        write_framed(&mut stream, &address(&query, [203, 0, 113, 9])).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, accepted)
    }

    /// What a DNS-over-HTTPS server says to a GET of `target` (RFC 8484):
    /// 203.0.113.9 for every name but `missing.…`, which is a 404.
    fn doh_answer(target: &str) -> (http::StatusCode, Vec<u8>) {
        let query = target.strip_prefix("/dns-query?dns=").unwrap();
        let query = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(query)
            .unwrap();
        assert_eq!(&query[..2], [0, 0]);
        match query[13] {
            b'm' => (http::StatusCode::NOT_FOUND, Vec::new()),
            _ => (http::StatusCode::OK, address(&query, [203, 0, 113, 9])),
        }
    }

    /// Start a DNS-over-HTTPS server that speaks HTTP/1.1 without TLS, see
    /// [`doh_answer`]. Returns its `ip:port` and the number of connections it
    /// accepted.
    pub async fn doh_server() -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut stream = tokio::io::BufReader::new(stream);
                    let mut request = String::new();
                    while let Ok(1..) = stream.read_line(&mut request).await {
                        if !request.ends_with("\r\n\r\n") {
                            continue;
                        }
                        let (status, body) = doh_answer(request.split(' ').nth(1).unwrap());
                        let head = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let response = [head.as_bytes(), &body].concat();
                        stream.write_all(&response).await.unwrap();
                        request.clear();
                    }
                });
            }
        });
        (addr, accepted)
    }

    /// A DNS-over-HTTPS server that closes each HTTP/2 connection after
    /// `replies` replies, whatever other queries have arrived by then.
    pub async fn retiring_doh_server(replies: usize) -> (String, Arc<AtomicUsize>) {
        let acceptor = tls::test_support::acceptor(&["h2"]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let stream = acceptor.accept(stream).await.unwrap();
                tokio::spawn(async move {
                    let mut connection = h2::server::handshake(stream).await.unwrap();
                    for _ in 0..replies {
                        let Some(Ok((request, mut respond))) = connection.accept().await else {
                            return;
                        };
                        let target = request.uri().path_and_query().unwrap();
                        let (_, body) = doh_answer(target.as_str());
                        let head = http::Response::new(());
                        let mut stream = respond.send_response(head, false).unwrap();
                        stream.send_data(body.into(), true).unwrap();
                    }
                    // The replies are sent, and more queries arrive meanwhile.
                    let closed = std::future::poll_fn(|cx| connection.poll_closed(cx));
                    let _ = timeout(Duration::from_millis(50), closed).await;
                    connection.abrupt_shutdown(h2::Reason::NO_ERROR);
                    let _ = std::future::poll_fn(|cx| connection.poll_closed(cx)).await;
                });
            }
        });
        (addr, accepted)
    }

    /// The same with HTTP/2 over TLS.
    pub async fn doh_h2_server() -> (String, Arc<AtomicUsize>) {
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let acceptor = tls::test_support::acceptor(&["h2"]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = |request: http::Request<hyper::body::Incoming>| async move {
                        let target = request.uri().path_and_query().unwrap();
                        let (status, body) = doh_answer(target.as_str());
                        http::Response::builder()
                            .status(status)
                            .body(axum::body::Body::from(body))
                    };
                    let service = hyper::service::service_fn(service);
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (addr, accepted)
    }
}
