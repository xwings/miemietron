pub mod cache;
mod dialer;
mod doh;
pub mod fakeip;
pub mod hosts;
mod message;
pub mod upstream;

use anyhow::Result;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex as TokioMutex;
use tokio::time::timeout;
use tracing::{debug, error, info};

use crate::common::addr::{any_of, is_global_unicast};
use crate::common::listen;
use crate::config::DnsConfig;
use crate::conn::ConnectionManager;
use crate::rules::filter::FilterEntry;
use crate::rules::geodata::Lookups;
use cache::Lru;
use fakeip::FakeIpPool;
use hosts::{Host, Hosts};
use message::{Message, Query, HOSTS_TTL, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_HTTPS, TYPE_SVCB};
use upstream::{Matchers, Upstream, Upstreams};

/// Hands out the resolver of the running config.
///
/// mihomo compat: whatever serves DNS reads the process-wide resolver that
/// executor.go updateDNS replaces on every reload. A task that outlives a
/// reload must therefore ask for the resolver per query instead of keeping
/// the `Arc<DnsResolver>` it was started with: that one's fake-ip pool is
/// not the pool connections are looked up in any more.
pub type ResolverProvider = Arc<dyn Fn() -> Arc<DnsResolver> + Send + Sync>;

/// Entries the ip→host mapping holds.
///
/// mihomo compat: dns/enhancer.go NewEnhancer — `lru.New(lru.WithSize(4096))`,
/// an LRU without an age limit: an entry lives until 4096 more recently used
/// ones push it out, however short the TTL of its record was.
const HOST_MAPPING_SIZE: usize = 4096;

pub struct DnsResolver {
    config: DnsConfig,
    upstreams: Upstreams,
    /// The pools of fake-ip mode, one per address family that has a range;
    /// none in the other modes.
    fakeip: Vec<FakeIpPool>,
    hosts: Arc<Hosts>,
    /// The rule engine's view of names and addresses, for the filters and
    /// policies that refer to it. Set after construction, once it is built.
    matchers: Matchers,
    /// Geosite codes from fake-ip-filter (e.g. "geosite:cn" → "cn").
    fakeip_geosite_codes: Vec<String>,
    /// Rule-provider names from fake-ip-filter (e.g. "rule-set:oc-cn-domain"
    /// → "oc-cn-domain"). mihomo config.go parseFakeIPRules.
    fakeip_ruleset_names: Vec<String>,
    /// See [`DnsResolver::set_fake_ip_rules`].
    fakeip_rules: Option<Box<dyn Fn(&str) -> bool + Send + Sync>>,
    /// Reverse IP→domain mapping for redir-host mode and traffic logging.
    /// Matches mihomo's dns/enhancer.go mapping LRU: it is populated ONLY from
    /// answers this resolver served to a DNS client (`serve`, i.e. mihomo's
    /// withMapping/withHosts middleware) — never from the internal
    /// rule-matching resolutions in `resolve_real_ip`, which would map shared
    /// CDN addresses to the last domain that resolved to them.
    ip_to_host: parking_lot::Mutex<Lru<IpAddr, String>>,
    /// See [`DnsResolver::set_ipv6`].
    ipv6: AtomicBool,
}

impl DnsResolver {
    pub async fn new(config: &DnsConfig) -> Result<Self> {
        Self::with_hosts(config, &HashMap::new()).await
    }

    /// Create a new resolver with an explicit hosts map (from config.hosts).
    pub async fn with_hosts(
        config: &DnsConfig,
        hosts: &HashMap<String, serde_yaml::Value>,
    ) -> Result<Self> {
        let hosts = Arc::new(Hosts::new(hosts, config.use_system_hosts)?);
        let upstreams = Upstreams::new(config, &hosts)?;

        let fakeip = match config.enable && config.enhanced_mode == "fake-ip" {
            true => fakeip::pools(config)?,
            false => Vec::new(),
        };

        // Extract the geosite: and rule-set: entries from fake-ip-filter for
        // bypass checking (the pool compiles the domain patterns).
        // e.g. "geosite:cn" means all domains in the GeoSite "cn" group should
        // bypass FakeIP and get real IP resolution instead;
        // "rule-set:oc-cn-domain" matches the domain rules of that rule
        // provider (mihomo config.go parseDomain).
        let mut fakeip_geosite_codes = Vec::new();
        let mut fakeip_ruleset_names = Vec::new();
        for entry in &config.fake_ip_filter {
            match FilterEntry::parse(entry) {
                FilterEntry::Geosite(codes) => {
                    fakeip_geosite_codes.extend(codes.iter().map(|code| code.to_lowercase()))
                }
                FilterEntry::RuleSet(names) => {
                    fakeip_ruleset_names.extend(names.iter().map(|name| name.to_string()))
                }
                FilterEntry::Domain(_) => {}
            }
        }
        if !fakeip_geosite_codes.is_empty() {
            info!("FakeIP bypass geosite codes: {:?}", fakeip_geosite_codes);
        }
        if !fakeip_ruleset_names.is_empty() {
            info!("FakeIP bypass rule-sets: {:?}", fakeip_ruleset_names);
        }

        Ok(Self {
            config: config.clone(),
            upstreams,
            fakeip,
            hosts,
            matchers: Matchers::default(),
            fakeip_geosite_codes,
            fakeip_ruleset_names,
            fakeip_rules: None,
            ip_to_host: parking_lot::Mutex::new(Lru::new(HOST_MAPPING_SIZE)),
            ipv6: AtomicBool::default(),
        })
    }

    /// Set a geosite checker function for `geosite:` entries of the fake-ip
    /// and fallback filters and of nameserver policies. Called after
    /// construction once the RuleEngine (with GeoSite.dat) is built.
    pub fn set_geosite_checker<F>(&mut self, checker: F)
    where
        F: Fn(&str, &str) -> bool + Send + Sync + 'static,
    {
        self.matchers.geosite = Some(Arc::new(checker));
    }

    /// Set a rule-set checker function for `rule-set:` entries of the fake-ip
    /// filter and of nameserver policies. Called after construction once the
    /// RuleEngine (with its rule providers) is built. The checker receives
    /// (domain, provider_name).
    pub fn set_ruleset_checker<F>(&mut self, checker: F)
    where
        F: Fn(&str, &str) -> bool + Send + Sync + 'static,
    {
        self.matchers.ruleset = Some(Arc::new(checker));
    }

    /// Set what decides about real addresses in place of the entries of the
    /// fake-ip filter, which are rules in `fake-ip-filter-mode: rule`.
    pub fn set_fake_ip_rules<F>(&mut self, keeps_real_ip: F)
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.fakeip_rules = Some(Box::new(keeps_real_ip));
    }

    /// Set the GeoIP checker of the fallback filter; it receives (address,
    /// country code), "lan" being a code.
    pub fn set_geoip_checker<F>(&mut self, checker: F)
    where
        F: Fn(&IpAddr, &str) -> bool + Send + Sync + 'static,
    {
        self.matchers.geoip = Some(Arc::new(checker));
    }

    /// Have `tunnel` carry the connections to nameservers that name a proxy or
    /// are to be reached by the rules. Until then those cannot be asked.
    pub fn connect_to(&self, tunnel: &Arc<ConnectionManager>) {
        self.upstreams.connect_to(tunnel);
    }

    /// The rule providers that `rule-set:` entries of the fake-ip filter and
    /// of nameserver policies refer to.
    pub fn rule_sets(&self) -> impl Iterator<Item = &str> {
        let filter = self.fakeip_ruleset_names.iter().map(String::as_str);
        filter.chain(self.upstreams.rule_sets())
    }

    /// What the filters and policies look up in the geo databases.
    pub fn geo_lookups(&self) -> Lookups {
        let mut lookups = self.upstreams.geo_lookups();
        if !self.fakeip.is_empty() {
            lookups
                .sites
                .extend(self.fakeip_geosite_codes.iter().cloned());
        }
        lookups
    }

    /// Check if a domain should bypass FakeIP (get real IP instead).
    ///
    /// mihomo compat: the filter-mode applies to the WHOLE matcher set —
    /// pattern entries, `geosite:` and `rule-set:` alike (config.go
    /// parseFakeIPRules builds one host matcher list; skipper.go inverts it
    /// for whitelist mode). Blacklist: matched domains bypass; whitelist:
    /// only matched domains get fake IPs, everything else bypasses.
    fn should_bypass_fakeip(&self, domain: &str) -> bool {
        // They all have the same filter.
        let Some(pool) = self.fakeip.first() else {
            return false;
        };
        if let Some(keeps_real_ip) = &self.fakeip_rules {
            return keeps_real_ip(domain);
        }

        // Pattern entries (*.lan, +.qq.com, etc.), then "geosite:cn", then
        // "rule-set:oc-cn-domain".
        let matched = pool.filter_matches(domain)
            || self
                .fakeip_geosite_codes
                .iter()
                .any(|code| self.matchers.in_geosite(domain, code))
            || self
                .fakeip_ruleset_names
                .iter()
                .any(|name| self.matchers.in_ruleset(domain, name));

        if pool.is_whitelist() {
            !matched
        } else {
            matched
        }
    }

    /// Answer a question the way the DNS server does.
    ///
    /// mihomo compat: dns/middleware.go newHandler — withHosts, withFakeIP,
    /// withMapping and withResolver, composed in that order. This is
    /// withHosts: an entry answers both address families, with nothing for
    /// the one it has no address of, and is recorded for reverse lookups; an
    /// alias is answered with a CNAME record and what its target gets.
    async fn serve(&self, query: &Query) -> Result<Message> {
        let name = &query.domain;
        if !self.config.use_hosts || !query.is_ip_request() {
            return self.serve_unpinned(query).await;
        }
        if query.qtype == TYPE_CNAME {
            return match self.hosts.alias(name) {
                Some(target) => Message::alias(query, target, None),
                None => self.serve_unpinned(query).await,
            };
        }
        match self.hosts.search(name) {
            Some(Host::Ips(mut ips)) => {
                ips.retain(|ip| ip.is_ipv4() == (query.qtype == TYPE_A));
                for ip in &ips {
                    self.record_ip_mapping(*ip, name);
                }
                Ok(Message::new(query, 0, &ips, HOSTS_TTL))
            }
            Some(Host::Alias(target)) => {
                let renamed = Query::new(&target, query.qtype)?;
                let reply = self.serve_unpinned(&renamed).await?;
                Message::alias(query, &target, Some(&reply))
            }
            None => self.serve_unpinned(query).await,
        }
    }

    /// Answer a question `hosts` has nothing on: with a fake IP, or from the
    /// nameservers in redir-host mode and for names the fake-ip filter skips
    /// (*.lan, geosite:cn, NTP servers, ...).
    ///
    /// The TTL of a real answer is the nameserver's, counted down while it is
    /// cached; only fake IPs get a synthetic one. A fixed TTL for real answers
    /// would make clients pin a CDN address far longer than the CDN intends:
    /// they would keep dialing an edge that has since stopped serving the name
    /// (connection reset / certificate for another host).
    async fn serve_unpinned(&self, query: &Query) -> Result<Message> {
        let name = &query.domain;
        // mihomo compat: middleware.go newHandler composes withFakeIP BEFORE
        // withResolver, so the fake-ip pool is consulted ahead of the
        // resolver's cache and is the only authority for names the filter
        // does not skip. A cache-first order would hand out the real IPs
        // rules had looked up, and fake-ip would silently stop applying to
        // every domain that ever matched an IP rule.
        let is_faked = matches!(query.qtype, TYPE_A | TYPE_AAAA | TYPE_SVCB | TYPE_HTTPS);
        if !self.fakeip.is_empty() && is_faked && !self.should_bypass_fakeip(name) {
            // A family without a range gets nothing, nor does an SVCB/HTTPS
            // question, so that clients fall back to the addresses.
            let pool = self.fakeip.iter().find(|pool| match query.qtype {
                TYPE_A => !pool.is_ipv6(),
                // mihomo compat: enhancer.go NewEnhancer.
                TYPE_AAAA => pool.is_ipv6() && self.config.ipv6,
                _ => false,
            });
            let ip = pool.map(|pool| pool.allocate(name));
            let ttl = self.config.fake_ip_ttl.max(1);
            return Ok(Message::new(query, 0, ip.as_slice(), ttl));
        }

        // mihomo compat: middleware.go withResolver — "return a empty AAAA msg
        // when ipv6 disabled".
        if query.qtype == TYPE_AAAA && !self.config.ipv6 {
            return Ok(Message::empty(query));
        }

        let reply = self.upstreams.main.exchange(query, &self.matchers).await?;
        // mihomo compat: withMapping() records every address answered to a
        // client, whether the resolver had the answer cached or not. In
        // fake-ip mode `fake-ip-disable-mapping` leaves it out (newHandler).
        let is_mapped = self.fakeip.is_empty() || !self.config.fake_ip_disable_mapping;
        if query.is_ip_request() && is_mapped {
            for ip in reply.ips() {
                self.record_ip_mapping(ip, name);
            }
        }
        Ok(reply)
    }

    /// Put a question to the resolver itself — its cache and its nameservers,
    /// past hosts and fake-ip — and return the raw reply.
    ///
    /// mihomo compat: hub/route/dns.go queryDNS, which exchanges the message
    /// with `resolver.DefaultResolver`.
    pub async fn query(&self, domain: &str, qtype: u16) -> Result<Vec<u8>> {
        let query = Query::new(domain, qtype)?;
        let reply = self.upstreams.main.exchange(&query, &self.matchers).await?;
        Ok(reply.as_bytes().to_vec())
    }

    /// Resolve a domain to a REAL IP, never a FakeIP.
    ///
    /// mihomo compat: tunnel.go `match()` calls `resolver.ResolveIP()` on
    /// demand when a rule needs the destination IP (GEOIP / IP-CIDR /
    /// IP-SUFFIX / IP-ASN without `no-resolve`) but the connection only carries
    /// a domain — `preHandleMetadata` blanked the FakeIP from `dst_ip`. Without
    /// this, `GEOIP,CN,DIRECT` can never match domain traffic under fake-ip and
    /// domestic connections leak through the proxy catch-all.
    ///
    /// It goes through the Resolver's own cache and never reaches the
    /// enhancer mapping — only the DNS *server* middleware (withMapping /
    /// withHosts) populates ip→host. Recording here would map every CDN
    /// address to whichever domain resolved to it last, and preHandleMetadata
    /// would then rewrite an unrelated connection's host to that domain (wrong
    /// SNI → wrong certificate).
    pub async fn resolve_real_ip(&self, domain: &str) -> Result<IpAddr> {
        let ips = self.lookup(&self.upstreams.main, domain).await?;
        any_of(&ips).ok_or_else(|| anyhow::anyhow!("couldn't find ip: {domain}"))
    }

    /// Resolve the host of a proxy server.
    ///
    /// mihomo compat: hub/executor/executor.go updateDNS — the resolver for
    /// proxy server hosts is the dedicated one only when
    /// `proxy-server-nameserver` is configured, and that one knows nothing
    /// but those servers and `proxy-server-nameserver-policy` (dns/resolver.go
    /// NewResolver): no fall-through to other nameservers. Otherwise it is
    /// the main resolver — `nameserver-policy`, `nameserver`, `fallback` —
    /// like any other lookup. `default-nameserver` is never asked: it only
    /// bootstraps the hostnames of nameservers. Whatever the nameservers
    /// answer is used as is.
    pub async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>> {
        let upstream = self.upstreams.proxy_server.as_ref();
        self.lookup(upstream.unwrap_or(&self.upstreams.main), host)
            .await
    }

    /// Resolve a host DIRECT dials: through `direct-nameserver` when it is
    /// configured, else like any other name.
    ///
    /// mihomo compat: adapter/outbound/direct.go — `DirectHostResolver`.
    pub async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>> {
        let upstream = self.upstreams.direct.as_ref();
        self.lookup(upstream.unwrap_or(&self.upstreams.main), host)
            .await
    }

    /// Whether DIRECT has nameservers of its own.
    pub fn has_direct_nameserver(&self) -> bool {
        self.upstreams.direct.is_some()
    }

    /// The addresses of a host, at least one: those it is pinned to, else the
    /// nameservers' answer.
    ///
    /// mihomo compat: component/resolver/resolver.go LookupIPWithResolver.
    async fn lookup(&self, upstream: &Arc<Upstream>, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        if let Some(ips) = self.hosts.ips(host) {
            return Ok(ips);
        }
        // mihomo compat: dns/resolver.go LookupIP — 0 stands for the default.
        let ipv6_timeout = self.ipv6().then(|| match self.config.ipv6_timeout {
            0 => Duration::from_millis(100),
            ms => Duration::from_millis(ms),
        });
        upstream.lookup(host, &self.matchers, ipv6_timeout).await
    }

    /// Whether names are looked up for IPv6 addresses.
    pub fn ipv6(&self) -> bool {
        self.ipv6.load(Ordering::Relaxed)
    }

    /// Set the general `ipv6`; that of `dns` is about what clients are told.
    ///
    /// mihomo compat: component/resolver/resolver.go `DisableIPv6`.
    pub fn set_ipv6(&self, enabled: bool) {
        self.ipv6.store(enabled, Ordering::Relaxed);
    }

    /// The `hosts` entries.
    pub fn hosts(&self) -> &Hosts {
        &self.hosts
    }

    /// Reverse-lookup: given an IP, return the original domain.
    ///
    /// mihomo compat: matches enhancer.go FindHostByIP() — checks FakeIP pool
    /// first (authoritative for FakeIP range), then the general ip_to_host
    /// mapping (for redir-host mode + real IP logging).
    pub fn reverse_lookup(&self, ip: &IpAddr) -> Option<String> {
        // Check FakeIP pool first (authoritative for FakeIP range)
        let faked = self.fakeip.iter().find_map(|pool| pool.lookup_domain(ip));
        // Check the general IP→host mapping (for redir-host mode + logging)
        faked.or_else(|| self.ip_to_host.lock().get(ip).cloned())
    }

    /// mihomo compat: withMapping() in dns/middleware.go.
    fn record_ip_mapping(&self, ip: IpAddr, domain: &str) {
        // mihomo compat: enhancer.go NewEnhancer — there is no mapping to
        // write to in this mode.
        if self.config.enhanced_mode == "normal" {
            return;
        }
        // mihomo compat: withMapping skips answers that are not global unicast
        // (`if !ip.IsGlobalUnicast() { continue }`) — an ad-blocking upstream
        // that answers 0.0.0.0/127.0.0.1 must not claim the reverse mapping for
        // those addresses and rewrite unrelated connections' hosts.
        if !is_global_unicast(&ip) {
            return;
        }
        self.ip_to_host.lock().insert(ip, domain.to_string());
    }

    /// Manually insert an IP→domain mapping.
    /// mihomo compat: sniffer's InsertHostByIP hook; not yet wired.
    #[allow(dead_code)]
    pub fn insert_host_by_ip(&self, ip: IpAddr, host: &str) {
        self.record_ip_mapping(ip, host);
    }

    /// Check if an IP is a fake IP.
    /// mihomo compat: enhancer.go IsFakeIP — the gateway (the TUN device
    /// address) and the broadcast address of the range are NOT fake IPs.
    pub fn is_fake_ip(&self, ip: &IpAddr) -> bool {
        self.fakeip.iter().any(|pool| pool.is_fake_ip(ip))
    }

    /// Forget the answers of the nameservers. Clients go on using the
    /// addresses they were given, whose names stay known.
    ///
    /// mihomo compat: dns/resolver.go ClearCache.
    pub fn flush_cache(&self) {
        self.upstreams.clear_cache();
    }

    /// Flush the FakeIP pool.
    pub fn flush_fakeip(&self) {
        self.fakeip.iter().for_each(FakeIpPool::clear);
    }

    /// Carry cached state over from the previous resolver on config reload.
    ///
    /// mihomo compat: dns/enhancer.go `PatchFrom` (called from executor.go
    /// updateDNS — "reuse cache of old host mapper") clones the fake-ip pool
    /// store and the ip→host mapping into the new enhancer so client-cached
    /// fake IPs stay valid across reloads instead of being reassigned to
    /// other domains from offset zero.
    pub fn patch_from(&self, old: &DnsResolver) {
        for pool in &self.fakeip {
            let same_family = |old: &&FakeIpPool| old.is_ipv6() == pool.is_ipv6();
            if let Some(old) = old.fakeip.iter().find(same_family) {
                pool.clone_from(old);
            }
        }
        // LruCache.CloneTo overwrites the target mapping wholesale.
        let mapping = old.ip_to_host.lock().clone();
        *self.ip_to_host.lock() = mapping;
    }

    /// Save FakeIP mappings to files in the directory `dir`.
    pub fn save_fakeip(&self, dir: &Path) -> Result<()> {
        let mut pools = self.fakeip.iter();
        pools.try_for_each(|pool| pool.save(&dir.join(pool.file_name())))
    }

    /// Load FakeIP mappings from files in the directory `dir`.
    pub fn load_fakeip(&self, dir: &Path) -> Result<()> {
        let mut pools = self.fakeip.iter();
        pools.try_for_each(|pool| pool.load(&dir.join(pool.file_name())))
    }
}

/// The largest reply to a hijacked UDP query (mihomo
/// `resolver.SafeDnsPacketSize`: "safe size which is 1232 from
/// https://dnsflagday.net/2020/, so 2048 is enough").
pub const SAFE_DNS_PACKET_SIZE: usize = 2048;

/// Process a raw DNS query packet and produce a raw DNS response packet.
///
/// Shared by the embedded UDP/TCP DNS servers and the TUN dns-hijack path
/// (mihomo `resolver.RelayDnsPacket`): a hijacked query is answered by the
/// internal resolver rather than being forwarded to its original destination.
/// `udp_size_limit` is `None` for a query that came over TCP; over UDP the
/// reply is cut down to the smaller of it and the size the client advertises.
/// Returns `None` if the query can't be parsed.
pub async fn process_dns_query(
    data: &[u8],
    resolver: &DnsResolver,
    udp_size_limit: Option<usize>,
) -> Option<Vec<u8>> {
    let query = Query::parse(data)?;
    Some(match resolver.serve(&query).await {
        Ok(reply) => reply.reply_to(&query, udp_size_limit),
        Err(e) => {
            debug!(
                "[DNS Server] Exchange {} (type {}) failed: {}",
                query.domain, query.qtype, e
            );
            Message::servfail(&query)
        }
    })
}

/// The resolver a listener answers from: read for every query and replaced on
/// reload, so replies always come from the running config's resolver and its
/// fake-ip pool.
type Service = Arc<parking_lot::RwLock<Arc<DnsResolver>>>;

/// The embedded DNS listener (mihomo dns/server.go `server` and `address`).
struct Listener {
    address: String,
    service: Service,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// The listener of the running config, if it has one.
static SERVER: TokioMutex<Option<Listener>> = TokioMutex::const_new(None);

/// Start, re-bind or stop the DNS listener to match `config`, answering from
/// `resolver` — the resolver built from that config.
///
/// mihomo compat: hub/executor/executor.go updateDNS → dns/server.go
/// ReCreateServer, at boot and on every reload.
pub async fn recreate_server(config: &DnsConfig, resolver: Arc<DnsResolver>) {
    let (addr, service) = if config.enable {
        (config.listen.as_str(), Some(resolver))
    } else {
        ("", None)
    };
    recreate_listener(&mut *SERVER.lock().await, addr, service).await;
}

/// mihomo compat: dns/server.go ReCreateServer — an unchanged address keeps
/// the sockets and only swaps the resolver in (`SetService`); anything else
/// stops the listener and, given an address and a resolver, binds anew. So does
/// one that lacks a socket: the port may be free by now. mihomo would have to
/// be restarted.
async fn recreate_listener(
    server: &mut Option<Listener>,
    addr: &str,
    service: Option<Arc<DnsResolver>>,
) {
    if let (Some(running), Some(service)) = (server.as_ref(), service.as_ref()) {
        if running.address == addr && running.tasks.len() == 2 {
            *running.service.write() = service.clone();
            return;
        }
    }

    if let Some(running) = server.take() {
        for task in running.tasks {
            task.abort();
            // A socket closes with its task: wait, so that a re-bind of the
            // same port finds it free.
            let _ = task.await;
        }
    }

    let Some(service) = service else {
        return;
    };
    if addr.is_empty() {
        return;
    }
    let bind_addr = match listen::address(addr) {
        Ok(bind_addr) => bind_addr,
        Err(e) => {
            error!("Start DNS server error: {}", e);
            return;
        }
    };
    // mihomo compat: ReCreateServer listens on nothing for port "0".
    if bind_addr.port() == 0 {
        return;
    }

    let service: Service = Arc::new(parking_lot::RwLock::new(service));
    let mut tasks = Vec::new();
    match listen::UdpServer::bind(bind_addr) {
        Ok(socket) => {
            if let Ok(local) = socket.local_addr() {
                info!("DNS server(UDP) listening at: {}", local);
            }
            tasks.push(tokio::spawn(run_dns_udp_server(socket, service.clone())));
        }
        Err(e) => error!("Start DNS server(UDP) error: {}", e),
    }
    match listen::tcp(bind_addr) {
        Ok(listener) => {
            if let Ok(local) = listener.local_addr() {
                info!("DNS server(TCP) listening at: {}", local);
            }
            tasks.push(tokio::spawn(run_dns_tcp_server(listener, service.clone())));
        }
        Err(e) => error!("Start DNS server(TCP) error: {}", e),
    }
    *server = Some(Listener {
        address: addr.to_string(),
        service,
        tasks,
    });
}

/// DNS-over-UDP server: answers each datagram in its own task.
async fn run_dns_udp_server(socket: listen::UdpServer, service: Service) {
    // Replies come back through a channel so that this task alone holds the
    // socket: stopping the listener releases the port at once, whatever
    // queries are still in flight.
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel(64);
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                let (n, exchange) = match received {
                    Ok(v) => v,
                    Err(e) => {
                        error!("DNS UDP recv error: {}", e);
                        continue;
                    }
                };

                let data = buf[..n].to_vec();
                let resolver = service.read().clone();
                let reply_tx = reply_tx.clone();

                tokio::spawn(async move {
                    // mihomo compat: server.go ServeDNS — the reply is fitted
                    // into the client's advertised buffer size, nothing less.
                    match process_dns_query(&data, &resolver, Some(usize::MAX)).await {
                        Some(response) => {
                            let _ = reply_tx.send((response, exchange)).await;
                        }
                        None => {
                            debug!("Failed to parse DNS query (UDP)");
                        }
                    }
                });
            }
            Some((response, exchange)) = reply_rx.recv() => {
                let _ = socket.reply(&response, &exchange).await;
            }
        }
    }
}

/// DNS-over-TCP server: answers each connection in its own task.
async fn run_dns_tcp_server(listener: TcpListener, service: Service) {
    loop {
        let (stream, peer) = listen::accept(&listener).await;
        let service = service.clone();
        tokio::spawn(async move {
            let resolver = || service.read().clone();
            let served = serve_stream(stream, resolver, TCP_FIRST_QUERY, TCP_NEXT_QUERY);
            if let Err(e) = served.await {
                debug!("DNS TCP connection from {} error: {}", peer, e);
            }
        });
    }
}

/// How long a client of the DNS server may take for its first query, and for
/// each one after a reply.
///
/// mihomo compat: github.com/miekg/dns server.go `dnsTimeout` and
/// `tcpIdleTimeout`.
const TCP_FIRST_QUERY: Duration = Duration::from_secs(2);
const TCP_NEXT_QUERY: Duration = Duration::from_secs(8);

/// Answer the queries that come over a stream, each after its length in two
/// bytes (RFC 1035 section 4.2.2), until the client closes it or takes longer
/// than allowed for the `first` or the `next` one.
///
/// The connection may outlive a reload, so `resolver` gives the resolver of
/// the moment.
pub async fn serve_stream(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    resolver: impl Fn() -> Arc<DnsResolver>,
    first: Duration,
    next: Duration,
) -> Result<()> {
    let mut patience = first;
    while let Some(query) = timeout(patience, read_query(&mut stream)).await?? {
        patience = next;
        let Some(reply) = process_dns_query(&query, &resolver(), None).await else {
            debug!("Failed to parse DNS query (TCP)");
            continue;
        };
        // In one piece: the second of two small writes would wait for the
        // client to acknowledge the first.
        let len = (reply.len() as u16).to_be_bytes();
        let framed = [&len, reply.as_slice()].concat();
        timeout(patience, stream.write_all(&framed)).await??;
    }
    Ok(())
}

/// The next query, or nothing at the end of the stream.
async fn read_query(stream: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Option<Vec<u8>>> {
    let len = match stream.read_u16().await {
        Ok(0) => return Ok(None),
        Ok(len) => len,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut query = vec![0; len.into()];
    stream.read_exact(&mut query).await?;
    Ok(Some(query))
}

#[cfg(test)]
mod tests {
    use super::message::skip_name;
    use super::upstream::test_support::{
        counting_nameserver, nameserver, reply, truncating_nameserver,
    };
    use super::*;
    use crate::common::listen::test_support::free_addr;
    use futures_util::FutureExt;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::AtomicUsize;
    use tokio::net::UdpSocket;

    /// A nameserver every lookup fails with.
    const NO_NAMESERVER: &str = "dhcp://eth0";

    /// Helper: redir-host mode with one nameserver.
    fn redir_host(nameserver: &str) -> DnsConfig {
        DnsConfig {
            enable: true,
            nameserver: vec![nameserver.to_string()],
            ..Default::default()
        }
    }

    /// Helper: fake-ip mode over 198.18.0.0/16 with an empty filter.
    fn fake_ip(nameserver: &str) -> DnsConfig {
        DnsConfig {
            enhanced_mode: "fake-ip".to_string(),
            fake_ip_range: "198.18.0.0/16".to_string(),
            fake_ip_filter: Vec::new(),
            ..redir_host(nameserver)
        }
    }

    /// Helper: the resolver of a config, with the YAML `hosts`.
    fn resolver(config: DnsConfig, hosts: &str) -> DnsResolver {
        DnsResolver::with_hosts(&config, &serde_yaml::from_str(hosts).unwrap())
            .now_or_never()
            .expect("building a resolver waits for nothing")
            .unwrap()
    }

    /// Helper: create a minimal DnsResolver for testing (no FakeIP, no upstream).
    fn test_resolver() -> DnsResolver {
        resolver(redir_host(NO_NAMESERVER), "{}")
    }

    /// Helper: fake-ip resolver over the given range with an empty filter.
    fn fakeip_resolver_over(range: &str) -> DnsResolver {
        let config = DnsConfig {
            fake_ip_range: range.to_string(),
            ..fake_ip(NO_NAMESERVER)
        };
        resolver(config, "{}")
    }

    /// Helper: fake-ip resolver over 198.18.0.0/16 with an empty filter.
    fn fakeip_test_resolver() -> DnsResolver {
        fakeip_resolver_over("198.18.0.0/16")
    }

    /// Helper: what the DNS server has for a question.
    async fn serve(resolver: &DnsResolver, domain: &str, qtype: u16) -> Message {
        let query = Query::new(domain, qtype).unwrap();
        resolver.serve(&query).await.unwrap()
    }

    /// Helper: a client query, with an EDNS0 OPT record of the given
    /// (UDP payload size, DO bit) if any.
    fn client_query(domain: &str, qtype: u16, edns0: Option<(u16, bool)>) -> Vec<u8> {
        let mut query = Query::new(domain, qtype).unwrap().with_id(0x1234);
        if let Some((size, dnssec_ok)) = edns0 {
            query[11] = 1;
            query.extend_from_slice(&[0, 0, 41]); // Root name, OPT
            query.extend_from_slice(&size.to_be_bytes());
            query.extend_from_slice(&[0, 0, if dnssec_ok { 0x80 } else { 0 }, 0, 0, 0]);
        }
        query
    }

    /// Helper: the (UDP payload size, DO bit) of the OPT record that ends a
    /// reply, if it has one.
    fn edns0(reply: &[u8]) -> Option<(u16, bool)> {
        if reply[10..12] == [0, 0] {
            return None;
        }
        let opt = &reply[reply.len() - 11..];
        assert_eq!(&opt[..3], [0, 0, 41]);
        Some((u16::from_be_bytes([opt[3], opt[4]]), opt[7] & 0x80 != 0))
    }

    /// Helper: the response code and the answer addresses of a reply built by
    /// `process_dns_query`.
    fn decode(reply: &[u8]) -> (u8, Vec<IpAddr>) {
        let mut pos = skip_name(reply, 12).unwrap() + 4;
        let mut ips = Vec::new();
        for _ in 0..u16::from_be_bytes([reply[6], reply[7]]) {
            let rdlen = u16::from_be_bytes([reply[pos + 10], reply[pos + 11]]) as usize;
            let rdata = &reply[pos + 12..pos + 12 + rdlen];
            ips.push(match <[u8; 4]>::try_from(rdata) {
                Ok(v4) => IpAddr::from(v4),
                Err(_) => IpAddr::from(<[u8; 16]>::try_from(rdata).unwrap()),
            });
            pos += 12 + rdlen;
        }
        (reply[3] & 0x0f, ips)
    }

    /// Helper: ask the listener at `server` over UDP for the A record of `domain`.
    async fn ask_udp(server: SocketAddr, domain: &str) -> IpAddr {
        let socket = UdpSocket::bind((server.ip(), 0)).await.unwrap();
        let query = client_query(domain, TYPE_A, None);
        socket.send_to(&query, server).await.unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf))
            .await
            .expect("the listener answers")
            .unwrap();
        decode(&buf[..n]).1[0]
    }

    /// Helper: ask the listener at `server` over TCP for the A record of `domain`.
    async fn ask_tcp(stream: &mut tokio::net::TcpStream, domain: &str) -> IpAddr {
        let query = client_query(domain, TYPE_A, None);
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&query).await.unwrap();
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await.unwrap();
        let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut reply).await.unwrap();
        decode(&reply).1[0]
    }

    /// mihomo compat: middleware.go withFakeIP, enhancer.go — a pool per
    /// address family, and nothing for a family without one.
    #[tokio::test]
    async fn each_address_family_has_fake_ips_of_its_own() {
        let config = |range: &str, range6: Option<&str>| DnsConfig {
            fake_ip_range: range.to_string(),
            fake_ip_range6: range6.map(str::to_string),
            fake_ip_filter: vec!["real.example".to_string()],
            ipv6: true,
            ..fake_ip(NO_NAMESERVER)
        };
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        let both = config("198.18.0.1/16", Some("fd00::1/64"));
        let r = resolver(both.clone(), "{}");
        for (qtype, expected) in [
            (TYPE_A, vec![ip("198.18.0.4")]),
            (TYPE_AAAA, vec![ip("fd00::4")]),
            (TYPE_HTTPS, vec![]),
        ] {
            assert_eq!(serve(&r, "a.example", qtype).await.ips(), expected);
        }
        let query = Query::new("real.example", TYPE_AAAA).unwrap();
        assert!(r.serve(&query).await.is_err(), "asks the nameserver");
        // With `ipv6: false` clients hear of no IPv6 addresses, fake ones
        // included.
        let without_ipv6 = DnsConfig {
            ipv6: false,
            ..both.clone()
        };
        let reply = serve(&resolver(without_ipv6, "{}"), "a.example", TYPE_AAAA).await;
        assert!(reply.ips().is_empty());

        // Both survive a reload and a restart.
        let reloaded = resolver(both.clone(), "{}");
        reloaded.patch_from(&r);
        let dir = tempfile::tempdir().unwrap();
        r.save_fakeip(dir.path()).unwrap();
        let restarted = resolver(both, "{}");
        restarted.load_fakeip(dir.path()).unwrap();
        for r in [r, reloaded, restarted] {
            for address in [ip("198.18.0.4"), ip("fd00::4")] {
                assert!(r.is_fake_ip(&address));
                assert_eq!(r.reverse_lookup(&address).as_deref(), Some("a.example"));
            }
            r.flush_fakeip();
            assert_eq!(r.reverse_lookup(&ip("fd00::4")), None);
        }

        let only_6 = resolver(config("", Some("fd00::1/64")), "{}");
        assert!(serve(&only_6, "a.example", TYPE_A).await.ips().is_empty());
        for (range, range6) in [("", None), ("fd00::/64", None), ("", Some("198.18.0.0/16"))] {
            let config = config(range, range6);
            assert!(
                DnsResolver::new(&config).await.is_err(),
                "{range} {range6:?}"
            );
        }
    }

    /// Regression: `fake-ip-filter-mode: rule` was ignored, so that every name
    /// got a fake IP.
    #[test]
    fn rules_may_say_which_names_keep_their_addresses() {
        let mut r = fakeip_test_resolver();
        assert!(!r.should_bypass_fakeip("nas.lan"));
        r.set_fake_ip_rules(|domain| domain == "nas.lan");
        assert!(r.should_bypass_fakeip("nas.lan"));
        assert!(!r.should_bypass_fakeip("a.example"));
    }

    /// Regression: only IPv4 addresses were asked for, so a host that has none
    /// could not be reached at all, and one with both not by IPv6.
    ///
    /// mihomo compat: dns/resolver.go LookupIP, resolver.go `DisableIPv6`.
    #[tokio::test]
    async fn a_host_without_ipv4_addresses_is_reached_by_ipv6() {
        let (v4, v6) = ([203, 0, 113, 9], "2001:db8::9".parse::<Ipv6Addr>().unwrap());
        let server = nameserver(move |q| {
            let query = Query::parse(q).unwrap();
            match (query.domain.as_ref(), query.qtype) {
                ("slow.example", TYPE_AAAA) => Vec::new(),
                (_, TYPE_AAAA) => reply(q, 0, &[(TYPE_AAAA, 60, v6.octets().to_vec())], &[]),
                ("six.example", _) => reply(q, 0, &[], &[]),
                ("refused.example", _) => reply(q, 5, &[], &[]),
                _ => reply(q, 0, &[(TYPE_A, 60, v4.to_vec())], &[]),
            }
        })
        .await;
        let r = resolver(redir_host(&server), "{}");
        let error = r.resolve_direct("six.example").await.unwrap_err();
        assert_eq!(error.to_string(), "couldn't find ip: six.example");

        r.set_ipv6(true);
        for (host, ips) in [
            ("six.example", vec![IpAddr::from(v6)]),
            ("refused.example", vec![v6.into()]),
            ("both.example", vec![v4.into(), v6.into()]),
            // IPv6 addresses that take their time are done without.
            ("slow.example", vec![v4.into()]),
        ] {
            let started = std::time::Instant::now();
            assert_eq!(r.resolve_direct(host).await.unwrap(), ips, "{host}");
            assert!(started.elapsed() < upstream::DNS_TIMEOUT, "{host}");
        }
        assert_eq!(r.resolve_real_ip("six.example").await.unwrap(), v6);
        // Where one address is enough it is the IPv4 one.
        assert_eq!(
            r.resolve_real_ip("both.example").await.unwrap(),
            IpAddr::from(v4)
        );
    }

    /// Regression: a client that stopped asking kept its connection for good.
    ///
    /// mihomo compat: github.com/miekg/dns server.go serveTCPConn.
    #[tokio::test]
    async fn an_idle_dns_connection_ends() {
        let r = Arc::new(resolver(
            redir_host(NO_NAMESERVER),
            "{nas.lan: 192.168.1.2}",
        ));
        let (mut client, server) = tokio::io::duplex(1024);
        let (first, next) = (Duration::from_secs(5), Duration::from_millis(50));
        let served = tokio::spawn(serve_stream(server, move || r.clone(), first, next));

        let query = client_query("nas.lan", TYPE_A, None);
        for _ in 0..2 {
            client.write_u16(query.len() as u16).await.unwrap();
            client.write_all(&query).await.unwrap();
            let mut reply = vec![0; client.read_u16().await.unwrap().into()];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(decode(&reply).1, [IpAddr::from([192, 168, 1, 2])]);
        }
        // The next one takes too long.
        let ended = timeout(Duration::from_secs(5), served).await;
        assert!(ended.expect("ends by itself").unwrap().is_err());
    }

    /// Regression: the listener kept answering from the resolver it was
    /// started with, so after a config reload new names got fake IPs from the
    /// OLD pool while connections looked them up in the NEW one — a miss, and
    /// the flow was dropped.
    ///
    /// mihomo compat: executor.go updateDNS → dns/server.go ReCreateServer —
    /// the same address keeps the sockets and swaps the service
    /// (`SetService`), a changed one re-binds, disabled DNS stops listening.
    #[tokio::test]
    async fn listener_answers_from_the_resolver_of_the_latest_reload() {
        let boot = Arc::new(fakeip_resolver_over("198.18.0.0/16"));
        let reloaded = Arc::new(fakeip_resolver_over("10.10.0.0/16"));
        let mut server = None;

        let addr = free_addr();
        recreate_listener(&mut server, &addr.to_string(), Some(boot.clone())).await;
        assert!(boot.is_fake_ip(&ask_udp(addr, "before.example.com").await));
        // A TCP connection opened before the reload...
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert!(boot.is_fake_ip(&ask_tcp(&mut tcp, "before.example.com").await));

        // Reload with an unchanged `dns.listen`: same sockets, new resolver.
        recreate_listener(&mut server, &addr.to_string(), Some(reloaded.clone())).await;
        let ip = ask_udp(addr, "after.example.com").await;
        assert!(reloaded.is_fake_ip(&ip), "{ip} is not from the new pool");
        assert_eq!(
            reloaded.reverse_lookup(&ip).as_deref(),
            Some("after.example.com")
        );
        // ...is answered from the new resolver as well.
        assert!(reloaded.is_fake_ip(&ask_tcp(&mut tcp, "after-tcp.example.com").await));

        // Reload with a changed `dns.listen`: the old port is released, the
        // new one answers.
        let moved = free_addr();
        recreate_listener(&mut server, &moved.to_string(), Some(reloaded.clone())).await;
        assert!(reloaded.is_fake_ip(&ask_udp(moved, "moved.example.com").await));
        drop(UdpSocket::bind(addr).await.expect("old UDP port released"));
        drop(
            TcpListener::bind(addr)
                .await
                .expect("old TCP port released"),
        );

        // A host-less address listens on every address of the system, and so
        // does the IPv4 wildcard.
        for host in ["", "0.0.0.0"] {
            let any = format!("{host}:{}", addr.port());
            recreate_listener(&mut server, &any, Some(reloaded.clone())).await;
            for ip in ["127.0.0.1", "::1"] {
                let at = SocketAddr::new(ip.parse().unwrap(), addr.port());
                assert!(reloaded.is_fake_ip(&ask_udp(at, "any.example.com").await));
            }
        }

        // Port 0, or DNS disabled: the listener stops.
        for (none, service) in [(":0", Some(reloaded.clone())), ("", None)] {
            recreate_listener(&mut server, none, service).await;
            assert!(server.is_none());
        }
        drop(UdpSocket::bind(addr).await.expect("UDP port released"));
    }

    /// Regression: a port that was taken at the start was never tried again,
    /// however often the config was reloaded.
    #[tokio::test]
    async fn a_listener_that_did_not_get_its_port_tries_again() {
        let resolver = Arc::new(fakeip_resolver_over("198.18.0.0/16"));
        for (udp, tcp) in [(true, true), (true, false), (false, true)] {
            let addr = free_addr();
            let mut others = (None, None);
            if udp {
                others.0 = Some(UdpSocket::bind(addr).await.unwrap());
            }
            if tcp {
                others.1 = Some(TcpListener::bind(addr).await.unwrap());
            }
            let mut server = None;
            let addr = addr.to_string();
            recreate_listener(&mut server, &addr, Some(resolver.clone())).await;
            drop(others);
            recreate_listener(&mut server, &addr, Some(resolver.clone())).await;

            let addr = addr.parse().unwrap();
            assert!(resolver.is_fake_ip(&ask_udp(addr, "udp.example.com").await));
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            assert!(resolver.is_fake_ip(&ask_tcp(&mut stream, "tcp.example.com").await));
        }
    }

    /// Regression: `resolve_real_ip` caches real IPs under the plain domain key
    /// for rule matching. `serve()` (the DNS-server path) must still answer
    /// with a fake IP — mihomo composes withFakeIP ahead of the resolver cache,
    /// so a real IP can never be served for a non-bypassed domain. Serving one
    /// makes the client cache a CDN address for the full TTL and pins later
    /// connections to a stale edge (wrong certificate).
    #[tokio::test]
    async fn fakeip_answer_is_not_shadowed_by_real_ip_cache() {
        let (server, asked) = counting_nameserver([104, 16, 1, 1]).await;
        let r = resolver(fake_ip(&server), "{}");
        let first = serve(&r, "cdn.example.com", TYPE_A).await.ips();
        assert!(r.is_fake_ip(&first[0]));

        // An on-demand GEOIP/IP-CIDR lookup.
        let real = r.resolve_real_ip("cdn.example.com").await.unwrap();
        assert_eq!(real, IpAddr::V4(Ipv4Addr::new(104, 16, 1, 1)));
        assert_eq!(asked.load(Ordering::SeqCst), 1);

        let second = serve(&r, "cdn.example.com", TYPE_A).await.ips();
        assert_eq!(second, first, "serve() returned the real IP {second:?}");
    }

    /// mihomo compat: fake-ip answers advertise TTL 1 so a client re-queries
    /// instead of pinning a mapping the pool may have recycled; `fake-ip-ttl`
    /// changes it, but not to nothing.
    #[tokio::test]
    async fn fakeip_answer_advertises_ttl_one() {
        let r = fakeip_test_resolver();
        let answer = serve(&r, "cdn.example.com", TYPE_A).await;
        assert!(r.is_fake_ip(&answer.ips()[0]));
        assert_eq!(answer.ttl(), 1);

        for (configured, expected) in [(30, 30), (0, 1)] {
            let config = DnsConfig {
                fake_ip_ttl: configured,
                ..fake_ip(NO_NAMESERVER)
            };
            let answer = serve(&resolver(config, "{}"), "cdn.example.com", TYPE_A).await;
            assert_eq!(answer.ttl(), expected);
        }
    }

    /// Regression: a real answer served from cache advertises the REMAINING TTL,
    /// not a fixed 600 — otherwise a client holds a CDN address long past the
    /// point the edge stops serving the name.
    #[tokio::test]
    async fn cached_real_answer_advertises_remaining_ttl() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let server = nameserver(move |q| {
            counter.fetch_add(1, Ordering::SeqCst);
            reply(q, 0, &[(TYPE_A, 30, vec![203, 0, 113, 7])], &[])
        })
        .await;
        let r = resolver(redir_host(&server), "{}");
        for expected in [30..31, 1..30] {
            let answer = serve(&r, "direct.example.com", TYPE_A).await;
            assert_eq!(answer.ips(), [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
            let ttl = answer.ttl();
            assert!(expected.contains(&ttl), "{ttl} is not in {expected:?}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    /// Regression: an NXDOMAIN or empty upstream answer reached the client as
    /// SERVFAIL.
    ///
    /// mihomo compat: dns/middleware.go withResolver relays whatever reply won
    /// the race with its response code (`msg.SetRcode(r, msg.Rcode)`), and
    /// dns/util.go putMsgToCache caches it for the TTL of its SOA.
    #[tokio::test]
    async fn negative_upstream_answers_reach_the_client_and_the_cache() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let server = nameserver(move |q| {
            counter.fetch_add(1, Ordering::SeqCst);
            // NXDOMAIN for "missing.…", an empty answer for anything else.
            let rcode = if q[13] == b'm' { 3 } else { 0 };
            reply(q, rcode, &[], &[(6, 600, vec![0; 22])])
        })
        .await;
        let r = resolver(redir_host(&server), "{}");

        let missing = client_query("missing.example.com", TYPE_A, None);
        let nxdomain = process_dns_query(&missing, &r, None).await.unwrap();
        assert_eq!(decode(&nxdomain), (3, vec![]));

        let empty = client_query("empty.example.com", TYPE_A, None);
        let nodata = process_dns_query(&empty, &r, None).await.unwrap();
        assert_eq!(decode(&nodata), (0, vec![]));

        // Asked again, the negative answer comes from the cache.
        let nxdomain = process_dns_query(&missing, &r, None).await.unwrap();
        assert_eq!(decode(&nxdomain), (3, vec![]));
        assert_eq!(asked.load(Ordering::SeqCst), 2);

        // An internal lookup of such a name fails with mihomo's ErrIPNotFound.
        let err = r.resolve_real_ip("missing.example.com").await.unwrap_err();
        assert_eq!(err.to_string(), "couldn't find ip: missing.example.com");
    }

    /// Every address of the upstream answer reaches the client and is
    /// recorded for reverse lookup — also when the answer comes from the
    /// cache: mihomo's withMapping wraps the resolver, its cache included.
    #[tokio::test]
    async fn real_answers_carry_every_address_and_map_it_on_cache_hits_too() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let server = nameserver(move |q| {
            counter.fetch_add(1, Ordering::SeqCst);
            let answers = [
                (TYPE_A, 60, vec![203, 0, 113, 1]),
                (TYPE_A, 60, vec![203, 0, 113, 2]),
            ];
            reply(q, 0, &answers, &[])
        })
        .await;
        let r = resolver(redir_host(&server), "{}");
        let ips: Vec<IpAddr> = vec![
            "203.0.113.1".parse().unwrap(),
            "203.0.113.2".parse().unwrap(),
        ];
        let query = client_query("cdn.example.com", TYPE_A, None);

        let fresh = process_dns_query(&query, &r, None).await.unwrap();
        assert_eq!(decode(&fresh), (0, ips.clone()));

        r.ip_to_host.lock().clear();
        let cached = process_dns_query(&query, &r, None).await.unwrap();
        assert_eq!(decode(&cached), (0, ips.clone()));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        for ip in &ips {
            assert_eq!(r.reverse_lookup(ip).as_deref(), Some("cdn.example.com"));
        }
    }

    /// mihomo compat: dns/middleware.go newHandler — in fake-ip mode,
    /// `fake-ip-disable-mapping` leaves withMapping out, so the real answer
    /// of a filtered name is not mapped back to it; withHosts still maps
    /// hosts entries. Outside fake-ip mode the option does nothing.
    #[tokio::test]
    async fn fake_ip_disable_mapping_leaves_filtered_answers_unmapped() {
        let server = nameserver(|q| reply(q, 0, &[(TYPE_A, 60, vec![203, 0, 113, 7])], &[])).await;
        let real: IpAddr = "203.0.113.7".parse().unwrap();
        let hosted: IpAddr = "203.0.113.8".parse().unwrap();
        for (fake_ip, disable_mapping, mapped) in [
            (true, true, false),
            (true, false, true),
            (false, true, true),
        ] {
            let mode = if fake_ip { "fake-ip" } else { "redir-host" };
            let config = DnsConfig {
                enhanced_mode: mode.to_string(),
                fake_ip_filter: vec!["+.example.com".to_string()],
                fake_ip_disable_mapping: disable_mapping,
                ..redir_host(&server)
            };
            let r = resolver(config, "{nas.example.com: 203.0.113.8}");

            let answer = serve(&r, "cdn.example.com", TYPE_A).await;
            assert_eq!(answer.ips(), vec![real]);
            let expected = mapped.then(|| "cdn.example.com".to_string());
            assert_eq!(r.reverse_lookup(&real), expected, "fake-ip {fake_ip}");

            serve(&r, "nas.example.com", TYPE_A).await;
            assert_eq!(
                r.reverse_lookup(&hosted).as_deref(),
                Some("nas.example.com")
            );
        }
    }

    /// mihomo compat: dns/enhancer.go NewEnhancer — `enhanced-mode: normal`
    /// maps no address back to a name.
    #[tokio::test]
    async fn normal_mode_records_no_mapping() {
        let (server, _) = counting_nameserver([203, 0, 113, 7]).await;
        let config = DnsConfig {
            enhanced_mode: "normal".to_string(),
            ..redir_host(&server)
        };
        let r = resolver(config, "{nas.example.com: 203.0.113.8}");
        for host in ["cdn.example.com", "nas.example.com"] {
            let ips = serve(&r, host, TYPE_A).await.ips();
            assert_eq!(r.reverse_lookup(&ips[0]), None, "{host}");
        }
    }

    /// mihomo compat: dns/server.go ServeDNS → miekg/dns Msg.Truncate — a UDP
    /// reply fits the size the client advertises (512 without EDNS0): records
    /// beyond it are dropped and TC tells the client to retry over TCP. The
    /// TUN hijack never sends more than 2048 bytes (resolver.RelayDnsPacket).
    #[tokio::test]
    async fn udp_reply_is_truncated_to_what_the_client_takes() {
        // Over TCP: not every loopback carries a datagram of this size.
        let server = truncating_nameserver(|q| {
            let answers: Vec<_> = (0..130)
                .map(|i| (TYPE_A, 60, vec![203, 0, 113, i]))
                .collect();
            reply(q, 0, &answers, &[])
        })
        .await;
        let r = resolver(redir_host(&server), "{}");
        // (records, TC bit, length) of the reply to a client advertising
        // `edns0`, sent over a transport with the given size limit.
        let ask = |edns0, limit| {
            let r = &r;
            async move {
                let query = client_query("many.example.com", TYPE_A, edns0);
                let reply = process_dns_query(&query, r, limit).await.unwrap();
                (decode(&reply).1.len(), reply[2] & 0x02 != 0, reply.len())
            }
        };

        // 12 header + 22 question bytes, then 16 per record (+ 11 for OPT).
        assert_eq!(ask(None, None).await, (130, false, 34 + 130 * 16));
        assert_eq!(ask(None, Some(usize::MAX)).await, (29, true, 34 + 29 * 16));
        let edns0 = Some((4096, false));
        assert_eq!(
            ask(edns0, Some(usize::MAX)).await,
            (130, false, 34 + 130 * 16 + 11)
        );
        assert_eq!(
            ask(edns0, Some(SAFE_DNS_PACKET_SIZE)).await,
            (125, true, 34 + 125 * 16 + 11)
        );
    }

    /// mihomo compat: dns/client.go — the query of a truncated UDP reply is
    /// sent again over TCP, whatever its type and whichever way the client
    /// asked, so a client on UDP is spared the round trips of doing it itself.
    #[tokio::test]
    async fn relayed_truncated_reply_is_retried_over_tcp() {
        let server =
            truncating_nameserver(|q| reply(q, 0, &[(16, 60, vec![2, b'h', b'i'])], &[])).await;
        let query = client_query("txt.example.com", 16, None);
        for limit in [None, Some(usize::MAX)] {
            let r = resolver(redir_host(&server), "{}");
            let reply = process_dns_query(&query, &r, limit).await.unwrap();
            assert_eq!((reply[2] & 0x02, &reply[6..8]), (0, &[0, 1][..]));
        }
    }

    /// mihomo compat: dns/service.go ServeMsg — a client that asked with an
    /// EDNS0 OPT record gets our own OPT back (payload size 1232, its DO bit
    /// echoed) unless the reply carries one already; a client that did not,
    /// gets none. The SERVFAIL of dns/server.go ServeDNS is built bare.
    #[tokio::test]
    async fn edns0_opt_is_echoed_to_clients_that_sent_one() {
        let r = fakeip_test_resolver();
        let name = "www.example.com";

        let plain = process_dns_query(&client_query(name, TYPE_A, None), &r, None)
            .await
            .unwrap();
        assert_eq!((edns0(&plain), &plain[10..12]), (None, &[0, 0][..]));

        for dnssec_ok in [true, false] {
            let query = client_query(name, TYPE_A, Some((4096, dnssec_ok)));
            let reply = process_dns_query(&query, &r, None).await.unwrap();
            assert_eq!(edns0(&reply), Some((1232, dnssec_ok)));
            assert_eq!(&reply[10..12], [0, 1]);
            assert!(r.is_fake_ip(&decode(&reply).1[0]));
        }

        // An empty answer carries it too.
        let query = client_query(name, TYPE_HTTPS, Some((4096, false)));
        let https = process_dns_query(&query, &r, None).await.unwrap();
        assert_eq!(edns0(&https), Some((1232, false)));

        // So does a relayed reply (other query types). The nameserver's own
        // OPT record is between it and us (RFC 6891 section 6.1.1).
        let server = nameserver(|q| {
            let mut answer = reply(q, 0, &[(16, 60, vec![2, b'h', b'i'])], &[]);
            if q[13] == b'o' {
                answer[11] = 1;
                answer.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
            }
            answer
        })
        .await;
        let relay = resolver(redir_host(&server), "{}");
        for host in ["txt.example.com", "opt.example.com"] {
            let query = client_query(host, 16, Some((4096, false)));
            let relayed = process_dns_query(&query, &relay, None).await.unwrap();
            assert_eq!(
                (edns0(&relayed), &relayed[10..12]),
                (Some((1232, false)), &[0, 1][..]),
                "{host}"
            );
        }
        let query = client_query("opt.example.com", 16, None);
        let relayed = process_dns_query(&query, &relay, None).await.unwrap();
        assert_eq!(edns0(&relayed), None);

        // No nameserver that can answer: SERVFAIL, without OPT.
        let failing = test_resolver();
        let query = client_query(name, TYPE_A, Some((4096, true)));
        let servfail = process_dns_query(&query, &failing, None).await.unwrap();
        assert_eq!((servfail[3] & 0x0f, edns0(&servfail)), (2, None));
    }

    /// Regression: the controller's `/dns/query` went through the fake-ip
    /// path and handed out — allocated — a fake IP, whatever type was asked.
    ///
    /// mihomo compat: hub/route/dns.go queryDNS exchanges the question with
    /// `resolver.DefaultResolver`: the real answer, of the requested type.
    #[tokio::test]
    async fn controller_query_asks_the_resolver_not_the_fake_ip_pool() {
        let server = nameserver(|q| {
            let txt = (16, 60, vec![2, b'h', b'i']);
            let a = (TYPE_A, 60, vec![203, 0, 113, 7]);
            let asked_txt = q[q.len() - 3] == 16;
            reply(q, 0, &[if asked_txt { txt } else { a }], &[])
        })
        .await;
        let r = resolver(fake_ip(&server), "{}");

        let a = r.query("www.example.com", TYPE_A).await.unwrap();
        assert_eq!(decode(&a), (0, vec!["203.0.113.7".parse().unwrap()]));
        // The pool is untouched: its first address is still to be handed out.
        let first = serve(&r, "first.example.com", TYPE_A).await;
        assert_eq!(first.ips(), [IpAddr::V4(Ipv4Addr::new(198, 18, 0, 4))]);

        let txt = r.query("www.example.com", 16).await.unwrap();
        let record = skip_name(&txt, 12).unwrap() + 4;
        assert_eq!(
            (&txt[6..8], &txt[record + 2..record + 4]),
            (&[0, 1][..], &[0, 16][..])
        );
    }

    /// mihomo compat: dns/middleware.go withFakeIP — for a name the filter
    /// does not skip, SVCB (64) and HTTPS (65) get an empty answer, and so
    /// does AAAA while there is no IPv6 fake-ip pool, `ipv6: true` or not.
    #[tokio::test]
    async fn fake_ip_answers_svcb_https_and_aaaa_empty() {
        // Whatever reached the resolver would come back as SERVFAIL.
        let config = DnsConfig {
            ipv6: true,
            ..fake_ip(NO_NAMESERVER)
        };
        let r = resolver(config, "{}");

        for qtype in [TYPE_SVCB, TYPE_HTTPS, TYPE_AAAA] {
            let query = client_query("www.example.com", qtype, None);
            let reply = process_dns_query(&query, &r, None).await.unwrap();
            assert_eq!(decode(&reply), (0, vec![]), "qtype {qtype}");
        }
    }

    /// mihomo compat: config.go parseDomain — the `geosite:` / `rule-set:`
    /// prefixes of fake-ip-filter entries are case-insensitive and name
    /// comma-separated lists.
    #[tokio::test]
    async fn fake_ip_filter_geosite_and_rule_set_entries() {
        let config = DnsConfig {
            fake_ip_filter: vec![
                "GEOSITE:cn,private".to_string(),
                "Rule-Set:lan,direct".to_string(),
                "+.lan".to_string(),
            ],
            ..fake_ip(NO_NAMESERVER)
        };
        let mut r = DnsResolver::new(&config).await.unwrap();
        assert_eq!(r.fakeip_geosite_codes, ["cn", "private"]);
        assert_eq!(r.fakeip_ruleset_names, ["lan", "direct"]);

        r.set_geosite_checker(|domain, code| code == "private" && domain == "printer.corp");
        r.set_ruleset_checker(|domain, name| name == "direct" && domain == "bank.example");
        assert!(r.should_bypass_fakeip("printer.corp"));
        assert!(r.should_bypass_fakeip("bank.example"));
        assert!(r.should_bypass_fakeip("router.lan"));
        assert!(!r.should_bypass_fakeip("www.example.com"));
    }

    /// Everything DNS looks up in the geo databases, if it does.
    #[tokio::test]
    async fn dns_tells_what_it_looks_up() {
        let yaml = |more: &str| {
            format!(
                "{{enable: true, enhanced-mode: fake-ip, nameserver: ['{NO_NAMESERVER}'], proxy-server-nameserver: ['{NO_NAMESERVER}'], nameserver-policy: {{'geosite:CN,private': '{NO_NAMESERVER}', '+.x': '{NO_NAMESERVER}'}}, proxy-server-nameserver-policy: {{'geosite:proxy': '{NO_NAMESERVER}'}}, fake-ip-filter: ['geosite:fake', '+.lan'], fallback-filter: {{geoip-code: US, geosite: [GFW]}}{more}}}"
            )
        };
        let fallback = format!(", fallback: ['{NO_NAMESERVER}']");
        for (more, countries, sites) in [
            ("", &[][..], &["cn", "fake", "private", "proxy"][..]),
            (
                &fallback,
                &["us"],
                &["cn", "fake", "gfw", "private", "proxy"],
            ),
        ] {
            let config = serde_yaml::from_str(&yaml(more)).unwrap();
            let lookups = DnsResolver::new(&config).await.unwrap().geo_lookups();
            assert!(lookups.countries.iter().eq(countries), "{lookups:?}");
            assert!(lookups.sites.iter().eq(sites), "{lookups:?}");
        }
        for (yaml, sites) in [
            (
                yaml(", enable: false").replacen("enable: true, ", "", 1),
                &[][..],
            ),
            (
                yaml("").replace("fake-ip,", "redir-host,"),
                &["cn", "private", "proxy"],
            ),
        ] {
            let config = serde_yaml::from_str(&yaml).unwrap();
            let lookups = DnsResolver::new(&config).await.unwrap().geo_lookups();
            assert!(lookups.sites.iter().eq(sites), "{lookups:?}");
        }
    }

    /// Regression: proxy server hostnames were resolved through
    /// `default-nameserver` (114.114.114.114 / 8.8.8.8 unless configured)
    /// and never through `nameserver`, and an answer inside `fake-ip-range`
    /// was rejected.
    ///
    /// mihomo compat: hub/executor/executor.go updateDNS — without
    /// `proxy-server-nameserver` the resolver of proxy server hosts is the
    /// main one; `default-nameserver` only bootstraps nameserver hostnames.
    /// Its answers are used as they are, and hosts come first
    /// (component/resolver/resolver.go LookupIPWithResolver).
    #[tokio::test]
    async fn proxy_server_resolves_through_nameserver() {
        let main = nameserver(|q| reply(q, 0, &[(TYPE_A, 60, vec![198, 18, 5, 5])], &[])).await;
        let bootstrap = nameserver(|q| reply(q, 0, &[(TYPE_A, 60, vec![192, 0, 2, 1])], &[])).await;
        let config = DnsConfig {
            default_nameserver: vec![bootstrap],
            ..fake_ip(&main)
        };
        let r = resolver(config, "{pinned.example.com: 192.0.2.99}");

        let ips = r.resolve_proxy_server("node.example.com").await.unwrap();
        assert_eq!(ips, [IpAddr::V4(Ipv4Addr::new(198, 18, 5, 5))]);
        assert!(r.is_fake_ip(&ips[0]), "the answer is inside fake-ip-range");
        assert_eq!(
            r.resolve_proxy_server("pinned.example.com").await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))]
        );
    }

    /// mihomo compat: dns/resolver.go NewResolver — the resolver built for
    /// `proxy-server-nameserver` knows those servers and
    /// `proxy-server-nameserver-policy`, nothing else: when they fail, the
    /// lookup fails instead of falling through to other nameservers.
    #[tokio::test]
    async fn proxy_server_nameserver_is_exclusive_when_configured() {
        let other = nameserver(|q| reply(q, 0, &[(TYPE_A, 60, vec![192, 0, 2, 1])], &[])).await;
        let proxy = nameserver(|q| reply(q, 0, &[(TYPE_A, 60, vec![198, 18, 5, 5])], &[])).await;
        let policy = nameserver(|q| reply(q, 0, &[(TYPE_A, 60, vec![203, 0, 113, 7])], &[])).await;
        let failing = nameserver(|q| reply(q, 2, &[], &[])).await;
        let config = |nameserver| DnsConfig {
            default_nameserver: vec![other.clone()],
            proxy_server_nameserver: vec![nameserver],
            proxy_server_nameserver_policy: serde_yaml::from_str(&format!(
                "'+.policy.example': '{policy}'"
            ))
            .unwrap(),
            ..fake_ip(&other)
        };
        let r = resolver(config(proxy), "{}");
        assert_eq!(
            r.resolve_proxy_server("node.example.com").await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(198, 18, 5, 5))]
        );
        assert_eq!(
            r.resolve_proxy_server("node.policy.example").await.unwrap(),
            [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
        );

        let r = resolver(config(failing), "{}");
        let err = r
            .resolve_proxy_server("other.example.com")
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "all DNS requests failed, first error: server failure: SERVFAIL"
        );
    }

    /// Regression: `direct-nameserver` was ignored, DIRECT connections asked
    /// `nameserver`.
    ///
    /// mihomo compat: hub/executor/executor.go updateDNS, `DirectHostResolver`.
    #[tokio::test]
    async fn direct_nameserver_resolves_what_direct_dials() {
        let (main, _) = counting_nameserver([192, 0, 2, 1]).await;
        let (direct, _) = counting_nameserver([192, 0, 2, 2]).await;
        let (policy, _) = counting_nameserver([192, 0, 2, 3]).await;
        let config = |direct_nameserver: &[&String], follow_policy| DnsConfig {
            nameserver_policy: serde_yaml::from_str(&format!("+.policy.example: '{policy}'"))
                .unwrap(),
            direct_nameserver: direct_nameserver.iter().map(|s| s.to_string()).collect(),
            direct_nameserver_follow_policy: follow_policy,
            ..redir_host(&main)
        };
        for (config, dedicated, plain, by_policy) in [
            (config(&[], false), false, 1, 3),
            (config(&[&direct], false), true, 2, 2),
            (config(&[&direct], true), true, 2, 3),
        ] {
            let r = resolver(config, "{}");
            assert_eq!(r.has_direct_nameserver(), dedicated);
            for (host, last) in [("www.example.com", plain), ("a.policy.example", by_policy)] {
                let ips = r.resolve_direct(host).await.unwrap();
                assert_eq!(ips, [IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))], "{host}");
            }
        }
    }

    /// Regression: a `hosts` entry could be one address only. A list failed
    /// the config load, and an alias was ignored.
    ///
    /// mihomo compat: dns/middleware.go withHosts.
    #[tokio::test]
    async fn hosts_entries_answer_ahead_of_everything_else() {
        let hosts = "{nas.lan: [192.168.1.2, 'fd00::2', 192.168.1.3], alias.example: real.example}";
        let r = resolver(fake_ip(NO_NAMESERVER), hosts);
        let ips =
            |ips: &[&str]| -> Vec<IpAddr> { ips.iter().map(|ip| ip.parse().unwrap()).collect() };

        // An entry answers both families, with what it has.
        let a = serve(&r, "NAS.lan", TYPE_A).await;
        assert_eq!(a.ips(), ips(&["192.168.1.2", "192.168.1.3"]));
        assert_eq!(a.ttl(), HOSTS_TTL);
        let aaaa = serve(&r, "nas.lan", TYPE_AAAA).await;
        assert_eq!(aaaa.ips(), ips(&["fd00::2"]));
        assert_eq!(
            r.reverse_lookup(&ips(&["192.168.1.3"])[0]).as_deref(),
            Some("NAS.lan")
        );

        // An alias gets what its target gets: here, the target's fake IP.
        let alias = serve(&r, "alias.example", TYPE_A).await;
        let fake = alias.ips()[0];
        assert!(r.is_fake_ip(&fake));
        assert_eq!(r.reverse_lookup(&fake).as_deref(), Some("real.example"));
        let cname = serve(&r, "alias.example", TYPE_CNAME).await;
        assert!(cname.as_bytes().ends_with(b"\x04real\x07example\0"));
    }

    /// mihomo compat: `use-hosts: false` takes the entries out of the DNS
    /// server (dns/middleware.go newHandler), not out of the core's own
    /// lookups (component/resolver/resolver.go LookupIPWithResolver).
    #[tokio::test]
    async fn use_hosts_only_concerns_the_dns_server() {
        let (server, _) = counting_nameserver([203, 0, 113, 7]).await;
        for (use_hosts, served) in [(true, "192.168.1.2"), (false, "203.0.113.7")] {
            let config = DnsConfig {
                use_hosts,
                ..redir_host(&server)
            };
            let r = resolver(config, "{nas.lan: 192.168.1.2}");
            let served: IpAddr = served.parse().unwrap();
            assert_eq!(serve(&r, "nas.lan", TYPE_A).await.ips(), [served]);
            let pinned: IpAddr = "192.168.1.2".parse().unwrap();
            assert_eq!(r.resolve_real_ip("nas.lan").await.unwrap(), pinned);
            assert_eq!(r.resolve_direct("nas.lan").await.unwrap(), [pinned]);
        }
    }

    /// Regression: the rule-matching resolution path must not claim the reverse
    /// mapping. mihomo's enhancer mapping is written only by the DNS server
    /// middleware; recording internal resolutions makes a shared CDN address
    /// reverse-map to an unrelated domain, and preHandleMetadata then rewrites
    /// the connection's host to it.
    #[tokio::test]
    async fn resolve_real_ip_does_not_record_reverse_mapping() {
        let (server, asked) = counting_nameserver([104, 16, 1, 1]).await;
        let r = resolver(fake_ip(&server), "{}");
        for host in ["cdn.example.com", "104.16.1.1"] {
            let ip = r.resolve_real_ip(host).await.unwrap();
            assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(104, 16, 1, 1)));
            assert_eq!(r.reverse_lookup(&ip), None);
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn record_ip_mapping_skips_non_global_unicast() {
        let r = test_resolver();
        for addr in ["0.0.0.0", "127.0.0.1", "255.255.255.255", "224.0.0.1"] {
            let ip: IpAddr = addr.parse().unwrap();
            r.record_ip_mapping(ip, "blocked.example.com");
            assert_eq!(r.reverse_lookup(&ip), None, "{addr} should not be mapped");
        }
        // A private address is global unicast in Go and must still be recorded.
        let lan: IpAddr = "192.168.1.10".parse().unwrap();
        r.record_ip_mapping(lan, "nas.lan");
        assert_eq!(r.reverse_lookup(&lan), Some("nas.lan".to_string()));
    }

    #[test]
    fn record_and_reverse_lookup_ip_mapping() {
        let resolver = test_resolver();
        let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));

        // No mapping yet
        assert_eq!(resolver.reverse_lookup(&ip), None);

        // Record a mapping
        resolver.record_ip_mapping(ip, "example.com");

        // Now reverse lookup should succeed
        assert_eq!(
            resolver.reverse_lookup(&ip),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn insert_host_by_ip_public_api() {
        let resolver = test_resolver();
        let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

        resolver.insert_host_by_ip(ip, "dns.google");
        assert_eq!(resolver.reverse_lookup(&ip), Some("dns.google".to_string()));
    }

    #[test]
    fn mapping_overwrites_previous_entry() {
        let resolver = test_resolver();
        let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        resolver.record_ip_mapping(ip, "first.example.com");
        assert_eq!(
            resolver.reverse_lookup(&ip),
            Some("first.example.com".to_string())
        );

        // Overwrite with new domain (same IP, different CNAME target)
        resolver.record_ip_mapping(ip, "second.example.com");
        assert_eq!(
            resolver.reverse_lookup(&ip),
            Some("second.example.com".to_string())
        );
    }

    /// mihomo compat: dns/enhancer.go NewEnhancer — the mapping is
    /// `lru.New(lru.WithSize(4096))`: entries have no age limit
    /// (common/lru/lrucache.go get() expires only when maxAge is set) and the
    /// least recently used one is evicted beyond 4096.
    ///
    /// Replaces `expired_mapping_returns_none_and_is_removed` and
    /// `zero_ttl_gets_minimum_one_second`, which pinned an expiry by record
    /// TTL that mihomo's mapping does not have.
    #[test]
    fn mapping_is_an_lru_of_4096_entries_without_expiry() {
        let resolver = test_resolver();
        let ip = |n: u32| IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + n));
        let host = |n: u32| Some(format!("host{n}.example.com"));
        for n in 0..HOST_MAPPING_SIZE as u32 {
            resolver.record_ip_mapping(ip(n), &host(n).unwrap());
        }

        // A lookup makes the oldest entry the most recently used one...
        assert_eq!(resolver.reverse_lookup(&ip(0)), host(0));
        // ...so the next new entry pushes out the second oldest instead.
        resolver.record_ip_mapping(ip(HOST_MAPPING_SIZE as u32), "new.example.com");
        assert_eq!(resolver.reverse_lookup(&ip(1)), None);
        assert_eq!(resolver.reverse_lookup(&ip(0)), host(0));
        assert_eq!(resolver.reverse_lookup(&ip(2)), host(2));
        assert_eq!(resolver.ip_to_host.lock().len(), HOST_MAPPING_SIZE);
    }

    /// Regression: flushing the cache made us forget which names the addresses
    /// belong to that clients are using.
    ///
    /// mihomo compat: dns/resolver.go ClearCache.
    #[test]
    fn flushing_the_cache_keeps_the_names_of_addresses() {
        let resolver = test_resolver();
        let ip = IpAddr::from([3, 3, 3, 3]);
        resolver.record_ip_mapping(ip, "three.example.com");
        resolver.flush_cache();
        assert_eq!(
            resolver.reverse_lookup(&ip).as_deref(),
            Some("three.example.com")
        );
    }

    #[test]
    fn multiple_ips_for_different_domains() {
        let resolver = test_resolver();

        let ip1: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let ip2: IpAddr = IpAddr::V4(Ipv4Addr::new(142, 250, 80, 46));

        resolver.record_ip_mapping(ip1, "example.com");
        resolver.record_ip_mapping(ip2, "google.com");

        assert_eq!(
            resolver.reverse_lookup(&ip1),
            Some("example.com".to_string())
        );
        assert_eq!(
            resolver.reverse_lookup(&ip2),
            Some("google.com".to_string())
        );
    }

    #[test]
    fn ipv6_mapping_works() {
        let resolver = test_resolver();

        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        resolver.record_ip_mapping(ip, "ipv6.example.com");

        assert_eq!(
            resolver.reverse_lookup(&ip),
            Some("ipv6.example.com".to_string())
        );
    }

    #[test]
    fn reverse_lookup_no_fakeip_no_mapping_returns_none() {
        let resolver = test_resolver();
        let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

        // No FakeIP pool, no mapping recorded
        assert_eq!(resolver.reverse_lookup(&ip), None);
    }
}
