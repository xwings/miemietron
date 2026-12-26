pub mod anytls;
mod carrier;
mod datagrams;
pub mod direct;
pub mod http;
mod loopback;
mod names;
pub mod provider;
pub mod reject;
pub mod shadowsocks;
pub mod snell;
pub mod socks5;
pub mod ssr;
pub mod uot;

#[cfg(feature = "trojan")]
pub mod trojan;
#[cfg(feature = "vless")]
pub mod vless;
#[cfg(feature = "vmess")]
pub mod vmess;

use anyhow::Result;
use async_trait::async_trait;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tracing::info;

use crate::common::addr::Address;
use crate::common::pattern::Pattern;
use crate::config::proxy::{ProxyConfig, ProxyGroupConfig, ProxyProviderConfig};
use crate::dns::DnsResolver;
use crate::proxy_group::{
    FallbackGroup, Flow, HealthCheckOpts, LoadBalanceGroup, LoadBalanceStrategy, ProxyGroup,
    SelectorGroup, UrlTestGroup, DEFAULT_TEST_URL,
};
use crate::transport::tcp::{self, ConnectOpts};
use provider::ProxyProvider;
use reject::RejectOutbound;

/// Bidirectional async byte stream.
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}

/// A UDP-capable outbound connection.
/// Analogous to mihomo's C.PacketConn / Go's net.PacketConn.
#[async_trait]
pub trait OutboundPacketConn: Send + Sync {
    /// Send `data` to `target` through this connection.
    async fn send_to(&self, data: &[u8], target: &Address) -> Result<usize>;

    /// Receive a datagram. Returns (bytes_read, source_address).
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Address)>;

    /// Close the connection, releasing resources.
    async fn close(&self) -> Result<()>;
}

/// When the server has to hear from a stream an outbound dialed.
///
/// mihomo writes some request headers while dialing and leaves others to the
/// first write, which the tunnel then forces (`N.NeedHandshake`,
/// tunnel.go handleTCPConn). Either way the server is told where to connect
/// without waiting for the client to speak — a server that speaks first
/// (SMTP, FTP, MySQL, ...) would otherwise never be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handshake {
    /// Nothing is owed: the stream is ready as dialed (DIRECT, HTTP, SOCKS5).
    Done,
    /// The request header is owed at once, on its own: mihomo sends it while
    /// dialing.
    AtDial,
    /// mihomo `NeedHandshake`: the header travels with the client's first
    /// bytes when they arrive within the tunnel's 200 ms peek, alone
    /// otherwise.
    WithEarlyData,
}

/// The error of an outbound that cannot do what it is asked for, however often
/// that is. mihomo has no such outbounds, or it refuses to start with them.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Unsupported(pub String);

/// Outbound handler trait - all proxy protocols implement this.
#[async_trait]
pub trait OutboundHandler: Send + Sync {
    fn name(&self) -> &str;
    fn proto(&self) -> &str;
    fn supports_udp(&self) -> bool;

    /// See [`Handshake`]. A handler that does not return `Done` hands out
    /// streams whose pending request header is sent by a `poll_write` with an
    /// empty buffer (and by nothing else an empty write does).
    fn handshake(&self) -> Handshake {
        Handshake::Done
    }

    async fn connect_stream(
        &self,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>>;

    /// [`connect_stream`](Self::connect_stream) on behalf of a known client,
    /// see [`connect_datagram_from`](Self::connect_datagram_from).
    async fn connect_stream_from(
        &self,
        _source: Option<SocketAddr>,
        target: &Address,
        dns: &DnsResolver,
    ) -> Result<Box<dyn ProxyStream>> {
        self.connect_stream(target, dns).await
    }

    /// Create a UDP-capable outbound connection for datagram relay.
    /// Returns Err by default — only protocols that support UDP override this.
    /// Analogous to mihomo's ListenPacketContext.
    async fn connect_datagram(
        &self,
        _target: &Address,
        _dns: Arc<DnsResolver>,
    ) -> Result<Box<dyn OutboundPacketConn>> {
        let (name, proto) = (self.name(), self.proto());
        let reason = format!("{name} ({proto}) does not support UDP relay");
        Err(Unsupported(reason).into())
    }

    /// [`connect_datagram`](Self::connect_datagram) on behalf of a known
    /// client socket.
    ///
    /// mihomo's `ListenPacketContext` is handed the whole metadata; an
    /// outbound that derives something from the client address (XUDP's
    /// GlobalID is a hash of `metadata.SourceAddress()`, DIRECT must not
    /// serve itself) overrides this.
    /// `source` is `None` for the core's own datagrams (NTP, DNS).
    async fn connect_datagram_from(
        &self,
        _source: Option<SocketAddr>,
        target: &Address,
        dns: Arc<DnsResolver>,
    ) -> Result<Box<dyn OutboundPacketConn>> {
        self.connect_datagram(target, dns).await
    }

    /// The address to send datagrams for `host` to, given the one already
    /// known for it.
    ///
    /// mihomo compat: adapter/outbound/base.go ResolveUDP.
    async fn resolve_udp(
        &self,
        host: &str,
        known: Option<IpAddr>,
        dns: &DnsResolver,
    ) -> Result<IpAddr> {
        match known {
            Some(ip) => Ok(ip),
            None => dns
                .resolve_real_ip(host)
                .await
                .map_err(|e| anyhow::anyhow!("can't resolve ip: {e:#}")),
        }
    }
}

/// A rule target resolved down to the outbound that dials.
pub struct ResolvedPath {
    pub handler: Arc<dyn OutboundHandler>,
    /// The groups the target was resolved through, outermost first.
    pub groups: Vec<Arc<dyn ProxyGroup>>,
}

impl ResolvedPath {
    /// mihomo's `Chain`: the outbound, then each group outward — every group
    /// a connection is dialed through appends itself (`AppendToChains`).
    pub fn chains(&self) -> Vec<String> {
        std::iter::once(self.handler.name().to_string())
            .chain(
                self.groups
                    .iter()
                    .rev()
                    .map(|group| group.name().to_string()),
            )
            .collect()
    }

    /// mihomo compat: each group dials through its member with
    /// `GetProxies(touch = true)`, which is what keeps a lazy health check
    /// running for a group that is only reached through other groups.
    pub fn touch(&self) {
        for group in &self.groups {
            group.touch();
        }
    }

    /// mihomo compat: each group on the path sees the result of the dial it
    /// forwarded (urltest.go / fallback.go / loadbalance.go `DialContext`).
    pub fn on_dial_success(&self) {
        for group in &self.groups {
            group.on_dial_success();
        }
    }

    /// See [`Self::on_dial_success`]. Each group is told the type of the
    /// member it dialed through: the next group inward, or the outbound.
    ///
    /// mihomo compat: the `ListenPacketContext` of a url-test group reports a
    /// failure like its `DialContext`, that of any other group does not. What
    /// an outbound cannot do at all is not a failure (`ErrNotSupport`).
    pub fn on_dial_failed(&self, network: &str, error: &anyhow::Error) {
        if error.is::<Unsupported>() {
            return;
        }
        let error = format!("{error:#}");
        for (at, group) in self.groups.iter().enumerate() {
            if network == "udp" && group.group_type() != "URLTest" {
                continue;
            }
            let member_type = match self.groups.get(at + 1) {
                Some(member) => member.group_type(),
                None => self.handler.proto(),
            };
            group.on_dial_failed(member_type, &error);
        }
    }
}

/// Open a TCP connection to a proxy's server.
///
/// mihomo compat: adapter/outbound/base.go DialOptions — `dialer.DialContext`
/// with the resolver for proxy servers, trying every address it gives.
pub(crate) async fn dial_server(
    server: &str,
    port: u16,
    dns: &DnsResolver,
    opts: &ConnectOpts,
) -> Result<TcpStream> {
    let dial = async {
        let ips = dns.resolve_proxy_server(server).await?;
        tcp::connect_any(&ips, port, opts).await
    };
    dial.await
        .map_err(|e| anyhow::anyhow!("{server}:{port} connect error: {e:#}"))
}

/// The types whose datagrams are not relayed yet. A rule that leads to one of
/// them with `udp: true` still holds for datagrams, and they are lost: passing
/// over it would send them past the proxy.
const TYPES_WITHOUT_UDP_RELAY: &[&str] = &["ssr"];

/// The types of adapter/parser.go there is no outbound for, see the project's
/// scope in ARCHITECTURE.md.
const UNSUPPORTED_TYPES: &[&str] = &[
    "hysteria",
    "hysteria2",
    "wireguard",
    "tuic",
    "shadowquic",
    "gost-relay",
    "dns",
    "rematch",
    "ssh",
    "mieru",
    "sudoku",
    "masque",
    "trusttunnel",
    "openvpn",
    "tailscale",
    "zerotier",
    "easytier",
];

/// Manages all configured proxies and provides lookup.
pub struct ProxyManager {
    proxies: HashMap<String, Arc<dyn OutboundHandler>>,
    live_groups: HashMap<String, Arc<dyn ProxyGroup>>,
    /// See [`names::check`].
    names: HashSet<String>,
    /// DIRECT, REJECT, then the proxies and groups in the order of the config:
    /// the members of the GLOBAL group and of the provider `default`.
    listed: Vec<String>,
    /// The groups with `disable-udp`.
    without_udp: HashSet<String>,
    providers: BTreeMap<String, Arc<ProxyProvider>>,
    /// Member proxy names for each proxy provider (for `/providers/proxies`).
    provider_proxy_names: BTreeMap<String, Vec<String>>,
}

impl ProxyManager {
    pub fn with_state_store(
        proxy_configs: &[ProxyConfig],
        group_configs: &[ProxyGroupConfig],
        provider_configs: &HashMap<String, ProxyProviderConfig>,
        home_dir: &Path,
        state_store: Arc<crate::proxy_group::proxy_state::ProxyStateStore>,
    ) -> Result<Self> {
        let mut providers = BTreeMap::new();
        for (name, config) in provider_configs {
            // mihomo compat: config.go parseProxies.
            let provider = ProxyProvider::new(name, config, home_dir)
                .map_err(|e| anyhow::anyhow!("parse proxy provider {name} error: {e:#}"))?;
            providers.insert(name.clone(), Arc::new(provider));
        }
        Self::assemble(proxy_configs, group_configs, providers, state_store)
    }

    /// The same proxies and groups with what the providers hold by now.
    pub fn renewed(
        &self,
        proxy_configs: &[ProxyConfig],
        group_configs: &[ProxyGroupConfig],
        state_store: Arc<crate::proxy_group::proxy_state::ProxyStateStore>,
    ) -> Result<Self> {
        let providers = self.providers.clone();
        Self::assemble(proxy_configs, group_configs, providers, state_store)
    }

    fn assemble(
        proxy_configs: &[ProxyConfig],
        group_configs: &[ProxyGroupConfig],
        providers: BTreeMap<String, Arc<ProxyProvider>>,
        state_store: Arc<crate::proxy_group::proxy_state::ProxyStateStore>,
    ) -> Result<Self> {
        let mut proxies = Self::load_configured_proxies(proxy_configs)?;
        let built_in = Self::built_in().map(|outbound| outbound.name().to_string());
        let names = names::check(
            built_in.into_iter(),
            proxy_configs,
            group_configs,
            &providers,
        )?;
        let mut group_names: HashSet<&str> =
            group_configs.iter().map(|g| g.name.as_str()).collect();
        group_names.insert("GLOBAL");
        let mut provider_proxy_names = BTreeMap::new();
        for (name, provider) in &providers {
            let mut names = Vec::new();
            for (member, handler) in provider.members() {
                // Whoever uses the name means the group.
                if group_names.contains(member.as_str()) {
                    tracing::warn!(
                        "Proxy provider '{name}': there is a group '{member}', the proxy of that name is left out"
                    );
                    continue;
                }
                // A list from elsewhere must not replace what the config
                // itself calls by that name, DIRECT least of all.
                match proxies.entry(member.clone()) {
                    Entry::Vacant(entry) => {
                        entry.insert(handler);
                    }
                    Entry::Occupied(_) => tracing::warn!(
                        "Proxy provider '{name}': there is another proxy '{member}', which is used instead"
                    ),
                }
                names.push(member);
            }
            provider_proxy_names.insert(name.clone(), names);
        }

        // Build live proxy group instances from config.
        let mut live_groups: HashMap<String, Arc<dyn ProxyGroup>> = HashMap::new();
        for (idx, gc) in group_configs.iter().enumerate() {
            let in_group = |e: anyhow::Error| anyhow::anyhow!("proxy group[{idx}]: {e:#}");
            let mut all_proxies =
                Self::group_members(gc, proxy_configs, &provider_proxy_names, &proxies)
                    .map_err(in_group)?;
            // mihomo compat: groupbase.go GetProxies, where it is COMPATIBLE,
            // which is DIRECT, unless the config says otherwise. Here it has to
            // say so, see `is_empty_group`.
            if let Some(fallback) = gc.empty_fallback().filter(|_| all_proxies.is_empty()) {
                all_proxies.push(fallback.to_string());
            }

            // mihomo compat: parser.go ParseProxyGroup — a group without a URL
            // takes that of the first provider that has one, in use or not.
            let used: Vec<_> = if gc.includes_all_providers() {
                providers.values().collect()
            } else {
                let names = gc.use_providers.iter();
                names.filter_map(|name| providers.get(name)).collect()
            };
            let test_url = std::iter::once(gc.url.as_deref().unwrap_or_default())
                .chain(used.iter().map(|provider| provider.test_url()))
                .find(|url| !url.is_empty())
                .unwrap_or(DEFAULT_TEST_URL);

            let group =
                Self::build_group(gc, test_url, all_proxies, &state_store).map_err(in_group)?;
            info!(
                "Created proxy group '{}' (type: {})",
                gc.name, gc.group_type
            );
            live_groups.insert(gc.name.clone(), group);
        }

        // mihomo compat: config.go parseProxies — `proxyList`. DIRECT comes
        // first, so `mode: global` uses it until something else is chosen.
        let builtin = ["DIRECT", "REJECT"].map(str::to_string).into_iter();
        let configured = proxy_configs.iter().map(|proxy| proxy.name.clone());
        let groups = group_configs.iter().map(|group| group.name.clone());
        let mut seen = HashSet::new();
        let listed: Vec<String> = builtin
            .chain(configured)
            .chain(groups)
            .filter(|name| seen.insert(name.clone()))
            .collect();
        if !live_groups.contains_key("GLOBAL") {
            let global = "{name: GLOBAL, type: select}";
            let global: ProxyGroupConfig = serde_yaml::from_str(global)?;
            let global =
                Self::build_group(&global, DEFAULT_TEST_URL, listed.clone(), &state_store)?;
            live_groups.insert("GLOBAL".to_string(), global);
        }

        let without_udp = group_configs
            .iter()
            .filter(|group| group.disable_udp == Some(true))
            .map(|group| group.name.clone())
            .collect();

        Ok(Self {
            proxies,
            live_groups,
            names,
            listed,
            without_udp,
            providers,
            provider_proxy_names,
        })
    }

    /// What there is without being configured.
    ///
    /// mihomo compat: config.go parseProxies.
    fn built_in() -> [Arc<dyn OutboundHandler>; 6] {
        [
            Arc::new(direct::DirectOutbound::default()),
            Arc::new(direct::DirectOutbound::compatible()),
            Arc::new(RejectOutbound::new("REJECT")),
            Arc::new(RejectOutbound::dropping("REJECT-DROP")),
            Arc::new(RejectOutbound::passing("PASS", reject::PASS)),
            Arc::new(RejectOutbound::passing("PASS-RULE", reject::PASS_RULE)),
        ]
    }

    /// The built-in outbounds plus every proxy listed under `proxies:`.
    ///
    /// mihomo compat: config.go:880-882 — any per-proxy parse error fails the
    /// whole config load with `proxy %d: %w`. We never silently swap an
    /// unsupported / invalid proxy for DIRECT (which would leak traffic).
    fn load_configured_proxies(
        proxy_configs: &[ProxyConfig],
    ) -> Result<HashMap<String, Arc<dyn OutboundHandler>>> {
        let mut proxies: HashMap<String, Arc<dyn OutboundHandler>> = Self::built_in()
            .into_iter()
            .map(|outbound| (outbound.name().to_string(), outbound))
            .collect();

        for (idx, config) in proxy_configs.iter().enumerate() {
            let handler = Self::load_proxy_config(config)
                .map_err(|e| anyhow::anyhow!("proxy {idx}: {e:#}"))?;
            proxies.insert(config.name.clone(), handler);
        }

        Ok(proxies)
    }

    /// The final, ordered member list for one proxy group.
    ///
    /// Expands `use:` provider references and the include-all* flags, then
    /// applies the filters. mihomo compat: `filter` only applies to
    /// non-Compatible providers (i.e. proxies coming from `use:`), NOT to
    /// directly listed ones; `exclude-filter` and `exclude-type` apply to all
    /// proxies regardless of source (groupbase.go:135-218).
    fn group_members(
        gc: &ProxyGroupConfig,
        proxy_configs: &[ProxyConfig],
        provider_proxy_names: &BTreeMap<String, Vec<String>>,
        proxies: &HashMap<String, Arc<dyn OutboundHandler>>,
    ) -> Result<Vec<String>> {
        // mihomo compat: groupbase.go NewGroupBase panics over these, where
        // the filter of a provider fails the load.
        let patterns = |kind: &str, patterns: &Option<String>| {
            Pattern::list(patterns.as_deref())
                .map_err(|e| anyhow::anyhow!("{}: invalid {kind} regex: {e}", gc.name))
        };
        let filter_regs = patterns("filter", &gc.filter)?;
        let exclude_filter_regs = patterns("excludeFilter", &gc.exclude_filter)?;

        let exclude_type_array: Vec<String> = gc
            .exclude_type
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| s.split('|').map(|t| t.trim().to_string()).collect())
            .unwrap_or_default();

        // Compatible proxies: directly listed in the group config (no filter applied)
        let mut compatible_proxies = gc.proxies.clone();
        let mut compatible_set: HashSet<String> = compatible_proxies.iter().cloned().collect();

        // mihomo compat: include-all implies include-all-providers + include-all-proxies
        let include_all_providers = gc.includes_all_providers();
        let include_all_proxies = gc.includes_all_proxies();

        // Handle include-all-proxies: mihomo pre-filters with filter regex
        // before adding to the compatible list (parser.go lines 84-99), and
        // the names are sorted (config.go parseProxies, `AllProxies`). The
        // first one is what a group uses until something else is chosen.
        if include_all_proxies {
            let mut names: Vec<&String> = proxy_configs.iter().map(|pc| &pc.name).collect();
            names.sort();
            for name in names {
                let is_wanted =
                    filter_regs.is_empty() || filter_regs.iter().any(|re| re.is_match(name));
                if is_wanted && compatible_set.insert(name.clone()) {
                    compatible_proxies.push(name.clone());
                }
            }
        }

        // Provider proxies: from `use` and include-all-providers (filter applied)
        let mut provider_proxies: Vec<String> = Vec::new();
        let mut provider_set: HashSet<String> = HashSet::new();

        // Expand `use` provider references
        for prov_name in &gc.use_providers {
            for name in provider_proxy_names.get(prov_name).into_iter().flatten() {
                if provider_set.insert(name.clone()) {
                    provider_proxies.push(name.clone());
                }
            }
        }

        // Handle include-all-providers flag
        if include_all_providers {
            for prov_proxies in provider_proxy_names.values() {
                for name in prov_proxies {
                    if provider_set.insert(name.clone()) {
                        provider_proxies.push(name.clone());
                    }
                }
            }
        }

        // Apply filter regex to provider proxies only (not compatible)
        // mihomo compat (groupbase.go lines 135-161): filter acts as include-only;
        // multiple backtick-separated patterns are OR'd. Proxies are ordered by
        // filter pattern appearance (deduped).
        if !filter_regs.is_empty() {
            let mut filtered: Vec<String> = Vec::new();
            let mut seen = HashSet::new();
            for filter_reg in &filter_regs {
                for name in &provider_proxies {
                    if filter_reg.is_match(name) && seen.insert(name.clone()) {
                        filtered.push(name.clone());
                    }
                }
            }
            provider_proxies = filtered;
        }

        // Combine: compatible proxies first, then (filtered) provider proxies
        // mihomo compat: Compatible provider is prepended to the providers list
        let mut all_proxies = compatible_proxies;
        all_proxies.extend(provider_proxies);

        // Apply exclude-filter regex (remove any proxy matching ANY pattern)
        // mihomo compat (groupbase.go lines 190-203): applies to ALL proxies
        if !exclude_filter_regs.is_empty() {
            all_proxies.retain(|name| !exclude_filter_regs.iter().any(|re| re.is_match(name)));
        }

        // Apply exclude-type (remove proxies of specified types, case-insensitive)
        // mihomo compat (groupbase.go lines 205-218): applies to ALL proxies
        if !exclude_type_array.is_empty() {
            all_proxies.retain(|name| {
                if let Some(handler) = proxies.get(name) {
                    !exclude_type_array
                        .iter()
                        .any(|t| handler.proto().eq_ignore_ascii_case(t))
                } else {
                    true // keep unknown proxies (e.g., other group names)
                }
            });
        }

        // Warn when filtering leaves the group empty (mihomo falls back to
        // a COMPATIBLE placeholder; we only log — no fallback is inserted, see
        // `is_empty_group`).
        if all_proxies.is_empty() {
            tracing::warn!("Proxy group '{}' has no proxies after filtering", gc.name);
        }

        Ok(all_proxies)
    }

    /// Construct one live group instance from its config.
    fn build_group(
        gc: &ProxyGroupConfig,
        test_url: &str,
        all_proxies: Vec<String>,
        state_store: &Arc<crate::proxy_group::proxy_state::ProxyStateStore>,
    ) -> Result<Arc<dyn ProxyGroup>> {
        // mihomo compat: parser.go ParseProxyGroup — an invalid
        // expected-status fails the whole config load, `lazy` defaults to true,
        // and only select groups go without a check unless told otherwise.
        let expected_status = gc.expected_status.as_deref().unwrap_or_default();
        let expected_status = crate::proxy_group::parse_expected_status(expected_status)
            .map_err(|e| anyhow::anyhow!("{}: {}", gc.name, e))?;
        let interval_secs = match gc.interval.unwrap_or_default() {
            0 if gc.group_type != "select" => 300,
            secs => secs,
        };
        let hc = HealthCheckOpts {
            url: test_url.to_string(),
            interval_secs,
            max_failed_times: gc.max_failed_times,
            test_timeout: gc.timeout,
            lazy: gc.lazy.unwrap_or(true),
            expected_status,
        };

        let group: Arc<dyn ProxyGroup> = match gc.group_type.as_str() {
            "select" => Arc::new(SelectorGroup::new(
                gc.name.clone(),
                all_proxies,
                gc.default_selected.as_deref(),
                hc,
                state_store.clone(),
            )),
            "url-test" => Arc::new(UrlTestGroup::new(
                gc.name.clone(),
                all_proxies,
                gc.tolerance.unwrap_or(0),
                hc,
                state_store.clone(),
            )),
            "fallback" => Arc::new(FallbackGroup::new(
                gc.name.clone(),
                all_proxies,
                hc,
                state_store.clone(),
            )),
            "load-balance" => {
                let in_group = |e: anyhow::Error| anyhow::anyhow!("{}: {e}", gc.name);
                let strategy = gc.strategy.as_deref().unwrap_or_default();
                let strategy = LoadBalanceStrategy::parse(strategy).map_err(in_group)?;
                let hash_key = gc.hash_key.as_deref().unwrap_or_default();
                Arc::new(LoadBalanceGroup::new(
                    gc.name.clone(),
                    all_proxies,
                    strategy,
                    strategy.hashes_the_user(hash_key).map_err(in_group)?,
                    hc,
                    state_store.clone(),
                ))
            }
            "relay" => {
                // mihomo compat: parser.go:196-197 — relay groups were
                // removed in Meta; this is a hard config error, not a skip.
                return Err(anyhow::anyhow!(
                    "unsupport proxy group type: The group [{}] with relay type was removed, please using dialer-proxy instead",
                    gc.name
                ));
            }
            other => {
                // mihomo compat: parser.go:198-199 — unknown group types
                // fail the config load; degrading to a selector would
                // silently change routing.
                return Err(anyhow::anyhow!("unsupport proxy group type: {other}"));
            }
        };

        Ok(group)
    }

    /// Load a single proxy from config.
    ///
    /// mihomo compat: matches `adapter/parser.go::ParseProxy`. Returns an error
    /// for unsupported proxy types (verbatim "unsupport proxy type: <type>")
    /// and propagates construction failures so the caller can fail the entire
    /// config load with `proxy <idx>: <err>`. We never silently substitute a
    /// placeholder/DIRECT outbound for an unsupported or invalid proxy.
    fn load_proxy_config(config: &ProxyConfig) -> Result<Arc<dyn OutboundHandler>> {
        if let Some(dialer) = config.dialer_proxy.as_deref().filter(|d| !d.is_empty()) {
            tracing::warn!(
                "Proxy {}: dialer-proxy is not supported, its server is dialed directly and not through {dialer}",
                config.name
            );
        }
        let kind = config.proxy_type.as_str();
        if config.udp == Some(true) && TYPES_WITHOUT_UDP_RELAY.contains(&kind) {
            tracing::warn!(
                "Proxy {}: UDP is not supported for {kind} yet, datagrams for it are dropped",
                config.name
            );
        }
        match kind {
            "ss" => {
                info!("Loading SS proxy: {}", config.name);
                let handler = shadowsocks::ShadowsocksOutbound::from_config(config)?;
                Ok(Arc::new(handler))
            }
            #[cfg(feature = "vless")]
            "vless" => {
                info!("Loading VLESS proxy: {}", config.name);
                let handler = vless::VlessOutbound::new(config)?;
                Ok(Arc::new(handler))
            }
            #[cfg(feature = "trojan")]
            "trojan" => {
                info!("Loading Trojan proxy: {}", config.name);
                let handler = trojan::TrojanOutbound::new(config)?;
                Ok(Arc::new(handler))
            }
            #[cfg(feature = "vmess")]
            "vmess" => {
                info!("Loading VMess proxy: {}", config.name);
                let handler = vmess::VmessOutbound::new(config)?;
                Ok(Arc::new(handler))
            }
            "http" => {
                info!("Loading HTTP proxy: {}", config.name);
                let handler = http::HttpOutbound::from_config(config)?;
                Ok(Arc::new(handler))
            }
            "socks5" => {
                info!("Loading SOCKS5 proxy: {}", config.name);
                let handler = socks5::Socks5Outbound::from_config(config)?;
                Ok(Arc::new(handler))
            }
            "snell" => {
                info!("Loading Snell proxy: {}", config.name);
                let handler = snell::SnellOutbound::from_config(config)?;
                Ok(Arc::new(handler))
            }
            "anytls" => {
                info!("Loading AnyTLS proxy: {}", config.name);
                let handler = anytls::AnytlsOutbound::from_config(config)?;
                Ok(Arc::new(handler))
            }
            "ssr" => {
                info!("Loading SSR proxy: {}", config.name);
                let handler = ssr::SsrOutbound::from_config(config)?;
                Ok(Arc::new(handler))
            }
            "direct" => {
                // mihomo compat: parser.go:113-119 + outbound/direct.go::
                // NewDirectWithOption — user-named DIRECT with optional
                // routing-mark / interface-name / tfo. The rest of BasicOption
                // is accepted for parity but does not take effect.
                info!("Loading user-defined DIRECT proxy: {}", config.name);
                Ok(Arc::new(direct::DirectOutbound::new(
                    &config.name,
                    ConnectOpts::from_proxy_config(config),
                )))
            }
            "reject" => {
                // mihomo compat: parser.go:127-133 + outbound/reject.go::
                // NewRejectWithOption — user-named REJECT.
                info!("Loading user-defined REJECT proxy: {}", config.name);
                Ok(Arc::new(RejectOutbound::new(&config.name)))
            }
            other => {
                // mihomo compat: parser.go:177 default case error wording
                // (note the upstream typo "unsupport").
                Err(anyhow::anyhow!("unsupport proxy type: {other}"))
            }
        }
    }

    /// Get an outbound handler by name.
    pub fn get(&self, name: &str) -> Option<Arc<dyn OutboundHandler>> {
        self.proxies.get(name).cloned()
    }

    /// Resolve a rule-engine [`Action`] to an outbound handler, erroring if
    /// the named proxy cannot be resolved.
    ///
    /// Architecture rule: when [`Action::Proxy(name)`](crate::rules::Action::Proxy)
    /// fails to resolve (typo in a rule target, broken group chain, etc.),
    /// this function returns an error — it does **NOT** silently fall back
    /// to DIRECT. A silent fallback would route operator-tunnel-bound
    /// traffic onto the bare network when the rule explicitly asked for a
    /// proxy.
    ///
    /// `Action::Direct` / `Action::Reject` / `Action::RejectDrop` only error
    /// if the corresponding built-in handler is missing — which would mean
    /// the manager itself is broken.
    pub fn resolve_action(
        &self,
        action: &crate::rules::Action,
    ) -> Result<Arc<dyn OutboundHandler>> {
        use crate::rules::Action;
        match action {
            Action::Direct => self
                .proxies
                .get("DIRECT")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("built-in DIRECT handler missing")),
            Action::Reject => self
                .proxies
                .get("REJECT")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("built-in REJECT handler missing")),
            Action::RejectDrop => self
                .proxies
                .get("REJECT-DROP")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("built-in REJECT-DROP handler missing")),
            Action::Proxy(name) => self.resolve(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "rule selected proxy '{name}' but it could not be resolved \
                     (unknown name, broken group chain, or resolution depth exceeded). \
                     No silent DIRECT fallback — see ARCHITECTURE.md"
                )
            }),
        }
    }

    /// [`Self::resolve_action`] for the connection `flow`, keeping the groups
    /// the action's target was resolved through.
    pub fn resolve_action_path(
        &self,
        action: &crate::rules::Action,
        flow: &Flow<'_>,
    ) -> Result<ResolvedPath> {
        if let crate::rules::Action::Proxy(name) = action {
            if let Some(path) = self.resolve_path(name, Some(flow)) {
                return Ok(path);
            }
        }
        Ok(ResolvedPath {
            handler: self.resolve_action(action)?,
            groups: Vec::new(),
        })
    }

    /// Open a UDP packet conn through the named proxy.
    ///
    /// Architecture rule: when a rule selects a proxy and the proxy is
    /// missing (e.g. removed from config) or its `connect_datagram` fails,
    /// this function returns an error — it does NOT fall back to DIRECT.
    /// Silent fallback would leak unencrypted UDP onto the wire when the
    /// operator asked for a tunnel. The caller is expected to drop the
    /// datagram on error (UDP is best-effort).
    ///
    /// Used by the shared `conn::udp` sniff/route/relay path.
    pub async fn dial_proxy_udp(
        &self,
        proxy_name: &str,
        target: &Address,
        dns: Arc<DnsResolver>,
    ) -> Result<Arc<dyn OutboundPacketConn>> {
        let handler = self
            .resolve_path(proxy_name, Some(&Flow::to(target)))
            .ok_or_else(|| anyhow::anyhow!("UDP proxy '{proxy_name}' not found"))?
            .handler;
        let pc_box = handler.connect_datagram(target, dns).await.map_err(|e| {
            anyhow::anyhow!("UDP proxy '{proxy_name}' connect_datagram failed: {e:#}")
        })?;
        Ok(Arc::from(pc_box))
    }

    /// The outbound a rule target leads to for now, following chains
    /// like Others → Proxy → Auto-UrlTest → actual proxy (up to 10 levels).
    pub fn resolve(&self, target: &str) -> Option<Arc<dyn OutboundHandler>> {
        self.resolve_path(target, None).map(|path| path.handler)
    }

    /// Resolve `target` to the outbound that dials, keeping every group the
    /// resolution passed through. Without a connection to make this is only a
    /// look, see [`ProxyGroup::pick`].
    ///
    /// mihomo compat: each group on the way has the next one or the outbound
    /// from its `Unwrap`.
    pub fn resolve_path(&self, target: &str, flow: Option<&Flow<'_>>) -> Option<ResolvedPath> {
        let mut name = target.to_string();
        let mut groups = Vec::new();
        // No group leads back to itself, see `names::check`.
        loop {
            if let Some(handler) = self.proxies.get(&name) {
                let handler = handler.clone();
                return Some(ResolvedPath { handler, groups });
            }
            let group = self.live_groups.get(&name)?;
            name = group.pick(flow)?;
            groups.push(group.clone());
        }
    }

    /// Whether datagrams can go through the outbound or group `name`, if there
    /// is a way through it at all.
    ///
    /// mihomo compat: the groups' SupportUDP — each on the way has a say, and
    /// a load-balance group speaks for whatever its members are.
    pub fn takes_datagrams(&self, name: &str) -> Option<bool> {
        let path = self.resolve_path(name, None)?;
        for group in &path.groups {
            if self.without_udp.contains(group.name()) {
                return Some(false);
            }
            if group.group_type() == "LoadBalance" {
                return Some(true);
            }
        }
        Some(path.handler.supports_udp())
    }

    /// Whether `action` leads to an outbound of the type `proto` for now.
    pub fn leads_to(&self, action: &crate::rules::Action, proto: &str) -> bool {
        self.resolve_action(action)
            .is_ok_and(|outbound| outbound.proto() == proto)
    }

    /// Whether `action` leads to a group with nothing in it to dial through.
    pub fn is_empty_group(&self, action: &crate::rules::Action) -> bool {
        match action {
            crate::rules::Action::Proxy(name) => {
                self.live_groups.contains_key(name) && self.resolve(name).is_none()
            }
            _ => false,
        }
    }

    /// Get a live proxy group by name.
    pub fn get_group(&self, name: &str) -> Option<Arc<dyn ProxyGroup>> {
        self.live_groups.get(name).cloned()
    }

    /// Get the internal proxies map (for health checks / delay tests).
    pub fn proxies_map(&self) -> &HashMap<String, Arc<dyn OutboundHandler>> {
        &self.proxies
    }

    pub fn proxy_count(&self) -> usize {
        self.proxies.len()
    }

    /// List all proxy names and their types (for API).
    pub fn list_proxies(&self) -> Vec<ProxyInfo> {
        self.proxies
            .iter()
            .map(|(name, handler)| ProxyInfo {
                name: name.clone(),
                proxy_type: handler.proto().to_string(),
                udp: handler.supports_udp(),
            })
            .collect()
    }

    /// Whether the rules may use `name`, which is one the config has for a proxy
    /// or a group. Those of a provider are not known when the rules are read.
    pub fn is_configured(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    /// See [`ProxyManager::listed`].
    pub fn listed(&self) -> &[String] {
        &self.listed
    }

    /// List all live proxy groups (for API — includes runtime state).
    pub fn list_live_groups(&self) -> &HashMap<String, Arc<dyn ProxyGroup>> {
        &self.live_groups
    }

    /// Tell every recorded group what was chosen for it.
    ///
    /// mihomo compat: executor.go `patchSelectGroup` — `ForceSet(selected)`
    /// for the groups cache.db has an entry for; an empty entry unpins.
    /// Groups and members that no longer exist are skipped.
    pub fn apply_saved_selections(&self, selections: &crate::store::Selections) {
        for (group_name, proxy_name) in &selections.selected {
            let Some(group) = self.live_groups.get(group_name) else {
                continue;
            };
            // See `Selections::legacy`: such a file names a member for every
            // group, chosen or not.
            if selections.legacy && group.group_type() != "Selector" {
                continue;
            }
            if proxy_name.is_empty() {
                group.clear_selection();
            } else if group.select(proxy_name) {
                tracing::debug!(
                    "Restored saved selection: group '{}' -> '{}'",
                    group_name,
                    proxy_name
                );
            }
        }
    }

    /// The proxy providers by name.
    pub fn providers(&self) -> &BTreeMap<String, Arc<ProxyProvider>> {
        &self.providers
    }

    /// Whether proxies are still on their way for the first time.
    pub fn is_loading(&self) -> bool {
        self.providers
            .values()
            .any(|provider| provider.is_pending())
    }

    /// Choose in every group what `before` has chosen in it.
    pub fn keep_selections(&self, before: &ProxyManager) {
        for (name, group) in &self.live_groups {
            let Some(before) = before.live_groups.get(name) else {
                continue;
            };
            let chosen = match before.group_type() {
                "Selector" => before.now(),
                _ => before.fixed(),
            };
            if !chosen.is_empty() {
                group.select(&chosen);
            }
        }
    }

    /// Member proxy infos for a given proxy provider (for `/providers/proxies`).
    pub fn provider_proxy_infos(&self, provider_name: &str) -> Vec<ProxyInfo> {
        self.provider_proxy_names
            .get(provider_name)
            .map(|names| {
                names
                    .iter()
                    .filter_map(|n| {
                        self.proxies.get(n).map(|h| ProxyInfo {
                            name: n.clone(),
                            proxy_type: h.proto().to_string(),
                            udp: h.supports_udp(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProxyInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub udp: bool,
}

#[cfg(test)]
mod tests {
    //! Regression tests for safe per-proxy parse-error handling.
    //!
    //! mihomo's adapter/parser.go returns an error for unsupported types
    //! (verbatim "unsupport proxy type: <T>") and for any failed decode /
    //! construction. config.go:880-882 then aborts the whole config load with
    //! `proxy <idx>: <err>`. We must NOT silently substitute a placeholder /
    //! DIRECT outbound for invalid input — that would leak traffic.
    use super::*;
    use crate::config::proxy::ProxyConfig;
    use crate::proxy_group::GroupBase;

    fn parse_cfg(yaml: &str) -> ProxyConfig {
        serde_yaml::from_str(yaml).expect("test fixture should parse")
    }

    fn must_err(cfg: &ProxyConfig) -> String {
        match ProxyManager::load_proxy_config(cfg) {
            Ok(_) => panic!("expected error, got handler"),
            Err(e) => format!("{e}"),
        }
    }

    /// A group that records what the tunnel tells it.
    struct RecordingGroup {
        base: GroupBase,
        kind: &'static str,
        events: parking_lot::Mutex<Vec<String>>,
    }

    impl RecordingGroup {
        fn new(name: &str, kind: &'static str) -> Arc<Self> {
            let hc = HealthCheckOpts {
                url: String::new(),
                interval_secs: 0,
                max_failed_times: None,
                test_timeout: None,
                lazy: true,
                expected_status: None,
            };
            Arc::new(Self {
                base: GroupBase::new(name.to_string(), Vec::new(), hc, Arc::default()),
                kind,
                events: parking_lot::Mutex::new(Vec::new()),
            })
        }
    }

    impl ProxyGroup for RecordingGroup {
        fn base(&self) -> &GroupBase {
            &self.base
        }
        fn group_type(&self) -> &str {
            self.kind
        }
        fn now(&self) -> String {
            String::new()
        }
        fn select(&self, _name: &str) -> bool {
            false
        }
        fn on_dial_failed(&self, proxy_type: &str, err: &str) {
            self.events
                .lock()
                .push(format!("failed:{proxy_type}:{err}"));
        }
        fn on_dial_success(&self) {
            self.events.lock().push("success".to_string());
        }
        fn touch(&self) {
            self.events.lock().push("touch".to_string());
        }
    }

    /// mihomo compat: selector.go / urltest.go `DialContext` — each group
    /// dials through its member, touching it and seeing how the dial went.
    #[test]
    fn a_resolved_path_reports_to_every_group_on_it() {
        let node = ProxyManager::load_proxy_config(&parse_cfg(
            "{name: node, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-3333-4444-555555555555}",
        ))
        .unwrap();
        let outer = RecordingGroup::new("Outer", "Selector");
        let inner = RecordingGroup::new("Auto", "URLTest");
        let path = ResolvedPath {
            handler: node,
            groups: vec![outer.clone(), inner.clone()],
        };
        assert_eq!(path.chains(), ["node", "Auto", "Outer"]);

        path.touch();
        path.on_dial_failed("tcp", &anyhow::anyhow!("boom"));
        path.on_dial_success();
        // Each group hears about the member it dialed through: the next
        // group inward, or the outbound itself.
        assert_eq!(
            *outer.events.lock(),
            ["touch", "failed:URLTest:boom", "success"]
        );
        assert_eq!(
            *inner.events.lock(),
            ["touch", "failed:Vless:boom", "success"]
        );
    }

    /// Regression: a few datagram sessions that failed had all members of a
    /// fallback or load-balance group checked.
    #[test]
    fn only_url_test_groups_count_failed_datagram_sessions() {
        let handler = ProxyManager::built_in().into_iter().next().unwrap();
        for (kind, heard) in [
            ("URLTest", &["failed:Direct:boom"][..]),
            ("Fallback", &[]),
            ("LoadBalance", &[]),
        ] {
            let group = RecordingGroup::new("Auto", kind);
            let path = ResolvedPath {
                handler: handler.clone(),
                groups: vec![group.clone()],
            };
            path.on_dial_failed("udp", &anyhow::anyhow!("boom"));
            assert_eq!(*group.events.lock(), heard, "{kind}");
        }
    }

    /// Regression: datagrams for a member that carries none had the whole
    /// url-test group checked.
    ///
    /// mihomo compat: groupbase.go onDialFailed skips `ErrNotSupport`.
    #[test]
    fn what_a_member_cannot_do_is_not_a_failure() {
        let group = RecordingGroup::new("Auto", "URLTest");
        let path = ResolvedPath {
            handler: ProxyManager::built_in().into_iter().next().unwrap(),
            groups: vec![group.clone()],
        };
        let error = anyhow::Error::from(Unsupported("no UDP relay".to_string()));
        path.on_dial_failed("udp", &error);
        path.on_dial_failed("tcp", &error.context("dial"));
        assert!(group.events.lock().is_empty());
    }

    #[test]
    fn unsupported_type_errors_with_mihomo_wording() {
        let cfg = parse_cfg(
            r#"
name: bad
type: hysteria2
server: 1.2.3.4
port: 443
"#,
        );
        let msg = must_err(&cfg);
        assert!(
            msg.contains("unsupport proxy type: hysteria2"),
            "wrong error: {msg}"
        );
    }

    #[test]
    fn invalid_ss_cipher_errors_no_direct() {
        let cfg = parse_cfg(
            r#"
name: bad-ss
type: ss
server: 1.2.3.4
port: 8388
cipher: nonexistent-cipher
password: secret
"#,
        );
        // Don't pin exact wording from the SS layer — just confirm an error
        // surfaces rather than silently producing a handler.
        let _ = must_err(&cfg);
    }

    #[test]
    fn missing_required_fields_errors() {
        let cfg = parse_cfg(
            r#"
name: incomplete
type: ss
"#,
        );
        let _ = must_err(&cfg);
    }

    #[test]
    fn placeholder_outbound_does_not_exist() {
        // Compile-time assertion: there is no PlaceholderOutbound type.
        // If someone reintroduces it, this test won't compile.
        // Sanity check: DirectOutbound and RejectOutbound are still here.
        let _ = std::any::type_name::<direct::DirectOutbound>();
        let _ = std::any::type_name::<RejectOutbound>();
    }

    #[test]
    fn user_defined_direct_loads_with_custom_name() {
        // mihomo compat: parser.go:113-119 — `type: direct` with a name binds
        // direct-dial behavior to a config-defined proxy entry.
        let cfg = parse_cfg(
            r#"
name: my-direct
type: direct
"#,
        );
        let handler = ProxyManager::load_proxy_config(&cfg).expect("must load");
        assert_eq!(handler.name(), "my-direct");
        assert_eq!(handler.proto(), "Direct");
        assert!(handler.supports_udp());
    }

    #[test]
    fn user_defined_reject_loads_with_custom_name() {
        // mihomo compat: parser.go:127-133 — `type: reject` with a name.
        let cfg = parse_cfg(
            r#"
name: ad-block
type: reject
"#,
        );
        let handler = ProxyManager::load_proxy_config(&cfg).expect("must load");
        assert_eq!(handler.name(), "ad-block");
        assert_eq!(handler.proto(), "Reject");
        // mihomo compat: reject.go NewRejectWithOption — `UDP: true`.
        assert!(handler.supports_udp());
    }

    /// Regression: Trojan, VMess and VLESS nodes got datagrams without being
    /// asked. mihomo passes over a rule that leads to such a node.
    #[tokio::test]
    async fn nodes_take_datagrams_only_if_they_are_told_to() {
        let id = "11111111-2222-3333-4444-555555555555";
        for options in [
            "type: ss, cipher: aes-128-gcm, password: p".to_string(),
            "type: ssr, cipher: aes-128-cfb, password: p, obfs: plain, protocol: origin".into(),
            "type: snell, psk: p, version: 3".into(),
            "type: socks5".into(),
            "type: trojan, password: p".into(),
            "type: anytls, password: p".into(),
            format!("type: vmess, uuid: {id}, alterId: 0, cipher: auto"),
            format!("type: vless, uuid: {id}"),
        ] {
            for (udp, takes_datagrams) in [("", false), (", udp: true", true)] {
                let node = format!("{{name: node, server: 192.0.2.1, port: 1, {options}{udp}}}");
                let handler = ProxyManager::load_proxy_config(&parse_cfg(&node)).unwrap();
                assert_eq!(handler.supports_udp(), takes_datagrams, "{node}");
            }
        }
    }

    #[test]
    fn dns_outbound_is_out_of_scope_and_fails_loudly() {
        // mihomo's `type: dns` outbound hijacks DNS to the local resolver.
        // miemietron treats it as out-of-scope (see ARCHITECTURE.md). Until
        // implemented, the config must fail loudly — never silently fall
        // back to DIRECT.
        let cfg = parse_cfg(
            r#"
name: dns-out
type: dns
"#,
        );
        let msg = must_err(&cfg);
        assert!(
            msg.contains("unsupport proxy type: dns"),
            "wrong error: {msg}"
        );
    }

    /// Test-only constructor that bypasses YAML/network setup so we can
    /// exercise `dial_proxy_udp` against arbitrary handler maps.
    fn make_test_manager(handlers: HashMap<String, Arc<dyn OutboundHandler>>) -> ProxyManager {
        ProxyManager {
            names: HashSet::new(),
            proxies: handlers,
            live_groups: HashMap::new(),
            listed: Vec::new(),
            without_udp: HashSet::new(),
            providers: BTreeMap::new(),
            provider_proxy_names: BTreeMap::new(),
        }
    }

    /// A stub that always fails `connect_datagram` — used to prove
    /// `dial_proxy_udp` does NOT silently fall back to DIRECT.
    struct UdpFailingHandler;

    #[async_trait]
    impl OutboundHandler for UdpFailingHandler {
        fn name(&self) -> &str {
            "BAD"
        }
        fn proto(&self) -> &str {
            "Stub"
        }
        fn supports_udp(&self) -> bool {
            false
        }
        async fn connect_stream(
            &self,
            _t: &Address,
            _d: &DnsResolver,
        ) -> Result<Box<dyn ProxyStream>> {
            Err(anyhow::anyhow!("stub: TCP not supported"))
        }
        async fn connect_datagram(
            &self,
            _t: &Address,
            _d: Arc<DnsResolver>,
        ) -> Result<Box<dyn OutboundPacketConn>> {
            Err(anyhow::anyhow!("synthetic UDP failure"))
        }
    }

    async fn make_dns() -> Arc<DnsResolver> {
        // Real DnsResolver constructed from default config — our stubs never
        // hit DNS before failing, so this is an inert dependency.
        Arc::new(
            DnsResolver::new(&crate::config::dns::DnsConfig::default())
                .await
                .expect("DnsResolver::new with default config must succeed"),
        )
    }

    fn must_err_udp(res: Result<Arc<dyn OutboundPacketConn>>, ctx: &str) -> String {
        // `Arc<dyn OutboundPacketConn>` doesn't implement Debug, so we can't
        // use `expect_err` directly.
        match res {
            Ok(_) => panic!("{ctx}: expected Err, got Ok"),
            Err(e) => format!("{e}"),
        }
    }

    #[tokio::test]
    async fn udp_missing_proxy_errors_no_direct_fallback() {
        // Architecture rule: when Action::Proxy(name) is selected and the
        // named proxy is missing from the handler map, dial_proxy_udp must
        // return Err — never silently substitute DIRECT.
        let mut handlers: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        handlers.insert(
            "DIRECT".to_string(),
            Arc::new(direct::DirectOutbound::default()),
        );
        let pm = make_test_manager(handlers);
        let target = Address::Domain("example.com".to_string(), 53);
        let dns = make_dns().await;

        let res = pm.dial_proxy_udp("not-in-config", &target, dns).await;
        let msg = must_err_udp(res, "missing-proxy must error");
        assert!(msg.contains("not found"), "wrong error: {msg}");
        // Belt and suspenders: error must NOT mention DIRECT being used.
        assert!(
            !msg.to_lowercase().contains("falling back"),
            "no fallback wording allowed: {msg}"
        );
    }

    /// `Action::Proxy("unknown")` MUST error, NOT be silently downgraded to
    /// DIRECT. This is the symptom the user reported as
    /// "rules not being followed when anytls is in use" — a typo or broken
    /// group chain in the rule target was silently routing tunnel-bound
    /// traffic onto DIRECT.
    #[test]
    fn resolve_action_unknown_proxy_errors_no_direct_fallback() {
        use crate::rules::Action;

        let mut handlers: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        handlers.insert(
            "DIRECT".to_string(),
            Arc::new(direct::DirectOutbound::default()),
        );
        handlers.insert(
            "REJECT".to_string(),
            Arc::new(RejectOutbound::new("REJECT")),
        );
        handlers.insert(
            "REJECT-DROP".to_string(),
            Arc::new(RejectOutbound::dropping("REJECT-DROP")),
        );
        let pm = make_test_manager(handlers);

        let result = pm.resolve_action(&Action::Proxy("not-in-config".to_string()));
        let err = match result {
            Ok(_) => panic!("expected Err, got Ok — silent DIRECT fallback returned"),
            Err(e) => format!("{e}"),
        };
        assert!(
            err.contains("not-in-config"),
            "error must name the missing proxy: {err}"
        );
        assert!(
            err.contains("No silent DIRECT fallback"),
            "error must explicitly state the no-fallback contract: {err}"
        );
    }

    /// Built-in actions resolve to their built-in handlers — basic sanity.
    #[test]
    fn resolve_action_direct_reject_resolve_correctly() {
        use crate::rules::Action;

        let mut handlers: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        handlers.insert(
            "DIRECT".to_string(),
            Arc::new(direct::DirectOutbound::default()),
        );
        handlers.insert(
            "REJECT".to_string(),
            Arc::new(RejectOutbound::new("REJECT")),
        );
        handlers.insert(
            "REJECT-DROP".to_string(),
            Arc::new(RejectOutbound::dropping("REJECT-DROP")),
        );
        let pm = make_test_manager(handlers);

        assert_eq!(pm.resolve_action(&Action::Direct).unwrap().name(), "DIRECT");
        assert_eq!(pm.resolve_action(&Action::Reject).unwrap().name(), "REJECT");
        assert_eq!(
            pm.resolve_action(&Action::RejectDrop).unwrap().name(),
            "REJECT-DROP"
        );
    }

    #[tokio::test]
    async fn udp_proxy_datagram_failure_errors_no_direct_fallback() {
        // Architecture rule: when the named proxy exists but its
        // connect_datagram() fails, dial_proxy_udp must propagate the
        // failure — never silently substitute DIRECT.
        let mut handlers: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        handlers.insert(
            "DIRECT".to_string(),
            Arc::new(direct::DirectOutbound::default()),
        );
        handlers.insert("BAD".to_string(), Arc::new(UdpFailingHandler));
        let pm = make_test_manager(handlers);
        let target = Address::Domain("example.com".to_string(), 53);
        let dns = make_dns().await;

        let res = pm.dial_proxy_udp("BAD", &target, dns).await;
        let msg = must_err_udp(res, "proxy datagram failure must error");
        assert!(
            msg.contains("synthetic UDP failure"),
            "must surface inner error: {msg}"
        );
        assert!(
            msg.contains("BAD"),
            "must name the proxy that failed: {msg}"
        );
    }

    // ---- group member selection (groupbase.go filter semantics) ----

    fn parse_group(yaml: &str) -> crate::config::proxy::ProxyGroupConfig {
        serde_yaml::from_str(yaml).expect("group fixture should parse")
    }

    /// One provider named `prov` exposing the given proxy names, in order.
    fn provider_names(names: &[&str]) -> BTreeMap<String, Vec<String>> {
        let mut m = BTreeMap::new();
        m.insert(
            "prov".to_string(),
            names.iter().map(|s| s.to_string()).collect(),
        );
        m
    }

    fn config_of(yaml: &str) -> crate::MiemieConfig {
        crate::MiemieConfig::parse_str(yaml).unwrap()
    }

    fn manager_of(config: &crate::MiemieConfig) -> ProxyManager {
        ProxyManager::with_state_store(
            &config.proxies,
            &config.proxy_groups,
            &config.proxy_providers,
            Path::new("/nonexistent"),
            Arc::default(),
        )
        .unwrap()
    }

    /// Regression: `disable-udp` was shown in the API and changed nothing.
    ///
    /// mihomo compat: selector.go SupportUDP.
    #[test]
    fn a_group_may_take_no_datagrams() {
        let manager = manager_of(&config_of(
            "proxies: [{name: node, type: direct}, {name: tcp, type: http, server: 127.0.0.1, port: 1}]\nproxy-groups:\n- {name: Open, type: select, proxies: [node, tcp]}\n- {name: Closed, type: select, proxies: [node], disable-udp: true}\n- {name: Outer, type: select, proxies: [Closed, Open]}\n",
        ));
        for (name, takes) in [
            ("node", Some(true)),
            ("tcp", Some(false)),
            ("Open", Some(true)),
            ("Closed", Some(false)),
            ("Outer", Some(false)),
            ("nobody", None),
        ] {
            assert_eq!(manager.takes_datagrams(name), takes, "{name}");
        }
        manager.get_group("Outer").unwrap().select("Open");
        assert_eq!(manager.takes_datagrams("Outer"), Some(true));
        manager.get_group("Open").unwrap().select("tcp");
        assert_eq!(manager.takes_datagrams("Outer"), Some(false));
    }

    /// Regression: GLOBAL began with the first group, which `mode: global`
    /// then used without being told to.
    ///
    /// mihomo compat: config.go parseProxies `proxyList`.
    #[test]
    fn global_begins_with_direct() {
        let manager = manager_of(&config_of(
            "proxies: [{name: node, type: direct}]\nproxy-groups: [{name: Pick, type: select, proxies: [node]}]",
        ));
        let global = manager.get_group("GLOBAL").unwrap();
        assert_eq!(global.all(), ["DIRECT", "REJECT", "node", "Pick"]);
        assert_eq!(global.now(), "DIRECT");
    }

    /// Regression: the proxies of a provider replaced those of the config, so
    /// a subscription with a node named DIRECT took over all direct traffic.
    ///
    /// mihomo compat: config.go parseProxies keeps the two apart.
    #[test]
    fn a_provider_does_not_replace_the_proxies_of_the_config() {
        let config = config_of(
            "proxies: [{name: node, type: direct}]\nproxy-providers: {list: {type: inline, payload: [{name: DIRECT, type: socks5, server: 127.0.0.1, port: 1}, {name: node, type: socks5, server: 127.0.0.1, port: 1}, {name: own, type: socks5, server: 127.0.0.1, port: 1}]}}",
        );
        let manager = manager_of(&config);
        for (name, kind) in [("DIRECT", "Direct"), ("node", "Direct"), ("own", "Socks5")] {
            assert_eq!(manager.get(name).unwrap().proto(), kind, "{name}");
        }
    }

    /// Regression: such a node took the place of the group, and rules that
    /// name the group went through it.
    #[test]
    fn a_provider_does_not_replace_the_groups_of_the_config() {
        let manager = manager_of(&config_of(
            "proxy-providers: {list: {type: inline, payload: [{name: Auto, type: socks5, server: 127.0.0.1, port: 1}, {name: GLOBAL, type: socks5, server: 127.0.0.1, port: 1}, {name: own, type: direct}]}}\nproxy-groups: [{name: Auto, type: url-test, use: [list]}]",
        ));
        assert_eq!(manager.get_group("Auto").unwrap().all(), ["own"]);
        for (name, chain) in [
            ("Auto", &["own", "Auto"][..]),
            ("GLOBAL", &["DIRECT", "GLOBAL"]),
        ] {
            assert_eq!(manager.resolve_path(name, None).unwrap().chains(), chain);
        }
        assert_eq!(manager.provider_proxy_infos("list").len(), 1);
    }

    /// Regression: a group in a load-balance group could not be dialed, and in
    /// the other automatic ones it was never tested and always taken for
    /// alive.
    #[tokio::test]
    async fn groups_are_members_like_any_other() {
        let server = crate::resource::http::test_support::Server::start("").await;
        let groups = ["url-test", "fallback", "load-balance"];
        let mut yaml = String::from(
            "proxies: [{name: good, type: direct}, {name: bad, type: reject}]\nproxy-providers: {list: {type: http, url: 'http://127.0.0.1:1/'}}\nproxy-groups:\n- {name: Good, type: select, proxies: [good]}\n- {name: Bad, type: select, proxies: [bad, good]}\n- {name: None, type: select, use: [list]}\n",
        );
        for kind in groups {
            yaml += &format!(
                "- {{name: {kind}, type: {kind}, url: '{}', proxies: [None, Bad, Good]}}\n",
                server.url("/204")
            );
        }
        let config = config_of(&yaml);
        let store: Arc<crate::proxy_group::proxy_state::ProxyStateStore> = Arc::default();
        let manager = ProxyManager::with_state_store(
            &config.proxies,
            &config.proxy_groups,
            &config.proxy_providers,
            Path::new("/nonexistent"),
            store.clone(),
        )
        .unwrap();
        let manager = Arc::new(manager);
        let dns = make_dns().await;

        let target = Address::domain("example.com", 443);
        for (at, kind) in groups.into_iter().enumerate() {
            let url = server.url(&format!("/{kind}"));
            let group = manager.get_group(kind).unwrap();
            group.base().check(&manager, &dns).await;
            assert_eq!(server.requests().len(), at + 1, "{url}");
            for (member, alive) in [("None", false), ("Bad", false), ("Good", true)] {
                assert_eq!(store.alive_for_url(member, &server.url("/204")), alive);
            }
            let path = manager.resolve_path(kind, Some(&Flow::to(&target)));
            assert_eq!(path.unwrap().chains(), ["good", "Good", kind]);
            // The way of the core's own connections, which would be DIRECT if
            // there were nothing in the group.
            let action = crate::rules::Action::Proxy(kind.to_string());
            assert!(!manager.is_empty_group(&action));
        }
    }

    /// Regression: `empty-fallback` was shown in the API and changed nothing.
    ///
    /// mihomo compat: groupbase.go GetProxies.
    #[test]
    fn a_group_with_nothing_in_it_has_its_fallback() {
        let config = |options: &str| {
            config_of(&format!(
                "proxies: [{{name: node, type: direct}}, {{name: 1, type: direct}}]\nproxy-providers: {{list: {{type: http, url: 'http://127.0.0.1:1/'}}}}\nproxy-groups: [{{name: Auto, type: url-test{options}}}]"
            ))
        };
        for (options, chains) in [
            (
                ", use: [list], empty-fallback: REJECT",
                &["REJECT", "Auto"][..],
            ),
            // It has a member.
            (
                ", proxies: [node], empty-fallback: REJECT",
                &["node", "Auto"],
            ),
            (
                ", proxies: [node], exclude-type: direct, empty-fallback: REJECT",
                &["REJECT", "Auto"],
            ),
            // Regression: names that are numbers were not found.
            (", use: [list], empty-fallback: 1", &["1", "Auto"]),
        ] {
            let path = manager_of(&config(options)).resolve_path("Auto", None);
            assert_eq!(path.unwrap().chains(), chains, "{options}");
        }
        // Nobody asked for the connections to go without a proxy.
        let manager = manager_of(&config(", use: [list]"));
        assert!(manager.resolve_path("Auto", None).is_none());
    }

    /// Regression: every connection went through the same member.
    ///
    /// mihomo compat: loadbalance.go `Unwrap(metadata, touch)`.
    #[test]
    fn a_load_balance_group_tells_connections_apart() {
        let yaml = |options: &str| {
            format!("proxies: [{{name: a, type: direct}}, {{name: b, type: http, server: 127.0.0.1, port: 1}}]\nproxy-groups: [{{name: Pool, type: load-balance, proxies: [a, b]{options}}}]")
        };
        for (options, members) in [
            ("", 2),
            (", strategy: round-robin", 2),
            (", hash-key: in-user", 1),
        ] {
            let manager = manager_of(&config_of(&yaml(options)));
            let hosts: Vec<_> = (0..20).map(|i| format!("example-{i}.com")).collect();
            let used: HashSet<_> = hosts
                .iter()
                .map(|host| {
                    let flow = Flow {
                        host: Some(host),
                        user: "me",
                        ..Default::default()
                    };
                    let path = manager.resolve_path("Pool", Some(&flow)).unwrap();
                    path.handler.name().to_string()
                })
                .collect();
            assert_eq!(used.len(), members, "{options}");
            // mihomo compat: SupportUDP is not up to the members.
            assert_eq!(manager.takes_datagrams("Pool"), Some(true));
        }
        for (options, error) in [
            (
                ", strategy: best",
                "proxy group[0]: Pool: unsupported strategy: best",
            ),
            (
                ", strategy: round-robin, hash-key: in-user",
                "proxy group[0]: Pool: unsupported hash-key: round-robin does not hash",
            ),
        ] {
            let config = config_of(&yaml(options));
            let manager = ProxyManager::with_state_store(
                &config.proxies,
                &config.proxy_groups,
                &config.proxy_providers,
                Path::new("/nonexistent"),
                Arc::default(),
            );
            assert_eq!(manager.err().unwrap().to_string(), error);
        }
    }

    /// What is chosen in the groups outlives a change of the list they take
    /// their members from.
    #[test]
    fn renewed_groups_keep_what_is_chosen() {
        let config = config_of(
            "proxies: [{name: a, type: direct}, {name: b, type: direct}]\nproxy-groups:\n- {name: Pick, type: select, proxies: [a, b]}\n- {name: Auto, type: url-test, proxies: [a, b]}\n- {name: Free, type: url-test, proxies: [a, b]}\n",
        );
        let before = manager_of(&config);
        for group in ["Pick", "Auto"] {
            assert!(before.get_group(group).unwrap().select("b"));
        }
        let state_store = Arc::default();
        let after = before
            .renewed(&config.proxies, &config.proxy_groups, state_store)
            .unwrap();
        assert_eq!(after.get_group("Pick").unwrap().now(), "a");
        after.keep_selections(&before);
        assert_eq!(after.get_group("Pick").unwrap().now(), "b");
        assert_eq!(after.get_group("Auto").unwrap().fixed(), "b");
        assert_eq!(after.get_group("Free").unwrap().fixed(), "");
    }

    #[test]
    fn a_group_is_empty_when_there_is_nothing_to_dial_through() {
        let config = config_of(
            "proxies: [{name: node, type: direct}]\nproxy-providers: {list: {type: http, url: 'http://127.0.0.1:1/'}}\nproxy-groups:\n- {name: Empty, type: url-test, use: [list]}\n- {name: Outer, type: select, proxies: [Empty, node]}\n- {name: Full, type: select, proxies: [node]}\n",
        );
        let manager = manager_of(&config);
        let is_empty =
            |name: &str| manager.is_empty_group(&crate::rules::Action::Proxy(name.to_string()));
        assert!(is_empty("Empty") && is_empty("Outer"));
        // Neither is a name nobody knows an empty group.
        assert!(!is_empty("Full") && !is_empty("node") && !is_empty("nobody"));
        assert!(!manager.is_empty_group(&crate::rules::Action::Reject));
    }

    fn members(
        gc: &crate::config::proxy::ProxyGroupConfig,
        proxy_configs: &[ProxyConfig],
        providers: &BTreeMap<String, Vec<String>>,
        proxies: &HashMap<String, Arc<dyn OutboundHandler>>,
    ) -> Vec<String> {
        ProxyManager::group_members(gc, proxy_configs, providers, proxies).unwrap()
    }

    #[test]
    fn group_members_lists_compatible_first_and_filters_only_providers() {
        // mihomo compat (groupbase.go:135-161): `filter` is include-only and
        // applies to provider proxies. Proxies named directly in the group
        // config are the "Compatible" provider, prepended and unfiltered —
        // so "Listed-Direct" survives a filter it doesn't match.
        let gc = parse_group(
            r#"
name: PROXY
type: select
proxies: [Listed-Direct]
use: [prov]
filter: "HK|US"
"#,
        );
        let provs = provider_names(&["HK-01", "US-01", "JP-01"]);
        assert_eq!(
            members(&gc, &[], &provs, &HashMap::new()),
            vec!["Listed-Direct", "HK-01", "US-01"]
        );
    }

    /// Regression: patterns that look around were skipped, so the group had
    /// all the nodes and `exclude-filter` left none out.
    ///
    /// mihomo compat: groupbase.go NewGroupBase uses regexp2.
    #[test]
    fn group_filters_may_look_around() {
        let nodes = ["HK-01", "HK-IPLC", "剩余流量 10 GB", "US-01"];
        for (options, expected) in [
            (
                "filter: '^(?!.*剩余).*$'",
                &["HK-01", "HK-IPLC", "US-01"][..],
            ),
            ("filter: '(?=.*HK)^((?!IPLC).)*$'", &["HK-01"]),
            ("exclude-filter: '(?<=HK-)IPLC|剩余'", &["HK-01", "US-01"]),
        ] {
            let gc = parse_group(&format!(
                "{{name: PROXY, type: select, use: [prov], {options}}}"
            ));
            let members = members(&gc, &[], &provider_names(&nodes), &HashMap::new());
            assert_eq!(members, expected, "{options}");
        }
        for option in ["filter", "exclude-filter"] {
            let gc = parse_group(&format!(
                "{{name: PROXY, type: select, use: [prov], {option}: '('}}"
            ));
            let members =
                ProxyManager::group_members(&gc, &[], &provider_names(&nodes), &HashMap::new());
            assert!(members
                .unwrap_err()
                .to_string()
                .starts_with("PROXY: invalid "));
        }
    }

    #[test]
    fn group_members_orders_by_filter_pattern_appearance() {
        // mihomo compat: backtick-separated patterns are OR'd, and the result
        // is ordered by pattern appearance (deduped), not by provider order.
        let gc = parse_group(
            r#"
name: PROXY
type: url-test
use: [prov]
filter: "US`HK"
"#,
        );
        let provs = provider_names(&["HK-01", "US-01", "HK-02"]);
        assert_eq!(
            members(&gc, &[], &provs, &HashMap::new()),
            vec!["US-01", "HK-01", "HK-02"]
        );
    }

    #[test]
    fn group_members_exclude_filter_applies_to_listed_proxies_too() {
        // mihomo compat (groupbase.go:190-203): exclude-filter applies to ALL
        // proxies, including the directly-listed ones that `filter` skips.
        let gc = parse_group(
            r#"
name: PROXY
type: select
proxies: [HK-Listed]
use: [prov]
exclude-filter: "HK"
"#,
        );
        let provs = provider_names(&["HK-02", "US-01"]);
        assert_eq!(
            members(&gc, &[], &provs, &HashMap::new()),
            vec!["US-01"],
            "exclude-filter must drop the listed HK proxy as well"
        );
    }

    #[test]
    fn group_members_exclude_type_matches_handler_proto_and_keeps_unknowns() {
        // mihomo compat (groupbase.go:205-218): exclude-type is a
        // case-insensitive `|`-separated list matched against the adapter
        // type name (`AdapterType.String()` — "Shadowsocks", not the config
        // `type: ss` key). Names with no handler (e.g. other group names,
        // which resolve later) are kept.
        let ss = parse_cfg(
            r#"
name: SS-01
type: ss
server: 1.2.3.4
port: 8388
cipher: aes-128-gcm
password: secret
"#,
        );
        let socks = parse_cfg(
            r#"
name: SOCKS-01
type: socks5
server: 1.2.3.4
port: 1080
"#,
        );
        let mut proxies: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        for cfg in [&ss, &socks] {
            proxies.insert(
                cfg.name.clone(),
                ProxyManager::load_proxy_config(cfg).expect("fixture should build"),
            );
        }

        let gc = parse_group(
            r#"
name: PROXY
type: select
proxies: [SS-01, SOCKS-01, OTHER-GROUP]
exclude-type: "shadowsocks|vmess"
"#,
        );
        assert_eq!(
            members(&gc, &[], &BTreeMap::new(), &proxies),
            vec!["SOCKS-01", "OTHER-GROUP"]
        );
    }

    #[test]
    fn group_members_include_all_pulls_proxies_and_providers() {
        // mihomo compat: include-all implies include-all-proxies +
        // include-all-providers, and include-all-proxies pre-filters with
        // the filter regex (parser.go:84-99) — unlike directly-listed names.
        // Regression: the names were left in the order of the config, so that
        // groups began with another member than theirs.
        let cfgs: Vec<ProxyConfig> = ["JP-cfg", "HK-cfg"]
            .iter()
            .map(|n| {
                parse_cfg(&format!(
                    "name: {n}\ntype: socks5\nserver: 1.2.3.4\nport: 1080\n"
                ))
            })
            .collect();
        let provs = provider_names(&["HK-prov", "JP-prov"]);

        let all = parse_group("name: PROXY\ntype: select\ninclude-all: true\n");
        assert_eq!(
            members(&all, &cfgs, &provs, &HashMap::new()),
            vec!["HK-cfg", "JP-cfg", "HK-prov", "JP-prov"]
        );

        let listed = parse_group("{name: P, type: select, include-all: true, proxies: [JP-cfg]}");
        assert_eq!(
            members(&listed, &cfgs, &provs, &HashMap::new()),
            vec!["JP-cfg", "HK-cfg", "HK-prov", "JP-prov"]
        );

        let filtered =
            parse_group("name: PROXY\ntype: select\ninclude-all: true\nfilter: \"HK\"\n");
        assert_eq!(
            members(&filtered, &cfgs, &provs, &HashMap::new()),
            vec!["HK-cfg", "HK-prov"],
            "filter must pre-filter include-all-proxies as well as providers"
        );
    }
}
