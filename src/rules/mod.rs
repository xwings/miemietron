mod dat;
pub mod filter;
pub mod geodata;
mod geoip;
mod geosite;
pub mod mrs;
pub mod process;
pub mod provider;

use anyhow::Result;
use ipnet::IpNet;
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// Per-rule statistics tracked atomically.
/// mihomo compat: matches the `extra` field in GET /rules responses.
pub struct RuleStats {
    pub hit_count: AtomicU64,
    pub disabled: AtomicBool,
}

use crate::common::cidr::parse_prefix;
use crate::common::cycle;
use crate::common::pattern::Pattern;
use crate::common::ranges;
#[cfg(test)]
use crate::config::rules::RuleProviderConfig;
use crate::config::rules::RuleString;
use crate::config::MiemieConfig;
use crate::resource::http::HttpClient;
use geodata::{GeoData, Lookups};
use process::Process;
use provider::{Behavior, RuleProvider, RuleSet};

/// The action a rule resolves to.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Proxy(String), // Proxy group name
    Direct,
    Reject,
    RejectDrop,
}

/// Metadata about a connection used for rule matching.
#[derive(Debug, Clone, Default)]
pub struct RuleMetadata {
    pub domain: Option<String>,
    /// The host the client's first bytes name, which domain rules look at
    /// instead of `domain`.
    pub sniff_host: Option<String>,
    pub dst_ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub src_port: u16,
    pub network: &'static str, // "tcp" or "udp" — avoids heap allocation
    /// The client, if it is a process here and a rule asks for it.
    pub process: Process,
    pub in_port: Option<u16>,
    pub in_type: Option<&'static str>, // "http-proxy", "socks5", etc.
    pub in_user: Option<String>,
    pub in_name: Option<String>,
    /// See [`Inbound::dscp`](crate::conn::Inbound::dscp).
    pub dscp: u8,
}

impl RuleMetadata {
    /// A connection of which nothing is known but the host it goes to.
    fn of_domain(domain: &str) -> Self {
        Self {
            domain: Some(domain.to_string()),
            ..Default::default()
        }
    }

    /// The host domain rules match, lowercased once for all of them.
    ///
    /// mihomo compat: constant/metadata.go RuleHost.
    fn rule_host(&self) -> Option<String> {
        self.sniff_host
            .as_ref()
            .or(self.domain.as_ref())
            .map(|host| host.to_lowercase())
    }
}

/// What the rules ask about the outbounds they lead to. The groups on the way
/// have chosen among theirs when it is asked.
pub trait Outbounds: Sync {
    /// Whether the connection is left to the rules after the one that leads to
    /// `target`: that lets it pass, or it cannot carry the connection.
    ///
    /// mihomo compat: tunnel.go match().
    fn skips(&self, target: &Action) -> bool;

    /// Whether it is left to the next one of the sub-rules.
    ///
    /// mihomo compat: the helper `CheckPassRule` of logic.go matchSubRules.
    fn passes_sub_rule(&self, target: &Action) -> bool;
}

/// One connection as a rule sees it.
#[derive(Clone, Copy)]
struct Probe<'a> {
    metadata: &'a RuleMetadata,
    /// See [`RuleMetadata::rule_host`].
    rule_host: Option<&'a str>,
    lazy: &'a LazyIp,
    /// Whether source and destination trade places, as they do for a RULE-SET
    /// rule with the `src` parameter.
    swapped: bool,
    /// Whether rules may ask for the host to be resolved. One with
    /// `no-resolve` may not in any case.
    resolves: bool,
    /// The lists it is being looked up in.
    lists: Option<&'a Nesting<'a>>,
    /// Without them a rule holds whatever its target is.
    outbounds: Option<&'a dyn Outbounds>,
}

/// A list whose rules refer to the ones further in.
struct Nesting<'a> {
    list: &'a str,
    outer: Option<&'a Nesting<'a>>,
}

impl Probe<'_> {
    fn src_ip(&self) -> Option<IpAddr> {
        match self.swapped {
            true => self.true_dst_ip(false),
            false => self.metadata.src_ip,
        }
    }

    /// The destination IP. `resolves` says whether the rule reading it asks
    /// for the host to be resolved.
    fn dst_ip(&self, resolves: bool) -> Option<IpAddr> {
        match self.swapped {
            true => self.metadata.src_ip,
            false => self.true_dst_ip(resolves && self.resolves),
        }
    }

    fn src_port(&self) -> u16 {
        match self.swapped {
            true => self.metadata.dst_port,
            false => self.metadata.src_port,
        }
    }

    fn dst_port(&self) -> u16 {
        match self.swapped {
            true => self.metadata.src_port,
            false => self.metadata.dst_port,
        }
    }

    /// The IP of the real destination as this read may see it.
    fn true_dst_ip(&self, resolves: bool) -> Option<IpAddr> {
        if let Some(ip) = self.metadata.dst_ip {
            return Some(ip);
        }
        let read = self.lazy.reads.get();
        self.lazy.reads.set(read + 1);
        match self.lazy.state {
            LazyIpState::Fixed => None,
            LazyIpState::Unresolved => {
                if resolves && self.lazy.asked.get().is_none() {
                    self.lazy.asked.set(Some(read));
                }
                None
            }
            LazyIpState::Resolved { from, ip } => ip.filter(|_| read >= from),
        }
    }
}

/// The destination IP of a connection that has a host and no IP yet.
///
/// mihomo resolves the host from inside the walk. Matching here is
/// synchronous and resolving is not, so a walk that needs the IP stops, the
/// caller resolves, and the walk is taken up again where it stopped. Counting
/// the reads makes the second walk see exactly what an uninterrupted one
/// would have: nothing before the read that asked, the answer from it on.
struct LazyIp {
    /// Reads of the missing destination IP so far.
    reads: Cell<usize>,
    /// The first read that asked for resolution.
    asked: Cell<Option<usize>>,
    state: LazyIpState,
}

impl LazyIp {
    fn new(state: LazyIpState) -> Self {
        Self {
            reads: Cell::new(0),
            asked: Cell::new(None),
            state,
        }
    }
}

#[derive(Clone, Copy)]
enum LazyIpState {
    /// There is nothing to resolve, or nobody to resolve it.
    Fixed,
    /// A rule may ask.
    Unresolved,
    /// Resolution ran, and `ip` (none if it failed) is visible from read
    /// `from` on.
    Resolved { from: usize, ip: Option<IpAddr> },
}

/// How a rule walk ended.
enum WalkEnd {
    Matched(Action, String, String),
    NoMatch,
    /// Rule `rule` asked for the destination IP at read `read`; `reads` is
    /// the read count when that rule began.
    NeedsIp {
        rule: usize,
        reads: usize,
        read: usize,
    },
}

/// mihomo compat: no rule matched → DIRECT with a nil rule (tunnel.go
/// `match`). The empty rule type distinguishes this from an explicit MATCH
/// rule in /connections and the info log ("doesn't match any rule using ...").
fn no_rule_matched() -> (Action, String, String) {
    (Action::Direct, String::new(), String::new())
}

/// What IN-TYPE rules may ask for: the inbounds of mihomo, those there are not
/// here included, and `SOCKS` for both kinds of that.
///
/// mihomo compat: constant/metadata.go ParseType.
const IN_TYPES: &[&str] = &[
    "HTTP",
    "HTTPS",
    "SOCKS",
    "SOCKS4",
    "SOCKS5",
    "SHADOWSOCKS",
    "SNELL",
    "VMESS",
    "VLESS",
    "REDIR",
    "TPROXY",
    "TROJAN",
    "TUNNEL",
    "TUN",
    "TUIC",
    "HYSTERIA2",
    "ANYTLS",
    "MIERU",
    "SUDOKU",
    "TRUSTTUNNEL",
    "SHADOWQUIC",
    "INNER",
];

/// Matcher discriminant, derived once from `rule_type` at parse time.
///
/// `rule_type: String` stays authoritative for display (`GET /rules`,
/// `rule_type_display`);
/// this is purely the dispatch key, so the per-connection walk over ~7k rules
/// compares one discriminant instead of running a 36-arm string match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RuleKind {
    /// None of the types there are, which no rule gets past the parser with.
    #[default]
    Unknown,
    Match,
    Network,
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainWildcard,
    DomainRegex,
    GeoSite,
    GeoIp,
    SrcGeoIp,
    /// `IP-CIDR` and `IP-CIDR6` — mihomo parses both through NewIPCIDR.
    IpCidr,
    SrcIpCidr,
    IpSuffix,
    SrcIpSuffix,
    IpAsn,
    SrcIpAsn,
    DstPort,
    SrcPort,
    InPort,
    InType,
    InUser,
    InName,
    Uid,
    Dscp,
    ProcessName,
    ProcessPath,
    ProcessNameRegex,
    ProcessPathRegex,
    ProcessNameWildcard,
    ProcessPathWildcard,
    And,
    Or,
    Not,
    SubRule,
    RuleSet,
}

/// Per-rule pre-parsed payload, built at parse time so the matcher never
/// touches the payload *string*.
///
/// Replaces six `HashMap<usize, _>` side tables keyed by the rule's index in
/// the engine's list. Living on the rule instead of beside it removes a hash +
/// probe per IP/port/regex rule per connection, and — more importantly — makes
/// the prepared state reachable from nested logic rules, which used to recurse
/// with `rule_idx = usize::MAX` and re-parse their CIDR/port payload on every
/// single match.
#[derive(Debug, Clone, Default)]
enum Prepared {
    /// No pre-parsing applies, or the payload failed to parse. In the latter
    /// case the matcher falls back to the string path, which fails the same way
    /// (a pattern that failed at load fails again → no match).
    #[default]
    None,
    Cidr(PreParsedCidr),
    Suffix(PreParsedSuffix),
    Ports(Vec<(u16, u16)>),
    Asn(u32),
    /// UID / DSCP range list (mihomo IntRanges).
    Ranges(Vec<(u32, u32)>),
    Regex(Pattern),
}

/// Parsed rule entry.
#[derive(Debug, Clone, Default)]
pub struct ParsedRule {
    pub rule_type: String,
    pub payload: String,
    pub target: String,
    pub params: Vec<String>,
    /// Parsed sub-rules for logic types. AND/OR: the condition list; NOT: one
    /// condition; SUB-RULE: the one gating condition (the group name is in
    /// `target`, mihomo logic.go NewSubRule). Empty for plain rules.
    pub sub_rules: Vec<ParsedRule>,
    /// Dispatch key derived from `rule_type` — see [`RuleKind`].
    kind: RuleKind,
    /// Pre-parsed payload — see [`Prepared`].
    prepared: Prepared,
    /// `src` param: match against the source IP instead of the destination.
    is_src: bool,
    /// `no-resolve` param, or `src` (which implies it).
    no_resolve: bool,
}

impl ParsedRule {
    /// Whether it, or a condition in it, asks for the process.
    fn asks_for_process(&self) -> bool {
        use RuleKind::*;
        matches!(
            self.kind,
            Uid | ProcessName
                | ProcessPath
                | ProcessNameRegex
                | ProcessPathRegex
                | ProcessNameWildcard
                | ProcessPathWildcard
        ) || self.sub_rules.iter().any(Self::asks_for_process)
    }

    /// Add what it, or a condition in it, looks up in the geo databases.
    pub fn add_lookups(&self, lookups: &mut Lookups) {
        use RuleKind::*;
        let lookups_of_kind = match self.kind {
            GeoIp | SrcGeoIp if self.payload != "lan" => Some(&mut lookups.countries),
            IpAsn | SrcIpAsn => Some(&mut lookups.asns),
            GeoSite => Some(&mut lookups.sites),
            _ => None,
        };
        if let Some(lookups) = lookups_of_kind {
            lookups.insert(self.payload.clone());
        }
        for rule in &self.sub_rules {
            rule.add_lookups(lookups);
        }
    }

    /// Derive `kind`, `prepared`, `is_src` and `no_resolve` from the
    /// already-populated `rule_type` / `payload` / `params`.
    ///
    /// Must run on every rule that can reach the matcher, and must re-run after
    /// any mutation of those three fields.
    fn finalized(mut self) -> Self {
        self.kind = rule_kind(&self.rule_type);
        (self.is_src, self.no_resolve) = parse_params(&self.params);
        self.prepared = match self.kind {
            RuleKind::IpCidr | RuleKind::SrcIpCidr => {
                PreParsedCidr::parse(&self.payload).map_or(Prepared::None, Prepared::Cidr)
            }
            RuleKind::IpSuffix | RuleKind::SrcIpSuffix => {
                PreParsedSuffix::parse(&self.payload).map_or(Prepared::None, Prepared::Suffix)
            }
            RuleKind::DstPort | RuleKind::SrcPort | RuleKind::InPort => {
                match parse_port_ranges(&self.payload) {
                    Ok(r) if !r.is_empty() => Prepared::Ports(r),
                    _ => Prepared::None,
                }
            }
            RuleKind::IpAsn | RuleKind::SrcIpAsn => {
                self.payload.parse().map_or(Prepared::None, Prepared::Asn)
            }
            RuleKind::Uid | RuleKind::Dscp => {
                parse_u32_ranges(&self.payload).map_or(Prepared::None, Prepared::Ranges)
            }
            // mihomo compat: domain_regex.go and process.go both use regexp2
            // with the IgnoreCase flag.
            RuleKind::DomainRegex | RuleKind::ProcessNameRegex | RuleKind::ProcessPathRegex => {
                Pattern::ignoring_case(&self.payload).map_or(Prepared::None, Prepared::Regex)
            }
            _ => Prepared::None,
        };
        self
    }
}

/// `rule_type` (already upper-cased by the parser) → [`RuleKind`].
/// mihomo compat: the case labels of `rules/parser.go` ParseRule.
fn rule_kind(rule_type: &str) -> RuleKind {
    match rule_type {
        "MATCH" => RuleKind::Match,
        "NETWORK" => RuleKind::Network,
        "DOMAIN" => RuleKind::Domain,
        "DOMAIN-SUFFIX" => RuleKind::DomainSuffix,
        "DOMAIN-KEYWORD" => RuleKind::DomainKeyword,
        "DOMAIN-WILDCARD" => RuleKind::DomainWildcard,
        "DOMAIN-REGEX" => RuleKind::DomainRegex,
        "GEOSITE" => RuleKind::GeoSite,
        "GEOIP" => RuleKind::GeoIp,
        "SRC-GEOIP" => RuleKind::SrcGeoIp,
        "IP-CIDR" | "IP-CIDR6" => RuleKind::IpCidr,
        "SRC-IP-CIDR" => RuleKind::SrcIpCidr,
        "IP-SUFFIX" => RuleKind::IpSuffix,
        "SRC-IP-SUFFIX" => RuleKind::SrcIpSuffix,
        "IP-ASN" => RuleKind::IpAsn,
        "SRC-IP-ASN" => RuleKind::SrcIpAsn,
        "DST-PORT" => RuleKind::DstPort,
        "SRC-PORT" => RuleKind::SrcPort,
        "IN-PORT" => RuleKind::InPort,
        "IN-TYPE" => RuleKind::InType,
        "IN-USER" => RuleKind::InUser,
        "IN-NAME" => RuleKind::InName,
        "UID" => RuleKind::Uid,
        "DSCP" => RuleKind::Dscp,
        "PROCESS-NAME" => RuleKind::ProcessName,
        "PROCESS-PATH" => RuleKind::ProcessPath,
        "PROCESS-NAME-REGEX" => RuleKind::ProcessNameRegex,
        "PROCESS-PATH-REGEX" => RuleKind::ProcessPathRegex,
        "PROCESS-NAME-WILDCARD" => RuleKind::ProcessNameWildcard,
        "PROCESS-PATH-WILDCARD" => RuleKind::ProcessPathWildcard,
        "AND" => RuleKind::And,
        "OR" => RuleKind::Or,
        "NOT" => RuleKind::Not,
        "SUB-RULE" => RuleKind::SubRule,
        "RULE-SET" => RuleKind::RuleSet,
        _ => RuleKind::Unknown,
    }
}

/// mihomo compat: `rules/common/base.go` ParseParams — `src` flips matching to
/// the source IP and implies no-resolve.
fn parse_params(params: &[String]) -> (bool, bool) {
    let is_src = params.iter().any(|p| p == "src");
    let no_resolve = is_src || params.iter().any(|p| p == "no-resolve");
    (is_src, no_resolve)
}

/// Pre-parsed CIDR for O(1) bitwise matching (avoids string parsing per match).
#[derive(Debug, Clone)]
enum PreParsedCidr {
    V4 { masked_net: u32, mask: u32 },
    V6 { masked_net: u128, mask: u128 },
}

impl PreParsedCidr {
    /// Parse a CIDR string into pre-computed mask + masked network.
    fn parse(cidr: &str) -> Option<Self> {
        Some(match parse_prefix(cidr).ok()? {
            IpNet::V4(net) => PreParsedCidr::V4 {
                masked_net: net.network().into(),
                mask: net.netmask().into(),
            },
            IpNet::V6(net) => PreParsedCidr::V6 {
                masked_net: net.network().into(),
                mask: net.netmask().into(),
            },
        })
    }

    #[inline]
    fn matches(&self, ip: &IpAddr) -> bool {
        match (self, ip) {
            (PreParsedCidr::V4 { masked_net, mask }, IpAddr::V4(v4)) => {
                (u32::from(*v4) & mask) == *masked_net
            }
            (PreParsedCidr::V6 { masked_net, mask }, IpAddr::V6(v6)) => {
                (u128::from(*v6) & mask) == *masked_net
            }
            _ => false,
        }
    }
}

/// Pre-parsed IP-SUFFIX payload: address bytes + trailing bit count.
/// mihomo compat: ipsuffix.go NewIPSuffix — netip.ParsePrefix rejects anything
/// else at config load.
#[derive(Debug, Clone)]
enum PreParsedSuffix {
    V4([u8; 4], u32),
    V6([u8; 16], u32),
}

impl PreParsedSuffix {
    /// Parse an IP-SUFFIX payload "addr/bits".
    fn parse(payload: &str) -> Option<Self> {
        let suffix = parse_prefix(payload).ok()?;
        let bits = suffix.prefix_len().into();
        Some(match suffix.addr() {
            IpAddr::V4(v4) => PreParsedSuffix::V4(v4.octets(), bits),
            IpAddr::V6(v6) => PreParsedSuffix::V6(v6.octets(), bits),
        })
    }

    /// mihomo compat: ipsuffix.go Match — compares the TRAILING `bits` bits of
    /// the address against the payload address ("IP-SUFFIX,8.8.8.8/24" matches
    /// any x.8.8.8). Family mismatch never matches.
    #[inline]
    fn matches(&self, ip: &IpAddr) -> bool {
        match (self, ip) {
            (PreParsedSuffix::V4(pref, bits), IpAddr::V4(v4)) => {
                suffix_bits_match(pref, &v4.octets(), *bits)
            }
            (PreParsedSuffix::V6(pref, bits), IpAddr::V6(v6)) => {
                suffix_bits_match(pref, &v6.octets(), *bits)
            }
            _ => false,
        }
    }
}

/// Compare the trailing `bits` bits of two equal-length address byte slices:
/// full bytes from the end plus a low-bit partial-byte check.
fn suffix_bits_match(pref_bytes: &[u8], ip_bytes: &[u8], bits: u32) -> bool {
    let size = ip_bytes.len();
    let full = (bits / 8) as usize;
    for i in 1..=full {
        if pref_bytes[size - i] != ip_bytes[size - i] {
            return false;
        }
    }
    let rem = bits % 8;
    if rem != 0 {
        let idx = size - full - 1;
        if pref_bytes[idx] << (8 - rem) != ip_bytes[idx] << (8 - rem) {
            return false;
        }
    }
    true
}

pub struct RuleEngine {
    rules: Vec<ParsedRule>,
    rule_stats: Vec<RuleStats>,
    geodata: GeoData,
    sub_rules: HashMap<String, Vec<ParsedRule>>,
    /// By name; RULE-SET rules and the `rule-set:` DNS filters refer to them.
    providers: HashMap<String, Arc<RuleProvider>>,
    /// Whether one of `rules` or `sub_rules` asks for the process.
    asks_for_process: bool,
}

impl RuleEngine {
    /// Set up the rules of a config with the lists in `home_dir`. The geo
    /// databases are left to [`Self::load_geodata`].
    pub fn from_config(config: &MiemieConfig, home_dir: &Path) -> Result<Self> {
        // mihomo compat: config.go parseRuleProviders.
        let mut providers = HashMap::new();
        for (name, provider) in &config.rule_providers {
            let provider = RuleProvider::new(name, provider, home_dir)
                .map_err(|e| anyhow::anyhow!("parse rule provider {name} error: {e:#}"))?;
            providers.insert(name.clone(), Arc::new(provider));
        }

        let rules = parse_rules("rules", &config.rules, &providers)?;

        // Log the first 20 rules for debugging rule order
        tracing::info!("Rule engine: {} total sequential rules", rules.len());
        for (i, rule) in rules.iter().take(20).enumerate() {
            tracing::info!(
                "  Rule[{}]: {},{},{}",
                i,
                rule.rule_type,
                rule.payload,
                rule.target
            );
        }
        if rules.len() > 20 {
            tracing::info!("  ... ({} more rules)", rules.len() - 20);
        }

        let rule_stats: Vec<RuleStats> = (0..rules.len())
            .map(|_| RuleStats {
                hit_count: AtomicU64::new(0),
                disabled: AtomicBool::new(false),
            })
            .collect();

        let mut engine = Self {
            asks_for_process: rules.iter().any(ParsedRule::asks_for_process),
            rules,
            rule_stats,
            geodata: GeoData::new(config, home_dir),
            sub_rules: HashMap::new(),
            providers,
        };
        engine.set_sub_rules(&config.sub_rules)?;
        Ok(engine)
    }

    /// See to it that what the rules and `others` look up in the geo databases
    /// can be found there. See [`GeoData::load`].
    pub async fn load_geodata(&self, others: Lookups, http: Option<&HttpClient>) {
        self.geodata.load(self.geo_lookups(others), http).await;
    }

    /// Everything the rules, those in lists included, look up in the geo
    /// databases besides `others`.
    fn geo_lookups(&self, others: Lookups) -> Lookups {
        let mut lookups = others;
        for rule in self.rules.iter().chain(self.sub_rules.values().flatten()) {
            rule.add_lookups(&mut lookups);
        }
        for provider in self.providers.values() {
            if let RuleSet::Classical { rules, .. } = &*provider.rules() {
                rules.iter().for_each(|rule| rule.add_lookups(&mut lookups));
            }
        }
        lookups
    }

    /// The geo databases.
    pub fn geodata(&self) -> &GeoData {
        &self.geodata
    }

    /// The rule providers by name.
    pub fn providers(&self) -> &HashMap<String, Arc<RuleProvider>> {
        &self.providers
    }

    /// Whether some rule asks for the process behind a connection.
    pub fn asks_for_process(&self) -> bool {
        self.asks_for_process
            || self
                .providers
                .values()
                .any(|provider| provider.rules().asks_for_process())
    }

    /// Whether lists of rules, or geo databases, are still on their way for the
    /// first time.
    pub fn is_loading(&self) -> bool {
        self.geodata.is_pending() || self.providers.values().any(|list| list.is_pending())
    }

    /// Check that there is a rule provider of this name, with rules of that
    /// behavior among its own.
    ///
    /// mihomo compat: config.go parseDomainRuleSet, parseIPRuleSet.
    pub fn check_rule_set(&self, name: &str, wanted: Behavior) -> Result<()> {
        let Some(provider) = self.providers.get(name) else {
            anyhow::bail!("not found rule-set: {name}");
        };
        let behavior = provider.behavior();
        if behavior != wanted && behavior != Behavior::Classical {
            let (wanted, actual) = (wanted.as_str().to_lowercase(), behavior.as_str());
            anyhow::bail!("rule provider type error, expect {wanted},actual {actual}");
        }
        Ok(())
    }

    /// Whether the named rule provider has a rule for `domain`, for the
    /// `rule-set:` entries of the DNS filters and the sniffer. A `classical`
    /// one is asked with nothing but the domain known.
    ///
    /// mihomo compat: rules/provider/rule_set.go RuleSet.MatchDomain.
    pub fn provider_domain_match(&self, provider: &str, domain: &str) -> bool {
        self.provider_matches(provider, RuleMetadata::of_domain(domain))
    }

    /// The same for the address a connection goes to.
    ///
    /// mihomo compat: rule_set.go RuleSet.MatchIp.
    pub fn provider_address_match(&self, provider: &str, ip: IpAddr) -> bool {
        let metadata = RuleMetadata {
            dst_ip: Some(ip),
            ..Default::default()
        };
        self.provider_matches(provider, metadata)
    }

    fn provider_matches(&self, provider: &str, metadata: RuleMetadata) -> bool {
        let provider = self.providers.get(provider);
        provider.is_some_and(|provider| {
            self.with_probe(metadata, |probe| self.matches_provider(provider, probe))
        })
    }

    /// What `matches` makes of a connection of which only `metadata` is known.
    fn with_probe<T>(&self, metadata: RuleMetadata, matches: impl FnOnce(&Probe<'_>) -> T) -> T {
        matches(&Probe {
            metadata: &metadata,
            rule_host: metadata.rule_host().as_deref(),
            lazy: &LazyIp::new(LazyIpState::Fixed),
            swapped: false,
            resolves: false,
            lists: None,
            outbounds: None,
        })
    }

    /// Parse the `fake-ip-filter` of mode `rule`: rules about domains, whose
    /// target says which kind of address those get.
    ///
    /// mihomo compat: config.go parseFakeIPRules.
    pub fn parse_fake_ip_rules(&self, lines: &[String]) -> Result<Vec<ParsedRule>> {
        use RuleKind::*;
        let parse = |line| {
            let mut rule = parse_rule(line)?;
            rule.target.make_ascii_lowercase();
            if !matches!(rule.target.as_str(), "fake-ip" | "real-ip") {
                let target = &rule.target;
                anyhow::bail!("invalid action '{target}', must be 'fake-ip' or 'real-ip'");
            }
            check_rule_sets(&rule, &self.providers)?;
            let providers = self
                .providers
                .get(&rule.payload)
                .filter(|_| rule.kind == RuleSet);
            if providers.is_some_and(|provider| provider.behavior() == Behavior::IpCidr) {
                anyhow::bail!("rule-set behavior is IPCIDR, must be domain or classical");
            }
            if !matches!(
                rule.kind,
                Domain
                    | DomainSuffix
                    | DomainKeyword
                    | DomainRegex
                    | DomainWildcard
                    | GeoSite
                    | RuleSet
                    | Match
            ) {
                let kind = &rule.rule_type;
                anyhow::bail!("rule type '{kind}' not supported, only domain-based rules allowed");
            }
            Ok(rule)
        };
        let lines = lines.iter().enumerate();
        lines
            .map(|(idx, line)| {
                parse(line)
                    .map_err(|e| anyhow::anyhow!("dns.fake-ip-filter[{idx}] [{line}] error: {e}"))
            })
            .collect()
    }

    /// Whether `domain` is to keep its real address by the first of `rules`
    /// that is about it, see [`Self::parse_fake_ip_rules`].
    ///
    /// mihomo compat: component/fakeip/skipper.go ShouldSkipped.
    pub fn keeps_real_ip(&self, rules: &[ParsedRule], domain: &str) -> bool {
        let matching = self.with_probe(RuleMetadata::of_domain(domain), |probe| {
            rules
                .iter()
                .find(|rule| self.match_single_rule(rule, probe).is_some())
        });
        matching.is_some_and(|rule| rule.target == "real-ip")
    }

    /// mihomo compat: config.go parseSubRules.
    fn set_sub_rules(&mut self, sub_rules_config: &HashMap<String, Vec<RuleString>>) -> Result<()> {
        for (name, lines) in sub_rules_config {
            if name.is_empty() {
                anyhow::bail!("sub-rule name is empty");
            }
            let rules = parse_rules(&format!("sub-rules[{name}]"), lines, &self.providers)?;
            self.asks_for_process |= rules.iter().any(ParsedRule::asks_for_process);
            self.sub_rules.insert(name.clone(), rules);
        }
        Ok(())
    }

    /// Check that every rule leads somewhere: to an outbound the config has a
    /// name for, or to sub-rules, which must not lead back to themselves.
    /// `config` is what the rules were made from.
    ///
    /// mihomo compat: config.go parseRules and verifySubRule.
    pub fn check_targets(
        &self,
        config: &MiemieConfig,
        is_outbound: impl Fn(&str) -> bool,
    ) -> Result<()> {
        let check = |list: &str, lines: &[RuleString], rules: &[ParsedRule]| {
            for (idx, (line, rule)) in lines.iter().zip(rules).enumerate() {
                let target = rule.target.as_str();
                let kind = match rule.kind {
                    _ if is_outbound(target) => continue,
                    RuleKind::SubRule if self.sub_rules.contains_key(target) => continue,
                    RuleKind::SubRule => "sub-rule",
                    _ => "proxy",
                };
                anyhow::bail!("{list}[{idx}] [{line}] error: {kind} [{target}] not found");
            }
            Ok(())
        };
        let mut leads_to = BTreeMap::new();
        for (name, rules) in &self.sub_rules {
            check(
                &format!("sub-rules[{name}]"),
                &config.sub_rules[name],
                rules,
            )?;
            let further = rules.iter().filter(|rule| rule.kind == RuleKind::SubRule);
            leads_to.insert(name.as_str(), further.map(|rule| &*rule.target).collect());
        }
        if let Some(mut names) = cycle::find(&leads_to) {
            names.push(names[0]);
            let names = names.join("->");
            anyhow::bail!("sub-rule error: circular references [{names}]");
        }
        check("rules", &config.rules, &self.rules)
    }

    /// Match a connection and return (action, rule_type, rule_payload).
    ///
    /// This is used by the connection manager to populate the `rule` and
    /// `rulePayload` fields in the connections API. The metadata is taken as
    /// it is: a host is never resolved (see [`Self::match_rules_resolving`]).
    pub fn match_rules_detailed(&self, metadata: &RuleMetadata) -> (Action, String, String) {
        let rule_host = metadata.rule_host();
        let lazy = LazyIp::new(LazyIpState::Fixed);
        match self.walk(metadata, rule_host.as_deref(), &lazy, 0, None) {
            WalkEnd::Matched(action, rule_type, payload) => (action, rule_type, payload),
            // A fixed walk never asks.
            WalkEnd::NoMatch | WalkEnd::NeedsIp { .. } => no_rule_matched(),
        }
    }

    /// Match a connection, resolving its host if and when a rule asks for the
    /// destination IP.
    ///
    /// mihomo compat: tunnel.go `resolveMetadata` hands the walk a
    /// `ResolveIP` helper, which GEOIP / IP-CIDR / IP-SUFFIX / IP-ASN rules
    /// without `no-resolve` call before reading `DstIP`. So the host is
    /// resolved at most once, by the first such rule the walk reaches; rules
    /// before it — `no-resolve` ones included — were evaluated without an IP,
    /// and every rule from it on sees the answer. A failed resolution is not
    /// retried and leaves the IP empty. The answer becomes `metadata.dst_ip`,
    /// as it becomes `metadata.DstIP` upstream.
    ///
    /// `resolve` is called with the host, only when a host is known and the
    /// metadata has no IP.
    pub async fn match_rules_resolving<R, Fut>(
        &self,
        metadata: &mut RuleMetadata,
        outbounds: Option<&dyn Outbounds>,
        resolve: R,
    ) -> (Action, String, String)
    where
        R: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = Option<IpAddr>>,
    {
        let rule_host = metadata.rule_host();
        let state = match (&metadata.domain, metadata.dst_ip) {
            (Some(_), None) => LazyIpState::Unresolved,
            _ => LazyIpState::Fixed,
        };

        // Reads are counted in `Cell`s, which must not live across the await
        // below.
        let first = self.walk(
            metadata,
            rule_host.as_deref(),
            &LazyIp::new(state),
            0,
            outbounds,
        );
        let (rule, reads, read) = match first {
            WalkEnd::Matched(action, rule_type, payload) => return (action, rule_type, payload),
            WalkEnd::NoMatch => return no_rule_matched(),
            WalkEnd::NeedsIp { rule, reads, read } => (rule, reads, read),
        };

        let ip = match metadata.domain.clone() {
            Some(host) => resolve(host).await,
            None => None,
        };

        // Take the walk up again at the rule that asked: what it read before
        // asking stays empty, the read that asked and all later ones see `ip`.
        let end = self.walk(
            metadata,
            rule_host.as_deref(),
            &LazyIp {
                reads: Cell::new(reads),
                asked: Cell::new(None),
                state: LazyIpState::Resolved { from: read, ip },
            },
            rule,
            outbounds,
        );
        metadata.dst_ip = ip;
        match end {
            WalkEnd::Matched(action, rule_type, payload) => (action, rule_type, payload),
            WalkEnd::NoMatch | WalkEnd::NeedsIp { .. } => no_rule_matched(),
        }
    }

    /// Match a connection against the rule engine and return the action.
    pub fn match_rules(&self, metadata: &RuleMetadata) -> Action {
        self.match_rules_detailed(metadata).0
    }

    /// Evaluate the rules from index `start` on until one matches or one asks
    /// for an IP that has to be resolved first.
    fn walk(
        &self,
        metadata: &RuleMetadata,
        rule_host: Option<&str>,
        lazy: &LazyIp,
        start: usize,
        outbounds: Option<&dyn Outbounds>,
    ) -> WalkEnd {
        let probe = Probe {
            metadata,
            rule_host,
            lazy,
            swapped: false,
            resolves: true,
            lists: None,
            outbounds,
        };
        for (i, rule) in self.rules.iter().enumerate().skip(start) {
            // mihomo compat: skip disabled rules (toggled via PATCH /rules/disable)
            if self
                .rule_stats
                .get(i)
                .is_some_and(|s| s.disabled.load(Ordering::Relaxed))
            {
                continue;
            }

            let reads = lazy.reads.get();
            let action = self.match_single_rule(rule, &probe);
            if let Some(read) = lazy.asked.get() {
                // Whatever the rule answered, it answered without the IP it
                // asked for.
                return WalkEnd::NeedsIp {
                    rule: i,
                    reads,
                    read,
                };
            }
            if let Some(action) = action {
                if outbounds.is_some_and(|outbounds| outbounds.skips(&action)) {
                    continue;
                }
                if let Some(stats) = self.rule_stats.get(i) {
                    stats.hit_count.fetch_add(1, Ordering::Relaxed);
                }
                return WalkEnd::Matched(action, rule.rule_type.clone(), rule.payload.clone());
            }
        }
        WalkEnd::NoMatch
    }

    /// mihomo compat: `Rule.Match(metadata)` — evaluate one parsed rule.
    ///
    /// Dispatch is on the precomputed [`RuleKind`] discriminant (one compare per
    /// rule instead of a 36-arm string match) and routes to a per-family
    /// matcher. Every family except logic answers a plain bool, so the
    /// `target -> Action` mapping happens once here.
    fn match_single_rule(&self, rule: &ParsedRule, probe: &Probe<'_>) -> Option<Action> {
        use RuleKind::*;
        let metadata = probe.metadata;
        let matched = match rule.kind {
            Match => true,

            Network => metadata.network.eq_ignore_ascii_case(&rule.payload),

            Domain | DomainSuffix | DomainKeyword | DomainWildcard | DomainRegex | GeoSite => {
                self.match_domain_rule(rule, probe.rule_host)
            }

            GeoIp | SrcGeoIp | IpCidr | SrcIpCidr | IpSuffix | SrcIpSuffix | IpAsn | SrcIpAsn => {
                self.match_ip_rule(rule, probe)
            }

            SrcPort | DstPort | InPort => self.match_port_rule(rule, probe),

            ProcessName | ProcessPath | ProcessNameRegex | ProcessPathRegex
            | ProcessNameWildcard | ProcessPathWildcard => self.match_process_rule(rule, metadata),

            InType | InUser | InName | Uid | Dscp => self.match_inbound_rule(rule, metadata),

            // Logic rules pick their own target (SUB-RULE resolves to the
            // matched rule *inside* the named group), so they answer directly.
            And | Or | Not | SubRule => return self.match_logic_rule(rule, probe),

            RuleSet => self.match_rule_set(rule, probe),

            Unknown => false,
        };

        if matched {
            Some(target_to_action(&rule.target))
        } else {
            None
        }
    }

    /// DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-REGEX /
    /// DOMAIN-WILDCARD / GEOSITE. The payload was lowercased at parse time, as
    /// was `rule_host`.
    fn match_domain_rule(&self, rule: &ParsedRule, rule_host: Option<&str>) -> bool {
        let Some(d) = rule_host else {
            return false;
        };
        let s = rule.payload.as_str();
        match rule.kind {
            RuleKind::Domain => d == s,

            RuleKind::DomainSuffix => d == s || is_subdomain_of(d, s),

            RuleKind::DomainKeyword => d.contains(s),

            RuleKind::DomainWildcard => wildcard_match(s, d),

            // Pre-compiled at parse time (avoids Regex::new per match). Only
            // patterns that failed to compile take the fallback, and they fail
            // again there → no match.
            RuleKind::DomainRegex => match &rule.prepared {
                Prepared::Regex(re) => re.is_match(d),
                _ => match_domain_regex(s, d),
            },

            RuleKind::GeoSite => self.geodata.is_in_site(d, s),

            _ => false,
        }
    }

    /// GEOIP / IP-CIDR / IP-SUFFIX / IP-ASN and their SRC- variants.
    fn match_ip_rule(&self, rule: &ParsedRule, probe: &Probe<'_>) -> bool {
        // mihomo compat: the `src` param flips a destination-IP rule onto the
        // source IP (base.go ParseParams; parser.go NewGEOIP(isSrc)); the SRC-*
        // rule types always read the source IP.
        let ip = match rule.kind {
            RuleKind::SrcGeoIp
            | RuleKind::SrcIpCidr
            | RuleKind::SrcIpSuffix
            | RuleKind::SrcIpAsn => probe.src_ip(),
            _ if rule.is_src => probe.src_ip(),
            // mihomo compat: `if !noResolveIP && !isSourceIP { helper.ResolveIP() }`
            // (rules/common/ipcidr.go, geoip.go, ipsuffix.go, ipasn.go).
            _ => probe.dst_ip(!rule.no_resolve),
        };
        let Some(ip) = ip.as_ref() else {
            return false;
        };
        match rule.kind {
            RuleKind::GeoIp | RuleKind::SrcGeoIp => self.is_in_country(ip, &rule.payload),

            RuleKind::IpAsn | RuleKind::SrcIpAsn => match rule.prepared {
                Prepared::Asn(asn) => self.geodata.asn(*ip) == Some(asn),
                _ => false,
            },

            // Pre-parsed at load time for an O(1) bitwise match; the string
            // fallback only runs for a payload that failed to parse.
            RuleKind::IpCidr | RuleKind::SrcIpCidr => match &rule.prepared {
                Prepared::Cidr(cidr) => cidr.matches(ip),
                _ => check_ip_in_cidr(ip, &rule.payload),
            },

            RuleKind::IpSuffix | RuleKind::SrcIpSuffix => match &rule.prepared {
                Prepared::Suffix(suffix) => suffix.matches(ip),
                _ => check_ip_suffix(ip, &rule.payload),
            },

            _ => false,
        }
    }

    /// SRC-PORT / DST-PORT / IN-PORT — all three share one range-list payload.
    fn match_port_rule(&self, rule: &ParsedRule, probe: &Probe<'_>) -> bool {
        let port = match rule.kind {
            RuleKind::SrcPort => Some(probe.src_port()),
            RuleKind::DstPort => Some(probe.dst_port()),
            RuleKind::InPort => probe.metadata.in_port,
            _ => None,
        };
        let Some(port) = port else {
            return false;
        };
        match &rule.prepared {
            Prepared::Ports(ranges) => ranges::contains(ranges, port),
            _ => port_matches(port, &rule.payload),
        }
    }

    /// PROCESS-NAME / PROCESS-PATH and their -REGEX / -WILDCARD variants. An
    /// unknown process has an empty name, which a pattern may match.
    fn match_process_rule(&self, rule: &ParsedRule, metadata: &RuleMetadata) -> bool {
        let value = match rule.kind {
            RuleKind::ProcessName | RuleKind::ProcessNameRegex | RuleKind::ProcessNameWildcard => {
                &metadata.process.name
            }
            _ => &metadata.process.path,
        };
        match rule.kind {
            // mihomo compat: process.go uses strings.EqualFold (case-insensitive)
            RuleKind::ProcessName | RuleKind::ProcessPath => {
                value.eq_ignore_ascii_case(&rule.payload)
            }

            // mihomo compat: process.go:45-47 uses regexp2 with IgnoreCase.
            RuleKind::ProcessNameRegex | RuleKind::ProcessPathRegex => {
                matches!(&rule.prepared, Prepared::Regex(re) if re.is_match(value))
            }

            // mihomo compat: process.go lowercases both pattern and target
            _ => wildcard_match(&rule.payload.to_lowercase(), &value.to_lowercase()),
        }
    }

    /// IN-TYPE / IN-USER / IN-NAME plus the socket attributes UID and DSCP.
    fn match_inbound_rule(&self, rule: &ParsedRule, metadata: &RuleMetadata) -> bool {
        match rule.kind {
            // mihomo compat: payload is a `/`-separated list, matched
            // case-insensitively; `SOCKS` expands to SOCKS4+SOCKS5
            // (in_type.go parseInTypes).
            RuleKind::InType => metadata.in_type.is_some_and(|in_type| {
                rule.payload.split('/').any(|tp| {
                    let tp = tp.trim();
                    tp.eq_ignore_ascii_case(in_type)
                        || (tp.eq_ignore_ascii_case("socks")
                            && (in_type.eq_ignore_ascii_case("socks4")
                                || in_type.eq_ignore_ascii_case("socks5")))
                })
            }),

            // mihomo compat: in_user.go / in_name.go — '/'-separated lists.
            RuleKind::InUser => metadata
                .in_user
                .as_ref()
                .is_some_and(|v| rule.payload.split('/').any(|u| u.trim() == v)),

            RuleKind::InName => metadata
                .in_name
                .as_ref()
                .is_some_and(|v| rule.payload.split('/').any(|n| n.trim() == v)),

            // mihomo compat: uid.go / dscp.go — the payload is a range list
            // ("1000-1100/2000") and IntRanges.Check(empty) is true, so "*"
            // matches everything. An unknown user is 0, and so is root, which
            // therefore no rule matches.
            RuleKind::Uid | RuleKind::Dscp => {
                let value = match rule.kind {
                    RuleKind::Uid if metadata.process.uid == 0 => return false,
                    RuleKind::Uid => metadata.process.uid,
                    _ => metadata.dscp.into(),
                };
                matches!(&rule.prepared, Prepared::Ranges(ranges) if ranges::contains(ranges, value))
            }

            _ => false,
        }
    }

    /// mihomo compat: logic.go Match — sub-rules were parsed through the full
    /// rule parser at load, so every rule type (including nested logic)
    /// evaluates with the real matcher. AND over zero rules is vacuously true;
    /// OR over zero rules is false.
    fn match_logic_rule(&self, rule: &ParsedRule, probe: &Probe<'_>) -> Option<Action> {
        match rule.kind {
            RuleKind::And => rule
                .sub_rules
                .iter()
                .all(|r| self.match_single_rule(r, probe).is_some())
                .then(|| target_to_action(&rule.target)),

            RuleKind::Or => rule
                .sub_rules
                .iter()
                .any(|r| self.match_single_rule(r, probe).is_some())
                .then(|| target_to_action(&rule.target)),

            RuleKind::Not => self
                .match_single_rule(rule.sub_rules.first()?, probe)
                .is_none()
                .then(|| target_to_action(&rule.target)),

            // mihomo compat: logic.go — the payload is ONE gating condition and
            // the target is the sub-rule group name. Only when the condition
            // matches is the named group evaluated.
            RuleKind::SubRule => {
                let cond = rule.sub_rules.first()?;
                self.match_single_rule(cond, probe)?;
                self.match_sub_rules_group(&rule.target, probe, 0)
            }

            _ => None,
        }
    }

    /// mihomo compat: rules/provider/rule_set.go Match. The parameters of the
    /// reference go for all rules of the provider.
    fn match_rule_set(&self, rule: &ParsedRule, probe: &Probe<'_>) -> bool {
        let Some(provider) = self.providers.get(&rule.payload) else {
            return false;
        };
        // A list that refers to itself would never come to an end.
        let mut lists = std::iter::successors(probe.lists, |nesting| nesting.outer);
        if lists.any(|nesting| nesting.list == rule.payload) {
            return false;
        }
        let nesting = Nesting {
            list: &rule.payload,
            outer: probe.lists,
        };
        let probe = Probe {
            swapped: probe.swapped != rule.is_src,
            resolves: probe.resolves && !rule.no_resolve,
            lists: Some(&nesting),
            ..*probe
        };
        self.matches_provider(provider, &probe)
    }

    /// mihomo compat: the `ruleStrategy` of each behavior.
    fn matches_provider(&self, provider: &RuleProvider, probe: &Probe<'_>) -> bool {
        match &*provider.rules() {
            RuleSet::Domain(domains) => probe.rule_host.is_some_and(|host| domains.has(host)),
            RuleSet::IpCidr(cidrs) => probe.dst_ip(true).is_some_and(|ip| cidrs.contains(ip)),
            RuleSet::Classical { rules, .. } => rules
                .iter()
                .any(|rule| self.match_single_rule(rule, probe).is_some()),
        }
    }

    /// mihomo compat: logic.go `matchSubRules` — walk the named sub-rule
    /// group; nested SUB-RULE entries recurse (depth-capped so a cyclic group
    /// definition can't overflow the stack under panic=abort); a rule that
    /// leads to PASS-RULE leaves the connection to the next one in the group.
    fn match_sub_rules_group(&self, name: &str, probe: &Probe<'_>, depth: usize) -> Option<Action> {
        if depth > 16 {
            return None;
        }
        let rules = self.sub_rules.get(name)?;
        for sub in rules {
            let action = if sub.kind == RuleKind::SubRule {
                let Some(cond) = sub.sub_rules.first() else {
                    continue;
                };
                if self.match_single_rule(cond, probe).is_some() {
                    self.match_sub_rules_group(&sub.target, probe, depth + 1)
                } else {
                    None
                }
            } else {
                self.match_single_rule(sub, probe)
            };
            if let Some(action) = action {
                let passes = |outbounds: &dyn Outbounds| outbounds.passes_sub_rule(&action);
                if probe.outbounds.is_some_and(passes) {
                    continue;
                }
                return Some(action);
            }
        }
        None
    }

    /// Whether an address is in a country, in lower case.
    ///
    /// mihomo compat: rules/common/geoip.go Match — `lan`, which takes no
    /// database, are the private and reserved addresses.
    pub fn is_in_country(&self, ip: &IpAddr, country: &str) -> bool {
        match country {
            "lan" => ip_is_lan(ip),
            country => self.geodata.is_in_country(*ip, country),
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn rules(&self) -> &[ParsedRule] {
        &self.rules
    }

    /// Access per-rule hit statistics (parallel to `rules()`).
    pub fn rule_stats(&self) -> &[RuleStats] {
        &self.rule_stats
    }

    /// The number of entries in the geo database behind a rule; -1 for one of
    /// another type.
    ///
    /// mihomo compat: hub/route/rules.go getRules with GetRecodeSize of the
    /// rules GEOIP and GEOSITE.
    pub fn rule_size(&self, rule: &ParsedRule) -> i64 {
        match rule.kind {
            RuleKind::GeoIp => self.geodata.country_size(&rule.payload) as i64,
            RuleKind::GeoSite => self.geodata.site_size(&rule.payload) as i64,
            _ => -1,
        }
    }
}

#[cfg(test)]
impl RuleEngine {
    /// The engine for these rules and lists, which finds no file.
    async fn new(
        rules: &[RuleString],
        providers: &HashMap<String, RuleProviderConfig>,
    ) -> Result<Self> {
        Self::in_home(Path::new("/nonexistent"), rules, providers)
    }

    fn in_home(
        home_dir: &Path,
        rules: &[RuleString],
        providers: &HashMap<String, RuleProviderConfig>,
    ) -> Result<Self> {
        let mut config = MiemieConfig::parse_str("{}")?;
        config.rules = rules.to_vec();
        config.rule_providers = providers.clone();
        Self::from_config(&config, home_dir)
    }
}

/// Parse a rule of the config: `TYPE,PAYLOAD,TARGET[,PARAMS...]`.
///
/// mihomo compat: config.go parseRules.
fn parse_rule(line: &str) -> Result<ParsedRule> {
    let rule = split_rule(line, true);
    if rule.target.is_empty() {
        anyhow::bail!("format invalid");
    }
    prepare_rule(rule)
}

/// Parse a rule of a list, `TYPE,PAYLOAD[,PARAMS...]`.
///
/// mihomo compat: rules/provider/classical_strategy.go payloadToRule.
fn parse_provider_rule(line: &str) -> Result<ParsedRule> {
    let rule = split_rule(line, false);
    let rule_type = rule.rule_type.as_str();
    if matches!(rule_type, "MATCH" | "RULE-SET" | "SUB-RULE") {
        anyhow::bail!("unsupported rule type on classical rule-set: {rule_type}");
    }
    prepare_rule(rule)
}

/// Read the rules of a config, which calls the list `list`.
///
/// mihomo compat: config.go parseRules.
fn parse_rules(
    list: &str,
    lines: &[RuleString],
    providers: &HashMap<String, Arc<RuleProvider>>,
) -> Result<Vec<ParsedRule>> {
    let parse = |line| {
        let rule = parse_rule(line)?;
        check_rule_sets(&rule, providers)?;
        Ok(rule)
    };
    let lines = lines.iter().enumerate();
    lines
        .map(|(idx, line)| {
            parse(line)
                .map_err(|e: anyhow::Error| anyhow::anyhow!("{list}[{idx}] [{line}] error: {e}"))
        })
        .collect()
}

/// Check that the providers a rule refers to, itself or from within a logic
/// rule, are configured.
///
/// mihomo compat: config.go parseRules with Rule.ProviderNames.
fn check_rule_sets(
    rule: &ParsedRule,
    providers: &HashMap<String, Arc<RuleProvider>>,
) -> Result<()> {
    if rule.kind == RuleKind::RuleSet && !providers.contains_key(&rule.payload) {
        return Err(anyhow::anyhow!("rule set [{}] not found", rule.payload));
    }
    rule.sub_rules
        .iter()
        .try_for_each(|rule| check_rule_sets(rule, providers))
}

/// Take a rule apart.
///
/// mihomo compat: rules/common/base.go ParseRulePayload.
fn split_rule(line: &str, has_target: bool) -> ParsedRule {
    let mut items = line.split(',').map(str::trim);
    let mut rule = ParsedRule {
        rule_type: items.next().unwrap_or_default().to_uppercase(),
        ..Default::default()
    };
    match rule.rule_type.as_str() {
        "MATCH" => rule.target = items.next().unwrap_or_default().to_string(),
        // There may be commas in the payload, and there are no parameters.
        "NOT" | "OR" | "AND" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
        | "PROCESS-PATH-REGEX" => {
            let mut items: Vec<&str> = items.collect();
            if has_target {
                rule.target = items.pop().unwrap_or_default().to_string();
            }
            rule.payload = items.join(",");
        }
        _ => {
            rule.payload = items.next().unwrap_or_default().to_string();
            if has_target {
                rule.target = items.next().unwrap_or_default().to_string();
            }
            rule.params = items.map(str::to_string).collect();
        }
    }
    rule
}

/// Check what a rule asks for, and prepare it to be matched. One that makes no
/// sense is an error, or it would match nothing, or everything, in silence.
///
/// mihomo compat: rules/parser.go ParseRule and the constructors it calls.
fn prepare_rule(mut rule: ParsedRule) -> Result<ParsedRule> {
    let rule_type = rule.rule_type.as_str();
    if rule.payload.is_empty() && rule_type != "MATCH" {
        anyhow::bail!("missing subsequent parameters: {rule_type}");
    }
    match rule_type {
        _ if rule_kind(rule_type) == RuleKind::Unknown => {
            anyhow::bail!("unsupported rule type: {rule_type}");
        }

        // Pre-lowercase domain payloads (NOT regex — regex uses (?i) flag).
        // mihomo compat: domain_wildcard.go:35 lowercases the pattern too, and
        // geoip.go NewGEOIP the country.
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "GEOIP"
        | "SRC-GEOIP" => {
            rule.payload = rule.payload.to_lowercase();
        }

        // mihomo compat: network_type.go NewNetworkType.
        "NETWORK" => {
            let networks = ["tcp", "udp"];
            if !networks
                .iter()
                .any(|n| rule.payload.eq_ignore_ascii_case(n))
            {
                anyhow::bail!("unsupported network type, only TCP/UDP");
            }
        }

        // mihomo compat: in_type.go NewInType.
        "IN-TYPE" => {
            for name in rule.payload.split('/').map(str::trim) {
                if name.is_empty() {
                    anyhow::bail!("in type couldn't be empty");
                }
                let name = name.to_uppercase();
                if !IN_TYPES.contains(&name.as_str()) {
                    anyhow::bail!("unknown type: {name}");
                }
            }
        }

        // mihomo compat: logic.go NewAND/NewOR/NewNOT parse each top-level
        // parenthesized sub-payload through the full rule parser.
        "AND" | "OR" => {
            rule.sub_rules = parse_logic_sub_rules(&rule.payload)?;
        }
        "NOT" => {
            rule.sub_rules = parse_logic_sub_rules(&rule.payload)?;
            if rule.sub_rules.len() != 1 {
                return Err(anyhow::anyhow!("not rule must contain one rule"));
            }
        }
        // mihomo compat: SUB-RULE payload is ONE gating condition; the target
        // is the sub-rule group name (logic.go NewSubRule wraps in parens).
        "SUB-RULE" => {
            rule.sub_rules = parse_logic_sub_rules(&format!("({})", rule.payload))?;
            if rule.sub_rules.len() != 1 {
                return Err(anyhow::anyhow!("Sub-Rule rule must contain one rule"));
            }
        }

        // mihomo compat: port.go NewPort errors on invalid/empty specs.
        "SRC-PORT" | "DST-PORT" | "IN-PORT" => {
            let ranges = parse_port_ranges(&rule.payload)
                .map_err(|e| anyhow::anyhow!("payloadRule error: {e}"))?;
            if ranges.is_empty() {
                return Err(anyhow::anyhow!("payloadRule error: empty port ranges"));
            }
        }

        // mihomo compat: uid.go errors on invalid/empty ranges.
        "UID" => {
            let ranges = parse_u32_ranges(&rule.payload)
                .map_err(|e| anyhow::anyhow!("payloadRule error: {e}"))?;
            if ranges.is_empty() {
                return Err(anyhow::anyhow!("payloadRule error: empty uid ranges"));
            }
        }

        // mihomo compat: dscp.go — "*" is allowed (matches all), values > 63 error.
        "DSCP" => {
            let ranges = parse_u32_ranges(&rule.payload)
                .map_err(|e| anyhow::anyhow!("parse DSCP rule fail: {e}"))?;
            if ranges.iter().any(|&(_, end)| end > 63) {
                return Err(anyhow::anyhow!("DSCP couldn't be negative or exceed 63"));
            }
        }

        // mihomo compat: in_user.go / in_name.go — empty list entries error.
        "IN-USER" | "IN-NAME" => {
            if rule.payload.split('/').any(|s| s.trim().is_empty()) {
                return Err(anyhow::anyhow!("in user couldn't be empty"));
            }
        }

        // mihomo compat: ipcidr.go / ipsuffix.go — netip.ParsePrefix errors
        // fail the config load.
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            if PreParsedCidr::parse(&rule.payload).is_none() {
                return Err(anyhow::anyhow!("payloadRule error: {}", rule.payload));
            }
        }
        "IP-SUFFIX" | "SRC-IP-SUFFIX" => {
            if PreParsedSuffix::parse(&rule.payload).is_none() {
                return Err(anyhow::anyhow!("payloadRule error: {}", rule.payload));
            }
        }

        // mihomo compat: domain_regex.go NewDomainRegex and process.go
        // NewProcess.
        "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            Pattern::ignoring_case(&rule.payload)?;
        }

        _ => {}
    }

    // After the per-type payload normalisation above (domain lowercasing), so
    // the prepared matchers see the final payload.
    Ok(rule.finalized())
}

/// mihomo compat: logic.go `parsePayload`/`format`/`findSubRuleRange` — the
/// payload must be `(...)`-wrapped; collect every balanced range, skip the one
/// covering the whole payload, and keep the outermost of the rest. Each kept
/// sub-payload goes through the full rule parser with needTarget=false. MATCH
/// and SUB-RULE are rejected inside logic rules (logic.go payloadToRule).
fn parse_logic_sub_rules(payload: &str) -> Result<Vec<ParsedRule>> {
    /// Rules within rules are parsed and matched recursively. Whoever writes a
    /// list must not get to decide how much of the stack that takes.
    const MAX_NESTING: usize = 100;

    if !payload.starts_with('(') || !payload.ends_with(')') {
        return Err(anyhow::anyhow!("payload format error"));
    }

    // format(): all balanced ranges, byte offsets, sorted by start.
    let mut stack: Vec<usize> = Vec::new();
    let mut all_ranges: Vec<(usize, usize)> = Vec::new();
    for (i, ch) in payload.char_indices() {
        match ch {
            '(' if stack.len() == MAX_NESTING => {
                return Err(anyhow::anyhow!("too many parentheses in each other"));
            }
            '(' => stack.push(i),
            ')' => {
                let start = stack.pop().ok_or_else(|| anyhow::anyhow!("missing '('"))?;
                all_ranges.push((start, i));
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err(anyhow::anyhow!("format error is missing )"));
    }
    all_ranges.sort_by_key(|&(s, _)| s);

    // findSubRuleRange(): skip the whole-payload range; keep ranges not
    // contained in an already-kept one, which can only be the last.
    let whole = (0usize, payload.len() - 1);
    let mut kept: Vec<(usize, usize)> = Vec::new();
    for &(s, e) in &all_ranges {
        if (s, e) == whole {
            continue;
        }
        if kept.last().is_some_and(|&(_, last)| last > e) {
            continue;
        }
        kept.push((s, e));
    }

    let mut subs = Vec::with_capacity(kept.len());
    for (s, e) in kept {
        let sub_payload = &payload[s + 1..e];
        let sub = split_rule(sub_payload, false);
        match sub.rule_type.as_str() {
            "MATCH" | "SUB-RULE" => {
                anyhow::bail!("unsupported rule type [{}] on logic rule", sub.rule_type)
            }
            "" => anyhow::bail!("[{sub_payload}] format is error"),
            _ => subs.push(prepare_rule(sub)?),
        }
    }
    Ok(subs)
}

#[inline]
fn target_to_action(target: &str) -> Action {
    match target {
        "DIRECT" => Action::Direct,
        "REJECT" => Action::Reject,
        "REJECT-DROP" => Action::RejectDrop,
        name => Action::Proxy(name.to_string()),
    }
}

/// mihomo compat: map miemietron's config-syntax rule type (e.g.
/// `DOMAIN-SUFFIX`, `GEOIP`, `RULE-SET`, `MATCH`) to mihomo's
/// `RuleType.String()` display form (`DomainSuffix`, `GeoIP`, `RuleSet`,
/// `Match`), which dashboards and `GET /rules` / `/connections` expect
/// (`constant/rule.go`). Unknown types pass through unchanged.
pub fn rule_type_display(rule_type: &str) -> &str {
    match rule_type {
        "DOMAIN" => "Domain",
        "DOMAIN-SUFFIX" => "DomainSuffix",
        "DOMAIN-KEYWORD" => "DomainKeyword",
        "DOMAIN-REGEX" => "DomainRegex",
        "DOMAIN-WILDCARD" => "DomainWildcard",
        "GEOSITE" => "GeoSite",
        "GEOIP" => "GeoIP",
        "SRC-GEOIP" => "SrcGeoIP",
        "IP-ASN" => "IPASN",
        "SRC-IP-ASN" => "SrcIPASN",
        "IP-CIDR" | "IP-CIDR6" => "IPCIDR",
        "SRC-IP-CIDR" => "SrcIPCIDR",
        "IP-SUFFIX" => "IPSuffix",
        "SRC-IP-SUFFIX" => "SrcIPSuffix",
        "SRC-PORT" => "SrcPort",
        "DST-PORT" => "DstPort",
        "IN-PORT" => "InPort",
        "IN-USER" => "InUser",
        "IN-NAME" => "InName",
        "IN-TYPE" => "InType",
        "PROCESS-NAME" => "ProcessName",
        "PROCESS-PATH" => "ProcessPath",
        "PROCESS-NAME-REGEX" => "ProcessNameRegex",
        "PROCESS-PATH-REGEX" => "ProcessPathRegex",
        "PROCESS-NAME-WILDCARD" => "ProcessNameWildcard",
        "PROCESS-PATH-WILDCARD" => "ProcessPathWildcard",
        "MATCH" => "Match",
        "RULE-SET" => "RuleSet",
        "NETWORK" => "Network",
        "DSCP" => "DSCP",
        "UID" => "Uid",
        "SUB-RULE" => "SubRules",
        "AND" => "AND",
        "OR" => "OR",
        "NOT" => "NOT",
        other => other,
    }
}

/// mihomo compat: `GEOIP.isLan` (`rules/common/geoip.go:154-162`) — the "lan"
/// pseudo-country matches private, unspecified, loopback, multicast and
/// link-local addresses without consulting the mmdb. (mihomo also treats the
/// fake-ip broadcast address as LAN; that pool-specific case is not reproduced
/// here since the rule engine has no fakeip handle.)
fn ip_is_lan(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
        }
    }
}

/// Parse a port spec ("80", "80/443", "1000-2000", combined) into ranges.
/// mihomo compat: port.go NewPort errors on invalid or empty specs.
fn parse_port_ranges(spec: &str) -> Result<Vec<(u16, u16)>> {
    ranges::parse(spec, |port| port as u16)
}

/// Parse a u32 range spec (UID / DSCP rules).
fn parse_u32_ranges(spec: &str) -> Result<Vec<(u32, u32)>> {
    ranges::parse(spec, |number| number as u32)
}

/// Check if a port matches a mihomo-style port spec. Used for rules without a
/// pre-parsed index (logic sub-rules). mihomo compat: `IntRanges.Check` —
/// empty ranges match everything; an unparseable spec never matches (the main
/// config path rejects it at load).
fn port_matches(port: u16, spec: &str) -> bool {
    parse_port_ranges(spec).is_ok_and(|ranges| ranges::contains(&ranges, port))
}

/// Match a domain against a regex pattern.
/// mihomo compat: uses case-insensitive matching (regexp2.IgnoreCase).
fn match_domain_regex(pattern: &str, domain: &str) -> bool {
    Pattern::ignoring_case(pattern).is_ok_and(|pattern| pattern.is_match(domain))
}

/// Fallback CIDR check for rules without a pre-parsed index (logic sub-rules).
/// Malformed CIDRs (and family mismatches) never match.
fn check_ip_in_cidr(ip: &IpAddr, cidr: &str) -> bool {
    PreParsedCidr::parse(cidr).is_some_and(|c| c.matches(ip))
}

/// `d` is a strict subdomain of `s` — it ends with `.{s}`.
///
/// mihomo compat: the label-boundary check in `trie/domain.go` / DomainSuffix —
/// "oexample.com" must not match the suffix "example.com".
fn is_subdomain_of(d: &str, s: &str) -> bool {
    d.len() > s.len() && d.ends_with(s) && d.as_bytes()[d.len() - s.len() - 1] == b'.'
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern = pattern.as_bytes();
    let text = text.as_bytes();
    let (plen, tlen) = (pattern.len(), text.len());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (usize::MAX, 0usize);

    while ti < tlen {
        if pi < plen && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < plen && pattern[pi] == b'*' {
            star_pi = pi;
            star_ti = ti;
            pi += 1;
        } else if star_pi != usize::MAX {
            pi = star_pi + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < plen && pattern[pi] == b'*' {
        pi += 1;
    }

    pi == plen
}

/// Fallback IP-SUFFIX check for rules without a pre-parsed index (logic
/// sub-rules).
fn check_ip_suffix(ip: &IpAddr, suffix: &str) -> bool {
    PreParsedSuffix::parse(suffix).is_some_and(|s| s.matches(ip))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::dat::test_support::file;
    use super::geoip::test_support::mmdb;
    use super::geosite::test_support::entry;

    /// A Country.mmdb that has this network in China.
    pub(crate) fn countries(network: &str) -> Vec<u8> {
        mmdb("sing-geoip", &[(network, "cn".into())])
    }

    /// A GeoSite.dat with these lists, each of one domain and all below it.
    pub(crate) fn geosite(lists: &[(&str, &str)]) -> Vec<u8> {
        let list = |(name, domain): &(&str, &str)| file(&[(name, &[entry(2, domain, &[])])]);
        lists.iter().flat_map(list).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn parse_rule_domain() {
        let parsed = parse_rule("DOMAIN,example.com,Proxy").unwrap();
        assert_eq!(parsed.rule_type, "DOMAIN");
        assert_eq!(parsed.payload, "example.com");
        assert_eq!(parsed.target, "Proxy");
        assert!(parsed.params.is_empty());
    }

    #[test]
    fn parse_rule_domain_suffix() {
        let parsed = parse_rule("DOMAIN-SUFFIX,google.com,Proxy").unwrap();
        assert_eq!(parsed.rule_type, "DOMAIN-SUFFIX");
        assert_eq!(parsed.payload, "google.com");
        assert_eq!(parsed.target, "Proxy");
    }

    #[test]
    fn parse_rule_ip_cidr_with_params() {
        let parsed = parse_rule("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve").unwrap();
        assert_eq!(parsed.rule_type, "IP-CIDR");
        assert_eq!(parsed.payload, "192.168.0.0/16");
        assert_eq!(parsed.target, "DIRECT");
        assert_eq!(parsed.params, vec!["no-resolve"]);
    }

    #[test]
    fn parse_rule_match() {
        let parsed = parse_rule("MATCH,Proxy").unwrap();
        assert_eq!(parsed.rule_type, "MATCH");
        assert_eq!(parsed.payload, "");
        assert_eq!(parsed.target, "Proxy");
    }

    #[test]
    fn parse_rule_invalid_format() {
        let result = parse_rule("INVALID");
        assert!(result.is_err());
    }

    #[test]
    fn target_to_action_direct() {
        assert_eq!(target_to_action("DIRECT"), Action::Direct);
    }

    #[test]
    fn target_to_action_reject() {
        assert_eq!(target_to_action("REJECT"), Action::Reject);
    }

    #[test]
    fn target_to_action_reject_drop() {
        assert_eq!(target_to_action("REJECT-DROP"), Action::RejectDrop);
    }

    #[test]
    fn target_to_action_proxy_name() {
        assert_eq!(
            target_to_action("MyProxy"),
            Action::Proxy("MyProxy".to_string())
        );
    }

    #[tokio::test]
    async fn rule_engine_match_domain_rules() {
        let rules: Vec<RuleString> = vec![
            "DOMAIN,exact.example.com,Proxy".to_string(),
            "DOMAIN-SUFFIX,google.com,Proxy".to_string(),
            "DOMAIN-KEYWORD,facebook,Proxy".to_string(),
            "MATCH,DIRECT".to_string(),
        ];
        let providers = HashMap::new();
        let engine = RuleEngine::new(&rules, &providers).await.unwrap();

        // Exact domain match
        let meta = RuleMetadata {
            domain: Some("exact.example.com".to_string()),
            ..Default::default()
        };
        assert_eq!(
            engine.match_rules(&meta),
            Action::Proxy("Proxy".to_string())
        );

        // Suffix match
        let meta = RuleMetadata {
            domain: Some("www.google.com".to_string()),
            ..Default::default()
        };
        assert_eq!(
            engine.match_rules(&meta),
            Action::Proxy("Proxy".to_string())
        );

        // Keyword match
        let meta = RuleMetadata {
            domain: Some("m.facebook.com".to_string()),
            ..Default::default()
        };
        assert_eq!(
            engine.match_rules(&meta),
            Action::Proxy("Proxy".to_string())
        );

        // No domain match -> falls through to MATCH rule
        let meta = RuleMetadata {
            domain: Some("random.xyz".to_string()),
            ..Default::default()
        };
        assert_eq!(engine.match_rules(&meta), Action::Direct);
    }

    #[test]
    fn ip_is_lan_classification() {
        use std::net::Ipv4Addr;
        assert!(ip_is_lan(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(ip_is_lan(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(ip_is_lan(&IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(ip_is_lan(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(ip_is_lan(&IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1))));
        assert!(!ip_is_lan(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!ip_is_lan(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    #[tokio::test]
    async fn rule_engine_geoip_lan() {
        use std::net::Ipv4Addr;
        // mihomo compat: GEOIP,lan matches private/reserved IPs with no mmdb.
        let rules: Vec<RuleString> =
            vec!["GEOIP,lan,DIRECT".to_string(), "MATCH,Proxy".to_string()];
        let providers = HashMap::new();
        let engine = RuleEngine::new(&rules, &providers).await.unwrap();

        let lan = RuleMetadata {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            ..Default::default()
        };
        assert_eq!(engine.match_rules(&lan), Action::Direct);

        let public = RuleMetadata {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            ..Default::default()
        };
        assert_eq!(
            engine.match_rules(&public),
            Action::Proxy("Proxy".to_string())
        );
    }

    /// Regression: only the rules of the config itself had the databases they
    /// need, and any rule with the word GEOIP in it had them all loaded.
    #[tokio::test]
    async fn all_rules_have_what_they_look_up() {
        let config = MiemieConfig::parse_str(
            r#"
rules:
- GEOIP,LAN,DIRECT
- DOMAIN-KEYWORD,geosite,DIRECT
- GEOIP,CN,DIRECT
- AND,((GEOSITE,cn),(NOT,((IP-ASN,13335)))),DIRECT
- SUB-RULE,(GEOSITE,gate),more
sub-rules:
  more: ['SRC-GEOIP,US,DIRECT', 'GEOSITE,Google@cn,DIRECT']
rule-providers:
  list: {type: inline, behavior: classical, payload: ['OR,((GEOSITE,!cn),(SRC-IP-ASN,7))']}
"#,
        );
        let engine = RuleEngine::from_config(&config.unwrap(), Path::new("/nonexistent")).unwrap();
        let set = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        let of_dns = Lookups {
            sites: set(&["private"]),
            ..Default::default()
        };
        assert_eq!(
            engine.geo_lookups(of_dns),
            Lookups {
                countries: set(&["cn", "us"]),
                asns: set(&["13335", "7"]),
                sites: set(&["!cn", "Google@cn", "cn", "gate", "private"]),
            }
        );
        let engine = engine_of(&["GEOIP,lan,DIRECT", "DOMAIN,geoip.cn,DIRECT"]).await;
        assert_eq!(engine.geo_lookups(Lookups::default()), Lookups::default());
    }

    #[tokio::test]
    async fn rule_engine_match_ip_rules() {
        let rules: Vec<RuleString> = vec![
            "IP-CIDR,192.168.0.0/16,DIRECT".to_string(),
            "IP-CIDR6,2001:db8::/32,DIRECT".to_string(),
            "MATCH,Proxy".to_string(),
        ];
        let providers = HashMap::new();
        let engine = RuleEngine::new(&rules, &providers).await.unwrap();

        // IPv4 CIDR match
        let meta = RuleMetadata {
            dst_ip: Some("192.168.1.100".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(engine.match_rules(&meta), Action::Direct);

        // IPv6 CIDR match
        let meta = RuleMetadata {
            dst_ip: Some("2001:db8::1".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(engine.match_rules(&meta), Action::Direct);

        // No IP match -> MATCH
        let meta = RuleMetadata {
            dst_ip: Some("8.8.8.8".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(
            engine.match_rules(&meta),
            Action::Proxy("Proxy".to_string())
        );
    }

    // mihomo compat: tunnel.go resolves the host from inside the rule walk,
    // when the first rule that wants the destination IP is reached.

    /// Match `host` (no IP known), answering a resolution with `answer`.
    /// Returns the action, how often the host was resolved, and the IP the
    /// metadata ends up with.
    async fn resolving(
        engine: &RuleEngine,
        host: &str,
        answer: Option<&str>,
    ) -> (Action, usize, Option<IpAddr>) {
        let mut meta = RuleMetadata {
            domain: Some(host.to_string()),
            ..Default::default()
        };
        let calls = Cell::new(0);
        let (action, _, _) = engine
            .match_rules_resolving(&mut meta, None, |asked| {
                assert_eq!(asked, host);
                calls.set(calls.get() + 1);
                async move { answer.map(|ip| ip.parse().unwrap()) }
            })
            .await;
        (action, calls.get(), meta.dst_ip)
    }

    async fn engine_of(rules: &[&str]) -> RuleEngine {
        let rules: Vec<RuleString> = rules.iter().map(|r| r.to_string()).collect();
        RuleEngine::new(&rules, &HashMap::new()).await.unwrap()
    }

    fn proxy(name: &str) -> Action {
        Action::Proxy(name.to_string())
    }

    #[tokio::test]
    async fn the_host_is_resolved_when_an_ip_rule_is_reached() {
        let engine = engine_of(&[
            "DOMAIN-SUFFIX,google.com,Proxy",
            "IP-CIDR,1.2.3.0/24,DIRECT",
            "MATCH,Proxy",
        ])
        .await;

        // No domain rule matches, so the walk reaches the IP-CIDR rule: the
        // host is resolved and the rule sees the answer. Without this a
        // domestic host under fake-ip leaks to the proxy catch-all.
        assert_eq!(
            resolving(&engine, "domestic.example", Some("1.2.3.4")).await,
            (Action::Direct, 1, Some("1.2.3.4".parse().unwrap()))
        );
        assert_eq!(
            resolving(&engine, "random.xyz", Some("9.9.9.9")).await,
            (proxy("Proxy"), 1, Some("9.9.9.9".parse().unwrap()))
        );
    }

    #[tokio::test]
    async fn the_host_is_not_resolved_when_a_rule_matches_first() {
        let engine = engine_of(&[
            "DOMAIN-SUFFIX,google.com,Proxy",
            "IP-CIDR,1.2.3.0/24,DIRECT",
            "MATCH,Proxy",
        ])
        .await;
        assert_eq!(
            resolving(&engine, "www.google.com", Some("1.2.3.4")).await,
            (proxy("Proxy"), 0, None)
        );
    }

    #[tokio::test]
    async fn no_resolve_rules_never_resolve_the_host() {
        let engine = engine_of(&["IP-CIDR,1.2.3.0/24,DIRECT,no-resolve", "MATCH,Proxy"]).await;
        assert_eq!(
            resolving(&engine, "random.xyz", Some("1.2.3.4")).await,
            (proxy("Proxy"), 0, None)
        );

        let engine = engine_of(&["DOMAIN-SUFFIX,google.com,Proxy", "MATCH,Proxy"]).await;
        assert_eq!(
            resolving(&engine, "random.xyz", Some("1.2.3.4")).await,
            (proxy("Proxy"), 0, None)
        );
    }

    #[tokio::test]
    async fn no_resolve_rules_before_the_resolving_one_see_no_ip() {
        // rules/common/ipcidr.go Match: a `no-resolve` rule reads whatever
        // DstIP is at that moment — empty before the first resolving rule,
        // the answer after it.
        let before = engine_of(&[
            "IP-CIDR,91.108.4.0/22,Telegram,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "MATCH,Proxy",
        ])
        .await;
        assert_eq!(
            resolving(&before, "random.xyz", Some("91.108.4.10"))
                .await
                .0,
            proxy("Proxy")
        );

        let after = engine_of(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,91.108.4.0/22,Telegram,no-resolve",
            "MATCH,Proxy",
        ])
        .await;
        assert_eq!(
            resolving(&after, "random.xyz", Some("91.108.4.10")).await.0,
            proxy("Telegram")
        );
    }

    #[tokio::test]
    async fn a_logic_rule_resolves_where_its_evaluation_gets_to() {
        // The first branch read an empty IP before the second one asked;
        // taking the walk up again must not let it see the answer.
        let engine = engine_of(&[
            "OR,((IP-CIDR,91.108.4.0/22,no-resolve),(IP-CIDR,10.0.0.0/8)),Logic",
            "MATCH,Proxy",
        ])
        .await;
        assert_eq!(
            resolving(&engine, "random.xyz", Some("91.108.4.10")).await,
            (proxy("Proxy"), 1, Some("91.108.4.10".parse().unwrap()))
        );
        assert_eq!(
            resolving(&engine, "random.xyz", Some("10.1.2.3")).await.0,
            proxy("Logic")
        );

        // AND stops at the first branch that fails, before anything asks.
        let engine = engine_of(&[
            "AND,((DOMAIN,other.example),(IP-CIDR,10.0.0.0/8)),Logic",
            "MATCH,Proxy",
        ])
        .await;
        assert_eq!(
            resolving(&engine, "random.xyz", Some("10.1.2.3")).await,
            (proxy("Proxy"), 0, None)
        );
    }

    #[tokio::test]
    async fn a_failed_resolution_is_not_retried() {
        let engine = engine_of(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,1.2.3.0/24,DIRECT",
            "MATCH,Proxy",
        ])
        .await;
        assert_eq!(
            resolving(&engine, "random.xyz", None).await,
            (proxy("Proxy"), 1, None)
        );
    }

    #[tokio::test]
    async fn a_known_ip_is_never_resolved_again() {
        let engine = engine_of(&["IP-CIDR,1.2.3.0/24,DIRECT", "MATCH,Proxy"]).await;
        let mut meta = RuleMetadata {
            domain: Some("random.xyz".to_string()),
            dst_ip: Some("1.2.3.4".parse().unwrap()),
            ..Default::default()
        };
        let (action, _, _) = engine
            .match_rules_resolving(&mut meta, None, |_| async { panic!("resolved a known IP") })
            .await;
        assert_eq!(action, Action::Direct);
    }

    #[tokio::test]
    async fn a_rule_skipped_by_the_adapter_filter_does_not_end_the_walk() {
        // tunnel.go match(): "UDP is not supported" continues with the next
        // rule, which may be the one that resolves.
        let engine = engine_of(&[
            "DOMAIN-SUFFIX,xyz,NoUdp",
            "IP-CIDR,1.2.3.0/24,DIRECT",
            "MATCH,Proxy",
        ])
        .await;
        let mut meta = RuleMetadata {
            domain: Some("random.xyz".to_string()),
            ..Default::default()
        };
        struct NoUdp;
        impl Outbounds for NoUdp {
            fn skips(&self, target: &Action) -> bool {
                *target == proxy("NoUdp")
            }
            fn passes_sub_rule(&self, _: &Action) -> bool {
                false
            }
        }
        let (action, _, _) = engine
            .match_rules_resolving(&mut meta, Some(&NoUdp), |_| async {
                Some("1.2.3.4".parse().unwrap())
            })
            .await;
        assert_eq!(action, Action::Direct);
    }

    #[tokio::test]
    async fn rule_engine_default_match_rule() {
        let rules: Vec<RuleString> = vec!["MATCH,REJECT".to_string()];
        let providers = HashMap::new();
        let engine = RuleEngine::new(&rules, &providers).await.unwrap();

        let meta = RuleMetadata::default();
        assert_eq!(engine.match_rules(&meta), Action::Reject);
    }

    #[tokio::test]
    async fn rule_engine_no_match_defaults_to_direct() {
        // No MATCH rule at the end
        let rules: Vec<RuleString> = vec!["DOMAIN,example.com,Proxy".to_string()];
        let providers = HashMap::new();
        let engine = RuleEngine::new(&rules, &providers).await.unwrap();

        let meta = RuleMetadata {
            domain: Some("other.com".to_string()),
            ..Default::default()
        };
        assert_eq!(engine.match_rules(&meta), Action::Direct);
    }

    #[test]
    fn check_ip_in_cidr_ipv4() {
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        assert!(check_ip_in_cidr(&ip, "192.168.0.0/16"));
        assert!(check_ip_in_cidr(&ip, "192.168.1.0/24"));
        assert!(!check_ip_in_cidr(&ip, "10.0.0.0/8"));
    }

    #[test]
    fn check_ip_in_cidr_ipv6() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(check_ip_in_cidr(&ip, "2001:db8::/32"));
        assert!(!check_ip_in_cidr(&ip, "fe80::/10"));
    }

    #[test]
    fn match_domain_regex_exact() {
        assert!(match_domain_regex("^example.com$", "example.com"));
        assert!(!match_domain_regex("^example.com$", "www.example.com"));
    }

    #[test]
    fn match_domain_regex_starts_with() {
        assert!(match_domain_regex("^www", "www.example.com"));
        assert!(!match_domain_regex("^www", "example.com"));
    }

    #[test]
    fn match_domain_regex_ends_with() {
        assert!(match_domain_regex(".com$", "example.com"));
        assert!(!match_domain_regex(".com$", "example.org"));
    }

    #[test]
    fn match_domain_regex_wildcard() {
        assert!(match_domain_regex("^www.*com$", "www.example.com"));
        assert!(match_domain_regex("goo.*le", "google.com"));
    }

    #[test]
    fn parse_logic_sub_rules_test() {
        // mihomo compat: logic.go format/findSubRuleRange — second-level
        // ranges of the wrapped payload become the sub-rules.
        let subs = parse_logic_sub_rules("((DOMAIN-SUFFIX,google.com),(NETWORK,udp))").unwrap();
        assert_eq!(subs.len(), 2);
        assert_eq!(subs[0].rule_type, "DOMAIN-SUFFIX");
        assert_eq!(subs[0].payload, "google.com");
        assert_eq!(subs[1].rule_type, "NETWORK");
        assert_eq!(subs[1].payload, "udp");
    }

    #[test]
    fn parse_logic_nested() {
        // Nested logic parses recursively through the full parser.
        let rule =
            parse_rule("AND,((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(NETWORK,tcp)),Proxy").unwrap();
        assert_eq!(rule.rule_type, "AND");
        assert_eq!(rule.target, "Proxy");
        assert_eq!(rule.sub_rules.len(), 2);
        assert_eq!(rule.sub_rules[0].rule_type, "OR");
        assert_eq!(rule.sub_rules[0].sub_rules.len(), 2);
        assert_eq!(rule.sub_rules[1].rule_type, "NETWORK");
    }

    #[test]
    fn parse_logic_sub_rule_params() {
        // (IP-CIDR,1.2.3.0/24,no-resolve) inside logic keeps its params.
        let rule = parse_rule("AND,((IP-CIDR,1.2.3.0/24,no-resolve),(NETWORK,tcp)),Proxy").unwrap();
        assert_eq!(rule.sub_rules[0].payload, "1.2.3.0/24");
        assert_eq!(rule.sub_rules[0].params, vec!["no-resolve"]);
    }

    #[test]
    fn parse_domain_regex_with_commas() {
        // mihomo compat: base.go:55-61 — target is the LAST item; the payload
        // is the rejoined middle.
        let rule = parse_rule(r"DOMAIN-REGEX,^a{1,3}\.com$,Proxy").unwrap();
        assert_eq!(rule.payload, r"^a{1,3}\.com$");
        assert_eq!(rule.target, "Proxy");
    }

    #[test]
    fn parse_sub_rule_condition_and_group() {
        // mihomo compat: payload = gating condition, target = group name.
        let rule = parse_rule("SUB-RULE,(DOMAIN,example.com),my-group").unwrap();
        assert_eq!(rule.rule_type, "SUB-RULE");
        assert_eq!(rule.target, "my-group");
        assert_eq!(rule.sub_rules.len(), 1);
        assert_eq!(rule.sub_rules[0].rule_type, "DOMAIN");
        assert_eq!(rule.sub_rules[0].payload, "example.com");
    }

    #[tokio::test]
    async fn sub_rules_regexes_are_compiled_and_match() {
        // Regression: rules added via set_sub_rules must go through the same
        // regex pre-compilation as the main list — PROCESS-*-REGEX has no
        // fallback and would silently never match otherwise.
        let rules: Vec<RuleString> = vec![
            "SUB-RULE,(NETWORK,tcp),grp".to_string(),
            "MATCH,DIRECT".to_string(),
        ];
        let mut engine = RuleEngine::new(&rules, &HashMap::new()).await.unwrap();

        let mut sub_rules = HashMap::new();
        sub_rules.insert(
            "grp".to_string(),
            vec![
                r"PROCESS-NAME-REGEX,^curl$,REJECT".to_string(),
                r"DOMAIN-REGEX,^ex\d+\.com$,Proxy".to_string(),
            ],
        );
        engine.set_sub_rules(&sub_rules).unwrap();

        // The regex is compiled into the rule itself at parse time.
        let grp = engine.sub_rules.get("grp").expect("group loaded");
        assert!(grp.iter().all(|r| matches!(r.prepared, Prepared::Regex(_))));

        // DOMAIN-REGEX in the sub-rule group matches.
        let meta = RuleMetadata {
            domain: Some("ex42.com".to_string()),
            network: "tcp",
            ..Default::default()
        };
        assert_eq!(
            engine.match_rules(&meta),
            Action::Proxy("Proxy".to_string())
        );

        // PROCESS-NAME-REGEX matches too (case-insensitive, mihomo IgnoreCase).
        let meta = RuleMetadata {
            process: named("CURL"),
            network: "tcp",
            ..Default::default()
        };
        assert_eq!(engine.match_rules(&meta), Action::Reject);
    }

    // -----------------------------------------------------------------------
    // Port range matching tests (mihomo compat)
    // -----------------------------------------------------------------------

    #[test]
    fn port_matches_single() {
        assert!(port_matches(80, "80"));
        assert!(!port_matches(81, "80"));
    }

    #[test]
    fn port_matches_multi_slash() {
        assert!(port_matches(80, "80/443/8080"));
        assert!(port_matches(443, "80/443/8080"));
        assert!(port_matches(8080, "80/443/8080"));
        assert!(!port_matches(81, "80/443/8080"));
    }

    #[test]
    fn port_matches_range() {
        assert!(port_matches(1000, "1000-2000"));
        assert!(port_matches(1500, "1000-2000"));
        assert!(port_matches(2000, "1000-2000"));
        assert!(!port_matches(999, "1000-2000"));
        assert!(!port_matches(2001, "1000-2000"));
    }

    #[test]
    fn port_matches_combined() {
        // "80-90/443/8080-9090"
        assert!(port_matches(80, "80-90/443/8080-9090"));
        assert!(port_matches(85, "80-90/443/8080-9090"));
        assert!(port_matches(90, "80-90/443/8080-9090"));
        assert!(port_matches(443, "80-90/443/8080-9090"));
        assert!(port_matches(8080, "80-90/443/8080-9090"));
        assert!(port_matches(9000, "80-90/443/8080-9090"));
        assert!(port_matches(9090, "80-90/443/8080-9090"));
        assert!(!port_matches(91, "80-90/443/8080-9090"));
        assert!(!port_matches(444, "80-90/443/8080-9090"));
        assert!(!port_matches(8079, "80-90/443/8080-9090"));
    }

    #[test]
    fn port_matches_comma_separator() {
        // mihomo compat: commas treated as slashes
        assert!(port_matches(80, "80,443"));
        assert!(port_matches(443, "80,443"));
        assert!(!port_matches(81, "80,443"));
    }

    #[test]
    fn port_matches_empty_matches_all() {
        // mihomo compat: empty/wildcard ranges match everything
        assert!(port_matches(80, ""));
        assert!(port_matches(443, ""));
    }

    #[test]
    fn parse_port_ranges_rejects_invalid_parts() {
        // mihomo compat: port.go NewPort errors on unparseable specs (config
        // load failure), no silent skipping.
        assert!(parse_port_ranges("80/abc/443").is_err());
        assert!(parse_rule("DST-PORT,abc,Proxy").is_err());
        assert!(parse_rule("DST-PORT,*,Proxy").is_err());
        // Inverted ranges are swapped (range.go NewRange).
        assert_eq!(parse_port_ranges("2000-1000").unwrap(), vec![(1000, 2000)]);
    }

    #[test]
    fn ip_suffix_matches_trailing_bits() {
        // mihomo compat: ipsuffix.go — IP-SUFFIX,8.8.8.8/24 matches x.8.8.8.
        let ip: IpAddr = "1.8.8.8".parse().unwrap();
        assert!(check_ip_suffix(&ip, "8.8.8.8/24"));
        let ip: IpAddr = "8.8.8.1".parse().unwrap();
        assert!(!check_ip_suffix(&ip, "8.8.8.8/24"));
        // Partial byte: trailing 17 bits — low bit of the boundary byte counts.
        let ip: IpAddr = "1.0.8.8".parse().unwrap();
        assert!(check_ip_suffix(&ip, "8.8.8.8/17"));
        // Family mismatch never matches.
        let ip: IpAddr = "::1".parse().unwrap();
        assert!(!check_ip_suffix(&ip, "8.8.8.8/24"));
    }

    #[test]
    fn uid_ranges_and_lists() {
        assert_eq!(
            parse_u32_ranges("1000-1100/2000").unwrap(),
            vec![(1000, 1100), (2000, 2000)]
        );
        assert!(parse_rule("UID,abc,Proxy").is_err());
        assert!(parse_rule("DSCP,100,Proxy").is_err()); // > 63
    }

    /// mihomo compat: uid.go and dscp.go Match — an unknown user is taken for
    /// root, whom no rule matches. A datagram that asks for no class of service
    /// has class 0, which a rule may match.
    #[tokio::test]
    async fn rules_about_users_and_classes_of_service() {
        let engine = engine_of(&["UID,0-1000,User", "DSCP,0-10/46,Class", "MATCH,DIRECT"]).await;
        for (uid, dscp, action) in [
            (1000, 46, proxy("User")),
            (0, 46, proxy("Class")),
            (0, 0, proxy("Class")),
            (1001, 11, Action::Direct),
        ] {
            let metadata = RuleMetadata {
                process: of_user(uid),
                dscp,
                ..Default::default()
            };
            assert_eq!(engine.match_rules(&metadata), action, "{uid} {dscp}");
        }
    }

    /// mihomo compat: process.go Match — the name of an unknown process is
    /// empty, not missing.
    #[tokio::test]
    async fn patterns_may_match_an_unknown_process() {
        for (rule, matches) in [
            ("PROCESS-NAME-REGEX,^(?!curl).*$,REJECT", true),
            ("PROCESS-PATH-WILDCARD,*,REJECT", true),
            ("PROCESS-PATH-REGEX,.,REJECT", false),
            ("PROCESS-NAME,curl,REJECT", false),
        ] {
            let engine = engine_of(&[rule, "MATCH,DIRECT"]).await;
            let action = engine.match_rules(&RuleMetadata::default());
            assert_eq!(action == Action::Reject, matches, "{rule}");
        }
    }

    // -----------------------------------------------------------------------
    // Domain regex with real regex crate tests
    // -----------------------------------------------------------------------

    #[test]
    fn match_domain_regex_character_class() {
        // Real regex features that the old basic matcher couldn't handle
        assert!(match_domain_regex(
            r"^(www|api)\.example\.com$",
            "www.example.com"
        ));
        assert!(match_domain_regex(
            r"^(www|api)\.example\.com$",
            "api.example.com"
        ));
        assert!(!match_domain_regex(
            r"^(www|api)\.example\.com$",
            "cdn.example.com"
        ));
    }

    #[test]
    fn match_domain_regex_dot_matches_any() {
        // In real regex, '.' matches any character
        assert!(match_domain_regex("example.com", "exampleXcom"));
    }

    /// Regression: such a rule was accepted and matched nothing.
    ///
    /// mihomo compat: domain_regex.go and process.go use regexp2, and an
    /// invalid pattern fails the load.
    #[tokio::test]
    async fn regex_rules_may_look_around() {
        let lines: Vec<RuleString> = [
            r"DOMAIN-REGEX,^(?!www\.).*\.Example\.com$,Proxy",
            "PROCESS-NAME-REGEX,^(?!curl).*$,REJECT",
        ]
        .map(RuleString::from)
        .to_vec();
        let engine = RuleEngine::new(&lines, &HashMap::new()).await.unwrap();
        for (domain, process, action) in [
            (
                "api.example.com",
                "wget",
                Action::Proxy("Proxy".to_string()),
            ),
            ("www.example.com", "wget", Action::Reject),
            ("www.example.com", "Curl", Action::Direct),
        ] {
            let metadata = RuleMetadata {
                domain: Some(domain.to_string()),
                process: named(process),
                ..Default::default()
            };
            assert_eq!(engine.match_rules(&metadata), action, "{domain} {process}");
        }
        for kind in ["DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"] {
            assert!(parse_rule(&format!("{kind},(,DIRECT")).is_err(), "{kind}");
        }
    }

    #[test]
    fn match_domain_regex_invalid_pattern_returns_false() {
        // Invalid regex should not panic, just return false
        assert!(!match_domain_regex("[invalid", "example.com"));
    }

    /// Backs the `/providers/rules` REST API: the dashboard is to see genuine
    /// numbers, not zeros and empty strings.
    #[tokio::test]
    async fn provider_info_captures_rule_count_and_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.txt");
        std::fs::write(&path, "example.com\ngoogle.com\nyoutube.com\n").unwrap();
        // mihomo compat: a file on disk is as old as its date says.
        let written = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1 << 30);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(written)
            .unwrap();

        let yaml = "{domestic: {type: file, behavior: domain, format: text, path: rules.txt}}";
        let providers = serde_yaml::from_str(yaml).unwrap();
        let rules = vec!["RULE-SET,domestic,DIRECT".to_string()];
        let engine = RuleEngine::in_home(dir.path(), &rules, &providers).unwrap();

        let provider = &engine.providers()["domestic"];
        assert_eq!(provider.name(), "domestic");
        assert_eq!(provider.vehicle_type(), "File");
        assert_eq!(provider.behavior().as_str(), "Domain");
        assert_eq!(provider.format(), Some("TextRule"));
        assert_eq!(provider.rule_count(), 3);
        assert_eq!(provider.updated_at(), Some(written));
    }

    // RULE-SET.

    /// An engine with these rules and `inline` providers, each written as
    /// `name: behavior: entries`.
    async fn engine_with(rules: &[&str], providers: &[(&str, &str, &[&str])]) -> RuleEngine {
        let rules: Vec<RuleString> = rules.iter().map(|r| r.to_string()).collect();
        RuleEngine::new(&rules, &inline_providers(providers))
            .await
            .unwrap()
    }

    fn inline_providers(
        providers: &[(&str, &str, &[&str])],
    ) -> HashMap<String, RuleProviderConfig> {
        let config = |behavior: &str, entries: &[&str]| {
            let config = serde_json::json!({
                "type": "inline", "behavior": behavior, "payload": entries,
            });
            serde_json::from_value(config).unwrap()
        };
        providers
            .iter()
            .map(|(name, behavior, entries)| (name.to_string(), config(behavior, entries)))
            .collect()
    }

    fn to_host(host: &str) -> RuleMetadata {
        RuleMetadata {
            domain: Some(host.to_string()),
            ..Default::default()
        }
    }

    fn named(process: &str) -> Process {
        Process {
            name: process.to_string(),
            ..Default::default()
        }
    }

    fn at_path(path: &str) -> Process {
        Process {
            path: path.to_string(),
            ..Default::default()
        }
    }

    fn of_user(uid: u32) -> Process {
        Process {
            uid,
            ..Default::default()
        }
    }

    /// mihomo compat: config.go parseFakeIPRules, component/fakeip/skipper.go —
    /// the first rule about a name decides, and a name no rule is about gets a
    /// fake IP.
    #[tokio::test]
    async fn the_fake_ip_filter_as_rules() {
        let engine = engine_with(
            &["MATCH,DIRECT"],
            &[
                ("cn", "domain", &["+.baidu.com"]),
                (
                    "mixed",
                    "classical",
                    &["DOMAIN,a.mixed", "IP-CIDR,10.0.0.0/8"],
                ),
                ("lan", "ipcidr", &["10.0.0.0/8"]),
            ],
        )
        .await;
        let parse = |lines: &[&str]| {
            let lines: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
            engine.parse_fake_ip_rules(&lines)
        };

        let rules = parse(&[
            "DOMAIN,www.baidu.com,fake-ip",
            "RULE-SET,cn,real-ip",
            "RULE-SET,mixed,Real-IP",
            "DOMAIN-SUFFIX,lan,real-ip",
            "MATCH,fake-ip",
        ])
        .unwrap();
        for (domain, is_real) in [
            ("www.baidu.com", false),
            ("tieba.baidu.com", true),
            ("a.mixed", true),
            ("NAS.lan", true),
            ("www.google.com", false),
        ] {
            assert_eq!(engine.keeps_real_ip(&rules, domain), is_real, "{domain}");
        }
        assert!(!engine.keeps_real_ip(&rules[..1], "www.google.com"));

        for (line, error) in [
            (
                "DOMAIN,a.example,DIRECT",
                "invalid action 'direct', must be 'fake-ip' or 'real-ip'",
            ),
            ("RULE-SET,gone,real-ip", "rule set [gone] not found"),
            (
                "RULE-SET,lan,real-ip",
                "rule-set behavior is IPCIDR, must be domain or classical",
            ),
            (
                "IP-CIDR,10.0.0.0/8,real-ip",
                "rule type 'IP-CIDR' not supported, only domain-based rules allowed",
            ),
        ] {
            let expected = format!("dns.fake-ip-filter[1] [{line}] error: {error}");
            let outcome = parse(&["DOMAIN,b.example,real-ip", line]);
            assert_eq!(outcome.unwrap_err().to_string(), expected);
        }
    }

    /// mihomo compat: a RULE-SET rule is one rule, reported by the name of its
    /// provider, and any number of rules may refer to a provider.
    #[tokio::test]
    async fn a_rule_set_is_one_rule_that_names_its_provider() {
        let engine = engine_with(
            &[
                "AND,((RULE-SET,cn),(DST-PORT,8443)),Special",
                "RULE-SET,cn,DIRECT",
                "MATCH,Proxy",
            ],
            &[("cn", "domain", &["+.baidu.com", "time.*.com", "qq.com"])],
        )
        .await;
        assert_eq!(engine.rule_count(), 3);

        let by_list = (Action::Direct, "RULE-SET".to_string(), "cn".to_string());
        for host in ["www.baidu.com", "time.apple.com", "qq.com"] {
            assert_eq!(engine.match_rules_detailed(&to_host(host)), by_list);
        }
        for host in ["www.qq.com", "time.a.b.com", "example.com"] {
            assert_eq!(engine.match_rules(&to_host(host)), proxy("Proxy"), "{host}");
        }
        let special = RuleMetadata {
            dst_port: 8443,
            ..to_host("qq.com")
        };
        assert_eq!(engine.match_rules(&special), proxy("Special"));
    }

    /// Regression: RULE-SET never matched inside AND, OR and sub-rules, and
    /// NOT around one always did.
    #[tokio::test]
    async fn a_rule_set_matches_inside_logic_and_sub_rules() {
        let mut engine = engine_with(
            &[
                "OR,((RULE-SET,ads),(DOMAIN,extra.example)),REJECT",
                "SUB-RULE,(NETWORK,tcp),group",
                "NOT,((RULE-SET,cn)),Abroad",
                "MATCH,DIRECT",
            ],
            &[
                ("ads", "domain", &["+.ads.example"]),
                ("cn", "domain", &["+.cn"]),
                ("video", "classical", &["DOMAIN-SUFFIX,video.example"]),
            ],
        )
        .await;
        let groups = HashMap::from([(
            "group".to_string(),
            vec!["RULE-SET,video,Video".to_string()],
        )]);
        engine.set_sub_rules(&groups).unwrap();

        for (host, action) in [
            ("a.ads.example", Action::Reject),
            ("extra.example", Action::Reject),
            ("a.video.example", proxy("Video")),
            ("a.cn", Action::Direct),
            ("example.com", proxy("Abroad")),
        ] {
            let metadata = RuleMetadata {
                network: "tcp",
                ..to_host(host)
            };
            assert_eq!(engine.match_rules(&metadata), action, "{host}");
        }
    }

    /// Regression: matching a list that refers to itself, or to one that refers
    /// to it, ran out of stack, which ends the process.
    #[tokio::test]
    async fn lists_that_refer_to_themselves_do_no_harm() {
        let engine = engine_with(
            &["RULE-SET,one,One", "RULE-SET,two,Two", "MATCH,DIRECT"],
            &[
                (
                    "one",
                    "classical",
                    &[
                        "AND,((RULE-SET,one),(NETWORK,tcp))",
                        "OR,((RULE-SET,two),(DOMAIN,one.example))",
                    ],
                ),
                (
                    "two",
                    "classical",
                    &[
                        "AND,((RULE-SET,one),(DOMAIN,one.example))",
                        "DOMAIN,two.example",
                        // Twice in a row is no harm.
                        "AND,((RULE-SET,names),(RULE-SET,names))",
                    ],
                ),
                ("names", "domain", &["+.names.example"]),
            ],
        )
        .await;
        for (host, action) in [
            ("one.example", proxy("One")),
            ("two.example", proxy("One")),
            ("a.names.example", proxy("One")),
            ("example.com", Action::Direct),
        ] {
            assert_eq!(engine.match_rules(&to_host(host)), action, "{host}");
        }
    }

    /// Regression: a rule may come from a list of someone else. One with very
    /// many parentheses in each other ran out of stack, one with very many next
    /// to each other took minutes.
    #[test]
    fn rules_in_rules_have_a_limit() {
        let nested = |depth: usize| {
            let (open, close) = ("NOT,((".repeat(depth), "))".repeat(depth));
            parse_rule(&format!("{open}NETWORK,tcp{close},DIRECT"))
        };
        assert!(nested(40).is_ok());
        for depth in [60, 100_000] {
            assert!(nested(depth).is_err(), "{depth}");
        }

        // This took more than a minute.
        let start = std::time::Instant::now();
        let many = "(NETWORK,tcp),".repeat(300_000);
        let rule = parse_rule(&format!("OR,({}),DIRECT", many.trim_end_matches(','))).unwrap();
        assert_eq!(rule.sub_rules.len(), 300_000);
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }

    /// Regression: these were taken for rules. One with nothing to look for
    /// matched every host there is, the others none, both without a word. The
    /// messages are those of mihomo.
    #[test]
    fn rules_that_make_no_sense_are_refused() {
        for (rule, expected) in [
            ("DOMAIN,a.example", "format invalid"),
            (
                "DOMAIN-REGEX,DIRECT",
                "missing subsequent parameters: DOMAIN-REGEX",
            ),
            ("MATCH", "format invalid"),
            (
                "DOMAIN-KEYWORD,,DIRECT",
                "missing subsequent parameters: DOMAIN-KEYWORD",
            ),
            (
                "DOMAIN-SUFIX,a.cn,DIRECT",
                "unsupported rule type: DOMAIN-SUFIX",
            ),
            (
                "NETWORK,icmp,DIRECT",
                "unsupported network type, only TCP/UDP",
            ),
            ("IN-TYPE,http/,DIRECT", "in type couldn't be empty"),
            ("IN-TYPE,http/smtp,DIRECT", "unknown type: SMTP"),
            (
                "AND,((DOMAIN,a),(FOO,x)),DIRECT",
                "unsupported rule type: FOO",
            ),
            (
                "AND,((DOMAIN,a),(MATCH,x)),DIRECT",
                "unsupported rule type [MATCH] on logic rule",
            ),
            (
                "NOT,((DOMAIN,)),DIRECT",
                "missing subsequent parameters: DOMAIN",
            ),
            ("IP-CIDR,1.1.1.1/33,DIRECT", "payloadRule error: 1.1.1.1/33"),
            (
                "SRC-IP-SUFFIX,1.1.1.1/08,DIRECT",
                "payloadRule error: 1.1.1.1/08",
            ),
        ] {
            assert_eq!(
                parse_rule(rule).unwrap_err().to_string(),
                expected,
                "{rule}"
            );
        }
        for rule in [
            "IN-TYPE,socks/Inner/mieru,DIRECT",
            "NETWORK,TCP,DIRECT",
            "match,DIRECT",
        ] {
            parse_rule(rule).expect(rule);
        }
        for (rule, expected) in [
            (
                "DOMAIN-KEYWORD,",
                "missing subsequent parameters: DOMAIN-KEYWORD",
            ),
            (
                "DOMAIN-KEYWORD",
                "missing subsequent parameters: DOMAIN-KEYWORD",
            ),
            (
                "MATCH",
                "unsupported rule type on classical rule-set: MATCH",
            ),
        ] {
            assert_eq!(parse_provider_rule(rule).unwrap_err().to_string(), expected);
        }
    }

    /// Regression: a target nobody knows, a typo for example, made every
    /// connection of the rule fail, where mihomo names the rule and stops.
    #[tokio::test]
    async fn every_rule_leads_somewhere() {
        let check = |sub_rules: &str, rules: &str| {
            let yaml = format!("sub-rules: {{{sub_rules}}}\nrules: [{rules}]");
            let config = MiemieConfig::parse_str(&yaml).unwrap();
            let engine = RuleEngine::from_config(&config, Path::new("/nonexistent"))?;
            engine.check_targets(&config, |name| matches!(name, "DIRECT" | "Proxy"))
        };
        for (sub_rules, rules, expected) in [
            (
                "",
                "'DOMAIN,a.cn,DIRECT', 'MATCH,DIRCT'",
                "rules[1] [MATCH,DIRCT] error: proxy [DIRCT] not found",
            ),
            (
                "some: ['MATCH,DIRECT']",
                "'SUB-RULE,(NETWORK,tcp),sone'",
                "rules[0] [SUB-RULE,(NETWORK,tcp),sone] error: sub-rule [sone] not found",
            ),
            (
                "some: ['NETWORK,udp,Proxy', 'MATCH,some']",
                "",
                "sub-rules[some][1] [MATCH,some] error: proxy [some] not found",
            ),
            (
                "some: ['NETWORK,ip,Proxy']",
                "",
                "sub-rules[some][0] [NETWORK,ip,Proxy] error: unsupported network type, only TCP/UDP",
            ),
            (
                "a: ['SUB-RULE,(NETWORK,tcp),b'], b: ['MATCH,DIRECT', 'SUB-RULE,(NETWORK,tcp),c'], c: ['SUB-RULE,(NETWORK,udp),b']",
                "",
                "sub-rule error: circular references [b->c->b]",
            ),
            ("'': ['MATCH,DIRECT']", "", "sub-rule name is empty"),
        ] {
            let error = check(sub_rules, rules).unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
        let nested = "a: ['SUB-RULE,(NETWORK,tcp),b', 'MATCH,Proxy'], b: ['MATCH,DIRECT']";
        check(
            nested,
            "'SUB-RULE,(NETWORK,tcp),a', 'SUB-RULE,(NETWORK,udp),b'",
        )
        .unwrap();
    }

    /// mihomo compat: config.go parseRules, parseSubRules, logic.go ParseRule.
    #[tokio::test]
    async fn an_unknown_rule_set_fails_the_load() {
        for rule in [
            "RULE-SET,cn2,DIRECT",
            "AND,((NETWORK,tcp),(NOT,((RULE-SET,cn2)))),DIRECT",
        ] {
            let providers = inline_providers(&[("cn", "domain", &["+.cn"])]);
            let error = RuleEngine::new(&[rule.to_string()], &providers).await;
            let error = error.err().expect(rule).to_string();
            assert_eq!(
                error,
                format!("rules[0] [{rule}] error: rule set [cn2] not found")
            );

            let mut engine = engine_with(&["MATCH,DIRECT"], &[]).await;
            let groups = HashMap::from([("group".to_string(), vec![rule.to_string()])]);
            assert!(engine.set_sub_rules(&groups).is_err());
        }
    }

    /// mihomo compat: rule_set.go Match — the host is resolved for the rules
    /// of the list as for any other, unless the reference says `no-resolve`.
    #[tokio::test]
    async fn a_rule_set_of_addresses_resolves_the_host() {
        let lists: &[(&str, &str, &[&str])] = &[
            ("cidr", "ipcidr", &["1.2.3.0/24", "2001:db8::/32"]),
            ("classical", "classical", &["IP-CIDR,1.2.3.0/24"]),
        ];
        for list in ["cidr", "classical"] {
            let plain = format!("RULE-SET,{list},DIRECT");
            let engine = engine_with(&[&plain, "MATCH,Proxy"], lists).await;
            let ip = "1.2.3.4".parse().unwrap();
            assert_eq!(
                resolving(&engine, "a.example", Some("1.2.3.4")).await,
                (Action::Direct, 1, Some(ip)),
                "{list}"
            );

            let unresolved = format!("RULE-SET,{list},DIRECT,no-resolve");
            let engine = engine_with(&[&unresolved, "MATCH,Proxy"], lists).await;
            assert_eq!(
                resolving(&engine, "a.example", Some("1.2.3.4")).await,
                (proxy("Proxy"), 0, None),
                "{list}"
            );
            let to_ip = RuleMetadata {
                dst_ip: Some(ip),
                ..Default::default()
            };
            assert_eq!(engine.match_rules(&to_ip), Action::Direct, "{list}");
        }
    }

    /// mihomo compat: rule_set.go Match swaps source and destination for a
    /// reference with `src`.
    #[tokio::test]
    async fn a_rule_set_can_be_about_the_source() {
        let engine = engine_with(
            &["RULE-SET,lan,DIRECT,src", "MATCH,Proxy"],
            &[("lan", "ipcidr", &["192.168.0.0/16"])],
        )
        .await;
        let metadata = |src: &str, dst: &str| RuleMetadata {
            src_ip: Some(src.parse().unwrap()),
            dst_ip: Some(dst.parse().unwrap()),
            ..Default::default()
        };
        let from = metadata("192.168.1.2", "8.8.8.8");
        assert_eq!(engine.match_rules(&from), Action::Direct);
        let to = metadata("8.8.8.8", "192.168.1.2");
        assert_eq!(engine.match_rules(&to), proxy("Proxy"));
    }

    /// Only then is it looked up, see `find-process-mode: strict`.
    #[tokio::test]
    async fn some_rules_ask_for_the_process() {
        let lists: &[(&str, &str, &[&str])] = &[
            ("names", "domain", &["process.example"]),
            (
                "mixed",
                "classical",
                &["DOMAIN,a.example", "PROCESS-NAME,curl"],
            ),
        ];
        for (rule, providers, asks) in [
            ("DOMAIN,process.example,DIRECT", 0, false),
            ("PROCESS-PATH-REGEX,^/opt/,DIRECT", 0, true),
            ("UID,1000,DIRECT", 0, true),
            (
                "AND,((NETWORK,udp),(NOT,((PROCESS-NAME,curl)))),DIRECT",
                0,
                true,
            ),
            ("RULE-SET,names,DIRECT", 1, false),
            ("RULE-SET,mixed,DIRECT", 2, true),
        ] {
            let engine = engine_with(&[rule], &lists[..providers]).await;
            assert_eq!(engine.asks_for_process(), asks, "{rule}");
        }
        let mut engine = engine_of(&["SUB-RULE,(NETWORK,tcp),group"]).await;
        let group = HashMap::from([("group".into(), vec!["PROCESS-NAME,curl,DIRECT".into()])]);
        assert!(!engine.asks_for_process());
        engine.set_sub_rules(&group).unwrap();
        assert!(engine.asks_for_process());
    }

    /// Regression: the lists were read once, at start. An update has to reach
    /// the engine in use, and the DNS filters that share the provider.
    #[tokio::test]
    async fn an_update_reaches_the_engine_in_use() {
        let home = tempfile::tempdir().unwrap();
        let write = |content: &str| std::fs::write(home.path().join("list"), content).unwrap();
        write("payload: [old.example]");
        let yaml = "{list: {type: file, behavior: domain, path: list}}";
        let providers = serde_yaml::from_str(yaml).unwrap();
        let rules = ["RULE-SET,list,DIRECT", "MATCH,Proxy"].map(str::to_string);
        let engine = RuleEngine::in_home(home.path(), &rules, &providers).unwrap();
        let direct = |host: &str| {
            let direct = engine.match_rules(&to_host(host)) == Action::Direct;
            assert_eq!(engine.provider_domain_match("list", host), direct);
            direct
        };
        assert!(direct("old.example") && !direct("new.example"));

        let http = HttpClient::default();
        write("payload: [new.example, newer.example]");
        engine.providers()["list"].update(&http).await.unwrap();
        assert!(!direct("old.example") && direct("new.example"));
        assert_eq!(engine.providers()["list"].rule_count(), 2);

        // What is no list does not replace one.
        write("<html>Please log in</html>");
        assert!(engine.providers()["list"].update(&http).await.is_err());
        assert!(direct("new.example"));
    }

    // ---------------------------------------------------------------------
    // Golden matcher corpus
    //
    // One rule per matcher kind, each with a unique target, so a case's
    // expected target names exactly which arm fired. This pins the observable
    // contract of `match_rules_detailed` — (Action, rule_type, payload) — and
    // must stay byte-identical across any dispatch refactor.
    //
    // Rule order is load-bearing (first match wins, mihomo tunnel.go match()),
    // so payloads are chosen to be mutually disjoint: no case can reach its
    // intended rule by accident or be shadowed by an earlier one.
    // ---------------------------------------------------------------------

    fn golden_rules() -> Vec<RuleString> {
        [
            // Domain family.
            "DOMAIN,exact.golden.test,R-domain",
            "DOMAIN-SUFFIX,suffix.golden.test,R-domain-suffix",
            "RULE-SET,golden-set,R-rule-set",
            "DOMAIN-KEYWORD,kwgolden,R-domain-keyword",
            "DOMAIN-WILDCARD,wild?.golden.test,R-domain-wildcard",
            r"DOMAIN-REGEX,^re[0-9]+\.golden\.test$,R-domain-regex",
            // No geosite db in unit tests, so this arm is exercised as a
            // non-match (it must not panic or match everything).
            "GEOSITE,cn,R-geosite",
            // Process family.
            "PROCESS-NAME,goldencurl,R-process-name",
            "PROCESS-PATH,/usr/bin/goldenwget,R-process-path",
            "PROCESS-NAME-REGEX,^goldenre[0-9]+$,R-process-name-regex",
            "PROCESS-PATH-REGEX,^/opt/goldenre[0-9]+$,R-process-path-regex",
            "PROCESS-NAME-WILDCARD,goldenwc*,R-process-name-wildcard",
            "PROCESS-PATH-WILDCARD,/opt/goldenwc*,R-process-path-wildcard",
            // Port family.
            "DST-PORT,10001-10005,R-dst-port",
            "SRC-PORT,20001,R-src-port",
            "IN-PORT,30001,R-in-port",
            // Inbound family.
            "IN-TYPE,socks,R-in-type",
            "IN-USER,goldenuser,R-in-user",
            "IN-NAME,goldenname,R-in-name",
            // Misc.
            "NETWORK,udp,R-network",
            "UID,4242,R-uid",
            "DSCP,42,R-dscp",
            // IP family. Source rules come first so a private src_ip in a
            // later SRC-GEOIP case can't shadow them.
            "SRC-IP-CIDR,10.77.0.0/16,R-src-ip-cidr",
            "SRC-IP-SUFFIX,0.0.0.88/8,R-src-ip-suffix",
            // No ASN db in unit tests — exercised as a non-match.
            "SRC-IP-ASN,64512,R-src-ip-asn",
            "IP-CIDR,203.0.113.0/24,R-ip-cidr,no-resolve",
            "IP-CIDR6,2001:db8::/32,R-ip-cidr6,no-resolve",
            "IP-SUFFIX,0.0.0.99/8,R-ip-suffix,no-resolve",
            "IP-ASN,64513,R-ip-asn,no-resolve",
            "GEOIP,lan,R-geoip-lan,no-resolve",
            "SRC-GEOIP,lan,R-src-geoip-lan",
            // Logic family.
            "AND,((DOMAIN,and.golden.test),(DST-PORT,10443)),R-and",
            "OR,((DOMAIN,or1.golden.test),(DOMAIN,or2.golden.test)),R-or",
            // Deliberately narrow: matches only domains WITHOUT "golden", so
            // it cannot swallow the SUB-RULE and MATCH cases below.
            "NOT,((DOMAIN-KEYWORD,golden)),R-not",
            "SUB-RULE,(DOMAIN,sub.golden.test),golden-group",
            "MATCH,DIRECT",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    async fn golden_engine() -> RuleEngine {
        let patterns = [".strict.golden.test", "*.star.golden.test"];
        let providers = inline_providers(&[("golden-set", "domain", &patterns)]);
        let mut engine = RuleEngine::new(&golden_rules(), &providers).await.unwrap();
        let mut groups = HashMap::new();
        groups.insert(
            "golden-group".to_string(),
            vec![
                "DOMAIN,never.golden.test,R-subrule-first".to_string(),
                "MATCH,R-subrule".to_string(),
            ],
        );
        engine.set_sub_rules(&groups).unwrap();
        engine
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn golden_matcher_corpus() {
        let engine = golden_engine().await;

        // (case label, metadata, expected target, expected rule_type, expected payload)
        let cases: Vec<(&str, RuleMetadata, &str, &str, &str)> = vec![
            (
                "domain exact",
                RuleMetadata {
                    domain: Some("exact.golden.test".into()),
                    ..Default::default()
                },
                "R-domain",
                "DOMAIN",
                "exact.golden.test",
            ),
            (
                "domain suffix, subdomain",
                RuleMetadata {
                    domain: Some("www.suffix.golden.test".into()),
                    ..Default::default()
                },
                "R-domain-suffix",
                "DOMAIN-SUFFIX",
                "suffix.golden.test",
            ),
            (
                "domain suffix, bare domain also matches",
                RuleMetadata {
                    domain: Some("suffix.golden.test".into()),
                    ..Default::default()
                },
                "R-domain-suffix",
                "DOMAIN-SUFFIX",
                "suffix.golden.test",
            ),
            (
                "rule set, .suffix matches subdomains",
                RuleMetadata {
                    domain: Some("a.strict.golden.test".into()),
                    ..Default::default()
                },
                "R-rule-set",
                "RULE-SET",
                "golden-set",
            ),
            (
                "rule set, * is exactly one label",
                RuleMetadata {
                    domain: Some("one.star.golden.test".into()),
                    ..Default::default()
                },
                "R-rule-set",
                "RULE-SET",
                "golden-set",
            ),
            (
                "domain keyword",
                RuleMetadata {
                    domain: Some("host.kwgolden.example".into()),
                    ..Default::default()
                },
                "R-domain-keyword",
                "DOMAIN-KEYWORD",
                "kwgolden",
            ),
            (
                "domain wildcard, ? is one char",
                RuleMetadata {
                    domain: Some("wildx.golden.test".into()),
                    ..Default::default()
                },
                "R-domain-wildcard",
                "DOMAIN-WILDCARD",
                "wild?.golden.test",
            ),
            (
                "domain regex",
                RuleMetadata {
                    domain: Some("re42.golden.test".into()),
                    ..Default::default()
                },
                "R-domain-regex",
                "DOMAIN-REGEX",
                r"^re[0-9]+\.golden\.test$",
            ),
            (
                "process name, case-insensitive",
                RuleMetadata {
                    process: named("GoldenCurl"),
                    ..Default::default()
                },
                "R-process-name",
                "PROCESS-NAME",
                "goldencurl",
            ),
            (
                "process path",
                RuleMetadata {
                    process: at_path("/usr/bin/goldenwget"),
                    ..Default::default()
                },
                "R-process-path",
                "PROCESS-PATH",
                "/usr/bin/goldenwget",
            ),
            (
                "process name regex",
                RuleMetadata {
                    process: named("goldenre7"),
                    ..Default::default()
                },
                "R-process-name-regex",
                "PROCESS-NAME-REGEX",
                "^goldenre[0-9]+$",
            ),
            (
                "process path regex",
                RuleMetadata {
                    process: at_path("/opt/goldenre7"),
                    ..Default::default()
                },
                "R-process-path-regex",
                "PROCESS-PATH-REGEX",
                "^/opt/goldenre[0-9]+$",
            ),
            (
                "process name wildcard",
                RuleMetadata {
                    process: named("goldenwcanything"),
                    ..Default::default()
                },
                "R-process-name-wildcard",
                "PROCESS-NAME-WILDCARD",
                "goldenwc*",
            ),
            (
                "process path wildcard",
                RuleMetadata {
                    process: at_path("/opt/goldenwc/bin"),
                    ..Default::default()
                },
                "R-process-path-wildcard",
                "PROCESS-PATH-WILDCARD",
                "/opt/goldenwc*",
            ),
            (
                "dst port range",
                RuleMetadata {
                    dst_port: 10003,
                    ..Default::default()
                },
                "R-dst-port",
                "DST-PORT",
                "10001-10005",
            ),
            (
                "src port",
                RuleMetadata {
                    src_port: 20001,
                    ..Default::default()
                },
                "R-src-port",
                "SRC-PORT",
                "20001",
            ),
            (
                "in port",
                RuleMetadata {
                    in_port: Some(30001),
                    ..Default::default()
                },
                "R-in-port",
                "IN-PORT",
                "30001",
            ),
            (
                "in type, SOCKS expands to socks5",
                RuleMetadata {
                    in_type: Some("socks5"),
                    ..Default::default()
                },
                "R-in-type",
                "IN-TYPE",
                "socks",
            ),
            (
                "in user",
                RuleMetadata {
                    in_user: Some("goldenuser".into()),
                    ..Default::default()
                },
                "R-in-user",
                "IN-USER",
                "goldenuser",
            ),
            (
                "in name",
                RuleMetadata {
                    in_name: Some("goldenname".into()),
                    ..Default::default()
                },
                "R-in-name",
                "IN-NAME",
                "goldenname",
            ),
            (
                "network udp",
                RuleMetadata {
                    network: "udp",
                    ..Default::default()
                },
                "R-network",
                "NETWORK",
                "udp",
            ),
            (
                "uid",
                RuleMetadata {
                    process: of_user(4242),
                    ..Default::default()
                },
                "R-uid",
                "UID",
                "4242",
            ),
            (
                "dscp",
                RuleMetadata {
                    dscp: 42,
                    ..Default::default()
                },
                "R-dscp",
                "DSCP",
                "42",
            ),
            (
                "src ip cidr",
                RuleMetadata {
                    src_ip: Some(ip("10.77.1.2")),
                    ..Default::default()
                },
                "R-src-ip-cidr",
                "SRC-IP-CIDR",
                "10.77.0.0/16",
            ),
            (
                "src ip suffix, trailing octet",
                RuleMetadata {
                    src_ip: Some(ip("172.16.5.88")),
                    ..Default::default()
                },
                "R-src-ip-suffix",
                "SRC-IP-SUFFIX",
                "0.0.0.88/8",
            ),
            (
                "ip cidr v4",
                RuleMetadata {
                    dst_ip: Some(ip("203.0.113.7")),
                    ..Default::default()
                },
                "R-ip-cidr",
                "IP-CIDR",
                "203.0.113.0/24",
            ),
            (
                "ip cidr v6",
                RuleMetadata {
                    dst_ip: Some(ip("2001:db8::1")),
                    ..Default::default()
                },
                "R-ip-cidr6",
                "IP-CIDR6",
                "2001:db8::/32",
            ),
            (
                "ip suffix, trailing octet",
                RuleMetadata {
                    dst_ip: Some(ip("198.51.100.99")),
                    ..Default::default()
                },
                "R-ip-suffix",
                "IP-SUFFIX",
                "0.0.0.99/8",
            ),
            (
                "geoip lan pseudo-country needs no mmdb",
                RuleMetadata {
                    dst_ip: Some(ip("10.0.0.5")),
                    ..Default::default()
                },
                "R-geoip-lan",
                "GEOIP",
                "lan",
            ),
            (
                "src-geoip lan",
                RuleMetadata {
                    src_ip: Some(ip("192.168.9.9")),
                    ..Default::default()
                },
                "R-src-geoip-lan",
                "SRC-GEOIP",
                "lan",
            ),
            (
                "AND, both conditions",
                RuleMetadata {
                    domain: Some("and.golden.test".into()),
                    dst_port: 10443,
                    ..Default::default()
                },
                "R-and",
                "AND",
                "((DOMAIN,and.golden.test),(DST-PORT,10443))",
            ),
            (
                "OR, second branch",
                RuleMetadata {
                    domain: Some("or2.golden.test".into()),
                    ..Default::default()
                },
                "R-or",
                "OR",
                "((DOMAIN,or1.golden.test),(DOMAIN,or2.golden.test))",
            ),
            (
                "NOT, inner condition false",
                RuleMetadata {
                    domain: Some("plain.example.org".into()),
                    ..Default::default()
                },
                "R-not",
                "NOT",
                "((DOMAIN-KEYWORD,golden))",
            ),
            (
                "SUB-RULE, gate matches then group is walked",
                RuleMetadata {
                    domain: Some("sub.golden.test".into()),
                    ..Default::default()
                },
                "R-subrule",
                "SUB-RULE",
                "(DOMAIN,sub.golden.test)",
            ),
            (
                "no rule matches an unmatched golden domain -> MATCH",
                RuleMetadata {
                    domain: Some("fallthrough.golden.test".into()),
                    ..Default::default()
                },
                "DIRECT",
                "MATCH",
                "",
            ),
        ];

        for (label, meta, want_target, want_type, want_payload) in cases {
            let (action, rule_type, payload) = engine.match_rules_detailed(&meta);
            let want_action = if want_target == "DIRECT" {
                Action::Direct
            } else {
                Action::Proxy(want_target.to_string())
            };
            assert_eq!(action, want_action, "action for case '{label}'");
            assert_eq!(rule_type, want_type, "rule_type for case '{label}'");
            assert_eq!(payload, want_payload, "payload for case '{label}'");
        }
    }

    /// The AND/OR/NOT arms must NOT match when their conditions fail; without
    /// this the golden table above could pass on a matcher that says yes to
    /// everything.
    #[tokio::test]
    async fn golden_logic_rules_reject_non_matches() {
        let engine = golden_engine().await;

        // AND with only the domain half satisfied (port is wrong) must fall
        // through past R-and.
        let (action, rule_type, _) = engine.match_rules_detailed(&RuleMetadata {
            domain: Some("and.golden.test".into()),
            dst_port: 9999,
            ..Default::default()
        });
        assert_ne!(
            rule_type, "AND",
            "AND must not match on a partial condition"
        );
        assert_eq!(action, Action::Direct, "should fall through to MATCH");

        // NOT must not fire when its inner condition holds.
        let (_, rule_type, _) = engine.match_rules_detailed(&RuleMetadata {
            domain: Some("unmatched.golden.test".into()),
            ..Default::default()
        });
        assert_ne!(rule_type, "NOT");

        // A SUB-RULE gate that fails must not consult the group at all.
        let (_, rule_type, _) = engine.match_rules_detailed(&RuleMetadata {
            domain: Some("notsub.golden.test".into()),
            ..Default::default()
        });
        assert_ne!(rule_type, "SUB-RULE");
    }

    /// Nested logic rules must use the same pre-parsed matchers as top-level
    /// ones. Before the `Prepared` refactor, nested rules recursed with
    /// `rule_idx = usize::MAX`, missing every side table and re-parsing the
    /// CIDR / port / range payload string on each match.
    #[tokio::test]
    async fn nested_logic_rules_match_ip_and_port_children() {
        let rules: Vec<RuleString> = vec![
            "AND,((IP-CIDR,198.18.0.0/16),(DST-PORT,8080-8090)),NestedProxy".to_string(),
            "OR,((IP-SUFFIX,0.0.0.77/8),(UID,7777)),NestedOr".to_string(),
            "NOT,((IP-CIDR,10.0.0.0/8)),NestedNot".to_string(),
            "MATCH,DIRECT".to_string(),
        ];
        let engine = RuleEngine::new(&rules, &HashMap::new()).await.unwrap();

        // Nested IP-CIDR + DST-PORT.
        assert_eq!(
            engine.match_rules(&RuleMetadata {
                dst_ip: Some(ip("198.18.1.1")),
                dst_port: 8085,
                ..Default::default()
            }),
            Action::Proxy("NestedProxy".into())
        );
        // Right IP, wrong port -> AND fails.
        assert_ne!(
            engine.match_rules(&RuleMetadata {
                dst_ip: Some(ip("198.18.1.1")),
                dst_port: 9999,
                ..Default::default()
            }),
            Action::Proxy("NestedProxy".into())
        );
        // Nested IP-SUFFIX branch of the OR.
        assert_eq!(
            engine.match_rules(&RuleMetadata {
                dst_ip: Some(ip("203.0.113.77")),
                ..Default::default()
            }),
            Action::Proxy("NestedOr".into())
        );
        // Nested UID branch of the OR.
        assert_eq!(
            engine.match_rules(&RuleMetadata {
                dst_ip: Some(ip("8.8.8.8")),
                process: of_user(7777),
                ..Default::default()
            }),
            Action::Proxy("NestedOr".into())
        );
        // Nested NOT: 10.x is inside the inner CIDR, so NOT must not fire and
        // we fall through to MATCH.
        assert_eq!(
            engine.match_rules(&RuleMetadata {
                dst_ip: Some(ip("10.1.2.3")),
                ..Default::default()
            }),
            Action::Direct
        );
    }

    /// Timing harness for the linear rule walk. Not a correctness test — run
    /// it explicitly to get a number:
    ///   cargo test --release -- --ignored --nocapture rule_match_timing
    #[tokio::test]
    #[ignore]
    async fn rule_match_timing() {
        // A corpus shaped like openwrt/openclash/nx.yaml: mostly domain rules,
        // a large IP-CIDR tail, and GEOIP + MATCH at the end.
        let mut rules: Vec<RuleString> = Vec::with_capacity(7000);
        for i in 0..4000 {
            rules.push(format!("DOMAIN-SUFFIX,d{i}.example.com,P"));
        }
        for i in 0..1500 {
            rules.push(format!(
                "IP-CIDR,10.{}.{}.0/24,P,no-resolve",
                i / 256,
                i % 256
            ));
        }
        for i in 0..500 {
            rules.push(format!("DOMAIN-KEYWORD,kw{i},P"));
        }
        for i in 0..500 {
            rules.push(format!("DST-PORT,{}-{},P", 20000 + i * 2, 20001 + i * 2));
        }
        for i in 0..500 {
            rules.push(format!("IP-SUFFIX,0.0.{}.0/16,P,no-resolve", i % 256));
        }
        rules.push("GEOIP,CN,DIRECT,no-resolve".to_string());
        rules.push("MATCH,P".to_string());

        let engine = RuleEngine::new(&rules, &HashMap::new()).await.unwrap();
        println!("rules: {}", engine.rule_count());

        // Worst case: nothing matches until the very end, so every rule runs.
        let meta = RuleMetadata {
            domain: Some("no-such-domain.invalid".to_string()),
            dst_ip: Some(ip("198.51.100.1")),
            dst_port: 443,
            network: "tcp",
            ..Default::default()
        };

        // Warm up so we time steady state, not first-touch page faults.
        for _ in 0..100 {
            std::hint::black_box(engine.match_rules(&meta));
        }

        const N: u32 = 2000;
        let start = std::time::Instant::now();
        for _ in 0..N {
            std::hint::black_box(engine.match_rules(&meta));
        }
        let elapsed = start.elapsed();
        println!(
            "full-walk match: {N} iters in {elapsed:?} => {:?}/match",
            elapsed / N
        );
    }
}
