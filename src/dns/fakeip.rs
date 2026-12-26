use anyhow::{anyhow, bail, Result};
use dashmap::DashMap;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use tracing::debug;

use crate::common::domain_set::{DomainSet, DomainSetBuilder};
use crate::config::DnsConfig;
use crate::rules::filter::FilterEntry;

/// The pools of fake-ip mode: one for `fake-ip-range` and one for
/// `fake-ip-range6`, as far as the config has them.
///
/// mihomo compat: config/config.go parseDNS.
pub(super) fn pools(config: &DnsConfig) -> Result<Vec<FakeIpPool>> {
    let mut pools = Vec::new();
    for (option, version, range) in [
        ("fake-ip-range", 4, Some(&config.fake_ip_range)),
        ("fake-ip-range6", 6, config.fake_ip_range6.as_ref()),
    ] {
        let Some(range) = range.filter(|range| !range.is_empty()) else {
            continue;
        };
        let pool = FakeIpPool::new(range, &config.fake_ip_filter, &config.fake_ip_filter_mode)?;
        if pool.is_ipv6() != (version == 6) {
            bail!("dns.{option} must be a IPv{version} prefix");
        }
        pools.push(pool);
    }
    if pools.is_empty() {
        bail!("disallow `fake-ip-range` and `fake-ip-range6` both empty with fake-ip mode");
    }
    Ok(pools)
}

/// FakeIP pool: assigns fake IPs from a CIDR range to domains.
///
/// mihomo compat: component/fakeip/pool.go.
pub struct FakeIpPool {
    range: IpNet,

    // Ring buffer state
    base: u128,        // First allocatable IP (network + 4)
    size: u32,         // Number of allocatable addresses
    offset: AtomicU32, // Current position in ring

    // Bidirectional mappings
    ip_to_domain: DashMap<IpAddr, String>,
    domain_to_ip: DashMap<String, IpAddr>,
    /// Whether the file the mappings are kept in has all of them.
    is_saved: AtomicBool,

    // Domain patterns of the filter
    filter: DomainSet,
    filter_mode: FilterMode,
}

#[derive(Debug, Clone, PartialEq)]
enum FilterMode {
    Blacklist, // filter entries are NOT assigned fake IPs
    Whitelist, // only filter entries get fake IPs
}

impl FakeIpPool {
    /// The most addresses of an IPv6 range to use: as many as an IPv4 /16
    /// has, for each keeps its domain in memory.
    const MOST_IPV6: u32 = 1 << 16;

    pub fn new(cidr: &str, filter: &[String], filter_mode: &str) -> Result<Self> {
        let range: IpNet = cidr.parse().map_err(|_| anyhow!("invalid CIDR: {cidr}"))?;
        // Everything is no range to tell fake addresses by.
        if range.prefix_len() == 0 {
            bail!("invalid fake-ip range: {cidr}");
        }

        // mihomo compat: first allocatable IP is base+4 (skip .0 network,
        // .1 gateway, .2 and .3 reserved); the broadcast address (last IP of
        // the prefix) is never allocated (pool.go: offset cycles before
        // reaching `last`).
        let base = number(range.network()).saturating_add(4);
        let usable = number(range.broadcast()).saturating_sub(base);
        if usable == 0 {
            bail!("fake-ip range {cidr} is too small");
        }
        let most = match range {
            IpNet::V4(_) => u32::MAX,
            IpNet::V6(_) => Self::MOST_IPV6,
        };
        let size = u32::try_from(usable).map_or(most, |usable| usable.min(most));

        let mode = if filter_mode == "whitelist" {
            FilterMode::Whitelist
        } else {
            FilterMode::Blacklist
        };

        // mihomo compat: config.go parseDomain — the `geosite:` / `rule-set:`
        // entries belong to the resolver's checkers; an invalid pattern fails
        // the config load. With `fake-ip-filter-mode: rule` the entries are
        // rules, for the rule engine.
        let mut domains = DomainSetBuilder::default();
        if filter_mode != "rule" {
            for (idx, entry) in filter.iter().enumerate() {
                if let FilterEntry::Domain(pattern) = FilterEntry::parse(entry) {
                    domains
                        .insert(pattern)
                        .map_err(|e| anyhow::anyhow!("dns.fake-ip-filter[{idx}]: {e}"))?;
                }
            }
        }

        Ok(Self {
            range,
            base,
            size,
            offset: AtomicU32::new(0),
            ip_to_domain: DashMap::new(),
            domain_to_ip: DashMap::new(),
            is_saved: AtomicBool::new(true),
            filter: domains.build(),
            filter_mode: mode,
        })
    }

    /// Allocate a fake IP for a domain. Returns existing if already allocated.
    /// mihomo compat: pool.go lowercases the host (RFC 4343) so DNS 0x20 case
    /// randomization can't allocate distinct fake IPs per casing.
    pub fn allocate(&self, domain: &str) -> IpAddr {
        let domain = domain.to_lowercase();
        let domain = domain.as_str();
        // Check if domain already has a fake IP
        if let Some(ip) = self.domain_to_ip.get(domain) {
            return *ip;
        }

        // Allocate the next IP from the ring buffer: the offset advances
        // monotonically and wraps modulo the pool size, and whatever mapping
        // currently occupies the slot is evicted unconditionally. With a
        // typical /16 pool the ring takes ~65k allocations to wrap, so
        // evicting a still-active mapping is rare in practice.
        let start = self.offset.fetch_add(1, Ordering::Relaxed);
        let ip = self.address(self.base + u128::from(start % self.size));

        // Evict old mapping for this IP slot
        if let Some((_, old_domain)) = self.ip_to_domain.remove(&ip) {
            self.domain_to_ip.remove(&old_domain);
        }

        self.ip_to_domain.insert(ip, domain.to_string());
        self.domain_to_ip.insert(domain.to_string(), ip);
        self.is_saved.store(false, Ordering::Release);

        debug!(
            "FakeIP: allocated {} for {} (pool usage: {}/{})",
            ip,
            domain,
            self.ip_to_domain.len(),
            self.size
        );

        ip
    }

    /// Look up the domain for a fake IP.
    pub fn lookup_domain(&self, ip: &IpAddr) -> Option<String> {
        self.ip_to_domain.get(ip).map(|v| v.value().clone())
    }

    /// The address of the range's family that has this number.
    fn address(&self, number: u128) -> IpAddr {
        match self.range {
            IpNet::V4(_) => Ipv4Addr::from(number as u32).into(),
            IpNet::V6(_) => Ipv6Addr::from(number).into(),
        }
    }

    /// Whether the pool has addresses for AAAA questions rather than A ones.
    pub fn is_ipv6(&self) -> bool {
        matches!(self.range, IpNet::V6(_))
    }

    /// Check if an IP is within the full fake IP CIDR range.
    /// This covers the entire prefix including gateway and reserved addresses.
    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.range.contains(ip)
    }

    /// mihomo compat: enhancer.go IsFakeIP — inside the range but NOT the
    /// gateway (network+1, the TUN device address) or the broadcast address.
    pub fn is_fake_ip(&self, ip: &IpAddr) -> bool {
        let gateway = number(self.range.network()) + 1;
        self.contains(ip) && number(*ip) != gateway && *ip != self.range.broadcast()
    }

    /// Raw filter-pattern match (no filter-mode applied). The resolver ORs
    /// this with the geosite/rule-set checkers before applying the mode.
    pub fn filter_matches(&self, domain: &str) -> bool {
        self.filter.has(domain)
    }

    /// Whether fake-ip-filter-mode is whitelist.
    pub fn is_whitelist(&self) -> bool {
        self.filter_mode == FilterMode::Whitelist
    }

    /// Carry all mappings over from the pool of the previous config. Those of
    /// another range are worth nothing: a name would keep an address that is
    /// no fake one any more.
    ///
    /// mihomo compat: pool.go CloneFrom, called from enhancer.go PatchFrom on
    /// every reload, and restoreState.
    pub fn clone_from(&self, old: &FakeIpPool) {
        self.clear();
        if old.range != self.range {
            return;
        }
        for entry in old.ip_to_domain.iter() {
            self.ip_to_domain
                .insert(*entry.key(), entry.value().clone());
        }
        for entry in old.domain_to_ip.iter() {
            self.domain_to_ip
                .insert(entry.key().clone(), *entry.value());
        }
        self.offset
            .store(old.offset.load(Ordering::Relaxed), Ordering::Relaxed);
        let is_saved = old.is_saved.load(Ordering::Acquire);
        self.is_saved.store(is_saved, Ordering::Release);
    }

    /// Clear all mappings.
    pub fn clear(&self) {
        self.ip_to_domain.clear();
        self.domain_to_ip.clear();
        self.offset.store(0, Ordering::Relaxed);
        self.is_saved.store(false, Ordering::Release);
    }

    /// The file the mappings are kept in.
    pub fn file_name(&self) -> &'static str {
        match self.range {
            IpNet::V4(_) => "fakeip.json",
            IpNet::V6(_) => "fakeip6.json",
        }
    }

    /// Save the current domain<->IP mappings to disk as JSON, if there are
    /// any the file does not have. Flash memory wears out.
    ///
    /// Format: `{ "offset": N, "mappings": { "domain": "ip", ... } }`
    pub fn save(&self, path: &Path) -> Result<()> {
        if self.is_saved.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let written = self.write(path);
        if written.is_err() {
            self.is_saved.store(false, Ordering::Release);
        }
        written
    }

    fn write(&self, path: &Path) -> Result<()> {
        let mut mappings = std::collections::HashMap::new();
        for entry in self.domain_to_ip.iter() {
            mappings.insert(entry.key().clone(), entry.value().to_string());
        }
        let data = serde_json::json!({
            "offset": self.offset.load(Ordering::Relaxed),
            "mappings": mappings,
        });
        let json = serde_json::to_string(&data)?;
        // Write atomically via a temporary file
        let tmp_path = path.with_extension("tmp");
        std::fs::write(&tmp_path, json.as_bytes())?;
        std::fs::rename(&tmp_path, path)?;
        debug!(
            "FakeIP pool saved to {} ({} entries)",
            path.display(),
            mappings.len()
        );
        Ok(())
    }

    /// Load domain<->IP mappings from disk, restoring the pool state.
    ///
    /// Only loads mappings whose IPs fall within the current pool range.
    pub fn load(&self, path: &Path) -> Result<()> {
        if !path.exists() {
            debug!("FakeIP persistence file not found, starting fresh");
            return Ok(());
        }

        let json = std::fs::read_to_string(path)?;
        let data: serde_json::Value = serde_json::from_str(&json)?;

        // Restore offset
        if let Some(offset) = data.get("offset").and_then(|v| v.as_u64()) {
            self.offset.store(offset as u32, Ordering::Relaxed);
        }

        // Restore mappings
        let mut loaded = 0u64;
        if let Some(mappings) = data.get("mappings").and_then(|v| v.as_object()) {
            for (domain, ip_str) in mappings {
                if let Some(ip_s) = ip_str.as_str() {
                    if let Ok(ip) = ip_s.parse::<IpAddr>() {
                        if self.contains(&ip) {
                            self.ip_to_domain.insert(ip, domain.clone());
                            self.domain_to_ip.insert(domain.clone(), ip);
                            loaded += 1;
                        }
                    }
                }
            }
        }

        debug!(
            "FakeIP pool loaded from {} ({} entries)",
            path.display(),
            loaded
        );
        Ok(())
    }
}

/// An address as a number, to count in.
fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u32::from(ip).into(),
        IpAddr::V6(ip) => ip.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mirror of `DnsResolver::should_bypass_fakeip`'s mode application for
    /// the pattern-only case — the production path lives in `dns/mod.rs` and
    /// additionally ORs in the geosite/rule-set checkers before applying the
    /// filter mode.
    fn should_bypass(pool: &FakeIpPool, domain: &str) -> bool {
        let matched = pool.filter_matches(domain);
        if pool.is_whitelist() {
            !matched
        } else {
            matched
        }
    }

    fn make_pool() -> FakeIpPool {
        // mihomo compat: /24 gives 252 usable addresses (256 - 4 reserved)
        // First allocatable: 198.18.0.4, last: 198.18.0.255
        FakeIpPool::new("198.18.0.0/24", &[], "blacklist").unwrap()
    }

    #[test]
    fn allocate_ip_for_domain() {
        let pool = make_pool();
        let ip = pool.allocate("example.com");
        assert!(pool.contains(&ip));
    }

    #[test]
    fn reverse_lookup_works() {
        let pool = make_pool();
        let ip = pool.allocate("example.com");
        assert_eq!(pool.lookup_domain(&ip), Some("example.com".to_string()));
    }

    #[test]
    fn same_domain_returns_same_ip() {
        let pool = make_pool();
        let ip1 = pool.allocate("example.com");
        let ip2 = pool.allocate("example.com");
        assert_eq!(ip1, ip2);
    }

    #[test]
    fn different_domains_get_different_ips() {
        let pool = make_pool();
        let ip1 = pool.allocate("a.com");
        let ip2 = pool.allocate("b.com");
        assert_ne!(ip1, ip2);
    }

    #[test]
    fn ring_buffer_wraps_around() {
        // mihomo compat: /29 gives 3 usable addresses (.4, .5, .6) — .7 is
        // the broadcast address, which pool.go never allocates.
        let pool = FakeIpPool::new("10.0.0.0/29", &[], "blacklist").unwrap();
        let ip1 = pool.allocate("a.com");
        let ip2 = pool.allocate("b.com");
        let ip3 = pool.allocate("c.com");
        assert_ne!(ip3, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)));
        // Fourth allocation wraps around and evicts the first
        let ip4 = pool.allocate("d.com");
        assert_eq!(ip4, ip1);
        assert_eq!(pool.lookup_domain(&ip1), Some("d.com".to_string()));
        // Others should still be there
        assert_eq!(pool.lookup_domain(&ip2), Some("b.com".to_string()));
        assert_eq!(pool.lookup_domain(&ip3), Some("c.com".to_string()));
    }

    #[test]
    fn too_small_cidr_rejected() {
        // mihomo compat: /30 (4 IPs) is too small — first=base+4 > last=base+3
        assert!(FakeIpPool::new("10.0.0.0/30", &[], "blacklist").is_err());
        assert!(FakeIpPool::new("10.0.0.0/31", &[], "blacklist").is_err());
        assert!(FakeIpPool::new("10.0.0.0/32", &[], "blacklist").is_err());
        // /29 (8 IPs) is the minimum — 3 usable (.4-.6; .7 is broadcast)
        assert!(FakeIpPool::new("10.0.0.0/29", &[], "blacklist").is_ok());
    }

    #[test]
    fn oversized_prefix_rejected() {
        // /33 must be rejected by parse_cidr, not underflow 32 - prefix_len
        assert!(FakeIpPool::new("10.0.0.0/33", &[], "blacklist").is_err());
        assert!(FakeIpPool::new("10.0.0.0/128", &[], "blacklist").is_err());
    }

    #[test]
    fn zero_prefix_rejected() {
        // /0 makes the pool-size computation degenerate — must error, not wrap
        assert!(FakeIpPool::new("0.0.0.0/0", &[], "blacklist").is_err());
    }

    /// mihomo compat: pool.go New, enhancer.go IsFakeIP.
    #[test]
    fn an_ipv6_range_is_used_like_an_ipv4_one() {
        let pool = FakeIpPool::new("fd00:1::1/64", &[], "blacklist").unwrap();
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        assert_eq!(pool.allocate("a.com"), ip("fd00:1::4"));
        assert_eq!(pool.allocate("b.com"), ip("fd00:1::5"));
        assert_eq!(pool.lookup_domain(&ip("fd00:1::4")).unwrap(), "a.com");
        for (address, is_fake) in [
            ("fd00:1::4", true),
            ("fd00:1::ffff:0:0:1", true),
            ("fd00:1::1", false),
            ("fd00:1::ffff:ffff:ffff:ffff", false),
            ("fd00:1:0:1::4", false),
            ("198.18.0.4", false),
        ] {
            assert_eq!(pool.is_fake_ip(&ip(address)), is_fake, "{address}");
        }
        // Memory for all of it there is not.
        pool.offset.store(FakeIpPool::MOST_IPV6, Ordering::Relaxed);
        assert_eq!(pool.allocate("c.com"), ip("fd00:1::4"));
        assert_eq!(pool.lookup_domain(&ip("fd00:1::4")).unwrap(), "c.com");
        assert!(FakeIpPool::new("fd00::/126", &[], "blacklist").is_err());
    }

    #[test]
    fn contains_in_range() {
        let pool = make_pool();
        let in_range = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 100));
        let out_of_range = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(pool.contains(&in_range));
        assert!(!pool.contains(&out_of_range));
    }

    #[test]
    fn contains_ipv6_always_false() {
        let pool = make_pool();
        let ipv6 = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        assert!(!pool.contains(&ipv6));
    }

    #[test]
    fn blacklist_filter() {
        let filter = vec!["*.local".to_string(), "localhost".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        assert!(should_bypass(&pool, "foo.local"));
        assert!(should_bypass(&pool, "localhost"));
        assert!(!should_bypass(&pool, "example.com"));
    }

    #[test]
    fn whitelist_filter() {
        let filter = vec!["*.example.com".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "whitelist").unwrap();
        // Matches filter -> should NOT bypass (whitelist mode: only matched get fake IP)
        assert!(!should_bypass(&pool, "foo.example.com"));
        // Does not match filter -> should bypass
        assert!(should_bypass(&pool, "other.com"));
    }

    #[test]
    fn clear_resets_pool() {
        let pool = make_pool();
        let ip_a = pool.allocate("a.com");
        pool.allocate("b.com");
        pool.clear();
        assert_eq!(pool.lookup_domain(&ip_a), None);
    }

    #[test]
    fn wildcard_filter_matches_subdomain() {
        let filter = vec!["*.example.com".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        assert!(should_bypass(&pool, "foo.example.com"));
        assert!(should_bypass(&pool, "bar.example.com"));
        // mihomo compat: `*` is exactly one label (trie/domain_test.go
        // TestTrie_Wildcard: `*.example.com` does not find foo.sub.example.com).
        assert!(!should_bypass(&pool, "deep.sub.example.com"));
    }

    #[test]
    fn wildcard_filter_does_not_match_apex() {
        // mihomo compat: trie/domain_test.go TestTrie_Wildcard — with
        // `*.example.com` inserted, Search("example.com") is nil.
        let filter = vec!["*.example.com".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        assert!(!should_bypass(&pool, "example.com"));
    }

    #[test]
    fn wildcard_filter_does_not_match_partial() {
        let filter = vec!["*.example.com".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        // "notexample.com" should NOT match *.example.com
        assert!(!should_bypass(&pool, "notexample.com"));
        assert!(!should_bypass(&pool, "other.com"));
    }

    #[test]
    fn wildcard_filter_star_lan() {
        let filter = vec!["*.lan".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        assert!(should_bypass(&pool, "router.lan"));
        assert!(should_bypass(&pool, "nas.lan"));
        // mihomo compat: trie/domain_test.go TestTrie_Boundary — `*.dev`
        // does not find "dev".
        assert!(!should_bypass(&pool, "lan"));
        assert!(!should_bypass(&pool, "lanmore.com"));
    }

    #[test]
    fn wildcard_filter_star_local() {
        let filter = vec!["*.local".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        assert!(should_bypass(&pool, "myhost.local"));
        assert!(!should_bypass(&pool, "local")); // TestTrie_Boundary, as above
        assert!(!should_bypass(&pool, "localhost")); // not a suffix match for .local
    }

    #[test]
    fn exact_filter_match() {
        let filter = vec!["dns.msftncsi.com".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        assert!(should_bypass(&pool, "dns.msftncsi.com"));
        assert!(!should_bypass(&pool, "sub.dns.msftncsi.com"));
        assert!(!should_bypass(&pool, "other.com"));
    }

    #[test]
    fn plus_prefix_filter() {
        let filter = vec!["+.google.com".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        assert!(should_bypass(&pool, "www.google.com"));
        assert!(should_bypass(&pool, "mail.google.com"));
        // mihomo compat: `+.` covers the domain itself as well
        // (trie/domain_set_test.go TestDomainSet: `+.cn` has "cn").
        assert!(should_bypass(&pool, "google.com"));
    }

    /// mihomo compat: config.go parseDomain — an invalid fake-ip-filter
    /// pattern fails the config load, naming the entry.
    #[test]
    fn invalid_filter_pattern_fails_pool_construction() {
        let filter = vec![
            "*.lan".to_string(),
            "geosite:cn".to_string(),
            "time.*.com.".to_string(),
        ];
        let err = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist")
            .err()
            .expect("a trailing dot is not a valid pattern")
            .to_string();
        assert_eq!(
            err,
            "dns.fake-ip-filter[2]: invalid domain \"time.*.com.\": trailing dot is not allowed"
        );
    }

    /// mihomo compat: config.go parseDomain — entries that name lists are no
    /// domain patterns.
    #[test]
    fn lists_are_left_to_the_resolver() {
        // A `+` in a rule-set name is no pattern error: the entry never
        // reaches the domain set.
        let filter = vec!["rule-set:cn+private".to_string(), "+.lan".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        assert!(should_bypass(&pool, "router.lan"));
        assert!(!should_bypass(&pool, "rule-set:cn+private"));
    }

    #[test]
    fn whitelist_only_matching_domains_get_fakeip() {
        let filter = vec!["*.example.com".to_string(), "specific.org".to_string()];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "whitelist").unwrap();

        // Matches filter -> should NOT bypass (gets fake IP in whitelist mode)
        assert!(!should_bypass(&pool, "foo.example.com"));
        assert!(!should_bypass(&pool, "specific.org"));

        // Does NOT match filter -> should bypass (no fake IP)
        assert!(should_bypass(&pool, "google.com"));
        assert!(should_bypass(&pool, "random.org"));
        assert!(should_bypass(&pool, "other.specific.org"));
    }

    #[test]
    fn whitelist_empty_filter_bypasses_everything() {
        let pool = FakeIpPool::new("198.18.0.0/24", &[], "whitelist").unwrap();
        // With empty whitelist, nothing matches -> everything is bypassed
        assert!(should_bypass(&pool, "any.domain.com"));
        assert!(should_bypass(&pool, "example.com"));
    }

    #[test]
    fn blacklist_empty_filter_bypasses_nothing() {
        let pool = FakeIpPool::new("198.18.0.0/24", &[], "blacklist").unwrap();
        // With empty blacklist, nothing matches -> nothing is bypassed
        assert!(!should_bypass(&pool, "any.domain.com"));
        assert!(!should_bypass(&pool, "example.com"));
    }

    #[test]
    fn multiple_filters_blacklist() {
        let filter = vec![
            "*.lan".to_string(),
            "*.local".to_string(),
            "localhost".to_string(),
            "dns.msftncsi.com".to_string(),
        ];
        let pool = FakeIpPool::new("198.18.0.0/24", &filter, "blacklist").unwrap();
        assert!(should_bypass(&pool, "router.lan"));
        assert!(should_bypass(&pool, "mypc.local"));
        assert!(should_bypass(&pool, "localhost"));
        assert!(should_bypass(&pool, "dns.msftncsi.com"));
        assert!(!should_bypass(&pool, "google.com"));
        assert!(!should_bypass(&pool, "example.com"));
    }

    #[test]
    fn clone_from_preserves_mappings_across_reload() {
        let old = make_pool();
        let ip_a = old.allocate("a.com");
        let ip_b = old.allocate("b.com");

        let new = make_pool();
        new.clone_from(&old);

        // Existing domains keep their fake IPs
        assert_eq!(new.allocate("a.com"), ip_a);
        assert_eq!(new.allocate("b.com"), ip_b);
        assert_eq!(new.lookup_domain(&ip_a), Some("a.com".to_string()));
        assert_eq!(new.lookup_domain(&ip_b), Some("b.com".to_string()));
    }

    /// Regression: after a reload with another range, known names kept their
    /// addresses of the old one, which connections were not looked up in.
    #[test]
    fn nothing_is_carried_over_to_another_range() {
        let old = make_pool();
        let ip = old.allocate("a.com");
        let new = FakeIpPool::new("198.19.0.0/16", &[], "blacklist").unwrap();
        new.clone_from(&old);
        assert_eq!(new.lookup_domain(&ip), None);
        assert!(new.is_fake_ip(&new.allocate("a.com")));
    }

    #[test]
    fn clone_from_carries_offset_so_new_domains_do_not_collide() {
        let old = make_pool();
        let ip_a = old.allocate("a.com");
        let ip_b = old.allocate("b.com");

        let new = make_pool();
        new.clone_from(&old);

        // A new domain must NOT steal a.com's or b.com's slot
        let ip_c = new.allocate("c.com");
        assert_ne!(ip_c, ip_a);
        assert_ne!(ip_c, ip_b);
        assert_eq!(new.lookup_domain(&ip_a), Some("a.com".to_string()));
    }

    #[test]
    fn clone_from_overwrites_target_state() {
        let old = make_pool();
        let ip_a = old.allocate("a.com");

        let new = make_pool();
        let ip_x = new.allocate("x.com"); // same slot as a.com in old
        new.clone_from(&old);

        // CloneTo semantics: target replaced wholesale
        assert_eq!(new.lookup_domain(&ip_x), Some("a.com".to_string()));
        assert_eq!(new.allocate("a.com"), ip_a);
        assert!(new.domain_to_ip.get("x.com").is_none());
    }

    #[test]
    fn save_and_load_round_trip() {
        let pool = make_pool();
        let ip1 = pool.allocate("a.com");
        let ip2 = pool.allocate("b.com");

        let tmp = std::env::temp_dir().join("fakeip_test.json");
        pool.save(&tmp).unwrap();

        // Create a new pool and load from the saved file
        let pool2 = make_pool();
        pool2.load(&tmp).unwrap();

        assert_eq!(pool2.lookup_domain(&ip1), Some("a.com".to_string()));
        assert_eq!(pool2.lookup_domain(&ip2), Some("b.com".to_string()));

        // Clean up
        std::fs::remove_file(&tmp).ok();
    }

    /// Regression: the file was written anew every minute, whether there was
    /// anything new or not.
    #[test]
    fn the_file_is_written_when_there_is_something_new() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("fakeip.json");
        let is_written = |pool: &FakeIpPool| {
            pool.save(&path).unwrap();
            std::fs::remove_file(&path).is_ok()
        };
        let pool = make_pool();
        assert!(!is_written(&pool));
        pool.allocate("a.com");
        assert!(is_written(&pool));
        pool.allocate("a.com");
        assert!(!is_written(&pool));

        // The pool of the next config goes on with the file.
        let next = make_pool();
        next.clone_from(&pool);
        assert!(!is_written(&next));
        next.allocate("b.com");
        assert!(next.save(&home.path().join("gone/fakeip.json")).is_err());
        assert!(is_written(&next));
        next.clear();
        assert!(is_written(&next));
    }

    #[test]
    fn load_nonexistent_file_is_ok() {
        let pool = make_pool();
        let result = pool.load(Path::new("/tmp/nonexistent_fakeip_test_12345.json"));
        assert!(result.is_ok());
    }
}
