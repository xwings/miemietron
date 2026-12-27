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

    fn make_pool() -> FakeIpPool {
        FakeIpPool::new("198.18.0.0/24", &[], "blacklist").unwrap()
    }

    /// mihomo compat: pool.go get — a /29 has three addresses to give: .7 is
    /// the broadcast address. After the last one it is the first one's turn
    /// again, and the name that had it gets another when it is asked for.
    #[test]
    fn addresses_are_handed_out_in_turn() {
        let pool = FakeIpPool::new("10.0.0.0/29", &[], "blacklist").unwrap();
        let ip = |last| IpAddr::from([10, 0, 0, last]);
        for (domain, last) in [
            ("a.com", 4),
            ("b.com", 5),
            ("A.com", 4), // Names have no case (RFC 4343).
            ("c.com", 6),
            ("d.com", 4),
            ("a.com", 5),
        ] {
            assert_eq!(pool.allocate(domain), ip(last), "{domain}");
        }
        for (last, domain) in [(4, "d.com"), (5, "a.com"), (6, "c.com")] {
            assert_eq!(pool.lookup_domain(&ip(last)).as_deref(), Some(domain));
        }
    }

    #[test]
    fn unusable_ranges_are_refused() {
        for (range, reason) in [
            // mihomo compat: pool.go New — the first address, base+4, has to
            // come before the last one.
            ("10.0.0.0/30", "fake-ip range 10.0.0.0/30 is too small"),
            ("0.0.0.0/0", "invalid fake-ip range: 0.0.0.0/0"),
            ("10.0.0.0/33", "invalid CIDR: 10.0.0.0/33"),
        ] {
            let error = FakeIpPool::new(range, &[], "blacklist").err().expect(range);
            assert_eq!(error.to_string(), reason);
        }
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

    /// mihomo compat: config.go parseDomain — an invalid fake-ip-filter
    /// pattern fails the config load, naming the entry. Entries that name lists
    /// are no patterns, or the `+` in one would be the first mistake.
    #[test]
    fn invalid_filter_pattern_fails_pool_construction() {
        let filter = vec![
            "*.lan".to_string(),
            "rule-set:cn+private".to_string(),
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

    /// mihomo compat: pool.go CloneFrom, restoreState.
    #[test]
    fn a_reload_and_a_restart_go_on_with_the_mappings() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("fakeip.json");
        let old = make_pool();
        let ip = old.allocate("a.com");
        old.save(&path).unwrap();

        let reloaded = make_pool();
        reloaded.allocate("x.com"); // Has the address of a.com, and is forgotten.
        reloaded.clone_from(&old);
        let restarted = make_pool();
        restarted.load(&path).unwrap();
        for (start, pool) in [("reload", reloaded), ("restart", restarted)] {
            assert_eq!(pool.allocate("a.com"), ip, "{start}");
            assert_eq!(pool.lookup_domain(&ip).as_deref(), Some("a.com"), "{start}");
            assert_ne!(pool.allocate("x.com"), ip, "{start}");
        }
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

    /// The file may be that of another version or range, or damaged.
    #[test]
    fn a_file_is_used_as_far_as_it_makes_sense() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("fakeip.json");
        let pool = make_pool();
        pool.load(&path).unwrap(); // There is none yet.

        let ip = |last| IpAddr::from([198, 18, 0, last]);
        let file = serde_json::json!({
            "offset": 2,
            "mappings": {"a.com": "198.18.0.5", "b.com": "10.0.0.4", "c.com": "x", "d.com": 4},
        });
        std::fs::write(&path, file.to_string()).unwrap();
        pool.load(&path).unwrap();
        for (domain, last) in [("a.com", 5), ("b.com", 6), ("c.com", 7), ("d.com", 8)] {
            assert_eq!(pool.allocate(domain), ip(last), "{domain}");
        }
        assert_eq!(pool.lookup_domain(&ip(5)).as_deref(), Some("a.com"));

        std::fs::write(&path, "{").unwrap();
        assert!(pool.load(&path).is_err());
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
}
