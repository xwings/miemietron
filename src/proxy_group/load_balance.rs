use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use parking_lot::Mutex;
use tokio::time::Instant;

use super::proxy_state::ProxyStateStore;
use super::{Flow, GroupBase, HealthCheckOpts, ProxyGroup};

/// Load-balancing strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadBalanceStrategy {
    /// The same site always goes through the same member.
    ConsistentHashing,
    /// Each connection goes through the next member.
    RoundRobin,
    /// A client keeps the member it got for a site for some time.
    StickySession,
}

impl LoadBalanceStrategy {
    /// mihomo compat: loadbalance.go NewLoadBalance.
    pub fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "" | "consistent-hashing" => Self::ConsistentHashing,
            "round-robin" => Self::RoundRobin,
            "sticky-sessions" => Self::StickySession,
            other => bail!("unsupported strategy: {other}"),
        })
    }

    /// Whether `hash-key` has the user a client logged in as stand in for the
    /// addresses.
    ///
    /// mihomo compat: loadbalance.go hashKey.
    pub fn hashes_the_user(self, hash_key: &str) -> Result<bool> {
        match hash_key {
            "" => Ok(false),
            "in-user" if self == Self::RoundRobin => {
                bail!("unsupported hash-key: round-robin does not hash")
            }
            "in-user" => Ok(true),
            other => bail!("unsupported hash-key: {other}"),
        }
    }
}

/// Load-balance group: distributes traffic across proxies using one of
/// several strategies. All strategies skip dead nodes (mihomo compat:
/// loadbalance.go strategy functions check AliveForTestUrl).
pub struct LoadBalanceGroup {
    base: GroupBase,
    strategy: LoadBalanceStrategy,
    /// See [`LoadBalanceStrategy::hashes_the_user`].
    by_user: bool,
    /// Whose turn it is, for [`LoadBalanceStrategy::RoundRobin`].
    next: Mutex<usize>,
    /// For [`LoadBalanceStrategy::StickySession`].
    sessions: Mutex<Sessions>,
}

/// Number of attempts before giving up on finding an alive node via hashing.
/// mihomo compat: loadbalance.go `maxRetry = 5`.
const MAX_RETRY: u64 = 5;

/// The member each session got.
///
/// mihomo compat: the LRU cache of loadbalance.go strategyStickySessions.
#[derive(Default)]
struct Sessions(HashMap<u64, Session>);

struct Session {
    member: usize,
    until: Instant,
    used: Instant,
}

impl Sessions {
    const LAST: Duration = Duration::from_secs(10 * 60);
    const MAX: usize = 1000;

    fn get(&mut self, key: u64) -> Option<usize> {
        let now = Instant::now();
        let session = self.0.get_mut(&key).filter(|s| s.until > now)?;
        session.used = now;
        Some(session.member)
    }

    fn insert(&mut self, key: u64, member: usize) {
        let now = Instant::now();
        let session = Session {
            member,
            until: now + Self::LAST,
            used: now,
        };
        self.0.insert(key, session);
        if self.0.len() > Self::MAX {
            let oldest = self.0.iter().min_by_key(|(_, session)| session.used);
            if let Some(key) = oldest.map(|(key, _)| *key) {
                self.0.remove(&key);
            }
        }
    }
}

/// Google's Jump Hash algorithm — matches mihomo's jumpHash() exactly.
/// Deterministically maps a key to a bucket in [0, buckets).
fn jump_hash(mut key: u64, buckets: usize) -> usize {
    let mut b: i64 = 0;
    let mut j: i64 = 0;
    while j < buckets as i64 {
        b = j;
        key = key.wrapping_mul(2862933555777941757).wrapping_add(1);
        j = ((b + 1) as f64 * ((1i64 << 31) as f64 / ((key >> 33) + 1) as f64)) as i64;
    }
    b as usize
}

/// The site a connection goes to: the registered domain, or the address.
///
/// mihomo compat: loadbalance.go getKey, which looks the domain up in the
/// public suffix list; here a small two-part-TLD heuristic stands in.
fn site_of(flow: &Flow<'_>) -> String {
    let Some(host) = flow.host else {
        return flow.dst_ip.map(|ip| ip.to_string()).unwrap_or_default();
    };
    if host.parse::<IpAddr>().is_ok() {
        return host.to_string();
    }

    // Extract eTLD+1: simple heuristic — take last 2 labels,
    // or 3 if the second-to-last is a known 2-part TLD component.
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host.to_string();
    }
    // Known 2-part TLD second-level components
    const TWO_PART_TLDS: &[&str] = &[
        "co", "com", "net", "org", "edu", "gov", "ac", "or", "ne", "go", "gob",
    ];
    let second_last = labels[labels.len() - 2];
    let kept = if TWO_PART_TLDS.contains(&second_last) {
        3
    } else {
        2
    };
    labels[labels.len() - kept..].join(".")
}

impl LoadBalanceGroup {
    pub fn new(
        name: String,
        proxies: Vec<String>,
        strategy: LoadBalanceStrategy,
        by_user: bool,
        hc: HealthCheckOpts,
        state_store: Arc<ProxyStateStore>,
    ) -> Self {
        Self {
            base: GroupBase::new(name, proxies, hc, state_store),
            strategy,
            by_user,
            next: Mutex::default(),
            sessions: Mutex::default(),
        }
    }

    /// What stays together goes by the same hash.
    ///
    /// mihomo compat: loadbalance.go getKeyWithInUser and getKeyWithSrcAndDst.
    fn key_of(&self, flow: &Flow<'_>) -> u64 {
        let mut hasher = DefaultHasher::new();
        if self.by_user && !flow.user.is_empty() {
            flow.user.hash(&mut hasher);
        } else {
            if self.strategy == LoadBalanceStrategy::StickySession {
                flow.src_ip.hash(&mut hasher);
            }
            site_of(flow).hash(&mut hasher);
        }
        hasher.finish()
    }

    fn is_alive(&self, member: usize) -> bool {
        self.base.alive(&self.base.proxy_names()[member])
    }

    /// mihomo compat: loadbalance.go strategyConsistentHashing — a few more
    /// hashes for a dead member, then whichever is alive, then the first.
    fn consistent_hashing(&self, key: u64) -> usize {
        let count = self.base.proxy_names().len();
        (0..MAX_RETRY)
            .map(|retry| jump_hash(key.wrapping_add(retry), count))
            .chain(0..count)
            .find(|&member| self.is_alive(member))
            .unwrap_or_default()
    }

    /// mihomo compat: loadbalance.go strategyRoundRobin — it is the turn of
    /// the first alive member from the next one on, and then of the one after
    /// it. A look at the group is nobody's turn.
    fn round_robin(&self, is_a_look: bool) -> usize {
        let count = self.base.proxy_names().len();
        let mut next = self.next.lock();
        let found = (0..count)
            .map(|passed| (*next + passed) % count)
            .find(|&member| self.is_alive(member));
        let Some(member) = found else {
            return 0;
        };
        if !is_a_look {
            *next = (member + 1) % count;
        }
        member
    }

    /// mihomo compat: loadbalance.go strategyStickySessions — a session keeps
    /// its member while that is alive, and gets another by chance.
    fn sticky_session(&self, key: u64) -> usize {
        let count = self.base.proxy_names().len();
        let by_chance = || {
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            let nanos = now.unwrap_or_default().as_nanos() as u64;
            jump_hash(key.wrapping_add(nanos), count)
        };
        let mut sessions = self.sessions.lock();
        let kept = sessions.get(key).filter(|&member| member < count);
        let mut member = kept.unwrap_or_else(by_chance);
        for _ in 1..MAX_RETRY {
            if self.is_alive(member) {
                if kept != Some(member) {
                    sessions.insert(key, member);
                }
                return member;
            }
            member = by_chance();
        }
        sessions.insert(key, 0);
        0
    }
}

impl ProxyGroup for LoadBalanceGroup {
    fn base(&self) -> &GroupBase {
        &self.base
    }

    fn group_type(&self) -> &str {
        "LoadBalance"
    }

    fn now(&self) -> String {
        // mihomo compat: loadbalance.go Now() returns "" — the group has no
        // single active member.
        String::new()
    }

    fn select(&self, _name: &str) -> bool {
        false
    }

    fn pick(&self, flow: Option<&Flow<'_>>) -> Option<String> {
        let names = self.base.proxy_names();
        if names.is_empty() {
            return None;
        }
        let key = || self.key_of(flow.unwrap_or(&Flow::default()));
        let member = match self.strategy {
            LoadBalanceStrategy::ConsistentHashing => self.consistent_hashing(key()),
            LoadBalanceStrategy::RoundRobin => self.round_robin(flow.is_none()),
            LoadBalanceStrategy::StickySession => self.sticky_session(key()),
        };
        Some(names[member].clone())
    }

    /// mihomo compat: GroupBase.onDialFailed() in groupbase.go
    fn on_dial_failed(&self, proxy_type: &str, err: &str) {
        self.base
            .on_dial_failed(proxy_type, err, || self.base.do_health_check());
    }

    /// mihomo compat: GroupBase.onDialSuccess() in groupbase.go
    fn on_dial_success(&self) {
        self.base.on_dial_success();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_store() -> Arc<ProxyStateStore> {
        Arc::new(ProxyStateStore::new())
    }

    const TEST_URL: &str = "http://test.example/204";

    fn make_hc() -> HealthCheckOpts {
        HealthCheckOpts {
            url: TEST_URL.to_string(),
            interval_secs: 300,
            max_failed_times: None,
            test_timeout: None,
            lazy: false,
            expected_status: None,
        }
    }

    fn make_group(
        proxies: Vec<&str>,
        strategy: LoadBalanceStrategy,
        store: Arc<ProxyStateStore>,
    ) -> LoadBalanceGroup {
        LoadBalanceGroup::new(
            "lb".to_string(),
            proxies.into_iter().map(String::from).collect(),
            strategy,
            false,
            make_hc(),
            store,
        )
    }

    /// The member a connection of `client` to `host` goes through.
    fn pick_from(group: &LoadBalanceGroup, client: &str, host: &str) -> Option<String> {
        group.pick(Some(&Flow {
            host: Some(host),
            src_ip: Some(client.parse().unwrap()),
            ..Default::default()
        }))
    }

    fn pick(group: &LoadBalanceGroup, host: &str) -> Option<String> {
        pick_from(group, "192.0.2.1", host)
    }

    #[test]
    fn consistent_hash_deterministic() {
        let group = make_group(
            vec!["a", "b", "c", "d"],
            LoadBalanceStrategy::ConsistentHashing,
            make_store(),
        );

        // Same destination should always produce the same pick, whoever asks
        // and whichever subdomain it is.
        let first = pick(&group, "example.com");
        for (client, host) in [
            ("192.0.2.1", "example.com"),
            ("192.0.2.2", "example.com"),
            ("192.0.2.1", "www.example.com"),
        ] {
            assert_eq!(pick_from(&group, client, host), first, "{client} {host}");
        }
    }

    /// Regression: the hash was that of an empty name for every connection,
    /// so one member had to carry them all.
    #[test]
    fn consistent_hash_different_destinations_may_differ() {
        let group = make_group(
            vec!["a", "b", "c", "d"],
            LoadBalanceStrategy::ConsistentHashing,
            make_store(),
        );

        // Different eTLD+1 domains should produce different picks.
        // (site_of extracts eTLD+1, so subdomains of the same domain hash identically.)
        let mut picks: HashMap<String, usize> = HashMap::new();
        for i in 0..400 {
            let member = pick(&group, &format!("example-{i}.com")).unwrap();
            *picks.entry(member).or_default() += 1;
        }
        assert_eq!(picks.len(), 4);
        assert!(picks.values().all(|&count| count > 60), "{picks:?}");
    }

    #[test]
    fn a_site_is_a_registered_domain_or_an_address() {
        let address: IpAddr = "2001:db8::1".parse().unwrap();
        for (host, dst_ip, site) in [
            (Some("a.b.example.com"), None, "example.com"),
            (Some("a.example.com.cn"), Some(address), "example.com.cn"),
            (Some("example.com"), None, "example.com"),
            (Some("192.0.2.7"), None, "192.0.2.7"),
            (None, Some(address), "2001:db8::1"),
            (None, None, ""),
        ] {
            let flow = Flow {
                host,
                dst_ip,
                ..Default::default()
            };
            assert_eq!(site_of(&flow), site);
        }
    }

    #[test]
    fn consistent_hash_skips_dead_nodes() {
        // mihomo compat: loadbalance.go strategyConsistentHashing skips
        // !AliveForTestUrl nodes.
        let store = make_store();
        store.record_result("a", TEST_URL, None);
        store.record_result("b", TEST_URL, Some(100));
        let group = make_group(
            vec!["a", "b"],
            LoadBalanceStrategy::ConsistentHashing,
            store,
        );

        for i in 0..50 {
            assert_eq!(
                pick(&group, &format!("example-{i}.com")),
                Some("b".to_string())
            );
        }
    }

    #[test]
    fn round_robin_cycles_through_proxies() {
        let group = make_group(
            vec!["a", "b", "c"],
            LoadBalanceStrategy::RoundRobin,
            make_store(),
        );

        for member in ["a", "b", "c", "a"] {
            // mihomo compat: Unwrap(metadata, touch = false).
            assert_eq!(group.pick(None).as_deref(), Some(member));
            assert_eq!(pick(&group, "example.com").as_deref(), Some(member));
        }
    }

    #[test]
    fn round_robin_skips_dead_nodes() {
        // mihomo compat: loadbalance.go strategyRoundRobin skips
        // !AliveForTestUrl nodes and advances past them.
        let store = make_store();
        store.record_result("b", TEST_URL, None);
        let group = make_group(vec!["a", "b", "c"], LoadBalanceStrategy::RoundRobin, store);

        for member in ["a", "c", "a", "c"] {
            assert_eq!(pick(&group, "example.com").as_deref(), Some(member));
        }
    }

    #[test]
    fn round_robin_all_dead_returns_first() {
        // mihomo compat: strategyRoundRobin returns proxies[0] when nothing
        // is alive.
        let store = make_store();
        store.record_result("a", TEST_URL, None);
        store.record_result("b", TEST_URL, None);
        let group = make_group(vec!["a", "b"], LoadBalanceStrategy::RoundRobin, store);

        assert_eq!(pick(&group, "example.com").as_deref(), Some("a"));
        assert_eq!(pick(&group, "example.com").as_deref(), Some("a"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_keeps_its_member_for_a_site() {
        let members = ["a", "b", "c", "d"];
        let strategy = LoadBalanceStrategy::StickySession;
        let group = make_group(members.to_vec(), strategy, make_store());

        // mihomo compat: which member it is depends on the time.
        let given = |client: usize| pick_from(&group, &format!("192.0.2.{client}"), "example.com");
        let first: Vec<_> = (0..64).map(given).collect();
        let again: Vec<_> = (0..64).map(given).collect();
        assert_eq!(first, again);
        assert!(first.iter().any(|member| *member != first[0]));

        // mihomo compat: `ttl := time.Minute * 10`, not prolonged by use.
        tokio::time::advance(Duration::from_secs(9 * 60)).await;
        assert_eq!((0..64).map(given).collect::<Vec<_>>(), first);
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_ne!((0..64).map(given).collect::<Vec<_>>(), first);
    }

    #[test]
    fn sticky_session_rerolls_when_cached_dead() {
        // mihomo compat: loadbalance.go strategyStickySessions re-rolls when
        // the cached node is dead. With only "a" alive and "a" first in the
        // list, every re-roll outcome converges on "a".
        let store = make_store();
        let strategy = LoadBalanceStrategy::StickySession;
        let group = make_group(vec!["a", "b"], strategy, store.clone());
        let site = (0..)
            .map(|i| format!("example-{i}.com"))
            .find(|site| pick(&group, site).as_deref() == Some("b"))
            .unwrap();

        store.record_result("a", TEST_URL, Some(100));
        store.record_result("b", TEST_URL, None);
        assert_eq!(pick(&group, &site).as_deref(), Some("a"));
        // The re-rolled pick is cached.
        store.record_result("b", TEST_URL, Some(100));
        for _ in 0..20 {
            assert_eq!(pick(&group, &site).as_deref(), Some("a"));
        }
    }

    #[test]
    fn the_session_used_longest_ago_is_forgotten() {
        let mut sessions = Sessions::default();
        for key in 0..Sessions::MAX as u64 {
            sessions.insert(key, 1);
        }
        assert_eq!(sessions.get(0), Some(1));
        sessions.insert(u64::MAX, 2);
        assert_eq!(sessions.0.len(), Sessions::MAX);
        assert_eq!(
            [sessions.get(0), sessions.get(u64::MAX)],
            [Some(1), Some(2)]
        );
        assert_eq!(sessions.get(1), None);
    }

    /// mihomo compat: loadbalance.go getKeyWithInUser.
    #[test]
    fn the_user_may_decide() {
        let mut group = make_group(
            vec!["a", "b", "c", "d"],
            LoadBalanceStrategy::ConsistentHashing,
            make_store(),
        );
        group.by_user = true;
        let picks_of = |user| {
            let sites = (0..50).map(|i| format!("example-{i}.com"));
            let picks = sites.map(|site| {
                group.pick(Some(&Flow {
                    host: Some(&site),
                    user,
                    ..Default::default()
                }))
            });
            picks.collect::<std::collections::HashSet<_>>().len()
        };
        assert_eq!(picks_of("somebody"), 1);
        assert!(picks_of("") > 1);
    }

    #[test]
    fn strategies_and_hash_keys() {
        use LoadBalanceStrategy::*;
        for (name, strategy) in [
            ("", ConsistentHashing),
            ("consistent-hashing", ConsistentHashing),
            ("round-robin", RoundRobin),
            ("sticky-sessions", StickySession),
        ] {
            assert_eq!(LoadBalanceStrategy::parse(name).unwrap(), strategy);
            assert!(!strategy.hashes_the_user("").unwrap());
            assert!(strategy.hashes_the_user("in-name").is_err());
        }
        // mihomo compat: errStrategy and errHashKey.
        let error = LoadBalanceStrategy::parse("unknown").unwrap_err();
        assert_eq!(error.to_string(), "unsupported strategy: unknown");
        assert!(StickySession.hashes_the_user("in-user").unwrap());
        assert!(RoundRobin.hashes_the_user("in-user").is_err());
    }

    #[test]
    fn group_type_is_load_balance() {
        let group = make_group(vec!["x"], LoadBalanceStrategy::RoundRobin, make_store());
        assert_eq!(group.group_type(), "LoadBalance");
    }

    #[test]
    fn now_is_empty() {
        // mihomo compat: loadbalance.go Now() returns "".
        let group = make_group(vec!["a"], LoadBalanceStrategy::RoundRobin, make_store());
        assert_eq!(group.now(), "");
    }

    #[test]
    fn select_always_returns_false() {
        let group = make_group(vec!["a"], LoadBalanceStrategy::RoundRobin, make_store());
        assert!(!group.select("a"));
    }

    #[test]
    fn an_empty_group_has_nobody_to_pick() {
        use LoadBalanceStrategy::*;
        for strategy in [ConsistentHashing, RoundRobin, StickySession] {
            let group = make_group(vec![], strategy, make_store());
            assert_eq!(pick(&group, "example.com"), None);
        }
    }
}
