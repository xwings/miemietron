use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use super::message::{Message, Query, TYPE_TXT};

const DEFAULT_MAX_SIZE: usize = 4096;

/// A map of bounded size: the least recently used entry makes room for a new
/// one.
///
/// mihomo compat: common/lru/lrucache.go without `WithAge` — an entry never
/// leaves because of its age.
#[derive(Clone)]
pub struct Lru<K, V> {
    /// Value and recency stamp per key.
    entries: HashMap<K, (V, u64)>,
    /// Keys by recency stamp, least recently used first.
    recency: BTreeMap<u64, K>,
    stamp: u64,
    max_size: usize,
}

impl<K: Clone + Eq + Hash, V> Lru<K, V> {
    pub fn new(max_size: usize) -> Self {
        Self {
            entries: HashMap::new(),
            recency: BTreeMap::new(),
            stamp: 0,
            max_size,
        }
    }

    /// Store `value` as the most recently used entry.
    pub fn insert(&mut self, key: K, value: V) {
        self.stamp += 1;
        if let Some((_, old)) = self.entries.insert(key.clone(), (value, self.stamp)) {
            self.recency.remove(&old);
        }
        self.recency.insert(self.stamp, key);
        if self.entries.len() > self.max_size {
            if let Some((_, oldest)) = self.recency.pop_first() {
                self.entries.remove(&oldest);
            }
        }
    }

    /// The value of `key`; a hit becomes the most recently used entry.
    pub fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let (value, stamp) = self.entries.get_mut(key)?;
        let key = self.recency.remove(stamp)?;
        self.stamp += 1;
        *stamp = self.stamp;
        self.recency.insert(self.stamp, key);
        Some(value)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.recency.clear();
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// The replies of the nameservers, NXDOMAIN and empty ones included.
///
/// mihomo compat: dns/resolver.go newCache — an LRU `WithStale(true)`: a reply
/// past its TTL stays and is still served, see [`Cached::Stale`].
pub struct DnsCache {
    replies: Mutex<Lru<Arc<[u8]>, (Message, Instant)>>,
}

/// A reply found in the cache, its TTLs as the client is to see them.
#[derive(Debug, PartialEq, Eq)]
pub enum Cached {
    /// Its TTLs are what is left of them, so a client can't keep an address
    /// past its expiry (dns/util.go updateMsgTTL).
    Fresh(Message),
    /// Its time is up. It answers this one client, with TTL 1, while a new
    /// one is fetched (resolver.go ExchangeContext, `continueFetch`): nobody
    /// has to wait for a nameserver because a record expired.
    Stale(Message),
}

impl DnsCache {
    /// `max_size` 0 means the default (`dns.cache-max-size`).
    pub fn new(max_size: usize) -> Self {
        let max_size = match max_size {
            0 => DEFAULT_MAX_SIZE,
            size => size,
        };
        Self {
            replies: Mutex::new(Lru::new(max_size)),
        }
    }

    pub fn get(&self, key: &[u8]) -> Option<Cached> {
        let (mut message, expires_at) = self.replies.lock().get(key)?.clone();
        let remaining = expires_at.saturating_duration_since(Instant::now());
        Some(if remaining.is_zero() {
            message.set_ttl(1);
            Cached::Stale(message)
        } else {
            message.count_down(remaining.as_secs() as u32);
            Cached::Fresh(message)
        })
    }

    /// mihomo compat: dns/util.go putMsgToCache — a reply without a TTL is
    /// not cached, and neither is an ACME challenge.
    pub fn insert(&self, query: &Query, message: &Message) {
        let ttl = message.ttl();
        if ttl == 0 {
            return;
        }
        if query.qtype == TYPE_TXT && query.domain.to_lowercase().starts_with("_acme-challenge.") {
            return;
        }
        let expires_at = Instant::now() + Duration::from_secs(ttl.into());
        self.replies
            .lock()
            .insert(query.key(), (message.clone(), expires_at));
    }

    /// Flush all entries.
    pub fn clear(&self) {
        self.replies.lock().clear();
    }

    /// Let every reply expire now.
    #[cfg(test)]
    pub fn expire(&self) {
        for ((_, expires_at), _) in self.replies.lock().entries.values_mut() {
            *expires_at = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::message::TYPE_A;
    use super::*;
    use std::net::IpAddr;

    fn query(domain: &str) -> Query {
        Query::new(domain, TYPE_A).unwrap()
    }

    fn reply(query: &Query, ttl: u32) -> Message {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        Message::new(query, 0, &[ip], ttl)
    }

    #[test]
    fn fresh_reply_carries_its_remaining_ttl() {
        let cache = DnsCache::new(100);
        let q = query("example.com");
        cache.insert(&q, &reply(&q, 300));

        let Some(Cached::Fresh(message)) = cache.get(&q.key()) else {
            panic!("a reply within its TTL is fresh");
        };
        assert_eq!(message.ips(), reply(&q, 300).ips());
        assert!((298..=300).contains(&message.ttl()), "{}", message.ttl());
        assert_eq!(cache.get(&query("missing.example.com").key()), None);

        cache.clear();
        assert_eq!(cache.get(&q.key()), None);
    }

    /// Regression: a reply left the cache the moment its TTL was up, and the
    /// next connection waited for a nameserver.
    ///
    /// mihomo compat: resolver.go ExchangeContext — the expired reply is
    /// served with TTL 1, as often as it is asked for until a new one arrives.
    #[test]
    fn expired_reply_is_still_served_with_ttl_one() {
        let cache = DnsCache::new(100);
        let q = query("example.com");
        cache.insert(&q, &reply(&q, 300));
        cache.expire();

        for _ in 0..2 {
            assert_eq!(cache.get(&q.key()), Some(Cached::Stale(reply(&q, 1))));
        }
        cache.insert(&q, &reply(&q, 300));
        assert!(matches!(cache.get(&q.key()), Some(Cached::Fresh(_))));
    }

    /// Regression: a cache full of live entries took no new ones.
    #[test]
    fn full_cache_drops_the_least_recently_used_reply() {
        let cache = DnsCache::new(2);
        let (a, b, c) = (query("a.com"), query("b.com"), query("c.com"));
        cache.insert(&a, &reply(&a, 300));
        cache.insert(&b, &reply(&b, 300));
        assert!(cache.get(&a.key()).is_some()); // `b` is the older one now

        cache.insert(&c, &reply(&c, 300));
        assert!(cache.get(&c.key()).is_some());
        assert!(cache.get(&a.key()).is_some());
        assert_eq!(cache.get(&b.key()), None);
    }

    /// mihomo compat: dns/util.go putMsgToCache.
    #[test]
    fn replies_without_ttl_and_acme_challenges_are_not_cached() {
        let cache = DnsCache::new(100);
        let q = query("example.com");
        cache.insert(&q, &reply(&q, 0));
        assert_eq!(cache.get(&q.key()), None);

        let acme = Query::new("_acme-challenge.example.com", TYPE_TXT).unwrap();
        cache.insert(&acme, &reply(&acme, 300));
        assert_eq!(cache.get(&acme.key()), None);
    }
}
