//! A compact set of domain patterns.

use anyhow::Result;

use super::trie::pattern_paths;

/// Edge standing for any non-empty run of further labels.
const SUBDOMAINS: u8 = b'+';
/// Edge standing for exactly one label.
const ANY_LABEL: u8 = b'*';

/// Domain patterns matched with the semantics of
/// [`DomainTrie`](super::trie::DomainTrie), for lists of any length: a trie of
/// the names read back to front, with one byte per edge and its shape in two
/// bit maps.
///
/// mihomo compat: component/trie/domain_set.go. The layout is the one MRS
/// rule-set files hold (see `rules::mrs`).
#[derive(Debug, Default)]
pub struct DomainSet {
    /// Bit `n` is set if a pattern ends at node `n`. May end early.
    leaves: Vec<u64>,
    /// The nodes in breadth-first order: a 0 for each edge to a child, then a
    /// closing 1. The children are numbered in the order of the zeros.
    label_bitmap: Vec<u64>,
    /// The byte on each edge, in the order of the zeros.
    labels: Vec<u8>,
    /// The number of ones ahead of each word of `label_bitmap`.
    ranks: Vec<u32>,
    /// The word of `label_bitmap` that holds every `SELECT_STEP`-th one.
    selects: Vec<u32>,
}

const SELECT_STEP: usize = 64;

impl DomainSet {
    /// Index a trie in mihomo's layout. Matching relies on it being one, so
    /// anything else is refused.
    pub fn new(leaves: Vec<u64>, label_bitmap: Vec<u64>, labels: Vec<u8>) -> Result<Self> {
        let nodes = labels.len() + 1;
        anyhow::ensure!(nodes < 1 << 31, "domain set is too large");

        let mut ranks = Vec::with_capacity(label_bitmap.len());
        let mut selects = Vec::with_capacity(nodes / SELECT_STEP + 1);
        let mut closed = 0;
        for (word, &bits) in label_bitmap.iter().enumerate() {
            ranks.push(closed as u32);
            let mut ones = bits;
            while ones != 0 {
                let edges = (word << 6) + ones.trailing_zeros() as usize - closed;
                // Node `closed` ends here. A later one must be some earlier
                // node's child, and the last must account for all the edges.
                let is_tree = if closed + 1 < nodes {
                    (closed + 1..nodes).contains(&edges)
                } else {
                    closed + 1 == nodes && edges == labels.len()
                };
                anyhow::ensure!(is_tree, "domain set is not a trie");
                if closed % SELECT_STEP == 0 {
                    selects.push(word as u32);
                }
                closed += 1;
                ones &= ones - 1;
            }
        }
        anyhow::ensure!(closed == nodes, "domain set is incomplete");
        Ok(Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
            selects,
        })
    }

    /// Whether any pattern matches `domain`.
    ///
    /// mihomo compat: domain_set.go DomainSet.Has.
    pub fn has(&self, domain: &str) -> bool {
        !self.labels.is_empty() && self.matches(&reversed(domain))
    }

    /// Whether a pattern matches a reversed name.
    fn matches(&self, name: &[u8]) -> bool {
        // The ways yet to be tried: nodes, each with what of the name is to
        // match below it.
        let mut ways = vec![(0, name)];
        'ways: while let Some((mut node, name)) = ways.pop() {
            for (at, &byte) in name.iter().enumerate() {
                let mut next = None;
                for (label, child) in self.edges(node) {
                    match label {
                        SUBDOMAINS => return true,
                        ANY_LABEL => {
                            let rest = &name[at..];
                            let end = rest.iter().position(|&b| b == b'.');
                            ways.push((child, &rest[end.unwrap_or(rest.len())..]));
                        }
                        _ if label == byte => next = Some(child),
                        _ => {}
                    }
                }
                match next {
                    Some(child) => node = child,
                    None => continue 'ways,
                }
            }
            if bit(&self.leaves, node) {
                return true;
            }
        }
        false
    }

    /// The edges from `node`, each with the node it leads to.
    fn edges(&self, node: usize) -> impl Iterator<Item = (u8, usize)> + '_ {
        let first = match node {
            0 => 0,
            _ => self.nth_one(node - 1) + 1,
        };
        (first..)
            .take_while(|&at| !bit(&self.label_bitmap, at))
            .map(move |at| (self.labels[at - node], at - node + 1))
    }

    /// Where the `n`-th one of `label_bitmap`, counted from 0, is.
    fn nth_one(&self, n: usize) -> usize {
        let mut word = self.selects[n / SELECT_STEP] as usize;
        while self.ranks.get(word + 1).is_some_and(|&r| r as usize <= n) {
            word += 1;
        }
        let mut ones = self.label_bitmap[word];
        for _ in self.ranks[word] as usize..n {
            ones &= ones - 1;
        }
        (word << 6) + ones.trailing_zeros() as usize
    }
}

/// `domain` in lower case and back to front, character by character.
fn reversed(domain: &str) -> Vec<u8> {
    if domain.is_ascii() {
        let bytes = domain.bytes().rev();
        return bytes.map(|b| b.to_ascii_lowercase()).collect();
    }
    let domain = domain.to_lowercase();
    domain.chars().rev().collect::<String>().into_bytes()
}

fn bit(map: &[u64], at: usize) -> bool {
    map.get(at >> 6).is_some_and(|w| w >> (at & 63) & 1 == 1)
}

fn set_bit(map: &mut Vec<u64>, at: usize) {
    if map.len() <= at >> 6 {
        map.resize((at >> 6) + 1, 0);
    }
    map[at >> 6] |= 1 << (at & 63);
}

/// Collects the patterns of a [`DomainSet`].
#[derive(Default)]
pub struct DomainSetBuilder {
    /// The reversed names.
    keys: Vec<Vec<u8>>,
}

impl DomainSetBuilder {
    pub fn insert(&mut self, pattern: &str) -> Result<()> {
        let paths = pattern_paths(pattern)?;
        self.keys
            .extend(paths.iter().map(|labels| reversed(&labels.join("."))));
        Ok(())
    }

    /// mihomo compat: domain_set.go buildDomainSet.
    pub fn build(self) -> DomainSet {
        let mut keys = self.keys;
        keys.sort_unstable();
        keys.dedup();
        if keys.is_empty() {
            return DomainSet::default();
        }

        let mut leaves = Vec::new();
        let mut label_bitmap = Vec::new();
        let mut labels = Vec::new();
        let mut nodes = 0;
        // The nodes at one depth, each as the range of keys that pass it.
        let mut level = vec![(0, keys.len())];
        for depth in 0.. {
            let mut next_level = Vec::new();
            for (mut start, end) in level {
                if keys[start].len() == depth {
                    set_bit(&mut leaves, nodes);
                    start += 1;
                }
                while start < end {
                    let label = keys[start][depth];
                    let passing = keys[start..end].iter().take_while(|k| k[depth] == label);
                    let child = (start, start + passing.count());
                    next_level.push(child);
                    labels.push(label);
                    start = child.1;
                }
                // Behind the zeros of all edges so far and the ones of the
                // nodes before.
                set_bit(&mut label_bitmap, labels.len() + nodes);
                nodes += 1;
            }
            if next_level.is_empty() {
                break;
            }
            level = next_level;
        }
        DomainSet::new(leaves, label_bitmap, labels).expect("built as a trie")
    }
}

#[cfg(test)]
mod tests {
    use super::super::trie::DomainTrie;
    use super::*;

    /// The same patterns in a set and in a trie.
    fn both(patterns: &[&str]) -> (DomainSet, DomainTrie<()>) {
        let mut set = DomainSetBuilder::default();
        let mut trie = DomainTrie::default();
        for pattern in patterns {
            set.insert(pattern).unwrap();
            trie.insert(pattern, ()).unwrap();
        }
        (set.build(), trie)
    }

    /// The match tables of mihomo's own trie tests
    /// (component/trie/domain_set_test.go, domain_test.go).
    #[test]
    fn patterns_match_like_mihomo() {
        // (patterns, names that match, names that do not)
        let long_labels = "label.".repeat(50);
        let long_hit = format!("{long_labels}example.com");
        let long_miss = format!("{long_labels}example.net");
        let cases: &[(&[&str], &[&str], &[&str])] = &[
            // TestDomainSet
            (
                &[
                    "baidu.com",
                    "google.com",
                    "www.google.com",
                    "test.a.net",
                    "test.a.oc",
                    "Mijia Cloud",
                    ".qq.com",
                    "+.cn",
                ],
                &[
                    "test.cn",
                    "cn",
                    "Mijia Cloud",
                    "test.a.net",
                    "www.qq.com",
                    "google.com",
                ],
                &["qq.com", "www.baidu.com"],
            ),
            // TestDomainSetForeach
            (
                &[".example.com", "+.example.org", "example.net"],
                &[
                    "www.example.com",
                    "example.org",
                    "www.example.org",
                    "example.net",
                ],
                &["example.com", "www.example.net"],
            ),
            // TestDomainSetComplexWildcard
            (
                &[
                    "+.baidu.com",
                    "+.a.baidu.com",
                    "www.baidu.com",
                    "+.bb.baidu.com",
                    "test.a.net",
                    "test.a.oc",
                    "www.qq.com",
                ],
                &["www.baidu.com", "test.test.baidu.com"],
                &["google.com"],
            ),
            // TestDomainSetWildcard
            (
                &[
                    "*.*.*.baidu.com",
                    "www.baidu.*",
                    "stun.*.*",
                    "*.*.qq.com",
                    "test.*.baidu.com",
                    "*.apple.com",
                ],
                &[
                    "www.baidu.com",
                    "test.test.baidu.com",
                    "test.test.qq.com",
                    "stun.ab.cd",
                ],
                &[
                    "test.baidu.com",
                    "www.google.com",
                    "a.www.google.com",
                    "test.qq.com",
                    "test.test.test.qq.com",
                ],
            ),
            // TestDomainSetWildcardShadow
            (
                &["*.example.com", "dead.a.example.com"],
                &["a.example.com"],
                &["b.a.example.com"],
            ),
            (
                &[
                    "*.*.example.com",
                    "dead.*.a.example.com",
                    "dead.b.a.example.com",
                ],
                &["b.a.example.com"],
                &["a.example.com"],
            ),
            (
                &["*.*.*.example.com", "*.a.example.com"],
                &["b.c.a.example.com"],
                &["d.b.c.a.example.com"],
            ),
            // TestDomainSetCase
            (
                &["example.com", "EXAMPLE.COM", "+.mixed.example.org"],
                &["EXAMPLE.COM", "ExAmPlE.cOm", "WWW.MIXED.EXAMPLE.ORG"],
                &["EXAMPLE.NET"],
            ),
            // TestDomainSetUnicode
            (
                &["中文.example", "+.测试.cn"],
                &["中文.example", "www.测试.cn"],
                &["日本語.example"],
            ),
            // TestDomainSetOversizedKey
            (
                &["+.example.com"],
                &[long_hit.as_str()],
                &[long_miss.as_str()],
            ),
            // TestTrie_Wildcard
            (
                &[
                    "*.example.com",
                    "sub.*.example.com",
                    "*.dev",
                    ".org",
                    ".example.net",
                    ".apple.*",
                    "+.foo.com",
                    "+.stun.*.*",
                    "+.stun.*.*.*",
                    "+.stun.*.*.*.*",
                    "stun.l.google.com",
                ],
                &[
                    "sub.example.com",
                    "sub.foo.example.com",
                    "test.org",
                    "test.example.net",
                    "test.apple.com",
                    "test.foo.com",
                    "foo.com",
                    "global.stun.website.com",
                ],
                &["foo.sub.example.com", "foo.example.dev", "example.com"],
            ),
            // TestTrie_Boundary
            (&["*.dev"], &[], &["dev"]),
            // TestTrie_WildcardBoundary
            (&["+.*", "stun.*.*.*"], &["example.com"], &[]),
            // TestTrie_InvalidWildcardPlacement, consistency: a lone `*` is
            // any single-label name.
            (&["*"], &["com"], &["example.com"]),
            // Not in mihomo's tables, read off domain_set.go Has: a wildcard
            // never stands for an empty leftmost label.
            (
                &["*", "+.example.com", "*.example.org"],
                &[],
                &["", ".example.com", ".example.org"],
            ),
        ];
        for (patterns, hits, misses) in cases {
            let (set, trie) = both(patterns);
            for (names, matched) in [(hits, true), (misses, false)] {
                for name in *names {
                    assert_eq!(set.has(name), matched, "set {patterns:?}: {name:?}");
                    let found = trie.search(name).is_some();
                    assert_eq!(found, matched, "trie {patterns:?}: {name:?}");
                }
            }
        }
    }

    /// Random patterns and names over a tiny alphabet, so that nearly every
    /// name runs into several patterns. The trie, which works label by label,
    /// is the reference.
    #[test]
    fn set_and_trie_agree() {
        use rand::{rngs::StdRng, Rng, SeedableRng};

        let mut rng = StdRng::seed_from_u64(1);
        let labels = ["a", "b", "ab", "ba", "a-b", "测", "测试"];
        let mut matched = 0;
        for _ in 0..3000 {
            let patterns: Vec<String> = (0..rng.gen_range(1..12))
                .map(|_| {
                    let mut pattern: Vec<&str> = (0..rng.gen_range(1..5))
                        .map(|_| match rng.gen_range(0..4) {
                            0 => "*",
                            _ => labels[rng.gen_range(0..labels.len())],
                        })
                        .collect();
                    match rng.gen_range(0..4) {
                        0 => pattern.insert(0, "+"),
                        1 => pattern.insert(0, ""),
                        _ => {}
                    }
                    pattern.join(".")
                })
                .collect();
            let patterns: Vec<&str> = patterns.iter().map(String::as_str).collect();
            let (set, trie) = both(&patterns);
            for _ in 0..30 {
                let name: Vec<&str> = (0..rng.gen_range(1..6))
                    .map(|_| labels[rng.gen_range(0..labels.len())])
                    .collect();
                let name = name.join(".");
                let found = trie.search(&name).is_some();
                assert_eq!(set.has(&name), found, "{patterns:?}: {name:?}");
                matched += usize::from(found);
            }
        }
        assert!((20_000..70_000).contains(&matched), "{matched} matches");
    }

    /// A list long enough for its bit maps to span many select samples.
    #[test]
    fn long_lists_are_indexed_all_the_way() {
        let names: Vec<String> = (0..20_000)
            .map(|i| format!("h{i}.d{}.com", i % 97))
            .collect();
        let mut set = DomainSetBuilder::default();
        for name in &names {
            set.insert(name).unwrap();
        }
        let set = set.build();
        assert!(names.iter().all(|name| set.has(name)));
        assert!(!set.has("h20000.d18.com") && !set.has("h1.d2.com") && !set.has("d1.com"));
    }

    /// Regression: each wildcard took some of the stack, and a file may hold
    /// any number of them in a row. Running out of it ends the process.
    #[test]
    fn a_long_row_of_wildcards_is_followed() {
        let wildcards = 200_000;
        // Each node has one edge, but for the last.
        let bitmap = vec![0xaaaa_aaaa_aaaa_aaaa; wildcards / 32]
            .into_iter()
            .chain([1])
            .collect();
        let mut leaves = Vec::new();
        set_bit(&mut leaves, wildcards);
        let set = DomainSet::new(leaves, bitmap, vec![ANY_LABEL; wildcards]).unwrap();
        // The empty label at the end of the name is there for all of them.
        assert!(!set.has("example."));
        assert!(!set.has("example"));
    }

    /// Whatever a broken rule-set file holds, it is refused, or what comes of
    /// it can be searched: an index out of bounds would end the process.
    #[test]
    fn broken_tries_are_refused() {
        use rand::{rngs::StdRng, Rng, SeedableRng};

        let broken: [(&[u64], &[u64], &[u8], &str); 5] = [
            (&[0], &[0], b"x", "incomplete"),
            (&[0], &[], b"x", "incomplete"),
            // The root has no edge, so nothing leads to the second node.
            (&[0], &[0b11], b"x", "not a trie"),
            // More nodes, or more edges, than labels.
            (&[0], &[0b110], b"", "not a trie"),
            (&[0], &[0b1100], b"x", "not a trie"),
        ];
        for (leaves, bitmap, labels, reason) in broken {
            let error = DomainSet::new(leaves.into(), bitmap.into(), labels.into());
            assert!(
                error.unwrap_err().to_string().contains(reason),
                "{bitmap:?}"
            );
        }

        let (set, _) = both(&["+.example.com", "*.a.example.org", "b.org", "+.cn"]);
        let mut rng = StdRng::seed_from_u64(2);
        for _ in 0..50_000 {
            let mut leaves = set.leaves.clone();
            let mut bitmap = set.label_bitmap.clone();
            let mut labels = set.labels.clone();
            for _ in 0..rng.gen_range(1..4) {
                match rng.gen_range(0..5) {
                    0 => leaves.truncate(rng.gen_range(0..=leaves.len())),
                    1 => labels.truncate(rng.gen_range(0..=labels.len())),
                    2 if !labels.is_empty() => {
                        let at = rng.gen_range(0..labels.len());
                        labels[at] = [b'*', b'+', b'.', b'a', 0xff][rng.gen_range(0..5)];
                    }
                    _ => {
                        let at = rng.gen_range(0..bitmap.len());
                        bitmap[at] ^= 1 << rng.gen_range(0..64);
                    }
                }
            }
            if let Ok(set) = DomainSet::new(leaves, bitmap, labels) {
                for name in ["", ".", "x.example.com", "b.a.example.org", "测.cn"] {
                    set.has(name);
                }
            }
        }
    }
}
