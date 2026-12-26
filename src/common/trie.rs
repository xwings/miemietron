//! Values keyed by domain pattern: `hosts` and `nameserver-policy`.

use std::collections::HashMap;

use anyhow::Result;

/// Label of the node standing for any non-empty run of further labels.
const SUBDOMAINS: &str = "+";
/// Label of the node standing for exactly one label.
const ANY_LABEL: &str = "*";

/// Domain patterns matched label by label, with the semantics of mihomo's
/// `trie.DomainTrie` (component/trie/domain.go):
/// - names compare case-insensitively;
/// - `*` stands for exactly one label, wherever it sits (`time.*.com`);
/// - a leading `+.` matches the rest of the pattern and every subdomain of it;
/// - a leading `.` matches subdomains only;
/// - of several matching patterns, the most specific one wins: at each label
///   the literal one before `*`, `*` before the subdomain wildcards.
///
/// Patterns without a value fit a [`DomainSet`](super::domain_set::DomainSet).
pub struct DomainTrie<T> {
    /// Child nodes by label, walked from the top-level label down.
    children: HashMap<String, DomainTrie<T>>,
    /// The value of the pattern that ends at this node.
    value: Option<T>,
}

impl<T> Default for DomainTrie<T> {
    fn default() -> Self {
        Self {
            children: HashMap::new(),
            value: None,
        }
    }
}

impl<T: Clone> DomainTrie<T> {
    pub fn insert(&mut self, pattern: &str, value: T) -> Result<()> {
        for path in pattern_paths(pattern)? {
            let mut node = &mut *self;
            for label in path.into_iter().rev() {
                node = node.children.entry(label).or_default();
            }
            node.value = Some(value.clone());
        }
        Ok(())
    }
}

impl<T> DomainTrie<T> {
    /// The value of the most specific pattern matching `domain`.
    ///
    /// mihomo compat: domain.go DomainTrie.Search.
    pub fn search(&self, domain: &str) -> Option<&T> {
        let domain = domain.to_lowercase();
        let labels: Vec<&str> = domain.split('.').collect();
        self.search_labels(&labels)
    }

    fn search_labels(&self, labels: &[&str]) -> Option<&T> {
        let Some((label, rest)) = labels.split_last() else {
            return self.value.as_ref();
        };
        if let Some(value) = self
            .children
            .get(*label)
            .and_then(|node| node.search_labels(rest))
        {
            return Some(value);
        }
        // An empty leftmost label (the empty name, a leading dot) leaves
        // nothing for a wildcard to stand for.
        if rest.is_empty() && label.is_empty() {
            return None;
        }
        self.children
            .get(ANY_LABEL)
            .and_then(|node| node.search_labels(rest))
            .or_else(|| self.children.get(SUBDOMAINS)?.value.as_ref())
    }
}

/// The label paths a pattern stands for: `+.example.com` is the name itself
/// and everything below it, `.example.com` only the latter.
///
/// mihomo compat: domain.go DomainTrie.Insert, domain_set.go
/// DomainSetBuilder.Insert.
pub(super) fn pattern_paths(pattern: &str) -> Result<Vec<Vec<String>>> {
    let mut labels = valid_and_split_domain(pattern)?;
    if labels[0] == SUBDOMAINS {
        return Ok(vec![labels[1..].to_vec(), labels]);
    }
    if labels[0].is_empty() {
        labels[0] = SUBDOMAINS.to_string();
    }
    Ok(vec![labels])
}

/// Lower-case a domain pattern and split it into labels, rejecting a
/// malformed one.
///
/// mihomo compat: component/trie/domain.go ValidAndSplitDomain, error texts
/// included.
fn valid_and_split_domain(domain: &str) -> Result<Vec<String>> {
    let invalid = |reason: String| anyhow::anyhow!("invalid domain {domain:?}: {reason}");
    if domain.is_empty() {
        return Err(invalid("domain is empty".into()));
    }
    if domain.ends_with('.') {
        return Err(invalid("trailing dot is not allowed".into()));
    }
    if domain.starts_with(char::is_whitespace) {
        return Err(invalid("leading whitespace is not allowed".into()));
    }
    if domain.ends_with(char::is_whitespace) {
        return Err(invalid("trailing whitespace is not allowed".into()));
    }

    let labels: Vec<String> = domain
        .to_lowercase()
        .split('.')
        .map(str::to_string)
        .collect();
    // An empty first label is the ".example.com" form; any other is a typo.
    if let Some(i) = labels.iter().skip(1).position(String::is_empty) {
        return Err(invalid(format!("label {} is empty", i + 2)));
    }
    for (i, label) in labels.iter().enumerate() {
        if label.contains('+') {
            if label != "+" {
                return Err(invalid(format!(
                    "\"+\" wildcard must occupy the entire label {}",
                    i + 1
                )));
            }
            if i != 0 {
                return Err(invalid(
                    "\"+\" wildcard is only allowed in the first label".into(),
                ));
            }
            if labels.len() == 1 {
                return Err(invalid(
                    "\"+\" wildcard must be followed by another label".into(),
                ));
            }
        }
        if label.contains('*') && label != "*" {
            return Err(invalid(format!(
                "\"*\" wildcard must occupy the entire label {}",
                i + 1
            )));
        }
    }
    Ok(labels)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// mihomo compat: component/trie/domain_test.go
    /// TestTrie_InvalidWildcardPlacement, TestTrie_ValidAndSplitDomain and
    /// TestTrie_Boundary — the rejected patterns and why.
    #[test]
    fn invalid_patterns_are_rejected_like_mihomo() {
        for valid in [
            "+.example.com",
            "*.example.com",
            "+.*",
            "stun.*.*.*",
            "*",
            "a.*",
            "*.a",
        ] {
            assert!(
                valid_and_split_domain(valid).is_ok(),
                "should accept {valid:?}"
            );
        }
        assert_eq!(
            valid_and_split_domain("GOOGLE.COM").unwrap(),
            ["google", "com"]
        );
        assert_eq!(
            valid_and_split_domain("Mijia Cloud").unwrap(),
            ["mijia cloud"]
        );

        for (domain, reason) in [
            (
                "stun.+",
                "\"+\" wildcard is only allowed in the first label",
            ),
            ("a.+.b", "\"+\" wildcard is only allowed in the first label"),
            ("a.+", "\"+\" wildcard is only allowed in the first label"),
            ("+", "\"+\" wildcard must be followed by another label"),
            (
                "+.+.com",
                "\"+\" wildcard is only allowed in the first label",
            ),
            ("a+b.com", "\"+\" wildcard must occupy the entire label 1"),
            ("a*b.com", "\"*\" wildcard must occupy the entire label 1"),
            ("*a.com", "\"*\" wildcard must occupy the entire label 1"),
            ("a*.com", "\"*\" wildcard must occupy the entire label 1"),
            ("", "domain is empty"),
            ("example.com.", "trailing dot is not allowed"),
            (".", "trailing dot is not allowed"),
            (" example.com", "leading whitespace is not allowed"),
            ("example.com ", "trailing whitespace is not allowed"),
            ("A..COM", "label 2 is empty"),
            ("..dev", "label 2 is empty"),
        ] {
            let err = valid_and_split_domain(domain).unwrap_err().to_string();
            assert_eq!(err, format!("invalid domain {domain:?}: {reason}"));
        }
    }

    /// mihomo compat: domain.go DomainTrie.Search — "Priority as: 1. static
    /// part, 2. wildcard domain, 3. dot wildcard domain", whatever the order
    /// the patterns came in.
    #[test]
    fn most_specific_pattern_wins() {
        let mut trie = DomainTrie::default();
        for pattern in [
            "+.example.com",
            "*.example.com",
            "www.example.com",
            "+.cdn.example.com",
        ] {
            trie.insert(pattern, pattern).unwrap();
        }
        for (name, winner) in [
            ("www.example.com", Some("www.example.com")),
            ("api.example.com", Some("*.example.com")),
            ("a.b.example.com", Some("+.example.com")),
            ("example.com", Some("+.example.com")),
            ("img.cdn.example.com", Some("+.cdn.example.com")),
            ("example.org", None),
        ] {
            assert_eq!(trie.search(name).copied(), winner, "{name}");
        }
    }
}
