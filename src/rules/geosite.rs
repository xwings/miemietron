//! GeoSite lists: domains that belong together, from GeoSite.dat.

use std::borrow::Cow;
use std::collections::BTreeSet;

use anyhow::Result;
use bytes::Bytes;
use regex::Regex;
use tracing::warn;

use super::dat::{Field, Fields, Lists};
use crate::common::domain_set::{DomainSet, DomainSetBuilder};

/// The lists that something refers to.
pub struct Sites(Lists<Site>);

impl Sites {
    /// Read the lists `wanted` from a GeoSite.dat.
    pub fn parse(content: Bytes, wanted: &BTreeSet<String>) -> Result<Self> {
        Lists::parse(&content, wanted, Site::parse).map(Self)
    }

    /// Whether `domain` is in the list `reference` stands for.
    pub fn matches(&self, domain: &str, reference: &str) -> bool {
        self.0.matches(reference, |site| site.has(domain))
    }

    /// The number of entries in a list.
    pub fn count(&self, reference: &str) -> usize {
        self.0.get(reference).map_or(0, |site| site.count)
    }
}

/// mihomo compat: component/geodata/router/condition.go
/// NewSuccinctMatcherGroup.
struct Site {
    domains: DomainSet,
    keywords: Vec<String>,
    patterns: Vec<Regex>,
    count: usize,
}

impl Site {
    /// Read the entries of a list that have all of `attributes`.
    fn parse(list: &[u8], attributes: &[String]) -> Result<Self> {
        let mut domains = DomainSetBuilder::default();
        let mut site = Self {
            domains: DomainSet::default(),
            keywords: Vec::new(),
            patterns: Vec::new(),
            count: 0,
        };
        for field in Fields(list) {
            let (2, Field::Bytes(entry)) = field? else {
                continue;
            };
            let entry = Entry::parse(entry)?;
            let has = |wanted| {
                entry
                    .attributes
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(wanted))
            };
            if !attributes.iter().all(|wanted| has(wanted)) {
                continue;
            }
            site.count += 1;
            let value = entry.value;
            let inserted = match entry.kind {
                1 => Regex::new(&value).map_err(Into::into).map(|pattern| {
                    site.patterns.push(pattern);
                }),
                2 => domains.insert(&format!("+.{value}")),
                3 => domains.insert(&value),
                _ => {
                    site.keywords.push(value.to_lowercase());
                    Ok(())
                }
            };
            // One entry that makes no sense must not cost the others.
            if let Err(e) = inserted {
                warn!("GeoSite: skip {value}: {e:#}");
            }
        }
        site.domains = domains.build();
        Ok(site)
    }

    fn has(&self, domain: &str) -> bool {
        let domain: Cow<'_, str> = match domain.bytes().any(|b| b.is_ascii_uppercase()) {
            true => domain.to_lowercase().into(),
            false => domain.into(),
        };
        self.domains.has(&domain)
            || self.keywords.iter().any(|word| domain.contains(word))
            || self.patterns.iter().any(|re| re.is_match(&domain))
    }
}

/// The message `Domain`.
#[derive(Default)]
struct Entry<'a> {
    /// 0 for a keyword, 1 for a pattern, 2 for a domain with all below it, 3
    /// for a name.
    kind: u64,
    value: Cow<'a, str>,
    attributes: Vec<Cow<'a, str>>,
}

impl<'a> Entry<'a> {
    fn parse(message: &'a [u8]) -> Result<Self> {
        let mut entry = Self::default();
        for field in Fields(message) {
            match field? {
                (1, Field::Number(kind)) => entry.kind = kind,
                (2, Field::Bytes(value)) => entry.value = String::from_utf8_lossy(value),
                (3, Field::Bytes(attribute)) => {
                    for field in Fields(attribute) {
                        if let (1, Field::Bytes(key)) = field? {
                            entry.attributes.push(String::from_utf8_lossy(key));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(entry)
    }
}

#[cfg(test)]
pub(super) mod test_support {
    use super::super::dat::test_support::{bytes, number};

    /// An entry of a list: its kind, its value and its attributes.
    pub fn entry(kind: u8, value: &str, attributes: &[&str]) -> Vec<u8> {
        let attributes = attributes.iter().flat_map(|key| {
            let is_set = number(2, 1);
            bytes(3, &[bytes(1, key.as_bytes()), is_set].concat())
        });
        // Zero is left out, as it is in the real files.
        let kind = if kind == 0 { vec![] } else { number(1, kind) };
        [kind, bytes(2, value.as_bytes()), attributes.collect()].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::super::dat::test_support::file;
    use super::test_support::entry;
    use super::*;

    fn sites(content: Vec<u8>, wanted: &[&str]) -> Sites {
        let wanted = wanted.iter().map(|name| name.to_string()).collect();
        Sites::parse(content.into(), &wanted).unwrap()
    }

    #[test]
    fn each_kind_of_entry_matches_its_way() {
        let entries = [
            entry(0, "google", &[]),
            entry(1, r"^cdn\d+\.example\.net$", &[]),
            entry(2, "baidu.com", &[]),
            entry(3, "www.qq.com", &[]),
        ];
        let sites = sites(
            file(&[("CN", &entries)]),
            &["cn", "CN", "!cn", "gone", "!gone"],
        );
        for (domain, is_in) in [
            ("www.google.co.jp", true),
            ("cdn12.example.net", true),
            ("CDN12.Example.Net", true),
            ("cdn.example.net", false),
            ("baidu.com", true),
            ("tieba.baidu.com", true),
            ("notbaidu.com", false),
            ("www.qq.com", true),
            ("a.www.qq.com", false),
            ("qq.com", false),
        ] {
            assert_eq!(sites.matches(domain, "cn"), is_in, "{domain}");
            assert_eq!(sites.matches(domain, "CN"), is_in, "{domain}");
            assert_eq!(sites.matches(domain, "!cn"), !is_in, "{domain}");
            // Whatever cannot be looked up matches nothing.
            for reference in ["gone", "!gone", "google"] {
                assert!(!sites.matches(domain, reference), "{domain} {reference}");
            }
        }
        let counts = ["cn", "!cn", "gone"].map(|reference| sites.count(reference));
        assert_eq!(counts, [4, 4, 0]);
    }

    /// mihomo compat: component/geodata/attr.go AttributeList.Match.
    #[test]
    fn attributes_choose_entries() {
        let entries = [
            entry(2, "ads.example", &["ads"]),
            entry(2, "both.example", &["ads", "cn"]),
            entry(2, "plain.example", &[]),
        ];
        let references = ["x", "x@ads", "x@ADS@cn", "!x@cn", "x@", "x@none"];
        let sites = sites(file(&[("x", &entries)]), &references);
        for (reference, expected) in [
            ("x", [true, true, true]),
            ("x@ads", [true, true, false]),
            ("x@ADS@cn", [false, true, false]),
            ("!x@cn", [true, false, true]),
            ("x@", [true, true, true]),
            ("x@none", [false, false, false]),
        ] {
            let found = ["ads.example", "both.example", "plain.example"]
                .map(|domain| sites.matches(domain, reference));
            assert_eq!(found, expected, "{reference}");
        }
        assert_eq!(sites.count("x@ads"), 2);
    }

    /// Regression: patterns were put in lower case, which makes `\D` a `\d`.
    #[test]
    fn patterns_stay_as_they_are() {
        let entries = [
            entry(1, r"^\D+\.example$", &[]),
            // Makes no sense, and costs only itself.
            entry(1, "(", &[]),
            entry(3, "a..b", &[]),
        ];
        let sites = sites(file(&[("x", &entries)]), &["x"]);
        assert!(sites.matches("abc.example", "x"));
        assert!(!sites.matches("123.example", "x"));
    }

    #[test]
    fn a_broken_list_is_an_error() {
        let wanted = BTreeSet::from(["x".to_string()]);
        let broken = file(&[("x", &[vec![2 << 3 | 2, 9, b'a']])]);
        assert!(Sites::parse(broken.into(), &wanted).is_err());
    }
}
