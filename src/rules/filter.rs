//! Lists of domains and addresses in options other than `rules`. Besides
//! patterns and networks they may name lists: of the geo databases, and of the
//! rule providers.

use std::net::IpAddr;

use anyhow::{anyhow, Result};
use ipnet::IpNet;

use super::geodata::Lookups;
use super::provider::Behavior;
use super::RuleEngine;
use crate::common::cidr::{parse_prefix, IpCidrSet};
use crate::common::domain_set::{DomainSet, DomainSetBuilder};

/// One entry of a list of domains.
///
/// mihomo compat: config/config.go parseDomain.
pub enum FilterEntry<'a> {
    Geosite(Vec<&'a str>),
    RuleSet(Vec<&'a str>),
    Domain(&'a str),
}

impl<'a> FilterEntry<'a> {
    pub fn parse(entry: &'a str) -> Self {
        if let Some(names) = names_of_lists(entry, "geosite:") {
            Self::Geosite(names)
        } else if let Some(names) = names_of_lists(entry, "rule-set:") {
            Self::RuleSet(names)
        } else {
            Self::Domain(entry)
        }
    }
}

/// The names in an entry like `geosite:cn,private`.
///
/// mihomo compat: config/config.go parseDomain, parseIPCIDR — the case of the
/// prefix does not matter, and what follows a second `:` is not read.
fn names_of_lists<'a>(entry: &'a str, prefix: &str) -> Option<Vec<&'a str>> {
    let start = entry.get(..prefix.len())?;
    let names = entry.split(':').nth(1)?;
    start
        .eq_ignore_ascii_case(prefix)
        .then(|| names.split(',').collect())
}

/// Domains by pattern, by `geosite:` and by `rule-set:`.
#[derive(Default)]
pub struct DomainFilter {
    patterns: DomainSet,
    sites: Vec<String>,
    rule_sets: Vec<String>,
}

impl DomainFilter {
    /// Read the entries of `option`.
    ///
    /// mihomo compat: config/config.go parseDomain.
    pub fn new(option: &str, entries: &[String], rules: &RuleEngine) -> Result<Self> {
        let mut filter = Self::default();
        let mut patterns = DomainSetBuilder::default();
        for (idx, entry) in entries.iter().enumerate() {
            match FilterEntry::parse(entry) {
                FilterEntry::Geosite(names) => {
                    let names = names.into_iter().map(str::to_lowercase);
                    filter.sites.extend(names);
                }
                FilterEntry::RuleSet(names) => {
                    for name in names {
                        rules
                            .check_rule_set(name, Behavior::Domain)
                            .map_err(|e| anyhow!("{option}[{idx}] {entry:?}: {e}"))?;
                        filter.rule_sets.push(name.to_string());
                    }
                }
                FilterEntry::Domain(pattern) => patterns
                    .insert(pattern)
                    .map_err(|e| anyhow!("{option}[{idx}]: {e}"))?,
            }
        }
        filter.patterns = patterns.build();
        Ok(filter)
    }

    pub fn contains(&self, domain: &str, rules: &RuleEngine) -> bool {
        let is_in_site = |site: &String| rules.geodata().is_in_site(domain, site);
        let is_in_rule_set = |name: &String| rules.provider_domain_match(name, domain);
        self.patterns.has(domain)
            || self.sites.iter().any(is_in_site)
            || self.rule_sets.iter().any(is_in_rule_set)
    }

    /// Add what it looks up in the geo databases.
    pub fn add_lookups(&self, lookups: &mut Lookups) {
        lookups.sites.extend(self.sites.iter().cloned());
    }
}

/// Addresses by network, by `geoip:` and by `rule-set:`.
#[derive(Default)]
pub struct AddressFilter {
    networks: IpCidrSet,
    countries: Vec<String>,
    rule_sets: Vec<String>,
}

impl AddressFilter {
    /// mihomo compat: config/config.go parseIPCIDR.
    pub fn new(entries: &[String], rules: &RuleEngine) -> Result<Self> {
        let mut filter = Self::default();
        let mut networks: Vec<IpNet> = Vec::new();
        for entry in entries {
            if let Some(names) = names_of_lists(entry, "geoip:") {
                let names = names.into_iter().map(str::to_lowercase);
                filter.countries.extend(names);
            } else if let Some(names) = names_of_lists(entry, "rule-set:") {
                for name in names {
                    rules.check_rule_set(name, Behavior::IpCidr)?;
                    filter.rule_sets.push(name.to_string());
                }
            } else {
                networks.push(parse_prefix(entry)?);
            }
        }
        filter.networks = networks.into_iter().collect();
        Ok(filter)
    }

    pub fn contains(&self, ip: IpAddr, rules: &RuleEngine) -> bool {
        let is_in_country = |country: &String| rules.is_in_country(&ip, country);
        let is_in_rule_set = |name: &String| rules.provider_address_match(name, ip);
        self.networks.contains(ip)
            || self.countries.iter().any(is_in_country)
            || self.rule_sets.iter().any(is_in_rule_set)
    }

    /// Add what it looks up in the geo databases.
    pub fn add_lookups(&self, lookups: &mut Lookups) {
        let countries = self.countries.iter().filter(|country| *country != "lan");
        lookups.countries.extend(countries.cloned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// mihomo compat: config.go parseDomain — `geosite:` / `rule-set:` are
    /// recognised in any case and name comma-separated lists; such entries
    /// are no domain patterns.
    #[test]
    fn filter_entry_prefixes_and_comma_lists() {
        let names = |entry| match FilterEntry::parse(entry) {
            FilterEntry::Geosite(names) => ("geosite", names),
            FilterEntry::RuleSet(names) => ("rule-set", names),
            FilterEntry::Domain(pattern) => ("domain", vec![pattern]),
        };
        assert_eq!(names("geosite:cn"), ("geosite", vec!["cn"]));
        assert_eq!(
            names("GEOSITE:cn,private"),
            ("geosite", vec!["cn", "private"])
        );
        assert_eq!(names("Rule-Set:a,B"), ("rule-set", vec!["a", "B"]));
        assert_eq!(names("geosite:cn:x"), ("geosite", vec!["cn"]));
        assert_eq!(
            names("geosite.example.com"),
            ("domain", vec!["geosite.example.com"])
        );
    }
}
