//! What the `sniffer` options say: which connections are looked into for a
//! host, and which hosts are taken from them.
//!
//! mihomo compat: config/config.go parseSniffer, component/sniffer/dispatcher.go.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, bail, Result};
use tracing::warn;

use super::is_domain_name;
use crate::common::ranges;
use crate::config::SnifferConfig;
use crate::rules::filter::{AddressFilter, DomainFilter};
use crate::rules::geodata::Lookups;
use crate::rules::RuleEngine;

/// The protocols whose first bytes name a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tls,
    Http,
    Quic,
}

impl Protocol {
    /// mihomo compat: constant/sniffer/sniffer.go `List`.
    fn by_name(name: &str) -> Result<Self> {
        match name.to_ascii_uppercase().as_str() {
            "TLS" => Ok(Self::Tls),
            "HTTP" => Ok(Self::Http),
            "QUIC" => Ok(Self::Quic),
            _ => bail!("not find the sniffer[{name}]"),
        }
    }

    /// The one that TCP data, which is not empty, may be of.
    pub fn of_stream(data: &[u8]) -> Self {
        match data.first() {
            Some(0x16) => Self::Tls,
            _ => Self::Http,
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Tls | Self::Quic => 443,
        }
    }
}

struct Sniffing {
    protocol: Protocol,
    ports: Vec<(u16, u16)>,
    /// Whether the host found becomes the destination.
    replaces: bool,
}

impl Sniffing {
    fn new(name: &str, ports: &[String], replaces: bool) -> Result<Self> {
        let mut ports = ranges_of(ports)?;
        let protocol = Protocol::by_name(name)?;
        if ports.is_empty() {
            let port = protocol.default_port();
            ports.push((port, port));
        }
        Ok(Self {
            protocol,
            ports,
            replaces,
        })
    }
}

fn ranges_of(ports: &[String]) -> Result<Vec<(u16, u16)>> {
    ranges::parse_list(ports.iter().map(String::as_str), |port| port as u16)
}

pub struct Policy {
    /// To look up the lists that the filters name.
    rules: Arc<RuleEngine>,
    protocols: Vec<Sniffing>,
    force_domain: DomainFilter,
    skip_domain: DomainFilter,
    skip_src_address: AddressFilter,
    skip_dst_address: AddressFilter,
    /// Sniff connections to an address that is known for a name.
    pub force_dns_mapping: bool,
    /// Sniff connections to any other address.
    pub parse_pure_ip: bool,
}

impl Policy {
    pub fn new(config: &SnifferConfig, rules: &Arc<RuleEngine>) -> Result<Self> {
        let mut protocols = Vec::new();
        let replaces = config.override_destination;
        for (name, options) in &config.sniff {
            let replaces = options.override_destination.unwrap_or(replaces);
            protocols.push(Sniffing::new(name, &options.ports, replaces)?);
        }
        // The older way to say it.
        if config.sniff.is_empty() {
            if config.enable && !config.sniffing.is_empty() {
                warn!("Deprecated: Use Sniff instead");
            }
            ranges_of(&config.port_whitelist)?;
            for name in &config.sniffing {
                protocols.push(Sniffing::new(name, &config.port_whitelist, replaces)?);
            }
        }
        if !config.enable {
            protocols.clear();
        }

        let addresses = |option: &str, entries: &[String]| {
            AddressFilter::new(entries, rules).map_err(|e| anyhow!("error in {option}, error:{e}"))
        };
        Ok(Self {
            protocols,
            force_domain: DomainFilter::new("sniffer.force-domain", &config.force_domain, rules)?,
            skip_src_address: addresses("skip-src-address", &config.skip_src_address)?,
            skip_dst_address: addresses("skip-dst-address", &config.skip_dst_address)?,
            skip_domain: DomainFilter::new("sniffer.skip-domain", &config.skip_domain, rules)?,
            force_dns_mapping: config.force_dns_mapping,
            parse_pure_ip: config.parse_pure_ip,
            rules: rules.clone(),
        })
    }

    /// Whether a host found in `protocol` at `port` becomes the destination;
    /// `None` if none is looked for there.
    pub fn replaces(&self, protocol: Protocol, port: u16) -> Option<bool> {
        let mut protocols = self.protocols.iter();
        let sniffing = protocols.find(|sniffing| sniffing.protocol == protocol)?;
        ranges::contains(&sniffing.ports, port).then_some(sniffing.replaces)
    }

    /// Whether the first bytes of TCP connections to `port` are of interest.
    pub fn sniffs_streams(&self, port: u16) -> bool {
        let mut protocols = [Protocol::Tls, Protocol::Http].into_iter();
        protocols.any(|protocol| self.replaces(protocol, port).is_some())
    }

    /// Whether connections from `src`, or to `dst`, are left alone.
    pub fn skips(&self, src: Option<IpAddr>, dst: Option<IpAddr>) -> bool {
        dst.is_some_and(|dst| self.skip_dst_address.contains(dst, &self.rules))
            || src.is_some_and(|src| self.skip_src_address.contains(src, &self.rules))
    }

    /// Whether connections to `host` are sniffed though the host is known, and
    /// however often that was in vain.
    pub fn insists_on(&self, host: &str) -> bool {
        self.force_domain.contains(host, &self.rules)
    }

    /// Whether `host`, as found in a connection, is to be believed.
    ///
    /// mihomo compat: dispatcher.go domainCanReplace; the sniffers have no use
    /// for an address.
    pub fn accepts(&self, host: &str) -> bool {
        is_domain_name(host)
            && host.parse::<IpAddr>().is_err()
            && !self.skip_domain.contains(host, &self.rules)
    }

    /// Add what the filters look up in the geo databases.
    pub fn add_lookups(&self, lookups: &mut Lookups) {
        for domains in [&self.force_domain, &self.skip_domain] {
            domains.add_lookups(lookups);
        }
        for addresses in [&self.skip_src_address, &self.skip_dst_address] {
            addresses.add_lookups(lookups);
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::Path;

    use super::*;
    use crate::config::MiemieConfig;

    /// The policy of a config whose lists are in `home`.
    pub(crate) fn policy_in(home: &Path, yaml: &str) -> Result<Policy> {
        let config = MiemieConfig::parse_str(yaml)?;
        let rules = Arc::new(RuleEngine::from_config(&config, home)?);
        Policy::new(&config.sniffer.unwrap_or_default(), &rules)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::test_support::policy_in;
    use super::*;
    use crate::rules::test_support::geosite;

    const LISTS: &str = "rule-providers:
  names: {type: inline, behavior: domain, payload: [+.listed.example]}
  nets: {type: inline, behavior: ipcidr, payload: [192.0.2.0/24]}
  mixed: {type: inline, behavior: classical, payload: ['DOMAIN-KEYWORD,mix', 'IP-CIDR,203.0.113.0/24']}
";

    /// The policy of these options, which may name the lists above.
    fn policy(options: &str) -> Result<Policy> {
        let home = Path::new("/nonexistent");
        policy_in(
            home,
            &format!("{LISTS}sniffer: {{enable: true, {options}}}\n"),
        )
    }

    #[test]
    fn protocols_own_their_ports_and_override_policy() {
        use Protocol::*;
        let sniff = policy("sniff: {hTtP: {}, TLS: {ports: [443, 8443], override-destination: false}, QUIC: {ports: [443, 8000-8100, 9100-9000]}}").unwrap();
        for (protocol, port, replaces) in [
            (Http, 80, Some(true)),
            (Http, 443, None),
            (Tls, 443, Some(false)),
            (Tls, 8443, Some(false)),
            (Quic, 443, Some(true)),
            (Quic, 8050, Some(true)),
            (Quic, 9050, Some(true)),
            (Quic, 8101, None),
        ] {
            assert_eq!(
                sniff.replaces(protocol, port),
                replaces,
                "{protocol:?} {port}"
            );
        }
        assert!(sniff.sniffs_streams(80) && sniff.sniffs_streams(8443));
        assert!(!sniff.sniffs_streams(8050));

        let default_ports = policy("sniff: {TLS: {}, QUIC: {ports: ['']}}").unwrap();
        assert_eq!(default_ports.replaces(Tls, 443), Some(true));
        assert_eq!(default_ports.replaces(Quic, 443), Some(true));
        assert_eq!(default_ports.replaces(Quic, 80), None);

        let nothing = [
            policy("override-destination: true"),
            policy_in(Path::new("/nonexistent"), "sniffer: {sniff: {TLS: {}}}"),
            policy_in(Path::new("/nonexistent"), "{}"),
        ];
        for policy in nothing {
            assert!(!policy.unwrap().sniffs_streams(443));
        }
    }

    /// Regression: this way to say it had no effect.
    ///
    /// mihomo compat: config.go parseSniffer, "Deprecated: Use Sniff instead".
    #[test]
    fn protocols_may_be_given_the_older_way() {
        use Protocol::*;
        let older =
            "sniffing: [tls, http], port-whitelist: [443, 80-90], override-destination: false";
        let sniff = policy(older).unwrap();
        for (protocol, port, replaces) in [
            (Tls, 443, Some(false)),
            (Tls, 85, Some(false)),
            (Http, 443, Some(false)),
            (Http, 8080, None),
            (Quic, 443, None),
        ] {
            assert_eq!(
                sniff.replaces(protocol, port),
                replaces,
                "{protocol:?} {port}"
            );
        }
        let sniff = policy("sniffing: [tls]").unwrap();
        assert!(sniff.sniffs_streams(443) && !sniff.sniffs_streams(80));
        // Both ways at once: the newer one counts.
        let sniff = policy(&format!("{older}, sniff: {{QUIC: {{}}}}")).unwrap();
        assert_eq!(sniff.replaces(Tls, 443), None);
        assert_eq!(sniff.replaces(Quic, 443), Some(false));
    }

    /// mihomo compat: config.go parseSniffer, parseDomain, parseIPCIDR.
    #[test]
    fn options_that_make_no_sense_are_refused() {
        for (options, expected) in [
            ("sniff: {SMTP: {}}", "not find the sniffer[SMTP]"),
            ("sniffing: [smtp]", "not find the sniffer[smtp]"),
            ("sniff: {TLS: {ports: [443, x]}}", "invalid range: x"),
            ("sniff: {TLS: {ports: [-1]}}", "invalid range: -1"),
            ("port-whitelist: [x]", "invalid range: x"),
            (
                "force-domain: [a.example, 'a..b']",
                "sniffer.force-domain[1]: invalid domain \"a..b\": label 2 is empty",
            ),
            (
                "skip-domain: ['rule-set:names,gone']",
                "sniffer.skip-domain[0] \"rule-set:names,gone\": not found rule-set: gone",
            ),
            (
                "force-domain: ['rule-set:nets']",
                "sniffer.force-domain[0] \"rule-set:nets\": rule provider type error, expect domain,actual IPCIDR",
            ),
            (
                "skip-src-address: ['rule-set:names']",
                "error in skip-src-address, error:rule provider type error, expect ipcidr,actual Domain",
            ),
            (
                "skip-dst-address: [10.0.0.1]",
                "error in skip-dst-address, error:invalid prefix: 10.0.0.1",
            ),
        ] {
            let error = policy(options).err().expect(options);
            assert_eq!(error.to_string(), expected);
        }
    }

    /// Regression: entries that name lists had no effect, and `*.` stood for
    /// any number of labels.
    ///
    /// mihomo compat: dispatcher.go forceSniff, domainCanReplace.
    #[tokio::test]
    async fn hosts_go_by_patterns_and_lists() {
        let home = tempfile::tempdir().unwrap();
        let sites = geosite(&[("CN", "cn.example"), ("ADS", "ads.example")]);
        std::fs::write(home.path().join("GeoSite.dat"), sites).unwrap();
        let options = "force-domain: ['+.forced.example', 'geosite:CN', 'RULE-SET:names,mixed'], skip-domain: ['*.skipped.example', Mijia Cloud, 'geosite:ads']";
        let policy = policy_in(home.path(), &format!("{LISTS}sniffer: {{{options}}}\n")).unwrap();
        let mut lookups = Lookups::default();
        policy.add_lookups(&mut lookups);
        assert!(lookups.sites.iter().eq(["ads", "cn"]));
        policy.rules.load_geodata(lookups, None).await;

        for (host, insists) in [
            ("forced.example", true),
            ("www.Forced.example", true),
            ("www.cn.example", true),
            ("a.listed.example", true),
            ("mix.example", true),
            ("ads.example", false),
        ] {
            assert_eq!(policy.insists_on(host), insists, "{host}");
        }
        for (host, accepts) in [
            ("a.example", true),
            ("a.Skipped.example", false),
            ("skipped.example", true),
            ("a.b.skipped.example", true),
            ("www.ads.example", false),
            ("Mijia Cloud", false),
            ("192.0.2.1", false),
            ("", false),
            (".", false),
        ] {
            assert_eq!(policy.accepts(host), accepts, "{host}");
        }
    }

    /// Regression: these options had no effect.
    ///
    /// mihomo compat: dispatcher.go shouldOverride.
    #[test]
    fn some_addresses_are_left_alone() {
        let policy = policy("skip-src-address: [10.0.0.0/8, 'GeoIP:LAN,cn'], skip-dst-address: ['rule-set:nets,mixed', '2001:db8::/32']").unwrap();
        let mut lookups = Lookups::default();
        policy.add_lookups(&mut lookups);
        assert!(lookups.countries.iter().eq(["cn"]));
        for (src, dst, skips) in [
            ("10.1.1.1", "", true),
            ("192.168.1.1", "", true),
            ("8.8.8.8", "", false),
            ("", "", false),
            ("8.8.8.8", "10.1.1.1", false),
            ("8.8.8.8", "192.0.2.9", true),
            ("8.8.8.8", "203.0.113.9", true),
            ("192.0.2.9", "8.8.8.8", false),
            ("2001:db9::1", "2001:db8::1", true),
        ] {
            let skipped = policy.skips(src.parse().ok(), dst.parse().ok());
            assert_eq!(skipped, skips, "{src} -> {dst}");
        }
    }
}
