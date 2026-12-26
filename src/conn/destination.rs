//! What is known of where a connection goes.
//!
//! mihomo compat: the destination half of constant/metadata.go `Metadata`, as
//! tunnel.go and component/sniffer/dispatcher.go fill it in.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{anyhow, Result};
use rand::seq::SliceRandom;

use crate::common::addr::Address;
use crate::dns::hosts::Host;
use crate::dns::DnsResolver;
use crate::proxy::OutboundHandler;
use crate::sniffer::Policy;

/// How the host and the address of a [`Destination`] belong together.
///
/// mihomo compat: constant/dns.go `DNSMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsMode {
    /// The host, if any, is what the client or the sniffer said.
    Normal,
    /// The client was given a fake IP for the host.
    FakeIp,
    /// The client was given the address when it looked up the host.
    Mapping,
    /// `hosts` pins the host to the address.
    Hosts,
}

impl DnsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::FakeIp => "fake-ip",
            Self::Mapping => "redir-host",
            Self::Hosts => "hosts",
        }
    }
}

/// The destination of a connection. At least one of `host` and `ip` is set.
#[derive(Debug, Clone)]
pub struct Destination {
    pub host: Option<String>,
    /// A real address. A fake IP stays here only while its host is unknown.
    pub ip: Option<IpAddr>,
    pub port: u16,
    /// The host the client's first bytes name. Domain rules look at it
    /// instead of `host`.
    pub sniff_host: Option<String>,
    pub dns_mode: DnsMode,
}

impl Destination {
    /// The destination as the client put it: `host` if it gave a name, else
    /// the address.
    pub fn new(addr: SocketAddr, host: Option<String>) -> Self {
        Self {
            ip: host.is_none().then(|| addr.ip().to_canonical()),
            host,
            port: addr.port(),
            sniff_host: None,
            dns_mode: DnsMode::Normal,
        }
    }

    /// The destination of a connection the core makes to `address`.
    pub fn of(address: &Address) -> Self {
        match address {
            Address::Ip(addr) => Self::new(*addr, None),
            Address::Domain(host, port) => {
                Self::new((Ipv4Addr::UNSPECIFIED, *port).into(), Some(host.clone()))
            }
        }
    }

    /// Recover the name the client had looked up from the address it uses, or
    /// follow the `hosts` alias of the name it gave.
    ///
    /// mihomo compat: tunnel.go preHandleMetadata.
    pub fn recover_host(&mut self, dns: &DnsResolver) -> Result<()> {
        if let Some(host) = &self.host {
            if let Some(alias) = dns.hosts().alias(host) {
                self.host = Some(alias.to_string());
            }
            return Ok(());
        }
        let Some(ip) = self.ip else {
            return Ok(());
        };
        let is_fake = dns.is_fake_ip(&ip);
        let Some(host) = dns.reverse_lookup(&ip) else {
            if is_fake {
                return Err(anyhow!("fake DNS record {ip} missing"));
            }
            return Ok(());
        };
        if is_fake {
            self.host = Some(host);
            self.ip = None;
            self.dns_mode = DnsMode::FakeIp;
            return Ok(());
        }
        self.dns_mode = DnsMode::Mapping;
        self.host = Some(match dns.hosts().search(&host) {
            Some(Host::Ips(ips)) => {
                self.ip = ips.choose(&mut rand::thread_rng()).copied();
                host
            }
            Some(Host::Alias(target)) => target,
            None => host,
        });
        Ok(())
    }

    /// Whether the first bytes of the client at `src` are worth looking at for
    /// a host.
    ///
    /// mihomo compat: dispatcher.go shouldOverride.
    pub fn wants_sniffing(&self, src: Option<IpAddr>, policy: &Policy) -> bool {
        if policy.skips(src, self.ip) {
            return false;
        }
        match &self.host {
            None => policy.parse_pure_ip,
            Some(host) => {
                (self.dns_mode == DnsMode::Mapping && policy.force_dns_mapping)
                    || policy.insists_on(host)
            }
        }
    }

    /// Record the host the sniffer found. It always counts for domain rules;
    /// `replace` (`override-destination`) makes it the destination as well.
    ///
    /// mihomo compat: dispatcher.go replaceDomain.
    pub fn sniffed(&mut self, host: String, replace: bool) {
        if replace {
            self.host = Some(host.clone());
            self.ip = None;
        }
        self.sniff_host = Some(host);
        self.dns_mode = DnsMode::Normal;
    }

    /// Set the address `hosts` pins the host to, for the rules and the dial. A
    /// fake IP written there is no address to go to and is ignored.
    ///
    /// mihomo compat: tunnel.go resolveMetadata, handleTCPConn.
    pub fn apply_hosts(&mut self, dns: &DnsResolver) {
        let ip = self
            .host
            .as_deref()
            .and_then(|host| dns.hosts().ips(host))
            .and_then(|ips| ips.choose(&mut rand::thread_rng()).copied())
            .filter(|ip| !dns.is_fake_ip(ip));
        if ip.is_some() {
            self.ip = ip;
            self.dns_mode = DnsMode::Hosts;
        }
    }

    /// What an outbound is asked to connect a stream to: the host, which is
    /// for the outbound to resolve, unless `hosts` pins it.
    ///
    /// mihomo compat: tunnel.go handleTCPConn.
    pub fn stream_target(&self) -> Address {
        match (&self.host, self.ip) {
            (Some(host), ip) if ip.is_none() || self.dns_mode != DnsMode::Hosts => {
                Address::domain(host, self.port)
            }
            (_, ip) => Address::ip(SocketAddr::new(
                ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into()),
                self.port,
            )),
        }
    }

    /// The address datagrams go to. One the client had from its own lookup is
    /// used as it is (metadata.go `Pure`); a host is for `outbound` to resolve.
    ///
    /// mihomo compat: tunnel/connection.go processPacket, and the adapters'
    /// ListenPacketContext.
    pub async fn datagram_target(
        &self,
        outbound: &dyn OutboundHandler,
        dns: &DnsResolver,
    ) -> Result<SocketAddr> {
        let belongs_to_host = matches!(self.dns_mode, DnsMode::Mapping | DnsMode::Hosts);
        let ip = match (&self.host, self.ip) {
            (Some(host), ip) if ip.is_none() || !belongs_to_host => {
                outbound.resolve_udp(host, ip, dns).await?
            }
            (_, ip) => ip.ok_or_else(|| anyhow!("udp addr invalid"))?,
        };
        Ok(SocketAddr::new(ip, self.port))
    }
}

/// What the client asked for, by name when there is one.
///
/// mihomo compat: metadata.go RemoteAddress.
impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.host, self.ip) {
            (Some(host), _) => write!(f, "{host}:{}", self.port),
            (None, Some(ip)) => write!(f, "{}", SocketAddr::new(ip, self.port)),
            (None, None) => write!(f, "<nil>:{}", self.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DnsConfig;
    use crate::dns::process_dns_query;
    use crate::dns::upstream::test_support::counting_nameserver;
    use crate::proxy::direct::DirectOutbound;
    use crate::proxy::vless::VlessOutbound;
    use crate::sniffer::test_support::policy_in;

    /// A resolver over a YAML `dns` section, which is turned on, and `hosts`.
    async fn resolver(dns: &str, hosts: &str) -> DnsResolver {
        let config = DnsConfig {
            enable: true,
            ..serde_yaml::from_str(dns).unwrap()
        };
        DnsResolver::with_hosts(&config, &serde_yaml::from_str(hosts).unwrap())
            .await
            .unwrap()
    }

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    /// The destination of a client that uses `address`, with the host
    /// recovered.
    fn by_address(address: &str, dns: &DnsResolver) -> Destination {
        let mut destination = Destination::new(address.parse().unwrap(), None);
        destination.recover_host(dns).unwrap();
        destination
    }

    /// The destination of a client that gave the name `host`.
    fn by_name(host: &str, dns: &DnsResolver) -> Destination {
        let unspecified = "0.0.0.0:443".parse().unwrap();
        let mut destination = Destination::new(unspecified, Some(host.to_string()));
        destination.recover_host(dns).unwrap();
        destination
    }

    /// (host, address, how they belong together)
    fn known(destination: &Destination) -> (Option<&str>, Option<IpAddr>, DnsMode) {
        (
            destination.host.as_deref(),
            destination.ip,
            destination.dns_mode,
        )
    }

    /// mihomo compat: tunnel.go preHandleMetadata.
    #[tokio::test]
    async fn the_host_is_recovered_from_the_address() {
        let dns = resolver("enhanced-mode: fake-ip", "{}").await;
        let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03www\x07example\x03com\0\0\x01\0\x01";
        let reply = process_dns_query(query, &dns, None).await.unwrap();
        let fake = <[u8; 4]>::try_from(&reply[reply.len() - 4..]).unwrap();
        let fake = SocketAddr::from((fake, 443));

        let destination = by_address(&fake.to_string(), &dns);
        assert_eq!(
            known(&destination),
            (Some("www.example.com"), None, DnsMode::FakeIp)
        );
        assert_eq!(destination.to_string(), "www.example.com:443");

        // A fake IP nobody holds leads nowhere.
        let mut stale = Destination::new("198.18.200.1:443".parse().unwrap(), None);
        assert_eq!(
            stale.recover_host(&dns).unwrap_err().to_string(),
            "fake DNS record 198.18.200.1 missing"
        );

        // An address the client looked up is used for itself, unless `hosts`
        // knows better; one it did not look up is all there is.
        let hosts = "{pinned.example: 192.0.2.9, moved.example: www.moved.example}";
        let dns = resolver("{}", hosts).await;
        for (address, host) in [
            ("192.0.2.1", "www.example.com"),
            ("192.0.2.2", "pinned.example"),
            ("192.0.2.3", "moved.example"),
        ] {
            dns.insert_host_by_ip(ip(address), host);
        }
        for (address, host, expected) in [
            ("192.0.2.1", Some("www.example.com"), "192.0.2.1"),
            ("192.0.2.2", Some("pinned.example"), "192.0.2.9"),
            ("192.0.2.3", Some("www.moved.example"), "192.0.2.3"),
            ("[::ffff:192.0.2.4]", None, "192.0.2.4"),
        ] {
            let mode = match host {
                Some(_) => DnsMode::Mapping,
                None => DnsMode::Normal,
            };
            let destination = by_address(&format!("{address}:443"), &dns);
            assert_eq!(known(&destination), (host, Some(ip(expected)), mode));
        }
    }

    /// Regression: aliases in `hosts` (OpenClash ships
    /// `services.googleapis.cn: services.googleapis.com`) were ignored for
    /// connections, and an entry with several addresses had none.
    ///
    /// mihomo compat: tunnel.go preHandleMetadata, resolveMetadata and
    /// handleTCPConn.
    #[tokio::test]
    async fn hosts_decide_where_a_name_leads() {
        let hosts = "{alias.example: real.example, nas.lan: [192.168.1.2, 192.168.1.3], fake.example: 198.18.0.9}";
        let dns = resolver("enhanced-mode: fake-ip", hosts).await;

        let mut alias = by_name("alias.example", &dns);
        alias.apply_hosts(&dns);
        assert_eq!(known(&alias), (Some("real.example"), None, DnsMode::Normal));
        assert_eq!(alias.stream_target().to_string(), "real.example:443");

        let mut seen = std::collections::HashSet::new();
        while seen.len() < 2 {
            let mut nas = by_name("nas.lan", &dns);
            nas.apply_hosts(&dns);
            assert_eq!(nas.dns_mode, DnsMode::Hosts);
            // The rules and the logs see the name, the outbound the address.
            assert_eq!(nas.to_string(), "nas.lan:443");
            assert_eq!(
                nas.stream_target(),
                Address::ip(SocketAddr::new(nas.ip.unwrap(), 443))
            );
            assert!(["192.168.1.2", "192.168.1.3"]
                .map(ip)
                .contains(&nas.ip.unwrap()));
            seen.insert(nas.ip);
        }

        let mut fake = by_name("fake.example", &dns);
        fake.apply_hosts(&dns);
        assert_eq!(known(&fake), (Some("fake.example"), None, DnsMode::Normal));
    }

    /// mihomo compat: dispatcher.go shouldOverride, replaceDomain.
    #[tokio::test]
    async fn sniffing_is_for_destinations_that_need_a_host() {
        let dns = resolver("{}", "{}").await;
        dns.insert_host_by_ip(ip("192.0.2.1"), "mapped.example");
        dns.insert_host_by_ip(ip("192.0.2.2"), "www.forced.example");
        let policy = |options| {
            let home = std::path::Path::new("/nonexistent");
            policy_in(home, &format!("sniffer: {options}\n")).unwrap()
        };
        let default = policy("{}");
        let neither = policy(
            "{parse-pure-ip: false, force-dns-mapping: false, force-domain: [+.forced.example]}",
        );
        let skipping = policy(
            "{force-domain: [+.forced.example], skip-src-address: [10.0.0.0/8], skip-dst-address: [192.0.2.2/31]}",
        );
        let src = Some(ip("192.0.2.200"));
        for (destination, by_default, forced, unless_skipped) in [
            (by_address("192.0.2.9:443", &dns), true, false, true),
            (by_address("192.0.2.1:443", &dns), true, false, true),
            (by_address("192.0.2.2:443", &dns), true, true, false),
            (by_name("given.example", &dns), false, false, false),
            (by_name("www.forced.example", &dns), false, true, true),
        ] {
            let sniffed = [&default, &neither, &skipping]
                .map(|policy| destination.wants_sniffing(src, policy));
            assert_eq!(
                sniffed,
                [by_default, forced, unless_skipped],
                "{destination}"
            );
            assert!(!destination.wants_sniffing(Some(ip("10.1.1.1")), &skipping));
        }

        // `override-destination` decides about the destination alone.
        let mut destination = by_address("192.0.2.1:443", &dns);
        destination.sniffed("sni.example".to_string(), false);
        assert_eq!(
            known(&destination),
            (
                Some("mapped.example"),
                Some(ip("192.0.2.1")),
                DnsMode::Normal
            )
        );
        assert_eq!(destination.sniff_host.as_deref(), Some("sni.example"));
        destination.sniffed("sni.example".to_string(), true);
        assert_eq!(
            known(&destination),
            (Some("sni.example"), None, DnsMode::Normal)
        );
    }

    /// mihomo compat: metadata.go Pure, adapter/outbound ResolveUDP.
    #[tokio::test]
    async fn datagrams_go_to_the_address_the_client_knows_or_one_we_look_up() {
        let (main, _) = counting_nameserver([192, 0, 2, 51]).await;
        let (direct, _) = counting_nameserver([192, 0, 2, 52]).await;
        let proxy: crate::config::proxy::ProxyConfig = serde_yaml::from_str(
            "{name: node, type: vless, server: 127.0.0.1, port: 1, uuid: 11111111-2222-3333-4444-555555555555}",
        )
        .unwrap();
        let proxy = VlessOutbound::new(&proxy).unwrap();
        let builtin = DirectOutbound::default();
        let outbounds: [&dyn OutboundHandler; 2] = [&builtin, &proxy];

        for (dedicated, by_name_directly, resolved_directly) in [
            ("[]", "192.0.2.51", "192.0.2.77"),
            // DIRECT's own nameservers are asked again for a name whose
            // address a rule had looked up.
            (&format!("['{direct}']")[..], "192.0.2.52", "192.0.2.52"),
        ] {
            let yaml = format!("{{nameserver: ['{main}'], direct-nameserver: {dedicated}}}");
            let dns = resolver(&yaml, "{}").await;
            dns.insert_host_by_ip(ip("192.0.2.1"), "mapped.example");
            let mapped = by_address("192.0.2.1:443", &dns);
            let named = by_name("www.example.com", &dns);
            let mut resolved = named.clone();
            resolved.ip = Some(ip("192.0.2.77"));

            for (destination, [directly, proxied]) in [
                (&mapped, ["192.0.2.1", "192.0.2.1"]),
                (&named, [by_name_directly, "192.0.2.51"]),
                (&resolved, [resolved_directly, "192.0.2.77"]),
            ] {
                for (outbound, expected) in outbounds.iter().zip([directly, proxied]) {
                    let target = destination.datagram_target(*outbound, &dns).await.unwrap();
                    assert_eq!(
                        target,
                        SocketAddr::new(ip(expected), 443),
                        "{destination} through {}, direct-nameserver: {dedicated}",
                        outbound.name()
                    );
                }
            }
        }
    }
}
