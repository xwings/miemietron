use super::default_true;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct DnsConfig {
    #[serde(default)]
    pub enable: bool,

    /// Where the DNS server listens; nowhere when empty.
    #[serde(default)]
    pub listen: String,

    #[serde(default)]
    pub ipv6: bool,
    #[serde(default = "default_ipv6_timeout")]
    pub ipv6_timeout: u64,
    #[serde(default)]
    pub prefer_h3: bool,
    #[serde(default = "default_true")]
    pub use_hosts: bool,
    #[serde(default = "default_true")]
    pub use_system_hosts: bool,
    #[serde(default)]
    pub respect_rules: bool,

    // Enhanced mode
    #[serde(default = "default_enhanced_mode")]
    pub enhanced_mode: String,
    #[serde(default = "default_fake_ip_range")]
    pub fake_ip_range: String,
    #[serde(default)]
    pub fake_ip_range6: Option<String>,
    #[serde(default = "default_fake_ip_ttl")]
    pub fake_ip_ttl: u32,
    #[serde(default = "default_fake_ip_filter")]
    pub fake_ip_filter: Vec<String>,
    #[serde(default = "default_filter_mode")]
    pub fake_ip_filter_mode: String,
    #[serde(default)]
    pub fake_ip_disable_mapping: bool,

    // Servers
    #[serde(default = "default_bootstrap_nameservers")]
    pub default_nameserver: Vec<String>,
    #[serde(default = "default_nameservers")]
    pub nameserver: Vec<String>,
    #[serde(default)]
    pub fallback: Vec<String>,
    #[serde(default)]
    pub fallback_filter: FallbackFilter,
    #[serde(default)]
    pub fallback_lazy_query: bool,

    // Policy routing
    // mihomo compat: policy entries are evaluated in config order
    // (orderedmap in config.go parseNameServerPolicy) — serde_yaml::Mapping
    // preserves YAML insertion order, HashMap would not.
    #[serde(default)]
    pub nameserver_policy: serde_yaml::Mapping,

    // Proxy DNS
    #[serde(default)]
    pub proxy_server_nameserver: Vec<String>,
    #[serde(default)]
    pub proxy_server_nameserver_policy: serde_yaml::Mapping,

    // Direct DNS
    #[serde(default)]
    pub direct_nameserver: Vec<String>,
    #[serde(default)]
    pub direct_nameserver_follow_policy: bool,

    // Cache
    #[serde(default = "default_cache_algorithm")]
    pub cache_algorithm: String,
    #[serde(default)]
    pub cache_max_size: u32,

    // Catch-all
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FallbackFilter {
    /// mihomo compat: defaults to true (config.go:503-508) — an explicit
    /// fallback-filter block that omits `geoip` keeps the anti-poison filter.
    #[serde(default = "default_true")]
    pub geoip: bool,
    #[serde(default = "default_geoip_code")]
    pub geoip_code: String,
    #[serde(default)]
    pub geosite: Vec<String>,
    #[serde(default)]
    pub ipcidr: Vec<String>,
    #[serde(default)]
    pub domain: Vec<String>,
}

impl Default for FallbackFilter {
    fn default() -> Self {
        Self {
            geoip: true,
            geoip_code: default_geoip_code(),
            geosite: vec![],
            ipcidr: vec![],
            domain: vec![],
        }
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: String::new(),
            ipv6: false,
            ipv6_timeout: default_ipv6_timeout(),
            prefer_h3: false,
            use_hosts: true,
            use_system_hosts: true,
            respect_rules: false,
            enhanced_mode: default_enhanced_mode(),
            fake_ip_range: default_fake_ip_range(),
            fake_ip_range6: None,
            fake_ip_ttl: default_fake_ip_ttl(),
            fake_ip_filter: default_fake_ip_filter(),
            fake_ip_filter_mode: default_filter_mode(),
            fake_ip_disable_mapping: false,
            default_nameserver: default_bootstrap_nameservers(),
            nameserver: default_nameservers(),
            fallback: vec![],
            fallback_filter: FallbackFilter::default(),
            fallback_lazy_query: false,
            nameserver_policy: serde_yaml::Mapping::new(),
            proxy_server_nameserver: vec![],
            proxy_server_nameserver_policy: serde_yaml::Mapping::new(),
            direct_nameserver: vec![],
            direct_nameserver_follow_policy: false,
            cache_algorithm: default_cache_algorithm(),
            cache_max_size: 0,
            extra: HashMap::new(),
        }
    }
}

// mihomo compat: the defaults of config/config.go DefaultRawConfig.

fn default_enhanced_mode() -> String {
    "redir-host".to_string()
}

fn default_fake_ip_range() -> String {
    "198.18.0.1/16".to_string()
}

fn default_fake_ip_ttl() -> u32 {
    1
}

fn default_fake_ip_filter() -> Vec<String> {
    [
        "dns.msftncsi.com",
        "www.msftncsi.com",
        "www.msftconnecttest.com",
    ]
    .map(String::from)
    .to_vec()
}

fn default_ipv6_timeout() -> u64 {
    100
}

fn default_filter_mode() -> String {
    "blacklist".to_string()
}

fn default_bootstrap_nameservers() -> Vec<String> {
    ["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"]
        .map(String::from)
        .to_vec()
}

fn default_nameservers() -> Vec<String> {
    ["https://doh.pub/dns-query", "tls://223.5.5.5:853"]
        .map(String::from)
        .to_vec()
}

fn default_cache_algorithm() -> String {
    "arc".to_string()
}

fn default_geoip_code() -> String {
    "CN".to_string()
}

#[cfg(test)]
mod tests {
    use super::super::{test_support::assert_options, yaml};
    use super::*;

    /// mihomo compat: config/config.go DefaultRawConfig. These are the options
    /// that have an effect.
    #[test]
    fn what_is_left_out_has_its_default() {
        let parse = |yaml| yaml::parse::<DnsConfig>(yaml).unwrap();
        let blocks = [
            DnsConfig::default(),
            parse("{}"),
            parse("fallback-filter: {}"),
        ];
        assert_options(
            &blocks,
            "
enable: false
listen: ''
ipv6: false
ipv6-timeout: 100
use-hosts: true
use-system-hosts: true
respect-rules: false
enhanced-mode: redir-host
fake-ip-range: 198.18.0.1/16
fake-ip-range6: ~
fake-ip-ttl: 1
fake-ip-filter: [dns.msftncsi.com, www.msftncsi.com, www.msftconnecttest.com]
fake-ip-filter-mode: blacklist
fake-ip-disable-mapping: false
default-nameserver: [114.114.114.114, 223.5.5.5, 8.8.8.8, 1.0.0.1]
nameserver: ['https://doh.pub/dns-query', 'tls://223.5.5.5:853']
fallback: []
fallback-filter: {geoip: true, geoip-code: CN, geosite: [], ipcidr: [], domain: []}
fallback-lazy-query: false
nameserver-policy: {}
proxy-server-nameserver: []
proxy-server-nameserver-policy: {}
direct-nameserver: []
direct-nameserver-follow-policy: false
cache-max-size: 0
",
        );
    }
}
