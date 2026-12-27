use super::default_true;
use ipnet::IpNet;
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TunConfig {
    #[serde(default)]
    pub enable: bool,

    #[serde(default = "default_device")]
    pub device: String,

    #[serde(default = "default_stack")]
    pub stack: String,

    #[serde(default = "default_mtu")]
    pub mtu: u32,

    #[serde(default)]
    pub gso: bool,
    #[serde(default = "default_gso_max_size")]
    pub gso_max_size: u32,

    // Addressing
    /// mihomo compat: not an option any more, so nothing is wrong with it.
    #[serde(
        default = "default_inet4_address",
        deserialize_with = "deserialize_addresses"
    )]
    pub inet4_address: Vec<String>,
    #[serde(default)]
    pub inet6_address: Vec<String>,

    // Routing
    // mihomo compat: auto-route and auto-detect-interface both default to true
    // (config.go:538-539).
    #[serde(default = "default_true")]
    pub auto_route: bool,
    #[serde(default = "default_true")]
    pub auto_detect_interface: bool,

    #[serde(default)]
    pub route_address: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_networks")]
    pub route_exclude_address: Vec<IpNet>,
    #[serde(default)]
    pub inet4_route_address: Vec<String>,
    #[serde(default)]
    pub inet6_route_address: Vec<String>,
    #[serde(default)]
    pub inet4_route_exclude_address: Vec<String>,
    #[serde(default)]
    pub inet6_route_exclude_address: Vec<String>,

    // DNS hijacking
    // mihomo compat: default hijacks all DNS ("0.0.0.0:53", config.go:537).
    #[serde(default = "default_dns_hijack")]
    pub dns_hijack: Vec<String>,

    // Filtering
    #[serde(default)]
    pub include_interface: Vec<String>,
    #[serde(default)]
    pub exclude_interface: Vec<String>,
    #[serde(default)]
    pub include_uid: Vec<u32>,
    #[serde(default)]
    pub exclude_uid: Vec<u32>,
    #[serde(default)]
    pub include_uid_range: Vec<String>,
    #[serde(default)]
    pub exclude_uid_range: Vec<String>,
    #[serde(default)]
    pub include_package: Vec<String>,
    #[serde(default)]
    pub exclude_package: Vec<String>,
    #[serde(default)]
    pub exclude_src_port: Vec<u16>,
    #[serde(default)]
    pub exclude_dst_port: Vec<u16>,

    // Timeouts
    #[serde(default = "default_udp_timeout")]
    pub udp_timeout: u64,
    /// Seconds a ping session may be idle; 0 for the usual time.
    #[serde(default)]
    pub icmp_timeout: u64,

    // Advanced
    #[serde(default)]
    pub endpoint_independent_nat: bool,
    #[serde(default)]
    pub disable_icmp_forwarding: bool,
    #[serde(default = "default_ip_route2_table_index")]
    pub ip_route2_table_index: u32,
    #[serde(default = "default_ip_route2_rule_index")]
    pub ip_route2_rule_index: u32,

    // mihomo compat: auto-redirect fields
    #[serde(default)]
    pub auto_redirect: bool,
    #[serde(default)]
    pub auto_redirect_input_mark: Option<u32>,
    #[serde(default)]
    pub auto_redirect_output_mark: Option<u32>,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default)]
    pub loopback_address: Option<String>,
    #[serde(default)]
    pub route_address_set: Vec<String>,
    #[serde(default)]
    pub route_exclude_address_set: Vec<String>,
    #[serde(default)]
    pub file_descriptor: Option<i32>,

    // Catch-all
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enable: false,
            device: default_device(),
            stack: default_stack(),
            mtu: default_mtu(),
            gso: false,
            gso_max_size: default_gso_max_size(),
            inet4_address: default_inet4_address(),
            inet6_address: vec![],
            auto_route: true,
            auto_detect_interface: true,
            route_address: vec![],
            route_exclude_address: vec![],
            inet4_route_address: vec![],
            inet6_route_address: vec![],
            inet4_route_exclude_address: vec![],
            inet6_route_exclude_address: vec![],
            dns_hijack: default_dns_hijack(),
            include_interface: vec![],
            exclude_interface: vec![],
            include_uid: vec![],
            exclude_uid: vec![],
            include_uid_range: vec![],
            exclude_uid_range: vec![],
            include_package: vec![],
            exclude_package: vec![],
            exclude_src_port: vec![],
            exclude_dst_port: vec![],
            udp_timeout: default_udp_timeout(),
            icmp_timeout: 0,
            endpoint_independent_nat: false,
            disable_icmp_forwarding: false,
            ip_route2_table_index: default_ip_route2_table_index(),
            ip_route2_rule_index: default_ip_route2_rule_index(),
            auto_redirect: false,
            auto_redirect_input_mark: None,
            auto_redirect_output_mark: None,
            strict_route: false,
            loopback_address: None,
            route_address_set: vec![],
            route_exclude_address_set: vec![],
            file_descriptor: None,
            extra: HashMap::new(),
        }
    }
}

fn default_device() -> String {
    // mihomo compat: default TUN interface name is "Meta" (sing_tun InterfaceName).
    "Meta".to_string()
}

fn default_stack() -> String {
    // mihomo compat: default stack is gvisor (config.go:536, C.TunGvisor).
    "gvisor".to_string()
}

fn default_dns_hijack() -> Vec<String> {
    // mihomo compat: hijack all DNS by default (config.go:537).
    vec!["0.0.0.0:53".to_string()]
}

fn default_mtu() -> u32 {
    9000
}

fn default_gso_max_size() -> u32 {
    65536
}

fn default_inet4_address() -> Vec<String> {
    // mihomo compat: uses FakeIP range addr with /30 prefix to create a tiny
    // connected route that doesn't interfere with nftables REDIRECT for the
    // full FakeIP /16 range. See mihomo config.go: tunAddressPrefix = PrefixFrom(addr, 30)
    vec!["198.18.0.1/30".to_string()]
}

fn deserialize_addresses<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let addresses = serde_yaml::Value::deserialize(deserializer)?;
    super::string_list(&addresses).map_err(D::Error::custom)
}

/// mihomo compat: to netip.Prefix an empty text is a network without addresses.
fn deserialize_networks<'de, D>(deserializer: D) -> Result<Vec<IpNet>, D::Error>
where
    D: Deserializer<'de>,
{
    let networks = Vec::<String>::deserialize(deserializer)?;
    let networks = networks.iter().filter(|network| !network.is_empty());
    let networks: Result<_, _> = networks.map(|network| network.parse()).collect();
    networks.map_err(D::Error::custom)
}

fn default_udp_timeout() -> u64 {
    300
}

fn default_ip_route2_table_index() -> u32 {
    100
}

fn default_ip_route2_rule_index() -> u32 {
    if cfg!(target_os = "android") {
        // As in mihomo. The rules of Android itself begin at 10000 and leave
        // nothing to those after them.
        9000
    } else {
        32765
    }
}

#[cfg(test)]
mod tests {
    use super::super::{test_support::assert_options, yaml};
    use super::*;

    /// These are the options that have an effect.
    #[test]
    fn what_is_left_out_has_its_default() {
        let rule_index = if cfg!(target_os = "android") {
            9000
        } else {
            32765
        };
        assert_options(
            &[TunConfig::default(), yaml::parse("{}").unwrap()],
            &format!(
                "
enable: false
device: Meta
stack: gvisor
mtu: 9000
inet4-address: [198.18.0.1/30]
inet6-address: []
auto-route: true
auto-detect-interface: true
route-exclude-address: []
dns-hijack: ['0.0.0.0:53']
icmp-timeout: 0
disable-icmp-forwarding: false
ip-route2-table-index: 100
ip-route2-rule-index: {rule_index}
"
            ),
        );
    }

    #[test]
    fn addresses_are_read_as_mihomo_reads_them() {
        let read = |yaml| serde_yaml::from_str::<TunConfig>(yaml);
        let config = read("inet4-address: 10.0.0.1/30").unwrap();
        assert_eq!(config.inet4_address, ["10.0.0.1/30"]);
        let config = read("route-exclude-address: ['', 10.0.0.0/8]").unwrap();
        let expected = ["10.0.0.0/8".parse().unwrap()];
        assert_eq!(config.route_exclude_address, expected);
        assert!(read("route-exclude-address: [nonsense]").is_err());
    }
}
