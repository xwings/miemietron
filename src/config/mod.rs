pub mod dns;
pub mod proxy;
pub mod rules;
pub mod tun;
pub mod yaml;

use anyhow::Result;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{de, Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

pub use self::dns::DnsConfig;
pub use self::proxy::{ProxyConfig, ProxyGroupConfig, ProxyProviderConfig};
pub use self::rules::{RuleProviderConfig, RuleString};
pub use self::tun::TunConfig;
use crate::logging::parse_level;

/// Visitor for config numbers that may also arrive as quoted strings —
/// subscription configs often have `port: "7890"` or `interval: "3600"`.
/// mihomo compat: Go's yaml.v3 errors when decoding a negative or
/// out-of-range number into a sized unsigned integer field, so those fail
/// the config load here too instead of silently wrapping.
pub(crate) struct FlexNumVisitor<T>(std::marker::PhantomData<T>);

impl<T> FlexNumVisitor<T> {
    pub(crate) fn new() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<'de, T> de::Visitor<'de> for FlexNumVisitor<T>
where
    T: TryFrom<u64> + TryFrom<i64> + std::str::FromStr,
    <T as std::str::FromStr>::Err: std::fmt::Display,
{
    type Value = Option<T>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a number or string-encoded number")
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        T::try_from(v)
            .map(Some)
            .map_err(|_| E::custom(format!("number {v} out of range")))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        T::try_from(v)
            .map(Some)
            .map_err(|_| E::custom(format!("number {v} out of range")))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        if v < 0.0 || v > u64::MAX as f64 {
            return Err(E::custom(format!("number {v} out of range")));
        }
        self.visit_u64(v as u64)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        v.parse::<T>().map(Some).map_err(de::Error::custom)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

/// Deserialize a u16 that might be a quoted string (e.g. `port: "7890"`).
fn deserialize_flex_u16<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // mihomo compat: yaml.v3 decodes an explicit null into the zero value.
    Ok(deserializer
        .deserialize_any(FlexNumVisitor::<u16>::new())?
        .unwrap_or(0))
}

/// Top-level configuration, compatible with mihomo config.yaml format.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct MiemieConfig {
    /// Tunnel mode: rule, global, direct
    #[serde(default = "default_mode")]
    pub mode: String,

    #[serde(default, deserialize_with = "deserialize_flex_u16")]
    pub port: u16,
    #[serde(default, deserialize_with = "deserialize_flex_u16")]
    pub socks_port: u16,
    #[serde(default, deserialize_with = "deserialize_flex_u16")]
    pub mixed_port: u16,
    #[serde(default, deserialize_with = "deserialize_flex_u16")]
    pub redir_port: u16,
    #[serde(default, deserialize_with = "deserialize_flex_u16")]
    pub tproxy_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_bind_address")]
    pub bind_address: String,

    /// List of "username:password" pairs for inbound proxy authentication.
    /// When non-empty, SOCKS5 and HTTP proxy inbound connections must authenticate.
    #[serde(default)]
    pub authentication: Vec<String>,
    /// Clients that need not authenticate.
    #[serde(default)]
    pub skip_auth_prefixes: Vec<IpNet>,
    /// Who may connect to the HTTP, SOCKS and mixed ports, unless
    /// `lan-disallowed-ips` has it.
    #[serde(default = "any_ip")]
    pub lan_allowed_ips: Vec<IpNet>,
    #[serde(default)]
    pub lan_disallowed_ips: Vec<IpNet>,

    #[serde(default)]
    pub external_controller: Option<String>,
    /// Accepted for mihomo config parity; parsed but never read.
    #[serde(default)]
    pub external_controller_tls: Option<String>,
    #[serde(default)]
    pub external_controller_unix: Option<String>,
    #[serde(default)]
    pub external_controller_cors: Option<CorsConfig>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub external_ui: Option<String>,
    #[serde(default)]
    pub external_ui_url: Option<String>,
    #[serde(default)]
    pub external_ui_name: Option<String>,

    #[serde(default = "default_log_level")]
    pub log_level: String,

    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub tcp_concurrent: bool,
    #[serde(default)]
    pub unified_delay: bool,
    /// Seconds; 0 means Go's default, as for `keep-alive-interval`.
    #[serde(default)]
    pub keep_alive_idle: u64,
    #[serde(default)]
    pub keep_alive_interval: u64,
    #[serde(default)]
    pub disable_keep_alive: bool,

    #[serde(default)]
    pub global_client_fingerprint: Option<String>,
    #[serde(default)]
    pub global_ua: Option<String>,

    #[serde(default = "default_find_process_mode")]
    pub find_process_mode: String,

    #[serde(default)]
    pub dns: DnsConfig,

    #[serde(default)]
    pub tun: TunConfig,

    #[serde(default)]
    pub proxies: Vec<ProxyConfig>,

    #[serde(default)]
    pub proxy_groups: Vec<ProxyGroupConfig>,

    #[serde(default)]
    pub rules: Vec<RuleString>,

    #[serde(default)]
    pub sub_rules: HashMap<String, Vec<RuleString>>,

    #[serde(default)]
    pub proxy_providers: HashMap<String, ProxyProviderConfig>,

    #[serde(default)]
    pub rule_providers: HashMap<String, RuleProviderConfig>,

    /// Name → address, list of addresses, or another name.
    #[serde(default)]
    pub hosts: HashMap<String, serde_yaml::Value>,

    #[serde(default)]
    pub sniffer: Option<SnifferConfig>,

    #[serde(default)]
    pub profile: Option<ProfileConfig>,

    #[serde(default)]
    pub ntp: crate::ntp::NtpConfig,

    #[serde(default)]
    pub geox_url: Option<HashMap<String, String>>,

    #[serde(default)]
    pub geodata_mode: bool,
    /// Accepted for mihomo config parity; parsed but never read.
    #[serde(default)]
    pub geodata_loader: Option<String>,
    #[serde(default)]
    pub geo_auto_update: bool,
    /// In hours.
    #[serde(default = "default_geo_update_interval")]
    pub geo_update_interval: i64,

    /// Accepted for mihomo config parity; parsed but never read.
    #[serde(default)]
    pub tunnels: Vec<serde_yaml::Value>,

    /// Inbound listener blocks — `listeners: [...]` from mihomo's
    /// `listener/parse.go::ParseListener`. Each entry must have a `type`
    /// field; we validate it on load with `validate_listeners()` so an
    /// unsupported type fails the config load with mihomo-compatible wording
    /// rather than being silently dropped.
    #[serde(default)]
    pub listeners: Vec<serde_yaml::Value>,

    /// Accepted for mihomo config parity; parsed but never read.
    #[serde(default)]
    pub iptables: Option<IptablesConfig>,

    /// Accepted for mihomo config parity; parsed but never read.
    #[serde(default)]
    pub tls: Option<GlobalTlsConfig>,

    /// Accepted for mihomo config parity; parsed but never read.
    #[serde(default)]
    pub experimental: Option<serde_yaml::Value>,

    /// Accepted for mihomo config parity; parsed but never read.
    #[serde(default)]
    pub inbound_tfo: bool,
    /// Accepted for mihomo config parity; parsed but never read.
    #[serde(default)]
    pub inbound_mptcp: bool,

    // Catch-all for unknown fields (forward compat)
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct CorsConfig {
    #[serde(default)]
    pub allow_origins: Vec<String>,
    /// mihomo compat: defaults to true (config.go:588-591) — an explicit
    /// cors block that omits the key keeps private-network access enabled.
    #[serde(default = "default_cors_private_network")]
    pub allow_private_network: bool,
}

fn default_cors_private_network() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SnifferConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_true")]
    pub override_destination: bool,
    #[serde(default)]
    pub sniff: HashMap<String, SniffProtocolConfig>,
    /// The older way to name the protocols, and the ports for all of them.
    #[serde(default)]
    pub sniffing: Vec<String>,
    #[serde(default)]
    pub port_whitelist: Vec<String>,
    #[serde(default)]
    pub force_domain: Vec<String>,
    #[serde(default)]
    pub skip_domain: Vec<String>,
    #[serde(default)]
    pub skip_src_address: Vec<String>,
    #[serde(default)]
    pub skip_dst_address: Vec<String>,
    #[serde(default = "default_true")]
    pub force_dns_mapping: bool,
    #[serde(default = "default_true")]
    pub parse_pure_ip: bool,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

impl Default for SnifferConfig {
    fn default() -> Self {
        Self {
            enable: false,
            override_destination: true,
            sniff: HashMap::new(),
            sniffing: Vec::new(),
            port_whitelist: Vec::new(),
            force_domain: Vec::new(),
            skip_domain: Vec::new(),
            skip_src_address: Vec::new(),
            skip_dst_address: Vec::new(),
            force_dns_mapping: true,
            parse_pure_ip: true,
            extra: HashMap::new(),
        }
    }
}

/// Per-protocol sniffing configuration (e.g. TLS, HTTP, QUIC).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct SniffProtocolConfig {
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub override_destination: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProfileConfig {
    // mihomo compat: `store-selected` defaults to true (config.go:568-570).
    #[serde(default = "default_true")]
    pub store_selected: bool,
    #[serde(default)]
    pub store_fake_ip: bool,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            store_selected: true,
            store_fake_ip: false,
        }
    }
}

pub(crate) fn default_true() -> bool {
    true
}

/// Accepted for mihomo config parity; parsed but never read.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct IptablesConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub inbound_interface: Option<String>,
    #[serde(default)]
    pub bypass: Vec<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

/// Accepted for mihomo config parity; parsed but never read.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct GlobalTlsConfig {
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

impl MiemieConfig {
    /// Take over from `other` where clients come in and who may.
    ///
    /// mihomo compat: executor.go updateListeners, which only touches this if
    /// it is forced to.
    pub fn keep_listeners(&mut self, other: &Self) {
        self.port = other.port;
        self.socks_port = other.socks_port;
        self.redir_port = other.redir_port;
        self.tproxy_port = other.tproxy_port;
        self.mixed_port = other.mixed_port;
        self.allow_lan = other.allow_lan;
        self.bind_address = other.bind_address.clone();
        self.skip_auth_prefixes = other.skip_auth_prefixes.clone();
        self.lan_allowed_ips = other.lan_allowed_ips.clone();
        self.lan_disallowed_ips = other.lan_disallowed_ips.clone();
    }

    pub fn load(path: &Path) -> Result<Self> {
        // mihomo compat: main.go:159 + config/initial.go — a missing config
        // file is created with `mixed-port: 7890` instead of failing.
        if !path.exists() {
            tracing::info!(
                "Can't find config, create an initial config file at {}",
                path.display()
            );
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(path, "mixed-port: 7890\n").map_err(|e| {
                anyhow::anyhow!("failed to create initial config {}: {}", path.display(), e)
            })?;
        }
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("failed to read config {}: {}", path.display(), e))?;
        Self::parse_str(&content)
    }

    /// Parse a config from a YAML string.
    pub fn parse_str(yaml: &str) -> Result<Self> {
        let mut config: Self =
            yaml::parse(yaml).map_err(|e| anyhow::anyhow!("failed to parse config: {e}"))?;
        config.validate_listeners()?;
        // mihomo compat: tunnel/mode.go and log/level.go UnmarshalText — an
        // unknown mode or log-level fails the config load (case-insensitive).
        config.mode.make_ascii_lowercase();
        if !matches!(config.mode.as_str(), "" | "rule" | "global" | "direct") {
            return Err(anyhow::anyhow!(
                "unmarshal error: invalid mode: {}",
                config.mode
            ));
        }
        config.log_level.make_ascii_lowercase();
        if !config.log_level.is_empty() && parse_level(&config.log_level).is_none() {
            return Err(anyhow::anyhow!(
                "unmarshal error: invalid log-level: {}",
                config.log_level
            ));
        }
        // mihomo compat: component/process/find_process_mode.go, likewise.
        config.find_process_mode.make_ascii_lowercase();
        if !matches!(
            config.find_process_mode.as_str(),
            "always" | "strict" | "off"
        ) {
            return Err(anyhow::anyhow!(
                "unmarshal error: invalid find process mode"
            ));
        }
        // mihomo compat: constant/dns.go, likewise.
        config.dns.enhanced_mode.make_ascii_lowercase();
        config.dns.fake_ip_filter_mode.make_ascii_lowercase();
        let mode = config.dns.enhanced_mode.as_str();
        let filter_mode = config.dns.fake_ip_filter_mode.as_str();
        if !matches!(mode, "normal" | "fake-ip" | "redir-host")
            || !matches!(filter_mode, "blacklist" | "whitelist" | "rule")
        {
            return Err(anyhow::anyhow!(
                "unmarshal error: invalid mode: dns {mode}, {filter_mode}"
            ));
        }
        Ok(config)
    }

    /// The options that would have the core do something, and do nothing here.
    pub fn options_without_effect(&self) -> impl Iterator<Item = &'static str> + '_ {
        let has_text = |option: &str| {
            let text = self.extra.get(option).and_then(|value| value.as_str());
            text.is_some_and(|text| !text.is_empty())
        };
        let iptables = self.iptables.as_ref();
        [
            ("tunnels", !self.tunnels.is_empty()),
            ("iptables", iptables.is_some_and(|iptables| iptables.enable)),
            (
                "external-controller-tls",
                self.external_controller_tls.as_deref() > Some(""),
            ),
            ("external-doh-server", has_text("external-doh-server")),
            ("ss-config", has_text("ss-config")),
            ("vmess-config", has_text("vmess-config")),
        ]
        .into_iter()
        .filter_map(|(option, is_set)| is_set.then_some(option))
    }

    /// Validate the `listeners:` block.
    ///
    /// Architecture decision: the `listeners:` block is out of scope (see
    /// ARCHITECTURE.md "Scope"). OpenClash drives inbounds via the top-level
    /// `port` / `socks-port` / `mixed-port` / `redir-port` / `tproxy-port` /
    /// `tun:` settings, which is the only listener-config surface miemietron
    /// supports. Accepting a `listeners:` entry and silently doing nothing
    /// would be worse than refusing the config — the operator would think
    /// their custom listener was running. So we reject any non-empty block
    /// at load time with a clear error.
    fn validate_listeners(&self) -> Result<()> {
        if !self.listeners.is_empty() {
            return Err(anyhow::anyhow!(
                "the `listeners:` block is out of scope (see ARCHITECTURE.md). \
                 Configure inbounds via top-level `port` / `socks-port` / \
                 `mixed-port` / `redir-port` / `tproxy-port` / `tun:` instead."
            ));
        }
        Ok(())
    }
}

fn default_geo_update_interval() -> i64 {
    24
}

fn default_mode() -> String {
    "rule".to_string()
}

fn any_ip() -> Vec<IpNet> {
    vec![Ipv4Net::default().into(), Ipv6Net::default().into()]
}

fn default_bind_address() -> String {
    "*".to_string()
}

fn default_find_process_mode() -> String {
    "strict".to_string()
}

fn default_log_level() -> String {
    "info".to_string()
}

/// The strings of an option that takes one or a list.
///
/// mihomo compat: common/utils/slice.go ToStringSlice, error text included.
pub fn string_list(value: &serde_yaml::Value) -> Result<Vec<String>> {
    use serde_yaml::Value;
    let string = |item: &Value| match item {
        Value::String(string) => string.clone(),
        Value::Number(number) => number.to_string(),
        other => format!("{other:?}"),
    };
    match value {
        Value::String(_) => Ok(vec![string(value)]),
        Value::Sequence(items) => Ok(items.iter().map(string).collect()),
        _ => Err(anyhow::anyhow!(
            "value format error, must be string or array"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_CONFIG: &str = r#"
mode: rule
mixed-port: 7890
allow-lan: true
bind-address: "*"
log-level: debug
ipv6: false
external-controller: 127.0.0.1:9090
secret: test-secret

dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/15
  nameserver:
    - 114.114.114.114
    - 8.8.8.8
  fallback:
    - tls://1.1.1.1:853

tun:
  enable: true
  device: utun0
  stack: gvisor
  auto-route: true
  auto-detect-interface: true

proxies:
  - name: my-ss
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: secret123

  - name: my-vless
    type: vless
    server: 5.6.7.8
    port: 443
    uuid: 12345678-1234-1234-1234-123456789012
    tls: true

proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - my-ss
      - my-vless
      - DIRECT

  - name: Auto
    type: url-test
    proxies:
      - my-ss
      - my-vless
    url: http://www.gstatic.com/generate_204
    interval: 300

rules:
  - DOMAIN-SUFFIX,google.com,Proxy
  - DOMAIN-KEYWORD,facebook,Proxy
  - IP-CIDR,192.168.0.0/16,DIRECT
  - MATCH,Proxy
"#;

    #[test]
    fn parse_full_config() {
        let config: MiemieConfig = serde_yaml::from_str(FULL_CONFIG).unwrap();
        assert_eq!(config.mode, "rule");
        assert_eq!(config.mixed_port, 7890);
        assert!(config.allow_lan);
        assert_eq!(config.log_level, "debug");
        assert_eq!(config.secret, Some("test-secret".to_string()));
        assert_eq!(
            config.external_controller,
            Some("127.0.0.1:9090".to_string())
        );
    }

    #[test]
    fn parse_proxies() {
        let config: MiemieConfig = serde_yaml::from_str(FULL_CONFIG).unwrap();
        assert_eq!(config.proxies.len(), 2);

        let ss = &config.proxies[0];
        assert_eq!(ss.name, "my-ss");
        assert_eq!(ss.proxy_type, "ss");
        assert_eq!(ss.server, Some("1.2.3.4".to_string()));
        assert_eq!(ss.port, Some(8388));
        assert_eq!(ss.cipher, Some("aes-256-gcm".to_string()));

        let vless = &config.proxies[1];
        assert_eq!(vless.name, "my-vless");
        assert_eq!(vless.proxy_type, "vless");
        assert_eq!(
            vless.uuid,
            Some("12345678-1234-1234-1234-123456789012".to_string())
        );
        assert_eq!(vless.tls, Some(true));
    }

    #[test]
    fn parse_proxy_groups() {
        let config: MiemieConfig = serde_yaml::from_str(FULL_CONFIG).unwrap();
        assert_eq!(config.proxy_groups.len(), 2);

        let select = &config.proxy_groups[0];
        assert_eq!(select.name, "Proxy");
        assert_eq!(select.group_type, "select");
        assert_eq!(select.proxies, vec!["my-ss", "my-vless", "DIRECT"]);

        let auto = &config.proxy_groups[1];
        assert_eq!(auto.name, "Auto");
        assert_eq!(auto.group_type, "url-test");
        assert_eq!(auto.interval, Some(300));
    }

    #[test]
    fn parse_rules() {
        let config: MiemieConfig = serde_yaml::from_str(FULL_CONFIG).unwrap();
        assert_eq!(config.rules.len(), 4);
        assert_eq!(config.rules[0], "DOMAIN-SUFFIX,google.com,Proxy");
        assert_eq!(config.rules[3], "MATCH,Proxy");
    }

    #[test]
    fn parse_dns_config() {
        let config: MiemieConfig = serde_yaml::from_str(FULL_CONFIG).unwrap();
        assert!(config.dns.enable);
        assert_eq!(config.dns.listen, "0.0.0.0:1053");
        assert_eq!(config.dns.enhanced_mode, "fake-ip");
        assert_eq!(config.dns.fake_ip_range, "198.18.0.0/15");
        assert_eq!(config.dns.nameserver.len(), 2);
        assert_eq!(config.dns.fallback.len(), 1);
    }

    #[test]
    fn parse_tun_config() {
        let config: MiemieConfig = serde_yaml::from_str(FULL_CONFIG).unwrap();
        assert!(config.tun.enable);
        assert_eq!(config.tun.device, "utun0");
        assert_eq!(config.tun.stack, "gvisor");
        assert!(config.tun.auto_route);
        assert!(config.tun.auto_detect_interface);
    }

    #[test]
    fn unknown_fields_silently_ignored() {
        let yaml = r#"
mode: rule
mixed-port: 7890
unknown-future-field: some-value
another-unknown:
  nested: true
"#;
        let config: MiemieConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.mode, "rule");
        assert_eq!(config.mixed_port, 7890);
        // Unknown fields captured in extra
        assert!(config.extra.contains_key("unknown-future-field"));
    }

    #[test]
    fn missing_optional_fields_get_defaults() {
        let yaml = "{}";
        let config: MiemieConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.mode, "rule");
        assert_eq!(config.bind_address, "*");
        assert_eq!(config.log_level, "info");
        // mihomo compat: config.go DefaultRawConfig has no keepalive settings
        // (Go's defaults apply) and `IPv6: true`.
        assert_eq!(config.keep_alive_idle, 0);
        assert_eq!(config.keep_alive_interval, 0);
        assert!(config.ipv6);
        assert!(!config.allow_lan);
        assert_eq!(config.port, 0);
        assert!(config.proxies.is_empty());
        assert!(config.rules.is_empty());

        let sniffer: SnifferConfig = serde_yaml::from_str("{}").unwrap();
        assert!(sniffer.override_destination);
        assert!(sniffer.force_dns_mapping);
        assert!(sniffer.parse_pure_ip);
        assert!(!sniffer.enable);
    }

    #[test]
    fn out_of_range_port_rejected() {
        // mihomo compat: Go's yaml.v3 errors when decoding an out-of-range or
        // negative number into uint16 — no silent wrapping.
        assert!(serde_yaml::from_str::<MiemieConfig>("mixed-port: 99999").is_err());
        assert!(serde_yaml::from_str::<MiemieConfig>("mixed-port: -1").is_err());
        assert!(serde_yaml::from_str::<MiemieConfig>("mixed-port: \"99999\"").is_err());
        // String-encoded and null ports still work.
        let config: MiemieConfig = serde_yaml::from_str("mixed-port: \"7890\"").unwrap();
        assert_eq!(config.mixed_port, 7890);
        let config: MiemieConfig = serde_yaml::from_str("mixed-port: ~").unwrap();
        assert_eq!(config.mixed_port, 0);
    }

    #[test]
    fn fields_without_a_value_keep_their_defaults() {
        let config = MiemieConfig::parse_str(
            "log-level:\nipv6:\nallow-lan:\nbind-address:\nkeep-alive-interval:\nhosts:\n\
             dns: {ipv6: , use-hosts: , enhanced-mode: , fallback-filter: {geoip: , domain: }}\n\
             tun: {enable: , dns-hijack: }\nprofile: {store-selected: }\n\
             sniffer: {enable: true, sniff: {TLS: }}\n",
        )
        .unwrap();
        assert_eq!(config.log_level, "info");
        assert_eq!(config.bind_address, "*");
        assert!(config.ipv6 && config.dns.use_hosts);
        // An entry without a value is still an entry: TLS with its usual ports.
        assert!(config.sniffer.unwrap().sniff["TLS"].ports.is_empty());
    }

    /// Regression: each of these stopped the core from starting.
    ///
    /// mihomo compat: see [`yaml::decode`].
    #[test]
    fn scalars_need_not_be_quoted() {
        let config = MiemieConfig::parse_str(
            "secret: 123456\nallow-lan: yes\nproxies: [{name: 1, type: vless, server: a.example, port: '443', uuid: 7, udp: 1, reality-opts: {public-key: a, short-id: 12345678}, ws-opts: {headers: {Edge: 1}}}, {name: b, type: vmess, server: a.example, port: 443, alterId: '0', password: 5}]\nproxy-groups: [{name: 2024, type: url-test, proxies: [1, b], expected-status: 204, lazy: 0}]\nproxy-providers: {list: {type: http, url: 'http://a.example', size-limit: '100'}}\n",
        )
        .unwrap();
        assert_eq!(config.secret.as_deref(), Some("123456"));
        assert!(config.allow_lan);
        let node = &config.proxies[0];
        assert_eq!(
            (node.name.as_str(), node.port, node.udp),
            ("1", Some(443), Some(true))
        );
        let reality = node.reality_opts.as_ref().unwrap();
        assert_eq!(reality.short_id.as_deref(), Some("12345678"));
        assert_eq!(node.ws_opts.as_ref().unwrap().headers["Edge"], "1");
        assert_eq!(config.proxies[1].alter_id, Some(0));
        let group = &config.proxy_groups[0];
        assert_eq!((group.name.as_str(), group.lazy), ("2024", Some(false)));
        assert_eq!(group.proxies, ["1", "b"]);
        assert_eq!(group.expected_status.as_deref(), Some("204"));
        assert_eq!(config.proxy_providers["list"].size_limit, 100);
    }

    #[test]
    fn mode_and_log_level_ignore_case() {
        let config = MiemieConfig::parse_str("mode: Global\nlog-level: Silent\n").unwrap();
        assert_eq!(
            (config.mode.as_str(), config.log_level.as_str()),
            ("global", "silent")
        );
        assert!(MiemieConfig::parse_str("mode: script\n").is_err());
        assert!(MiemieConfig::parse_str("log-level: loud\n").is_err());

        // Regression: these were taken for redir-host and for a blacklist.
        let dns = "dns: {enhanced-mode: Fake-IP, fake-ip-filter-mode: Whitelist}\n";
        let dns = MiemieConfig::parse_str(dns).unwrap().dns;
        assert_eq!(
            (dns.enhanced_mode.as_str(), dns.fake_ip_filter_mode.as_str()),
            ("fake-ip", "whitelist")
        );
        assert!(MiemieConfig::parse_str("dns: {enhanced-mode: fakeip}\n").is_err());
        assert!(MiemieConfig::parse_str("dns: {fake-ip-filter-mode: white}\n").is_err());
    }

    /// Regression: whoever set one of them was not told that it is for nothing.
    #[test]
    fn options_without_effect_are_known() {
        let options = |yaml: &str| -> Vec<&str> {
            let config = MiemieConfig::parse_str(yaml).unwrap();
            config.options_without_effect().collect()
        };
        let none = "tunnels: []\niptables: {enable: false}\nexternal-controller-tls: ''\nss-config: ''\nmixed-port: 7890\n";
        assert!(options(none).is_empty());
        let some = "tunnels: ['tcp,127.0.0.1:1,a.example:1,DIRECT']\niptables: {enable: true}\nexternal-doh-server: /dns-query\n";
        assert_eq!(
            options(some),
            ["tunnels", "iptables", "external-doh-server"]
        );
    }

    #[test]
    fn empty_listeners_block_is_accepted() {
        // The struct field exists for forward-compat YAML parsing; an empty
        // or absent `listeners:` block must not trip validation.
        MiemieConfig::parse_str("listeners: []\n").expect("empty listeners must validate");
        MiemieConfig::parse_str("{}\n").expect("absent listeners must validate");
    }

    #[test]
    fn non_empty_listeners_block_rejected_as_out_of_scope() {
        // Architecture rule: any non-empty `listeners:` block is rejected at
        // load time. Even a "supported" type like mixed isn't honored here —
        // OpenClash drives inbounds via the top-level port settings, which is
        // the only in-scope listener-config surface. Accepting and ignoring
        // the block would silently break operator expectations.
        let yamls = [
            // would-be-supported type
            r#"
listeners:
  - name: my-mixed
    type: mixed
    listen: 0.0.0.0:7890
"#,
            // out-of-scope type
            r#"
listeners:
  - name: hy2-in
    type: hysteria2
    listen: 0.0.0.0:443
"#,
            // unknown type
            r#"
listeners:
  - name: bad
    type: nonexistent-listener
    listen: 0.0.0.0:8080
"#,
        ];
        for yaml in yamls {
            let err = MiemieConfig::parse_str(yaml).expect_err("non-empty listeners must error");
            let msg = format!("{err}");
            assert!(
                msg.contains("listeners") && msg.contains("out of scope"),
                "wrong error for `{yaml}`: {msg}"
            );
        }
    }

    #[test]
    fn yaml_merge_keys_resolved() {
        // mihomo compat: `<<: *anchor` merge keys must be resolved (yaml.v3
        // behavior). The merged `type`/`server`/`port` must appear on each proxy.
        let yaml = r#"
pd: &pd
  type: ss
  cipher: aes-128-gcm
  password: pw
proxies:
  - <<: *pd
    name: node-a
    server: 1.1.1.1
    port: 8388
  - <<: *pd
    name: node-b
    server: 2.2.2.2
    port: 8389
"#;
        let cfg = MiemieConfig::parse_str(yaml).expect("merge keys must resolve");
        assert_eq!(cfg.proxies.len(), 2);
        assert_eq!(cfg.proxies[0].proxy_type, "ss");
        assert_eq!(cfg.proxies[0].name, "node-a");
        assert_eq!(cfg.proxies[1].proxy_type, "ss");
        assert_eq!(cfg.proxies[1].cipher.as_deref(), Some("aes-128-gcm"));
    }
}
