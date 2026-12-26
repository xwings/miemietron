use super::{yaml, FlexNumVisitor};
use anyhow::Context;
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use std::collections::HashMap;

/// Deserialize a value that might be either a number or a quoted string.
/// mihomo configs from subscriptions often have `interval: "3600"` instead of `interval: 3600`.
fn deserialize_flexible_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexNumVisitor::<u64>::new())
}

/// The seconds between two updates of a list; a negative number is for none.
///
/// mihomo compat: component/resource/fetcher.go, which asks for `interval > 0`.
/// Checks of nodes have no such number: there it stops mihomo.
pub(super) fn deserialize_update_interval<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let seconds = deserializer.deserialize_any(FlexNumVisitor::<i64>::new())?;
    Ok(seconds.map(|seconds| seconds.try_into().unwrap_or(0)))
}

fn deserialize_flexible_u32<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexNumVisitor::<u32>::new())
}

fn deserialize_flexible_u16<'de, D>(deserializer: D) -> Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexNumVisitor::<u16>::new())
}

fn deserialize_optional_flexible_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de;

    struct FlexStringVisitor;
    impl<'de> de::Visitor<'de> for FlexStringVisitor {
        type Value = Option<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a string or scalar value")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            d.deserialize_any(FlexStringVisitor)
        }
    }

    deserializer.deserialize_any(FlexStringVisitor)
}

/// Proxy definition from config. Uses serde flatten to accept all protocol-specific fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyConfig {
    pub name: String,

    #[serde(rename = "type")]
    pub proxy_type: String,

    #[serde(default)]
    pub server: Option<String>,
    #[serde(default, deserialize_with = "deserialize_flexible_u16")]
    pub port: Option<u16>,

    // SS fields
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub udp: Option<bool>,
    #[serde(default)]
    pub udp_over_tcp: Option<bool>,
    #[serde(default)]
    pub udp_over_tcp_version: Option<u8>,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<HashMap<String, serde_yaml::Value>>,

    // VMess fields
    #[serde(default, alias = "alterId")]
    pub alter_id: Option<u16>,

    // VLESS fields
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub encryption: Option<String>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub xudp: Option<bool>,
    #[serde(default)]
    pub packet_addr: Option<bool>,

    // TLS fields
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub servername: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: Option<bool>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub client_fingerprint: Option<String>,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,

    // Reality
    #[serde(default)]
    pub reality_opts: Option<RealityOpts>,

    // ECH
    #[serde(default)]
    pub ech_opts: Option<HashMap<String, serde_yaml::Value>>,

    // Transport
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub ws_opts: Option<WsOpts>,
    #[serde(default)]
    pub grpc_opts: Option<GrpcOpts>,
    #[serde(default)]
    pub h2_opts: Option<H2Opts>,
    #[serde(default)]
    pub http_opts: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(default)]
    pub xhttp_opts: Option<XHttpOpts>,

    // SS over Trojan
    #[serde(default)]
    pub ss_opts: Option<HashMap<String, serde_yaml::Value>>,

    // Base options
    #[serde(default)]
    pub tfo: Option<bool>,
    #[serde(default)]
    pub mptcp: Option<bool>,
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub ip_version: Option<String>,
    #[serde(default)]
    pub dialer_proxy: Option<String>,

    // Catch-all
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

impl ProxyConfig {
    /// An option that has no field of its own, read the way the others are.
    pub fn option<T: DeserializeOwned>(&self, name: &str) -> anyhow::Result<Option<T>> {
        let value = self.extra.get(name).cloned();
        let option = value.map(yaml::decode).transpose();
        option.with_context(|| format!("'{name}'"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RealityOpts {
    pub public_key: Option<String>,
    pub short_id: Option<String>,
    #[serde(default)]
    pub support_x25519mlkem768: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct WsOpts {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub max_early_data: Option<u32>,
    #[serde(default)]
    pub early_data_header_name: Option<String>,
    #[serde(default)]
    pub v2ray_http_upgrade: Option<bool>,
    #[serde(default)]
    pub v2ray_http_upgrade_fast_open: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct GrpcOpts {
    #[serde(default)]
    pub grpc_service_name: Option<String>,
    #[serde(default)]
    pub grpc_user_agent: Option<String>,
    #[serde(default)]
    pub ping_interval: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct H2Opts {
    #[serde(default)]
    pub host: Vec<String>,
    #[serde(default)]
    pub path: Option<String>,
}

/// VLESS XHTTP (formerly SplitHTTP) transport options.
///
/// The field names mirror mihomo's `adapter/outbound/vless.go`. Numeric range
/// values remain strings because mihomo accepts both a scalar (for example
/// `30`) and a range (for example `20-80`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct XHttpOpts {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub no_grpc_header: Option<bool>,
    #[serde(default)]
    pub x_padding_bytes: Option<String>,
    #[serde(default)]
    pub x_padding_obfs_mode: Option<bool>,
    #[serde(default)]
    pub x_padding_key: Option<String>,
    #[serde(default)]
    pub x_padding_header: Option<String>,
    #[serde(default)]
    pub x_padding_placement: Option<String>,
    #[serde(default)]
    pub x_padding_method: Option<String>,
    #[serde(default)]
    pub uplink_http_method: Option<String>,
    #[serde(default)]
    pub session_placement: Option<String>,
    #[serde(default)]
    pub session_key: Option<String>,
    #[serde(default)]
    pub session_table: Option<String>,
    #[serde(default)]
    pub session_length: Option<String>,
    #[serde(default)]
    pub seq_placement: Option<String>,
    #[serde(default)]
    pub seq_key: Option<String>,
    #[serde(default)]
    pub uplink_data_placement: Option<String>,
    #[serde(default)]
    pub uplink_data_key: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub uplink_chunk_size: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub sc_max_each_post_bytes: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub sc_min_posts_interval_ms: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub max_receive_buffer_per_stream: Option<String>,
    #[serde(default)]
    pub reuse_settings: Option<XHttpReuseSettings>,
    #[serde(default)]
    pub download_settings: Option<XHttpDownloadSettings>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct XHttpReuseSettings {
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub max_concurrency: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub max_connections: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub c_max_reuse_times: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub h_max_request_times: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub h_max_reusable_secs: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_flexible_string")]
    pub h_keep_alive_period: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct XHttpDownloadSettings {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub reuse_settings: Option<XHttpReuseSettings>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default, deserialize_with = "deserialize_flexible_u16")]
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    #[serde(default)]
    pub ech_opts: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(default)]
    pub reality_opts: Option<RealityOpts>,
    #[serde(default)]
    pub skip_cert_verify: Option<bool>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub servername: Option<String>,
    #[serde(default)]
    pub client_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyGroupConfig {
    pub name: String,

    #[serde(rename = "type")]
    pub group_type: String,

    #[serde(default)]
    pub proxies: Vec<String>,

    #[serde(default, rename = "use")]
    pub use_providers: Vec<String>,

    #[serde(default)]
    pub url: Option<String>,
    #[serde(default, deserialize_with = "deserialize_flexible_u64")]
    pub interval: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_flexible_u32")]
    pub tolerance: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_flexible_u64")]
    pub timeout: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_flexible_u32")]
    pub max_failed_times: Option<u32>,
    #[serde(default)]
    pub lazy: Option<bool>,
    #[serde(default)]
    pub expected_status: Option<String>,

    /// What a select group uses until something else is chosen.
    #[serde(default)]
    pub default_selected: Option<String>,

    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub hash_key: Option<String>,

    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub exclude_filter: Option<String>,
    #[serde(default)]
    pub exclude_type: Option<String>,

    #[serde(default)]
    pub disable_udp: Option<bool>,
    #[serde(default)]
    pub hidden: Option<bool>,
    #[serde(default)]
    pub icon: Option<String>,

    #[serde(default)]
    pub include_all: Option<bool>,
    #[serde(default)]
    pub include_all_proxies: Option<bool>,
    #[serde(default)]
    pub include_all_providers: Option<bool>,
    #[serde(default)]
    pub empty_fallback: Option<String>,

    // Catch-all
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

impl ProxyGroupConfig {
    pub fn includes_all_proxies(&self) -> bool {
        self.include_all == Some(true) || self.include_all_proxies == Some(true)
    }

    pub fn includes_all_providers(&self) -> bool {
        self.include_all == Some(true) || self.include_all_providers == Some(true)
    }

    pub fn uses_provider(&self, provider: &str) -> bool {
        self.includes_all_providers() || self.use_providers.iter().any(|name| name == provider)
    }

    /// What to dial through while there is nothing in the group.
    pub fn empty_fallback(&self) -> Option<&str> {
        let name = self.empty_fallback.as_deref();
        name.filter(|name| !name.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: String,

    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, deserialize_with = "deserialize_update_interval")]
    pub interval: Option<u64>,

    /// The outbound to download through, whatever the rules say.
    #[serde(default)]
    pub proxy: Option<String>,
    /// Extra request headers for the download.
    #[serde(default)]
    pub header: HashMap<String, Vec<String>>,
    /// The most bytes to download; 0 for any number.
    #[serde(default)]
    pub size_limit: usize,

    /// The proxies of an `inline` provider.
    #[serde(default)]
    pub payload: Vec<serde_yaml::Value>,

    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,

    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub exclude_filter: Option<String>,
    #[serde(default)]
    pub exclude_type: Option<String>,

    // Catch-all
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct HealthCheckConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default, deserialize_with = "deserialize_flexible_u64")]
    pub interval: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: `username: 123456` was not a string and thus ignored, like
    /// every number and quoted number among the options without a field.
    #[test]
    fn options_without_a_field_are_converted_as_well() {
        let node = "{name: n, type: http, username: 123456, headers: {X-Id: 7}, version: '3'}";
        let node: ProxyConfig = yaml::parse(node).unwrap();
        let username: Option<String> = node.option("username").unwrap();
        assert_eq!(username.as_deref(), Some("123456"));
        let headers: HashMap<String, String> = node.option("headers").unwrap().unwrap();
        assert_eq!(headers["X-Id"], "7");
        assert_eq!(node.option::<u8>("version").unwrap(), Some(3));
        assert_eq!(node.option::<u8>("reuse").unwrap(), None);
        let error = node.option::<u8>("headers").unwrap_err();
        assert!(format!("{error:#}").contains("'headers'"));
    }

    /// Regression: `interval: -1`, which stands for "never" in many configs,
    /// kept the core from starting.
    #[test]
    fn lists_with_a_negative_interval_are_never_updated() {
        let text = "{type: http, url: 'http://a.example/x', interval: -1}";
        let nodes: ProxyProviderConfig = yaml::parse(text).unwrap();
        assert_eq!(nodes.interval, Some(0));
        let rules: crate::config::RuleProviderConfig = yaml::parse(text).unwrap();
        assert_eq!(rules.interval, Some(0));
        // mihomo does not start with such an interval between checks.
        let group = "{name: g, type: url-test, proxies: [DIRECT], interval: -1}";
        assert!(yaml::parse::<ProxyGroupConfig>(group).is_err());
    }

    #[test]
    fn parse_ss_proxy_config() {
        let yaml = r#"
name: "ss-server"
type: ss
server: 1.2.3.4
port: 8388
cipher: 2022-blake3-aes-256-gcm
password: "dGVzdC1rZXktMTIzNDU2Nzg5MGFiY2RlZg=="
udp: true
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.name, "ss-server");
        assert_eq!(config.proxy_type, "ss");
        assert_eq!(config.server.as_deref(), Some("1.2.3.4"));
        assert_eq!(config.port, Some(8388));
        assert_eq!(config.cipher.as_deref(), Some("2022-blake3-aes-256-gcm"));
        assert_eq!(
            config.password.as_deref(),
            Some("dGVzdC1rZXktMTIzNDU2Nzg5MGFiY2RlZg==")
        );
        assert_eq!(config.udp, Some(true));
    }

    #[test]
    fn parse_vless_config_with_reality() {
        let yaml = r#"
name: "vless-reality"
type: vless
server: example.com
port: 443
uuid: "12345678-1234-1234-1234-123456789abc"
flow: xtls-rprx-vision
tls: true
sni: www.microsoft.com
client-fingerprint: chrome
reality-opts:
  public-key: "abc123publickey"
  short-id: "deadbeef"
network: tcp
udp: true
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.name, "vless-reality");
        assert_eq!(config.proxy_type, "vless");
        assert_eq!(config.server.as_deref(), Some("example.com"));
        assert_eq!(config.port, Some(443));
        assert_eq!(
            config.uuid.as_deref(),
            Some("12345678-1234-1234-1234-123456789abc")
        );
        assert_eq!(config.flow.as_deref(), Some("xtls-rprx-vision"));
        assert_eq!(config.tls, Some(true));
        assert_eq!(config.sni.as_deref(), Some("www.microsoft.com"));
        assert_eq!(config.client_fingerprint.as_deref(), Some("chrome"));
        assert_eq!(config.network.as_deref(), Some("tcp"));

        let reality = config.reality_opts.as_ref().unwrap();
        assert_eq!(reality.public_key.as_deref(), Some("abc123publickey"));
        assert_eq!(reality.short_id.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn parse_vmess_config_with_alter_id() {
        let yaml = r#"
name: "vmess-server"
type: vmess
server: vmess.example.com
port: 10086
uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
alterId: 0
cipher: auto
tls: true
network: ws
ws-opts:
  path: /vmess-ws
  headers:
    Host: cdn.example.com
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.name, "vmess-server");
        assert_eq!(config.proxy_type, "vmess");
        assert_eq!(config.server.as_deref(), Some("vmess.example.com"));
        assert_eq!(config.port, Some(10086));
        assert_eq!(
            config.uuid.as_deref(),
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );
        assert_eq!(config.alter_id, Some(0));
        assert_eq!(config.cipher.as_deref(), Some("auto"));
        assert_eq!(config.tls, Some(true));
        assert_eq!(config.network.as_deref(), Some("ws"));

        let ws = config.ws_opts.as_ref().unwrap();
        assert_eq!(ws.path.as_deref(), Some("/vmess-ws"));
        assert_eq!(
            ws.headers.get("Host").map(|s| s.as_str()),
            Some("cdn.example.com")
        );
    }

    #[test]
    fn parse_ssr_config_with_obfs_protocol() {
        let yaml = r#"
name: "ssr-server"
type: ssr
server: ssr.example.com
port: 9999
cipher: aes-256-cfb
password: "secret"
obfs: http_simple
obfs-param: "cdn.example.com"
protocol: auth_aes128_md5
protocol-param: "12345:abcdef"
udp: false
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.name, "ssr-server");
        assert_eq!(config.proxy_type, "ssr");
        assert_eq!(config.server.as_deref(), Some("ssr.example.com"));
        assert_eq!(config.port, Some(9999));
        assert_eq!(config.cipher.as_deref(), Some("aes-256-cfb"));
        assert_eq!(config.password.as_deref(), Some("secret"));
        assert_eq!(config.udp, Some(false));

        // SSR-specific fields end up in the extra map.
        assert_eq!(
            config.extra.get("obfs").and_then(|v| v.as_str()),
            Some("http_simple")
        );
        assert_eq!(
            config.extra.get("obfs-param").and_then(|v| v.as_str()),
            Some("cdn.example.com")
        );
        assert_eq!(
            config.extra.get("protocol").and_then(|v| v.as_str()),
            Some("auth_aes128_md5")
        );
        assert_eq!(
            config.extra.get("protocol-param").and_then(|v| v.as_str()),
            Some("12345:abcdef")
        );
    }

    #[test]
    fn parse_proxy_config_unknown_fields_ignored() {
        let yaml = r#"
name: "test"
type: ss
server: 1.2.3.4
port: 8388
cipher: aes-256-gcm
password: "pass"
some-future-field: "whatever"
another-unknown: 42
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.name, "test");
        // Unknown fields should be in the extra map, not causing parse errors.
        assert!(config.extra.contains_key("some-future-field"));
        assert!(config.extra.contains_key("another-unknown"));
    }

    #[test]
    fn out_of_range_numbers_rejected() {
        // mihomo compat: Go's yaml.v3 errors on overflow/negative into sized
        // unsigned integer fields — no silent wrapping.
        let yaml = "name: p\ntype: ss\nserver: 1.2.3.4\nport: 99999\n";
        assert!(serde_yaml::from_str::<ProxyConfig>(yaml).is_err());
        let yaml = "name: p\ntype: ss\nserver: 1.2.3.4\nport: -1\n";
        assert!(serde_yaml::from_str::<ProxyConfig>(yaml).is_err());
        // u64 field: negative errors instead of wrapping to a huge value.
        let yaml = "name: g\ntype: url-test\ninterval: -300\n";
        assert!(serde_yaml::from_str::<ProxyGroupConfig>(yaml).is_err());
        // u32 field: overflow errors.
        let yaml = "name: g\ntype: url-test\ntolerance: 4294967296\n";
        assert!(serde_yaml::from_str::<ProxyGroupConfig>(yaml).is_err());
        // In-range values (number or quoted string) still parse.
        let yaml = "name: p\ntype: ss\nserver: 1.2.3.4\nport: \"8388\"\n";
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.port, Some(8388));
    }

    #[test]
    fn parse_proxy_group_config() {
        let yaml = r#"
name: "Auto"
type: url-test
proxies:
  - proxy-a
  - proxy-b
url: "http://www.gstatic.com/generate_204"
interval: 300
tolerance: 50
"#;
        let config: ProxyGroupConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.name, "Auto");
        assert_eq!(config.group_type, "url-test");
        assert_eq!(config.proxies, vec!["proxy-a", "proxy-b"]);
        assert_eq!(
            config.url.as_deref(),
            Some("http://www.gstatic.com/generate_204")
        );
        assert_eq!(config.interval, Some(300));
        assert_eq!(config.tolerance, Some(50));
    }

    #[test]
    fn parse_ws_opts() {
        let yaml = r#"
path: /ws-path
headers:
  Host: example.com
  User-Agent: test
max-early-data: 2048
early-data-header-name: Sec-WebSocket-Protocol
"#;
        let opts: WsOpts = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(opts.path.as_deref(), Some("/ws-path"));
        assert_eq!(
            opts.headers.get("Host").map(|s| s.as_str()),
            Some("example.com")
        );
        assert_eq!(opts.max_early_data, Some(2048));
        assert_eq!(
            opts.early_data_header_name.as_deref(),
            Some("Sec-WebSocket-Protocol")
        );
    }

    #[test]
    fn parse_reality_opts() {
        let yaml = r#"
public-key: "test-public-key"
short-id: "abcd1234"
"#;
        let opts: RealityOpts = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(opts.public_key.as_deref(), Some("test-public-key"));
        assert_eq!(opts.short_id.as_deref(), Some("abcd1234"));
    }

    #[test]
    fn parse_xhttp_opts() {
        let yaml = r#"
name: test-xhttp
type: vless
server: proxy.example.com
port: 443
uuid: 11111111-2222-3333-4444-555555555555
tls: true
network: xhttp
alpn: [h2, http/1.1]
xhttp-opts:
  host: edge.example.com
  mode: auto
  path: /tunnel
  x-padding-bytes: 100-1000
  sc-max-each-post-bytes: 1000000
  sc-min-posts-interval-ms: "30"
  max-receive-buffer-per-stream: 8388608
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        let opts = config.xhttp_opts.as_ref().unwrap();
        assert_eq!(opts.host.as_deref(), Some("edge.example.com"));
        assert_eq!(opts.mode.as_deref(), Some("auto"));
        assert_eq!(opts.path.as_deref(), Some("/tunnel"));
        assert_eq!(opts.x_padding_bytes.as_deref(), Some("100-1000"));
        assert_eq!(opts.sc_max_each_post_bytes.as_deref(), Some("1000000"));
        assert_eq!(opts.sc_min_posts_interval_ms.as_deref(), Some("30"));
        assert_eq!(
            opts.max_receive_buffer_per_stream.as_deref(),
            Some("8388608")
        );
    }
}
