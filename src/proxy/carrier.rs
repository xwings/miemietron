//! What the streams of a VMess, VLESS or Trojan node travel in on the way to
//! its server: TCP, TLS or Reality if asked for, and one of the transports on
//! top. The options that say so are the same for all three, but for details.
//!
//! mihomo compat: adapter/outbound/{vmess,vless,trojan}.go, `NewVmess` and so
//! on, `StreamConnContext` and `streamTLSConn`.

use anyhow::{bail, Context, Result};
use serde_yaml::Value;
use tokio::net::TcpStream;
use tracing::{debug, warn};

use super::{dial_server, Unsupported};
use crate::config::proxy::ProxyConfig;
use crate::dns::DnsResolver;
use crate::transport::grpc::call_path;
use crate::transport::reality::RealityConfig;
use crate::transport::stack::{
    wrap_transport, Layered, Secured, SecuritySpec, TransportKind, TransportSpec,
};
use crate::transport::tcp::ConnectOpts;
use crate::transport::tls::{server_pin, TlsOptions};
use crate::transport::ws::WsOptions;
use crate::transport::xhttp::XHttpConfig;

/// A protocol that travels in others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Vmess,
    Vless,
    Trojan,
}

impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Self::Vmess => "VMess",
            Self::Vless => "VLESS",
            Self::Trojan => "Trojan",
        }
    }
}

/// The way to the server of a node.
pub struct Carrier {
    name: String,
    server: String,
    port: u16,
    connect_opts: ConnectOpts,
    spec: TransportSpec,
    /// Why the server would not understand us.
    unusable: Option<String>,
}

impl Carrier {
    /// Read the options of a node.
    ///
    /// One that asks for what there is not here stays in the list, and every
    /// dial of it fails: neither may it go without, nor is one node a reason
    /// to run without all the others.
    pub fn new(protocol: Protocol, config: &ProxyConfig) -> Result<Self> {
        let label = protocol.name();
        let server = config.server.clone();
        let server = server.with_context(|| format!("{label}: missing 'server'"))?;
        let port = config.port;
        let port = port.with_context(|| format!("{label}: missing 'port'"))?;
        let unusable = unusable(protocol, config);
        warn_if_unusable(config, unusable.as_deref());
        Ok(Self {
            name: config.name.clone(),
            connect_opts: ConnectOpts::from_proxy_config(config),
            spec: TransportSpec {
                label,
                security: security(protocol, config, &server)?,
                transport: transport(protocol, config, &server, port)?,
            },
            server,
            port,
            unusable,
        })
    }

    /// Open a stream to the server.
    pub async fn connect(&self, dns: &DnsResolver) -> Result<Layered<Secured<TcpStream>>> {
        let label = self.spec.label;
        if let Some(reason) = &self.unusable {
            bail!(Unsupported(format!("{label}: {reason}")));
        }
        let (server, port) = (&self.server, self.port);
        debug!("{label} [{}]: connecting to {server}:{port}", self.name);
        let stream = dial_server(server, port, dns, &self.connect_opts).await?;
        wrap_transport(stream, &self.spec).await
    }
}

fn network(config: &ProxyConfig) -> &str {
    config.network.as_deref().unwrap_or("tcp")
}

/// Go's zero value: what an option decodes to when it is left out.
fn is_zero(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(set) => !set,
        Value::Number(number) => number.as_f64() == Some(0.0),
        Value::String(text) => text.is_empty(),
        _ => false,
    }
}

/// The security layer `config` asks for, if it is one of those mihomo has and
/// this does not.
fn unimplemented_security(config: &ProxyConfig) -> Option<&'static str> {
    // Each with the options whose zero values leave it out (`Parse`).
    const LAYERS: [(&str, &[&str]); 5] = [
        ("ech-opts", &["enable"]),
        ("shadow-tls-opts", &["password", "version"]),
        (
            "restls-opts",
            &["password", "version-hint", "restls-script"],
        ),
        ("jls-opts", &["username", "password"]),
        ("tlsmirror-opts", &["primary-key"]),
    ];
    let is_set = |layer: &str, option: &str| {
        let value = match layer {
            "ech-opts" => config.ech_opts.as_ref().and_then(|opts| opts.get(option)),
            _ => config.extra.get(layer).and_then(|opts| opts.get(option)),
        };
        value.is_some_and(|value| !is_zero(value))
    };
    let mut layers = LAYERS.into_iter();
    let layer = layers.find(|(layer, options)| options.iter().any(|option| is_set(layer, option)));
    layer.map(|(layer, _)| layer)
}

fn missing(what: &str) -> Option<String> {
    Some(format!("{what} is not implemented"))
}

/// Tell of a node that is in the list for nothing.
pub(super) fn warn_if_unusable(config: &ProxyConfig, reason: Option<&str>) {
    if let Some(reason) = reason {
        warn!("Proxy {}: {reason}, it cannot be used", config.name);
    }
}

/// Why no server understands the TLS of a node, if that is so.
pub(super) fn unusable_security(config: &ProxyConfig) -> Option<String> {
    if let Some(layer) = unimplemented_security(config) {
        return missing(layer);
    }
    if [&config.certificate, &config.private_key]
        .iter()
        .any(|file| file.as_deref() > Some(""))
    {
        return missing("a client certificate");
    }
    let error = server_pin(config.fingerprint.as_deref()).err()?;
    Some(format!("fingerprint: {error}"))
}

/// What a node asks for that there is not here, though its server expects it.
fn unusable(protocol: Protocol, config: &ProxyConfig) -> Option<String> {
    match (network(config), protocol) {
        (network @ "http", Protocol::Vmess | Protocol::Vless)
        | (network @ ("mkcp" | "kcp" | "mekya"), Protocol::Vmess) => {
            return missing(&format!("network: {network}"));
        }
        _ => {}
    }
    let security = unusable_security(config);
    if security.is_some() {
        return security;
    }
    match protocol {
        Protocol::Vless => {
            // mihomo compat: vless.go NewVless — anything shorter is no flow.
            if let Some(flow) = config.flow.as_deref().filter(|flow| flow.len() >= 16) {
                return missing(&format!("flow: {flow}"));
            }
            let encryption = config.encryption.as_deref().unwrap_or_default();
            if !matches!(encryption, "" | "none") {
                return missing("encryption");
            }
        }
        Protocol::Trojan => {
            let enabled = config.ss_opts.as_ref().and_then(|opts| opts.get("enabled"));
            if enabled.is_some_and(|value| !is_zero(value)) {
                return missing("ss-opts");
            }
        }
        Protocol::Vmess => {}
    }
    None
}

/// The `Host` among the headers of `ws-opts`.
fn ws_host(config: &ProxyConfig) -> Option<&String> {
    let mut headers = config.ws_opts.iter().flat_map(|opts| &opts.headers);
    let host = headers.find(|(name, host)| name.eq_ignore_ascii_case("host") && !host.is_empty());
    host.map(|(_, host)| host)
}

/// The name of the server in TLS.
fn server_name<'a>(protocol: Protocol, config: &'a ProxyConfig, server: &'a str) -> &'a str {
    let names = [&config.sni, &config.servername];
    if let Some(name) = names.into_iter().flatten().find(|name| !name.is_empty()) {
        return name;
    }
    match (network(config), protocol) {
        ("ws", Protocol::Vmess | Protocol::Vless) => ws_host(config).map_or(server, |host| host),
        _ => server,
    }
}

fn security(protocol: Protocol, config: &ProxyConfig, server: &str) -> Result<SecuritySpec> {
    let server_name = server_name(protocol, config, server).to_string();
    let pin = server_pin(config.fingerprint.as_deref()).unwrap_or(None);
    let mut browser = config.client_fingerprint.clone();
    if pin.is_none() {
        browser = browser.or_else(|| config.fingerprint.clone());
    }

    let reality = config.reality_opts.as_ref();
    let key = reality.and_then(|opts| opts.public_key.as_deref());
    if reality.is_some() && key.is_none() {
        bail!("'reality-opts' has unset fields: public-key");
    }
    if let (Some(opts), Some(key)) = (reality, key.filter(|key| !key.is_empty())) {
        // mihomo compat: `GetRealityConn` takes no ALPN — the hello carries
        // the uTLS preset's own list whatever the transport or `alpn` say.
        return Ok(SecuritySpec::Reality(RealityConfig::from_opts(
            key,
            opts.short_id.as_deref().unwrap_or_default(),
            server_name,
            browser.as_deref(),
            opts.support_x25519mlkem768,
        )?));
    }

    // Without `tls` it is plain TCP, WebSocket or HTTP/2. Trojan has no such
    // option.
    if protocol != Protocol::Trojan && config.tls != Some(true) {
        return Ok(SecuritySpec::None);
    }
    Ok(SecuritySpec::Tls(TlsOptions {
        sni: server_name,
        skip_cert_verify: config.skip_cert_verify.unwrap_or(false),
        pin,
        alpn: alpn(protocol, config),
        fingerprint: browser,
    }))
}

/// The protocols TLS offers. Most transports take one, whatever `alpn` says:
/// neither an upgrade nor HTTP/2 can do with the other.
fn alpn(protocol: Protocol, config: &ProxyConfig) -> Vec<String> {
    let configured = config.alpn.clone();
    let names: &[&str] = match (network(config), protocol) {
        ("grpc" | "h2", _) | ("xhttp", Protocol::Vless) => &["h2"],
        ("ws", Protocol::Trojan) => match configured.filter(|alpn| !alpn.is_empty()) {
            Some(alpn) => return alpn,
            None => &["http/1.1"],
        },
        ("ws", _) => &["http/1.1"],
        _ => match (configured, protocol) {
            (Some(alpn), _) => return alpn,
            (None, Protocol::Trojan) => &["h2", "http/1.1"],
            (None, _) => &[],
        },
    };
    names.iter().map(|name| name.to_string()).collect()
}

/// `host` as it stands in a URL.
fn url_host(host: &str) -> String {
    match host.contains(':') {
        true => format!("[{host}]"),
        false => host.to_string(),
    }
}

fn transport(
    protocol: Protocol,
    config: &ProxyConfig,
    server: &str,
    port: u16,
) -> Result<TransportKind> {
    let label = protocol.name();
    let server_name = server_name(protocol, config, server);
    Ok(match (network(config), protocol) {
        ("ws", _) => {
            // VMess and VLESS name the address, not `servername`.
            let host = match protocol {
                Protocol::Trojan => server_name,
                Protocol::Vmess | Protocol::Vless => server,
            };
            let opts = config.ws_opts.clone().unwrap_or_default();
            let options = WsOptions::new(&url_host(host), &opts);
            TransportKind::Ws(options.with_context(|| label.to_string())?)
        }
        ("grpc", _) => {
            let opts = config.grpc_opts.clone().unwrap_or_default();
            let is_named = protocol == Protocol::Trojan
                || [&config.sni, &config.servername]
                    .iter()
                    .any(|name| name.as_deref() > Some(""));
            TransportKind::Grpc {
                authority: match is_named {
                    true => url_host(server_name),
                    false => format!("{}:{port}", url_host(server)),
                },
                path: call_path(opts.grpc_service_name.as_deref()),
                user_agent: opts.grpc_user_agent,
            }
        }
        // Trojan has none there.
        ("h2", _) => {
            let opts = config.h2_opts.clone().unwrap_or_default();
            let path = opts.path.unwrap_or_default();
            TransportKind::H2 {
                hosts: match opts.host.is_empty() {
                    true => vec!["www.example.com".to_string()],
                    false => opts.host,
                },
                path: format!("/{}", path.strip_prefix('/').unwrap_or(&path)),
            }
        }
        ("xhttp", Protocol::Vless) => {
            let opts = config.xhttp_opts.as_ref();
            let missing = match config.alpn.as_deref() {
                Some([only]) if only == "h3" => Some("HTTP/3 transport"),
                Some([only]) if only == "http/1.1" => Some("HTTP/1.1 transport"),
                _ => opts
                    .and_then(|opts| opts.download_settings.as_ref())
                    .map(|_| "download-settings"),
            };
            if let Some(what) = missing {
                bail!(Unsupported(format!(
                    "VLESS XHTTP: {what} is not implemented yet"
                )));
            }
            let has_reality = config.reality_opts.is_some();
            let xhttp = XHttpConfig::from_options(opts, server_name, has_reality)
                .context("VLESS XHTTP: invalid configuration")?;
            TransportKind::Xhttp(Box::new(xhttp))
        }
        // mihomo compat: the `default:` of its switch.
        _ => TransportKind::Plain,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [(Protocol, &str); 3] = [
        (Protocol::Vmess, "type: vmess, uuid: u"),
        (Protocol::Vless, "type: vless, uuid: u"),
        (Protocol::Trojan, "type: trojan, password: p"),
    ];

    fn try_load(protocol: Protocol, options: &str) -> Result<Carrier> {
        let kind = ALL.iter().find(|(other, _)| *other == protocol).unwrap().1;
        let node = format!("{{name: n, server: server.test, port: 443, {kind}, {options}}}");
        Carrier::new(protocol, &serde_yaml::from_str(&node).unwrap())
    }

    fn load(protocol: Protocol, options: &str) -> Carrier {
        try_load(protocol, options).unwrap()
    }

    fn tls(protocol: Protocol, options: &str) -> TlsOptions {
        match load(protocol, options).spec.security {
            SecuritySpec::Tls(options) => options,
            _ => panic!("no TLS with {options}"),
        }
    }

    /// The request for a WebSocket.
    fn request(protocol: Protocol, options: &str) -> String {
        match load(protocol, &format!("network: ws, {options}"))
            .spec
            .transport
        {
            TransportKind::Ws(options) => String::from_utf8(options.request(b"")).unwrap(),
            _ => panic!("no WebSocket with {options}"),
        }
    }

    #[test]
    fn each_transport_dictates_the_alpn() {
        for (protocol, _) in ALL {
            for network in ["grpc", "h2"] {
                let options = format!("tls: true, network: {network}, alpn: [http/1.1]");
                assert_eq!(tls(protocol, &options).alpn, ["h2"], "{options}");
            }
            let options = "tls: true, network: tcp, alpn: [h2, http/1.1]";
            assert_eq!(tls(protocol, options).alpn, ["h2", "http/1.1"]);
            let options = "tls: true, network: tcp, alpn: []";
            assert!(tls(protocol, options).alpn.is_empty());
        }
        let options = "tls: true, network: ws, alpn: [h2, http/1.1]";
        assert_eq!(tls(Protocol::Vmess, options).alpn, ["http/1.1"]);
        assert_eq!(tls(Protocol::Vless, options).alpn, ["http/1.1"]);
        // mihomo compat: trojan.go — here `alpn` has its way.
        assert_eq!(tls(Protocol::Trojan, options).alpn, ["h2", "http/1.1"]);
        let options = "tls: true, network: ws, alpn: []";
        assert_eq!(tls(Protocol::Trojan, options).alpn, ["http/1.1"]);
        // An exactly-[http/1.1] list is refused, so the interesting case is
        // the mixed one.
        let options = "tls: true, network: xhttp, alpn: [h2, http/1.1]";
        assert_eq!(tls(Protocol::Vless, options).alpn, ["h2"]);
    }

    /// Regression: Trojan offered no protocol unless `alpn` named one.
    ///
    /// mihomo compat: transport/trojan/trojan.go `DefaultALPN`.
    #[test]
    fn trojan_offers_http_by_itself() {
        assert_eq!(tls(Protocol::Trojan, "").alpn, ["h2", "http/1.1"]);
        assert_eq!(tls(Protocol::Trojan, "network: ws").alpn, ["http/1.1"]);
        assert!(tls(Protocol::Vless, "tls: true").alpn.is_empty());
        assert!(tls(Protocol::Vmess, "tls: true").alpn.is_empty());
    }

    #[test]
    fn tls_false_adds_no_security_layer_for_any_network() {
        for protocol in [Protocol::Vmess, Protocol::Vless] {
            for network in ["tcp", "ws", "grpc", "h2", "xhttp"] {
                let carrier = load(protocol, &format!("tls: false, network: {network}"));
                let is_plain = matches!(carrier.spec.security, SecuritySpec::None);
                assert!(is_plain, "{protocol:?} {network}");
            }
        }
        // The protocol mandates TLS.
        tls(Protocol::Trojan, "tls: false");
    }

    /// Regression: VMess did plain TLS with a server that speaks Reality.
    #[test]
    fn reality_takes_precedence_over_tls() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        for (protocol, _) in ALL {
            let options = |key: &str| {
                format!("tls: true, network: grpc, servername: site.test, client-fingerprint: chrome, reality-opts: {{public-key: '{key}', short-id: '01020304'}}")
            };
            match load(protocol, &options(key)).spec.security {
                SecuritySpec::Reality(config) => {
                    assert_eq!(config.server_name, "site.test");
                    assert_eq!(config.short_id, [1, 2, 3, 4, 0, 0, 0, 0]);
                }
                _ => panic!("no Reality for {protocol:?}"),
            }
            let error = try_load(protocol, &options("AAAA")).err().unwrap();
            assert_eq!(error.to_string(), "invalid REALITY public key");
            // mihomo compat: reality.go `Parse` — no key, no Reality. But the
            // key must be there, common/structure says.
            tls(protocol, &options(""));
            let no_key = try_load(protocol, "tls: true, reality-opts: {short-id: '12'}");
            assert_eq!(
                no_key.err().unwrap().to_string(),
                "'reality-opts' has unset fields: public-key"
            );
        }
    }

    /// Regression: `fingerprint` was taken for the browser to imitate.
    #[test]
    fn a_fingerprint_is_that_of_the_server() {
        let hash = "ab".repeat(32);
        for (protocol, _) in ALL {
            let options = tls(protocol, &format!("tls: true, fingerprint: {hash}"));
            assert_eq!(options.pin, Some([0xab; 32]));
            assert_eq!(options.fingerprint, None);
            let options = tls(protocol, "tls: true, client-fingerprint: firefox");
            assert_eq!(options.pin, None);
            assert_eq!(options.fingerprint.as_deref(), Some("firefox"));
        }
    }

    /// Regression: over WebSocket, TLS was done with the address of the server
    /// where only the `Host` header has the name.
    #[test]
    fn the_server_goes_by_the_name_mihomo_gives_it() {
        let headers = "ws-opts: {headers: {host: cdn.test}}";
        let name = |protocol, options: &str| tls(protocol, options).sni;
        for protocol in [Protocol::Vmess, Protocol::Vless] {
            let ws = format!("tls: true, network: ws, {headers}");
            assert_eq!(name(protocol, &ws), "cdn.test");
            assert_eq!(
                name(protocol, &format!("{ws}, servername: a.test")),
                "a.test"
            );
            assert_eq!(name(protocol, &format!("{ws}, servername: ''")), "cdn.test");
            assert_eq!(name(protocol, "tls: true, network: ws"), "server.test");
            assert_eq!(
                name(protocol, &format!("tls: true, {headers}")),
                "server.test"
            );
        }
        let ws = format!("network: ws, {headers}");
        assert_eq!(name(Protocol::Trojan, &ws), "server.test");
        assert_eq!(
            name(Protocol::Trojan, &format!("{ws}, sni: a.test")),
            "a.test"
        );
    }

    /// Regression: VMess and VLESS named the `servername` where mihomo has the
    /// address of the server.
    #[test]
    fn a_websocket_is_asked_for_where_mihomo_asks() {
        for (protocol, _) in ALL {
            let host = match protocol {
                Protocol::Trojan => "a.test",
                _ => "server.test",
            };
            let bare = request(protocol, "sni: a.test");
            assert!(
                bare.starts_with(&format!("GET / HTTP/1.1\r\nHost: {host}\r\n")),
                "{bare}"
            );
            let named = "sni: a.test, ws-opts: {path: /ws, headers: {Host: cdn.test}}";
            let named = request(protocol, named);
            assert!(
                named.starts_with("GET /ws HTTP/1.1\r\nHost: cdn.test\r\n"),
                "{named}"
            );
        }
    }

    #[test]
    fn a_call_goes_where_mihomo_calls() {
        let call =
            |protocol, options: &str| match load(protocol, &format!("network: grpc, {options}"))
                .spec
                .transport
            {
                TransportKind::Grpc {
                    authority, path, ..
                } => (authority, path),
                _ => panic!("no gRPC with {options}"),
            };
        let expect = |authority: &str, path: &str| (authority.to_string(), path.to_string());
        for protocol in [Protocol::Vmess, Protocol::Vless] {
            assert_eq!(
                call(protocol, ""),
                expect("server.test:443", "/GunService/Tun")
            );
        }
        assert_eq!(
            call(Protocol::Trojan, ""),
            expect("server.test", "/GunService/Tun")
        );
        for (protocol, _) in ALL {
            let named = "sni: a.test, grpc-opts: {grpc-service-name: Tun}";
            assert_eq!(call(protocol, named), expect("a.test", "/Tun/Tun"));
        }
    }

    #[test]
    fn h2_asks_for_the_hosts_and_path_of_its_options() {
        let h2 = |options: &str| match load(Protocol::Vmess, &format!("network: h2, {options}"))
            .spec
            .transport
        {
            TransportKind::H2 { hosts, path } => (hosts.join(" "), path),
            _ => panic!("no H2 with {options}"),
        };
        let expect = |hosts: &str, path: &str| (hosts.to_string(), path.to_string());
        // mihomo compat: NewVmess, NewVless.
        assert_eq!(h2(""), expect("www.example.com", "/"));
        let options = "h2-opts: {host: [a.test, b.test], path: /p}";
        assert_eq!(h2(options), expect("a.test b.test", "/p"));
    }

    #[test]
    fn xhttp_runs_over_http2_alone() {
        let xhttp = |alpn: &str, more: &str| {
            let opts = "host: edge.test, mode: auto, path: /tunnel, x-padding-bytes: 100-1000";
            let opts = format!("xhttp-opts: {{{opts}{more}}}");
            let options = format!("tls: true, network: xhttp, alpn: {alpn}, {opts}");
            try_load(Protocol::Vless, &options)
        };
        let carrier = xhttp("[h2, http/1.1]", "").unwrap();
        assert!(matches!(carrier.spec.transport, TransportKind::Xhttp(_)));
        for (alpn, more, what) in [
            ("[http/1.1]", "", "HTTP/1.1 transport"),
            ("[h3]", "", "HTTP/3 transport"),
            (
                "[h2]",
                ", download-settings: {path: /}",
                "download-settings",
            ),
        ] {
            let error = xhttp(alpn, more).err().unwrap().to_string();
            assert_eq!(error, format!("VLESS XHTTP: {what} is not implemented yet"));
        }
    }

    /// mihomo compat: the `default:` of `StreamConnContext`.
    #[test]
    fn tcp_and_unknown_networks_are_plain() {
        for (protocol, _) in ALL {
            for network in ["tcp", "other"] {
                let carrier = load(protocol, &format!("network: {network}"));
                assert!(matches!(carrier.spec.transport, TransportKind::Plain));
                assert_eq!(carrier.unusable, None);
            }
        }
    }

    /// Regression: these were passed over, and the node had plain TCP or TLS
    /// where its server expects something else.
    #[tokio::test]
    async fn a_node_with_options_there_is_no_support_for_cannot_be_used() {
        let pin = "00".repeat(31);
        for (protocol, options, reason) in [
            (
                Protocol::Vmess,
                "network: http",
                "network: http is not implemented",
            ),
            (
                Protocol::Vless,
                "network: http",
                "network: http is not implemented",
            ),
            (
                Protocol::Vmess,
                "network: mkcp",
                "network: mkcp is not implemented",
            ),
            (
                Protocol::Vless,
                "flow: xtls-rprx-vision",
                "flow: xtls-rprx-vision is not implemented",
            ),
            (
                Protocol::Vless,
                "encryption: mlkem768x25519plus.native.0rtt.a",
                "encryption is not implemented",
            ),
            (
                Protocol::Trojan,
                "ss-opts: {enabled: true}",
                "ss-opts is not implemented",
            ),
            (
                Protocol::Vmess,
                "ech-opts: {enable: true}",
                "ech-opts is not implemented",
            ),
            (
                Protocol::Trojan,
                "shadow-tls-opts: {password: p}",
                "shadow-tls-opts is not implemented",
            ),
            (
                Protocol::Vless,
                "certificate: a.pem, private-key: a.key",
                "a client certificate is not implemented",
            ),
            (
                Protocol::Vless,
                &format!("fingerprint: '{pin}'"),
                "fingerprint: fingerprint string length error,need sha256 fingerprint",
            ),
        ] {
            let carrier = load(protocol, options);
            assert_eq!(carrier.unusable.as_deref(), Some(reason));
            let dns = DnsResolver::new(&Default::default()).await.unwrap();
            let error = carrier.connect(&dns).await.err().unwrap();
            assert_eq!(error.to_string(), format!("{}: {reason}", protocol.name()));
            assert!(error.is::<Unsupported>());
        }
        for (protocol, options) in [
            (Protocol::Vless, "flow: '', encryption: none"),
            (
                Protocol::Vless,
                "ech-opts: {enable: false}, jls-opts: {password: ''}",
            ),
            (
                Protocol::Trojan,
                "ss-opts: {enabled: false}, certificate: ''",
            ),
            (Protocol::Trojan, "fingerprint: chrome"),
        ] {
            assert_eq!(load(protocol, options).unusable, None, "{options}");
        }
    }
}
