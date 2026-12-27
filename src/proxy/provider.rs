//! Proxy providers: lists of proxies kept outside the config, such as
//! subscriptions.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, ensure, Context, Result};
use parking_lot::RwLock;
use serde_yaml::Value;
use tracing::{error, info, warn};

use super::{OutboundHandler, ProxyManager, Unsupported, UNSUPPORTED_TYPES};
use crate::common::pattern::Pattern;
use crate::config::proxy::{ProxyConfig, ProxyProviderConfig};
use crate::config::yaml;
use crate::resource::http::HttpClient;
use crate::resource::{Remote, Resource};

/// The proxies of a provider, each with its name.
pub type Members = Vec<(String, Arc<dyn OutboundHandler>)>;

/// A named list of proxies and what was last read from it.
///
/// mihomo compat: adapter/provider. The groups there look at the list of the
/// provider each time; here a changed one calls for new groups, see
/// [`ProxyManager::renewed`].
pub struct ProxyProvider {
    name: String,
    /// The file it comes from; `None` for a list in the config itself.
    resource: Option<Resource>,
    created_at: SystemTime,
    filter: Vec<Pattern>,
    exclude_filter: Vec<Pattern>,
    exclude_types: Vec<String>,
    test_url: String,
    members: RwLock<Members>,
}

impl ProxyProvider {
    /// Set up a provider with the proxies of the file on disk. If that is
    /// still missing, [`Self::next_update`] downloads it; `payload` stands in
    /// as long as nothing good comes of it.
    ///
    /// mihomo compat: adapter/provider/parser.go ParseProxyProvider, and
    /// hub/executor/executor.go loadProvider: a list that cannot be read is no
    /// reason not to start.
    pub fn new(name: &str, config: &ProxyProviderConfig, home_dir: &Path) -> Result<Self> {
        let path = config.path.as_deref();
        let resource = match config.provider_type.as_str() {
            "file" => Some(Resource::file(name, path.unwrap_or_default(), home_dir)?),
            "http" => {
                let remote = Remote {
                    url: config.url.clone().unwrap_or_default(),
                    interval: Duration::from_secs(config.interval.unwrap_or_default()),
                    proxy: config.proxy.clone(),
                    headers: config.header.clone(),
                    size_limit: config.size_limit,
                };
                Some(Resource::remote(name, path, remote, home_dir, "proxies")?)
            }
            "inline" => None,
            other => bail!("unsupport vehicle type: {other}"),
        };
        let types = config.exclude_type.as_deref().unwrap_or_default();
        let health_check = config.health_check.as_ref();
        let provider = Self {
            name: name.to_string(),
            resource,
            created_at: SystemTime::now(),
            filter: Pattern::list(config.filter.as_deref()).context("invalid filter regex")?,
            exclude_filter: Pattern::list(config.exclude_filter.as_deref())
                .context("invalid excludeFilter regex")?,
            exclude_types: types.split('|').map(str::to_string).collect(),
            test_url: health_check
                .and_then(|check| check.url.clone())
                .unwrap_or_default(),
            members: RwLock::default(),
        };
        if provider.resource.is_none() || !config.payload.is_empty() {
            *provider.members.write() = provider.build(&config.payload)?;
        }
        if let Some(resource) = &provider.resource {
            match resource.load_copy(|content| provider.load(content)) {
                Ok(true) => info!(
                    "Proxy provider '{name}' has {} proxies",
                    provider.members.read().len()
                ),
                Ok(false) => info!("Proxy provider '{name}' is yet to be downloaded"),
                Err(e) => error!("initial proxy provider {name} error: {e:#}"),
            }
        }
        Ok(provider)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn vehicle_type(&self) -> &'static str {
        match &self.resource {
            Some(resource) => resource.vehicle_type(),
            None => "Inline",
        }
    }

    /// The URL of its `health-check`; empty without one.
    pub fn test_url(&self) -> &str {
        &self.test_url
    }

    /// When the proxies were last known to be current; `None` if they never
    /// were.
    pub fn updated_at(&self) -> Option<SystemTime> {
        match &self.resource {
            Some(resource) => resource.updated_at(),
            None => Some(self.created_at),
        }
    }

    /// See [`Resource::is_pending`].
    pub fn is_pending(&self) -> bool {
        self.resource.as_ref().is_some_and(Resource::is_pending)
    }

    pub fn members(&self) -> Members {
        self.members.read().clone()
    }

    /// Read the list anew; true if it changed. On an error the proxies stay
    /// as they are.
    pub async fn update(&self, http: &HttpClient) -> Result<bool> {
        match &self.resource {
            Some(resource) => resource.update(http, |content| self.load(content)).await,
            None => Ok(false),
        }
    }

    /// See [`Resource::next_update`].
    pub async fn next_update(&self, http: &HttpClient) -> Option<bool> {
        let resource = self.resource.as_ref()?;
        resource
            .next_update(http, |content| self.load(content))
            .await
    }

    /// Replace the proxies by those in `content`.
    fn load(&self, content: &[u8]) -> Result<()> {
        #[derive(serde::Deserialize)]
        struct Document {
            proxies: Option<Vec<Value>>,
        }
        let document: Document = yaml::parse(std::str::from_utf8(content)?)?;
        let proxies = document
            .proxies
            .ok_or_else(|| anyhow!("file must have a `proxies` field"))?;
        *self.members.write() = self.build(&proxies)?;
        Ok(())
    }

    /// mihomo compat: adapter/provider/provider.go NewProxiesParser. Several
    /// filter patterns put the proxies in the order of the patterns, and what
    /// has no name is passed over.
    fn build(&self, proxies: &[Value]) -> Result<Members> {
        let text = |proxy: &Value, field: &str| {
            let value = proxy.get(field)?.clone();
            yaml::decode::<String>(value).ok()
        };
        let mut missing = BTreeSet::new();
        let mut wanted = Vec::new();
        for (idx, proxy) in proxies.iter().enumerate() {
            let Some(name) = text(proxy, "name") else {
                continue;
            };
            let kind = text(proxy, "type").unwrap_or_default();
            if self
                .exclude_types
                .iter()
                .any(|t| kind.eq_ignore_ascii_case(t))
                || self.exclude_filter.iter().any(|re| re.is_match(&name))
            {
                continue;
            }
            // The rest of a subscription is still of use. In the config itself
            // such a proxy is an error.
            if UNSUPPORTED_TYPES.contains(&kind.as_str()) {
                missing.insert(kind);
                continue;
            }
            wanted.push((idx, name, proxy));
        }
        if !missing.is_empty() {
            let missing = Vec::from_iter(missing).join(", ");
            warn!("Proxy provider '{}': left out what is of type {missing}, there is no outbound for that", self.name);
        }
        let ordered: Vec<_> = match self.filter.is_empty() {
            true => wanted.iter().collect(),
            false => self
                .filter
                .iter()
                .flat_map(|re| wanted.iter().filter(|(_, name, _)| re.is_match(name)))
                .collect(),
        };

        let mut names = HashSet::new();
        let mut members = Members::new();
        for (idx, name, proxy) in ordered {
            if !names.insert(name) {
                continue;
            }
            let handler = yaml::decode::<ProxyConfig>((*proxy).clone())
                .map_err(anyhow::Error::from)
                .and_then(|proxy| ProxyManager::load_proxy_config(&proxy));
            match handler {
                Ok(handler) => members.push((name.clone(), handler)),
                Err(e) if e.is::<Unsupported>() => {
                    warn!("Proxy provider '{}': left out {name}: {e:#}", self.name);
                }
                Err(e) => bail!("proxy {idx} error: {e:#}"),
            }
        }
        ensure!(
            !members.is_empty(),
            match self.filter.is_empty() {
                true => "file doesn't have any proxy",
                false => "doesn't match any proxy, please check your filter",
            }
        );
        Ok(members)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "proxies:
- {name: hk-1, type: direct}
- {name: jp-1, type: socks5, server: 127.0.0.1, port: 1}
- {name: hk-2, type: direct}
- {name: jp-1, type: direct}
";

    /// A provider with these options over a file with [`LIST`] in it.
    fn provider(options: &str) -> Result<ProxyProvider> {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("list"), LIST).unwrap();
        let yaml = format!("{{type: file, path: list, {options}}}");
        ProxyProvider::new("nodes", &serde_yaml::from_str(&yaml).unwrap(), home.path())
    }

    fn names(provider: &ProxyProvider) -> Vec<String> {
        let members = provider.members().into_iter();
        members.map(|(name, _)| name).collect()
    }

    /// Regression: the filters of a provider were ignored.
    ///
    /// mihomo compat: provider.go NewProxiesParser — a name is taken once, and
    /// several patterns put the proxies in their own order.
    #[test]
    fn a_list_goes_through_the_filters_of_its_provider() {
        for (options, expected) in [
            ("", &["hk-1", "jp-1", "hk-2"][..]),
            ("filter: hk", &["hk-1", "hk-2"]),
            ("filter: 'jp`hk'", &["jp-1", "hk-1", "hk-2"]),
            ("exclude-filter: '-1$'", &["hk-2"]),
            ("exclude-type: 'ssr|SOCKS5'", &["hk-1", "hk-2", "jp-1"]),
            ("exclude-type: socks5, filter: jp", &["jp-1"]),
            ("filter: '^(?!.*(jp|-2)).*$'", &["hk-1"]),
            // Nothing left is an error, which leaves the provider empty.
            ("filter: us", &[]),
        ] {
            let provider = provider(options).unwrap();
            assert_eq!(names(&provider), expected, "{options}");
        }
        for (options, error) in [
            ("filter: '('", "invalid filter regex"),
            ("exclude-filter: '('", "invalid excludeFilter regex"),
        ] {
            assert_eq!(provider(options).err().unwrap().to_string(), error);
        }
    }

    /// Regression: one node of a type that is out of scope, or with an option
    /// there is no support for, made the whole subscription unusable, and so
    /// did a password of digits.
    #[test]
    fn a_list_is_of_use_without_the_nodes_that_are_out_of_scope() {
        const KNOWN: &[u8] = b"base: &base {type: socks5, server: 127.0.0.1}
proxies:
- {name: quic, type: hysteria2, server: 127.0.0.1, port: 443, up: 30 Mbps, password: {}}
- {name: 7, type: socks5, server: 127.0.0.1, port: '1080', username: 1, password: 123456, udp: 1}
- {<<: *base, name: merged, port: 1080, tls: }
- {type: socks5, server: 127.0.0.1, port: 1}
";
        let provider = provider("exclude-type: x").unwrap();
        provider.load(KNOWN).unwrap();
        assert_eq!(names(&provider), ["7", "merged"]);
        assert!(provider.members()[0].1.supports_udp());

        const UUID: &str = "uuid: 11111111-2222-3333-4444-555555555555";
        for node in [
            "type: tuic".to_string(),
            "type: naive".to_string(),
            "type: ss, password: p, cipher: aegis-128l".to_string(),
            "type: ss, password: p, cipher: aes-128-gcm, plugin: shadow-tls".to_string(),
            "type: ss, password: p, cipher: aes-128-gcm, plugin: v2ray-plugin, plugin-opts: {mode: websocket}".to_string(),
            "type: ssr, password: p, cipher: aes-256-ctr".to_string(),
            "type: ssr, password: p, cipher: aes-128-cfb, obfs: http_simple".to_string(),
            "type: ssr, password: p, cipher: aes-128-cfb, protocol: auth_chain_a".to_string(),
            "type: snell, psk: p, version: 2".to_string(),
            "type: snell, psk: p, version: 4".to_string(),
            "type: snell, psk: p, version: 6".to_string(),
            "type: snell, psk: p, obfs-opts: {mode: shadow-tls}".to_string(),
            "type: snell, psk: p, obfs-opts: {mode: restls}".to_string(),
            "type: snell, psk: p, obfs-opts: {mode: jls}".to_string(),
            format!("type: vmess, cipher: aes-128-cfb, {UUID}"),
            format!("type: vless, network: xhttp, alpn: [h3], {UUID}"),
            format!("type: vless, network: xhttp, xhttp-opts: {{download-settings: {{path: /}}}}, {UUID}"),
        ] {
            let node = format!("{{name: x, server: 127.0.0.1, port: 1, {node}}}");
            let list = format!("proxies: [{node}]");
            let error = provider.load(list.as_bytes()).unwrap_err().to_string();
            assert_eq!(error, "file doesn't have any proxy", "{node}");
            assert_eq!(names(&provider), ["7", "merged"]);

            let list = format!("proxies: [{node}, {{name: a, type: direct}}]");
            provider.load(list.as_bytes()).unwrap();
            assert_eq!(names(&provider), ["a"], "{node}");
            provider.load(KNOWN).unwrap();
        }
    }

    /// mihomo compat: the errors of NewProxiesParser.
    #[test]
    fn a_broken_list_leaves_the_proxies_as_they_are() {
        let provider = provider("exclude-type: x").unwrap();
        for (content, error) in [
            ("<html>Please log in</html>", "invalid type"),
            ("nodes: []", "file must have a `proxies` field"),
            ("proxies: []", "file doesn't have any proxy"),
            (
                "proxies: [{name: a, type: direct}, {name: b, type: nonsense}]",
                "proxy 1 error: unsupport proxy type: nonsense",
            ),
        ] {
            let got = provider.load(content.as_bytes()).unwrap_err().to_string();
            assert!(got.starts_with(error), "{got}");
        }
        assert_eq!(names(&provider), ["hk-1", "jp-1", "hk-2"]);

        provider
            .load(b"proxies: [{name: a, type: direct}]")
            .unwrap();
        assert_eq!(names(&provider), ["a"]);
    }

    /// mihomo compat: provider.go NewInlineProvider, and the `payload` that
    /// NewProxySetProvider uses as fallback proxies.
    #[test]
    fn a_payload_is_the_list_or_stands_in_for_it() {
        let home = tempfile::tempdir().unwrap();
        let provider = |yaml: &str| {
            let config = serde_yaml::from_str(yaml).unwrap();
            ProxyProvider::new("nodes", &config, home.path())
        };
        let inline = provider("{type: inline, payload: [{name: a, type: direct}]}").unwrap();
        assert_eq!(
            (inline.vehicle_type(), names(&inline)),
            ("Inline", vec!["a".to_string()])
        );
        assert!(inline.updated_at().is_some() && !inline.is_pending());

        let stand_in =
            "{type: http, url: 'http://127.0.0.1:1/', path: list, payload: [{name: a, type: direct}]}";
        let waiting = provider(stand_in).unwrap();
        assert_eq!(names(&waiting), ["a"]);
        assert!(waiting.updated_at().is_none() && waiting.is_pending());
        std::fs::write(home.path().join("list"), LIST).unwrap();
        assert_eq!(
            names(&provider(stand_in).unwrap()),
            ["hk-1", "jp-1", "hk-2"]
        );

        for (yaml, error) in [
            ("{type: inline}", "file doesn't have any proxy"),
            ("{type: ftp, path: list}", "unsupport vehicle type: ftp"),
        ] {
            assert_eq!(provider(yaml).err().unwrap().to_string(), error);
        }
    }
}
