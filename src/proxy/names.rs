//! The names a config has for its proxies and groups.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use anyhow::{anyhow, bail, Result};

use super::provider::ProxyProvider;
use crate::common::cycle;
use crate::config::proxy::{ProxyConfig, ProxyGroupConfig};

/// Check that every name stands for one thing only, and that the groups refer
/// to what there is. The result are the names the rules may use; `built_in`
/// are those that need no config.
///
/// mihomo compat: config.go parseProxies, utils.go proxyGroupsDagSort and
/// outboundgroup/parser.go ParseProxyGroup.
pub fn check(
    built_in: impl Iterator<Item = String>,
    proxies: &[ProxyConfig],
    groups: &[ProxyGroupConfig],
    providers: &BTreeMap<String, Arc<ProxyProvider>>,
) -> Result<HashSet<String>> {
    let mut names: HashSet<String> = built_in.collect();
    for proxy in proxies {
        if !names.insert(proxy.name.clone()) {
            bail!("proxy {} is the duplicate name", proxy.name);
        }
    }

    let mut leads_to = BTreeMap::new();
    for group in groups {
        let name = group.name.as_str();
        let members = group.proxies.iter().map(String::as_str).collect();
        if leads_to.insert(name, members).is_some() {
            bail!("ProxyGroup {name}: duplicate group name");
        }
        if names.contains(name) {
            bail!("proxy group {name}: the duplicate name");
        }
    }
    if let Some(names) = cycle::find(&leads_to) {
        let names = names.join(" ");
        bail!("loop is detected in ProxyGroup, please check following ProxyGroups: [{names}]");
    }
    if providers.contains_key("default") {
        bail!("can not defined a provider called `default`");
    }

    for (idx, group) in groups.iter().enumerate() {
        check_references(group, &names, &leads_to, providers)
            .map_err(|e| anyhow!("proxy group[{idx}]: {}: {e}", group.name))?;
    }
    names.extend(groups.iter().map(|group| group.name.clone()));
    names.insert("GLOBAL".to_string());
    Ok(names)
}

/// `proxies` are the names there are besides those of the groups.
fn check_references(
    group: &ProxyGroupConfig,
    proxies: &HashSet<String>,
    groups: &BTreeMap<&str, Vec<&str>>,
    providers: &BTreeMap<String, Arc<ProxyProvider>>,
) -> Result<()> {
    if let Some(name) = group.empty_fallback() {
        if !proxies.contains(name) {
            bail!("empty fallback proxy '{name}' not found");
        }
    }
    let lists: Vec<&String> = match group.includes_all_providers() {
        true => providers.keys().collect(),
        false => group.use_providers.iter().collect(),
    };
    if group.proxies.is_empty() && !group.includes_all_proxies() && lists.is_empty() {
        bail!("`use` or `proxies` missing");
    }
    let is_list = |name: &&String| providers.contains_key(*name);
    let is_member = |name: &&String| proxies.contains(*name) || groups.contains_key(name.as_str());
    let unknown = lists.into_iter().find(|name| !is_list(name));
    if let Some(name) = unknown.or(group.proxies.iter().find(|name| !is_member(name))) {
        bail!("'{name}' not found");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(yaml: &str) -> Result<HashSet<String>> {
        let config = crate::MiemieConfig::parse_str(yaml).unwrap();
        let provider = |(name, config)| {
            let home = std::path::Path::new("/nonexistent");
            (
                String::clone(name),
                Arc::new(ProxyProvider::new(name, config, home).unwrap()),
            )
        };
        check(
            ["DIRECT", "REJECT"].map(String::from).into_iter(),
            &config.proxies,
            &config.proxy_groups,
            &config.proxy_providers.iter().map(provider).collect(),
        )
    }

    /// Regression: all of these were taken, and `-t` was content with them. The
    /// messages are those of mihomo.
    #[test]
    fn every_name_stands_for_one_thing() {
        const LIST: &str = "{type: http, url: 'http://127.0.0.1:1/'}";
        for (yaml, expected) in [
            (
                "proxies: [{name: a, type: direct}, {name: a, type: reject}]",
                "proxy a is the duplicate name",
            ),
            (
                "proxies: [{name: DIRECT, type: reject}]",
                "proxy DIRECT is the duplicate name",
            ),
            (
                "proxy-groups: [{name: a, type: select, proxies: [DIRECT]}, {name: a, type: select, proxies: [REJECT]}]",
                "ProxyGroup a: duplicate group name",
            ),
            (
                "proxies: [{name: a, type: direct}]\nproxy-groups: [{name: a, type: select, proxies: [DIRECT]}]",
                "proxy group a: the duplicate name",
            ),
            (
                "proxy-groups: [{name: a, type: select, proxies: [DIRECT]}, {name: b, type: url-test, proxies: [a, nobody]}]",
                "proxy group[1]: b: 'nobody' not found",
            ),
            (
                "proxy-groups: [{name: a, type: url-test, use: [nobody]}]",
                "proxy group[0]: a: 'nobody' not found",
            ),
            (
                "proxy-groups: [{name: c, type: select, proxies: [a]}, {name: a, type: select, proxies: [DIRECT, b]}, {name: b, type: select, proxies: [a]}]",
                "loop is detected in ProxyGroup, please check following ProxyGroups: [a b]",
            ),
            (
                "proxy-groups: [{name: a, type: select}]",
                "proxy group[0]: a: `use` or `proxies` missing",
            ),
            (
                "proxy-groups: [{name: a, type: select, include-all-providers: true}]",
                "proxy group[0]: a: `use` or `proxies` missing",
            ),
            (
                "proxy-groups: [{name: a, type: select, proxies: [DIRECT], empty-fallback: nobody}]",
                "proxy group[0]: a: empty fallback proxy 'nobody' not found",
            ),
            (
                "proxy-groups: [{name: a, type: select, proxies: [DIRECT]}, {name: b, type: select, proxies: [DIRECT], empty-fallback: a}]",
                "proxy group[1]: b: empty fallback proxy 'a' not found",
            ),
            (
                &format!("proxy-providers: {{default: {LIST}}}"),
                "can not defined a provider called `default`",
            ),
        ] {
            assert_eq!(names(yaml).unwrap_err().to_string(), expected, "{yaml}");
        }

        let yaml = format!(
            "proxies: [{{name: node, type: direct}}]\nproxy-providers: {{list: {LIST}}}\nproxy-groups:\n- {{name: a, type: select, proxies: [b, node, REJECT], empty-fallback: node}}\n- {{name: b, type: url-test, use: [list]}}\n- {{name: c, type: url-test, include-all: true}}\n- {{name: d, type: url-test, include-all-providers: true, use: [ignored]}}"
        );
        let mut names: Vec<_> = names(&yaml).unwrap().into_iter().collect();
        names.sort();
        assert_eq!(
            names,
            ["DIRECT", "GLOBAL", "REJECT", "a", "b", "c", "d", "node"]
        );
    }
}
