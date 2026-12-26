//! Rule providers: lists of rules kept outside the config.
//!
//! mihomo compat: rules/provider. One provider serves every rule and DNS
//! filter that names it, so that an update reaches all of them at once.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use parking_lot::RwLock;
use tracing::{error, info, warn};

use super::{mrs, parse_provider_rule, ParsedRule};
use crate::common::cidr::{parse_prefix, IpCidrSet};
use crate::common::domain_set::{DomainSet, DomainSetBuilder};
use crate::config::rules::RuleProviderConfig;
use crate::resource::http::HttpClient;
use crate::resource::{Remote, Resource};

/// What the entries of a list are.
///
/// mihomo compat: constant/provider/interface.go RuleBehavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    /// Domain patterns.
    Domain,
    IpCidr,
    /// Rules as in the config, without a target.
    Classical,
}

impl Behavior {
    fn parse(name: &str) -> Result<Self> {
        match name {
            "domain" => Ok(Self::Domain),
            "ipcidr" => Ok(Self::IpCidr),
            "classical" => Ok(Self::Classical),
            _ => bail!("unsupported behavior type: {name}"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::IpCidr => "IPCIDR",
            Self::Classical => "Classical",
        }
    }
}

/// How a list is written down.
///
/// mihomo compat: constant/provider/interface.go RuleFormat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// A YAML list under `payload`.
    Yaml,
    /// One entry per line.
    Text,
    /// See [`mrs`].
    Mrs,
}

impl Format {
    fn parse(name: &str) -> Result<Self> {
        match name {
            "" | "yaml" => Ok(Self::Yaml),
            "text" => Ok(Self::Text),
            "mrs" => Ok(Self::Mrs),
            _ => bail!("unsupported format type: {name}"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "YamlRule",
            Self::Text => "TextRule",
            Self::Mrs => "MrsRule",
        }
    }
}

/// The rules of a list, in the form they are matched in.
///
/// mihomo compat: the `ruleStrategy` of each behavior.
#[derive(Debug)]
pub(super) enum RuleSet {
    Domain(DomainSet),
    IpCidr(IpCidrSet),
    Classical {
        rules: Vec<ParsedRule>,
        asks_for_process: bool,
    },
}

impl RuleSet {
    /// Whether one of the rules asks for the process behind a connection.
    pub(super) fn asks_for_process(&self) -> bool {
        matches!(
            self,
            Self::Classical {
                asks_for_process: true,
                ..
            }
        )
    }
}

/// A named list and the rules last read from it.
#[derive(Debug)]
pub struct RuleProvider {
    name: String,
    behavior: Behavior,
    format: Format,
    /// The file it comes from; `None` for a list in the config itself.
    resource: Option<Resource>,
    created_at: SystemTime,
    /// The rules and their number.
    rules: RwLock<(Arc<RuleSet>, usize)>,
}

impl RuleProvider {
    /// Set up a provider with the rules of the file on disk. If that is still
    /// missing, [`Self::next_update`] downloads it; `payload` stands in as
    /// long as nothing good comes of it.
    ///
    /// mihomo compat: rules/provider/parse.go ParseRuleProvider, and
    /// hub/executor/executor.go loadProvider: a list that cannot be read is no
    /// reason not to start.
    pub fn new(name: &str, config: &RuleProviderConfig, home_dir: &Path) -> Result<Self> {
        let behavior = Behavior::parse(config.behavior.as_deref().unwrap_or_default())?;
        let format = Format::parse(config.format.as_deref().unwrap_or_default())?;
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
                Some(Resource::remote(name, path, remote, home_dir, "rules")?)
            }
            "inline" => None,
            other => bail!("unsupported vehicle type: {other}"),
        };
        let provider = Self {
            name: name.to_string(),
            behavior,
            format,
            resource,
            created_at: SystemTime::now(),
            rules: RwLock::new(parse_entries(name, &config.payload, behavior)),
        };
        if let Some(resource) = &provider.resource {
            match resource.load_copy(|content| provider.load(content)) {
                Ok(true) => info!("Rule provider '{name}' has {} rules", provider.rule_count()),
                Ok(false) => info!("Rule provider '{name}' is yet to be downloaded"),
                Err(e) => error!("initial rule provider {name} error: {e:#}"),
            }
        }
        Ok(provider)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn behavior(&self) -> Behavior {
        self.behavior
    }

    /// `None` for a list in the config itself.
    pub fn format(&self) -> Option<&'static str> {
        self.resource.as_ref().map(|_| self.format.as_str())
    }

    pub fn vehicle_type(&self) -> &'static str {
        match &self.resource {
            Some(resource) => resource.vehicle_type(),
            None => "Inline",
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.read().1
    }

    /// When the rules were last known to be current; `None` if they never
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

    pub(super) fn rules(&self) -> Arc<RuleSet> {
        self.rules.read().0.clone()
    }

    /// Read the list anew. On an error the rules stay as they are.
    pub async fn update(&self, http: &HttpClient) -> Result<()> {
        if let Some(resource) = &self.resource {
            resource.update(http, |content| self.load(content)).await?;
        }
        Ok(())
    }

    /// See [`Resource::next_update`].
    pub async fn next_update(&self, http: &HttpClient) -> Option<bool> {
        let resource = self.resource.as_ref()?;
        resource
            .next_update(http, |content| self.load(content))
            .await
    }

    /// Replace the rules by those in `content`.
    ///
    /// mihomo compat: provider.go rulesParse.
    fn load(&self, content: &[u8]) -> Result<()> {
        let rules = match self.format {
            Format::Mrs => {
                let (rules, count) = mrs::parse(content, self.behavior)?;
                (Arc::new(rules), count)
            }
            format => {
                let content = std::str::from_utf8(content).context("not valid UTF-8")?;
                let entries = match format {
                    Format::Text => text_entries(content),
                    _ => yaml_entries(content)?,
                };
                parse_entries(&self.name, &entries, self.behavior)
            }
        };
        *self.rules.write() = rules;
        Ok(())
    }
}

/// The entries of a list with one per line.
fn text_entries(content: &str) -> Vec<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .map(str::to_string)
        .collect()
}

/// The entries of a YAML list. Anything that is no such list is an error, so
/// that the error page of some server does not pass for an empty one.
fn yaml_entries(content: &str) -> Result<Vec<String>> {
    #[derive(serde::Deserialize)]
    struct Document {
        payload: Option<Vec<String>>,
        rules: Option<Vec<String>>,
    }
    let parse = |yaml: &str| -> Option<Vec<String>> {
        let document: Document = serde_yaml::from_str(yaml).ok()?;
        document.payload.or(document.rules)
    };
    let no_payload = || anyhow!("file must have a `payload` field");

    if let Some(entries) = parse(content) {
        return Ok(entries);
    }
    // mihomo compat: each entry is parsed on its own, so one that is not YAML
    // (an unquoted `*.example.com` is an alias) does not cost the others.
    let mut lines = content.lines();
    let head = lines
        .find(|line| parse(&format!("{line}\n  - ''")).is_some())
        .ok_or_else(no_payload)?;
    let entries = lines.filter_map(|line| parse(&format!("{head}\n{line}"))?.pop());
    Ok(entries.collect())
}

/// Turn the entries of a list into rules, leaving out the malformed ones.
fn parse_entries(name: &str, entries: &[String], behavior: Behavior) -> (Arc<RuleSet>, usize) {
    let mut refused = Vec::new();
    let mut accept = |entry: &str, result: Result<()>| {
        if let Err(e) = result {
            refused.push(format!("[{entry}] {e:#}"));
        }
    };
    let entries = entries.iter().map(|entry| entry.trim());
    let entries = entries.filter(|entry| !entry.is_empty());
    let total = entries.clone().count();

    let rules = match behavior {
        Behavior::Domain => {
            let mut domains = DomainSetBuilder::default();
            for entry in entries {
                // mihomo compat: domain_strategy.go Insert.
                accept(
                    entry,
                    match entry.contains('/') {
                        true => Err(anyhow!("slash is not allowed")),
                        false => domains.insert(entry),
                    },
                );
            }
            RuleSet::Domain(domains.build())
        }
        Behavior::IpCidr => {
            let mut networks = Vec::new();
            for entry in entries {
                accept(entry, parse_prefix(entry).map(|net| networks.push(net)));
            }
            RuleSet::IpCidr(networks.into_iter().collect())
        }
        Behavior::Classical => {
            let mut rules = Vec::new();
            for entry in entries {
                accept(
                    entry,
                    parse_provider_rule(entry).map(|rule| rules.push(rule)),
                );
            }
            RuleSet::Classical {
                asks_for_process: rules.iter().any(ParsedRule::asks_for_process),
                rules,
            }
        }
    };
    if let Some(first) = refused.first() {
        warn!(
            "Rule provider '{name}': skip {} invalid rules, as {first}",
            refused.len()
        );
    }
    (Arc::new(rules), total - refused.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_text_domain_one_per_line() {
        let content = "example.com\ngoogle.com\nyoutube.com\n";
        let rules = text_entries(content);
        assert_eq!(rules, vec!["example.com", "google.com", "youtube.com"]);
    }

    #[test]
    fn parse_text_ignores_comments_and_blank_lines() {
        let content = "# This is a comment\n\nexample.com\n  \n# Another comment\ngoogle.com\n";
        let rules = text_entries(content);
        assert_eq!(rules, vec!["example.com", "google.com"]);
    }

    #[test]
    fn parse_text_trims_whitespace() {
        let content = "  example.com  \n\tgoogle.com\t\n";
        let rules = text_entries(content);
        assert_eq!(rules, vec!["example.com", "google.com"]);
    }

    #[test]
    fn parse_text_empty_content() {
        let content = "";
        let rules = text_entries(content);
        assert!(rules.is_empty());
    }

    #[test]
    fn parse_text_only_comments() {
        let content = "# comment 1\n# comment 2\n";
        let rules = text_entries(content);
        assert!(rules.is_empty());
    }

    #[test]
    fn parse_text_ipcidr_behavior() {
        let content = "192.168.0.0/16\n10.0.0.0/8\n172.16.0.0/12\n";
        let rules = text_entries(content);
        assert_eq!(rules, vec!["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]);
    }

    #[test]
    fn parse_text_ipcidr_with_ipv6() {
        let content = "fc00::/7\n::1/128\n";
        let rules = text_entries(content);
        assert_eq!(rules, vec!["fc00::/7", "::1/128"]);
    }

    #[test]
    fn parse_text_classical_full_rule_strings() {
        let content = "\
DOMAIN-SUFFIX,google.com
DOMAIN-KEYWORD,youtube
IP-CIDR,192.168.0.0/16
DOMAIN,exact.example.com
";
        let rules = text_entries(content);
        assert_eq!(
            rules,
            vec![
                "DOMAIN-SUFFIX,google.com",
                "DOMAIN-KEYWORD,youtube",
                "IP-CIDR,192.168.0.0/16",
                "DOMAIN,exact.example.com",
            ]
        );
    }

    #[test]
    fn parse_text_classical_with_comments() {
        let content = "\
# Ad blocking rules
DOMAIN-SUFFIX,ads.example.com
# Tracking domains
DOMAIN-KEYWORD,tracker
";
        let rules = text_entries(content);
        assert_eq!(
            rules,
            vec!["DOMAIN-SUFFIX,ads.example.com", "DOMAIN-KEYWORD,tracker"]
        );
    }

    #[test]
    fn parse_yaml_domain_payload() {
        let content = r#"
payload:
  - "example.com"
  - "google.com"
  - "youtube.com"
"#;
        let rules = yaml_entries(content).unwrap();
        assert_eq!(rules, vec!["example.com", "google.com", "youtube.com"]);
    }

    #[test]
    fn parse_yaml_with_plus_dot_prefix() {
        // mihomo compat: `+.`/`.` suffix markers are preserved verbatim; the
        // behavior handler interprets them (DOMAIN-SUFFIX vs DOMAIN). Stripping
        // them here would silently downgrade suffix rules to exact matches.
        let content = r#"
payload:
  - "+.example.com"
  - "+.google.com"
  - "plain.com"
"#;
        let rules = yaml_entries(content).unwrap();
        assert_eq!(rules, vec!["+.example.com", "+.google.com", "plain.com"]);
    }

    #[test]
    fn parse_yaml_empty_payload() {
        let content = "payload: []\n";
        let rules = yaml_entries(content).unwrap();
        assert!(rules.is_empty());
    }

    /// mihomo compat: provider.go ErrNoPayload. Taken for an empty list, the
    /// answer of a captive portal would replace the rules in use.
    #[test]
    fn parse_yaml_missing_payload_key() {
        for content in [
            "other-key: value\n",
            "<html>\n<p>login</p>\n",
            "",
            "a.com\n",
        ] {
            let error = yaml_entries(content).unwrap_err().to_string();
            assert_eq!(error, "file must have a `payload` field", "{content:?}");
        }
    }

    /// mihomo compat: rulesParse unmarshals each entry on its own. In YAML an
    /// unquoted `*.example.com` is an alias, which costs only that entry.
    #[test]
    fn parse_yaml_skips_only_the_entries_that_are_not_yaml() {
        let content = "# a list\npayload:\n  - a.example\n  - *.b.example\n  - '*.c.example'\n";
        assert_eq!(yaml_entries(content).unwrap(), ["a.example", "*.c.example"]);
    }

    #[test]
    fn parse_yaml_ipcidr_payload() {
        let content = r#"
payload:
  - "192.168.0.0/16"
  - "10.0.0.0/8"
  - "fc00::/7"
"#;
        let rules = yaml_entries(content).unwrap();
        assert_eq!(rules, vec!["192.168.0.0/16", "10.0.0.0/8", "fc00::/7"]);
    }

    #[test]
    fn parse_yaml_classical_payload() {
        let content = r#"
payload:
  - "DOMAIN-SUFFIX,google.com"
  - "IP-CIDR,192.168.0.0/16"
  - "DOMAIN-KEYWORD,ads"
"#;
        let rules = yaml_entries(content).unwrap();
        assert_eq!(
            rules,
            vec![
                "DOMAIN-SUFFIX,google.com",
                "IP-CIDR,192.168.0.0/16",
                "DOMAIN-KEYWORD,ads",
            ]
        );
    }

    #[test]
    fn parse_yaml_invalid_yaml() {
        let content = "this is: [not: valid yaml: {{";
        assert!(yaml_entries(content).is_err());
    }

    /// A provider set up from this config, in `home`.
    fn provider(home: &Path, yaml: &str) -> Result<RuleProvider> {
        RuleProvider::new("list", &serde_yaml::from_str(yaml).unwrap(), home)
    }

    #[test]
    fn rule_provider_new_http() {
        let home = tempfile::tempdir().unwrap();
        let yaml = "{type: http, url: 'https://example.com/rules.txt', path: ./rules.txt, format: text, behavior: domain}";
        let list = provider(home.path(), yaml).unwrap();
        assert_eq!((list.name(), list.vehicle_type()), ("list", "HTTP"));
        assert_eq!(list.format(), Some("TextRule"));
        // Nothing on disk: it is to be downloaded, and says so.
        assert_eq!((list.rule_count(), list.updated_at()), (0, None));
        assert!(list.is_pending());

        // With a copy on disk it starts out with that.
        std::fs::write(home.path().join("rules.txt"), "a.example\nb.example\n").unwrap();
        let list = provider(home.path(), yaml).unwrap();
        assert_eq!(list.rule_count(), 2);
        assert!(list.updated_at().is_some() && !list.is_pending());
    }

    #[test]
    fn rule_provider_new_file() {
        let home = tempfile::tempdir().unwrap();
        let yaml = "{type: file, path: rules.yaml, format: yaml, behavior: domain}";
        std::fs::write(home.path().join("rules.yaml"), "payload: [a.example]").unwrap();
        let list = provider(home.path(), yaml).unwrap();
        assert_eq!((list.name(), list.vehicle_type()), ("list", "File"));
        assert_eq!(list.format(), Some("YamlRule"));
        assert_eq!(list.rule_count(), 1);

        // A missing file is no reason not to start, and none to wait either.
        std::fs::remove_file(home.path().join("rules.yaml")).unwrap();
        let list = provider(home.path(), yaml).unwrap();
        assert!(list.rule_count() == 0 && !list.is_pending());
    }

    /// mihomo compat: ParseRuleFormat takes no format for YAML. There is no
    /// falling back to text, see `parse_yaml_missing_payload_key`.
    #[test]
    fn rule_provider_default_format_is_yaml() {
        let home = tempfile::tempdir().unwrap();
        let list = provider(home.path(), "{type: file, path: list, behavior: domain}").unwrap();
        assert_eq!(list.format(), Some("YamlRule"));
        assert!(list.load(b"example.com\ngoogle.com").is_err());
        list.load(b"payload:\n- example.com\n- google.com\n")
            .unwrap();
        assert_eq!(list.rule_count(), 2);
    }

    /// mihomo compat: provider.go NewInlineProvider, and the `payload` that
    /// NewRuleSetProvider uses as fallback rules.
    #[test]
    fn a_payload_is_the_list_or_stands_in_for_it() {
        let home = tempfile::tempdir().unwrap();
        let inline = "{type: inline, behavior: domain, payload: [a.example, +.b.example]}";
        let list = provider(home.path(), inline).unwrap();
        assert_eq!((list.vehicle_type(), list.format()), ("Inline", None));
        assert_eq!(list.rule_count(), 2);
        assert!(list.updated_at().is_some() && !list.is_pending());

        let stand_in = "{type: http, url: 'http://127.0.0.1:1/', path: list, behavior: domain, payload: [a.example, +.b.example]}";
        assert_eq!(provider(home.path(), stand_in).unwrap().rule_count(), 2);
        std::fs::write(home.path().join("list"), "payload: [c.example]").unwrap();
        assert_eq!(provider(home.path(), stand_in).unwrap().rule_count(), 1);
    }

    #[test]
    fn what_mihomo_does_not_know_fails_the_load() {
        let home = tempfile::tempdir().unwrap();
        for (yaml, error) in [
            (
                "{type: file, path: a, behavior: ip}",
                "unsupported behavior type: ip",
            ),
            (
                "{type: file, path: a, behavior: domain, format: txt}",
                "unsupported format type: txt",
            ),
            (
                "{type: ftp, path: a, behavior: domain}",
                "unsupported vehicle type: ftp",
            ),
            (
                "{type: file, path: ../a, behavior: domain}",
                "path is not subpath of home directory",
            ),
        ] {
            let got = provider(home.path(), yaml).unwrap_err().to_string();
            assert!(got.starts_with(error), "{got}");
        }
    }

    #[test]
    fn malformed_entries_do_not_cost_the_others() {
        for (behavior, entries, good) in [
            (Behavior::Domain, "a.example\nb.example/path\na..b\n+.c.example", 2),
            (Behavior::IpCidr, "10.0.0.0/8\n10.0.0.0/33\nexample\n::/0", 2),
            // mihomo compat: classical_strategy.go refuses rules that would
            // decide everything or lead elsewhere.
            (
                Behavior::Classical,
                "DOMAIN,a.example\nMATCH\nRULE-SET,other\nSUB-RULE,(NETWORK,tcp),x\nNONSENSE,y\nIP-CIDR,10.0.0.0/8,no-resolve",
                2,
            ),
        ] {
            let (_, count) = parse_entries("list", &text_entries(entries), behavior);
            assert_eq!(count, good, "{behavior:?}");
        }
    }

    #[test]
    fn mrs_garbage_input_errors_not_silent_garbage() {
        // Invalid zstd input MUST surface as an explicit error instead of
        // producing junk text "rules", and must not cost the rules in use.
        let home = tempfile::tempdir().unwrap();
        let yaml = "{type: inline, behavior: domain, format: mrs, payload: [a.example]}";
        let list = provider(home.path(), yaml).unwrap();
        let garbage = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x01, 0x02, 0x03];
        let error = list.load(&garbage).unwrap_err().to_string();
        assert!(error.contains("MRS"), "wrong error: {error}");
        assert_eq!(list.rule_count(), 1);
    }
}
