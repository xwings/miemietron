//! `hosts`: names pinned to addresses, and aliases of other names.
//!
//! mihomo compat: component/resolver/host.go, config/config.go parseHosts.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{anyhow, Result};
use parking_lot::Mutex;
use tracing::warn;

use crate::common::addr::{interface_addresses, is_global_unicast};
use crate::common::trie::DomainTrie;
use crate::config::string_list;

/// What `hosts` says about a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Ips(Vec<IpAddr>),
    /// The name to look up instead.
    Alias(String),
}

impl Host {
    /// mihomo compat: host.go NewHostValue — addresses, or a single name of at
    /// least two labels.
    fn parse(values: &[String]) -> Option<Self> {
        if let [value] = values {
            if value.parse::<IpAddr>().is_err() {
                let name = value.trim_matches('.');
                return name.contains('.').then(|| Self::Alias(name.to_string()));
            }
        }
        let ips: Vec<IpAddr> = values
            .iter()
            .map(|value| value.parse::<IpAddr>().map(|ip| ip.to_canonical()))
            .collect::<Result<_, _>>()
            .ok()?;
        (!ips.is_empty()).then_some(Self::Ips(ips))
    }
}

pub struct Hosts {
    entries: DomainTrie<Host>,
    /// Looked at for names without an entry (`dns.use-system-hosts`).
    system: Option<SystemHosts>,
}

impl Hosts {
    pub fn new(
        config: &HashMap<String, serde_yaml::Value>,
        use_system_hosts: bool,
    ) -> Result<Self> {
        let mut entries = DomainTrie::default();
        entries.insert("localhost", Host::Ips(vec![Ipv4Addr::LOCALHOST.into()]))?;
        let mut aliases = Vec::new();
        for (name, value) in config {
            let mut values = string_list(value)?;
            if values == ["lan"] {
                values = lan_addresses()?;
            }
            let host = Host::parse(&values)
                .ok_or_else(|| anyhow!("hosts {name:?}: {values:?} is not a valid value"))?;
            if let Host::Alias(target) = &host {
                aliases.push((name, target.clone()));
            }
            if let Err(e) = entries.insert(name, host) {
                warn!("skip invalid hosts entry: {e}");
            }
        }

        // Every chain of aliases has to end, or `search` would not.
        for (name, target) in &aliases {
            let mut target = target.as_str();
            let mut hops = 0;
            while let Some(Host::Alias(next)) = entries.search(target) {
                hops += 1;
                if hops > aliases.len() {
                    return Err(anyhow!("{name}, there is a cycle in domain name mapping"));
                }
                target = next;
            }
        }
        Ok(Self {
            entries,
            system: use_system_hosts.then(|| SystemHosts::new(system_hosts_path())),
        })
    }

    /// What `name` stands for in the end: its addresses, or the name outside
    /// of `hosts` that its alias leads to.
    ///
    /// mihomo compat: host.go Search with `isDomain` false.
    pub fn search(&self, name: &str) -> Option<Host> {
        let Some(mut host) = self.entries.search(name) else {
            return self.system.as_ref()?.lookup(name).map(Host::Ips);
        };
        while let Host::Alias(target) = host {
            match self.entries.search(target) {
                Some(next) => host = next,
                None => break,
            }
        }
        Some(host.clone())
    }

    /// The addresses `name` is pinned to.
    pub fn ips(&self, name: &str) -> Option<Vec<IpAddr>> {
        match self.search(name)? {
            Host::Ips(ips) => Some(ips),
            Host::Alias(_) => None,
        }
    }

    /// The name `name` itself is an alias of.
    ///
    /// mihomo compat: host.go Search with `isDomain` true.
    pub fn alias(&self, name: &str) -> Option<&str> {
        match self.entries.search(name)? {
            Host::Alias(target) => Some(target),
            Host::Ips(_) => None,
        }
    }
}

/// What the value `lan` stands for: the addresses others reach this machine at.
fn lan_addresses() -> Result<Vec<String>> {
    let addresses = interface_addresses()?;
    let reachable = addresses.iter().filter(|ip| is_global_unicast(ip));
    Ok(reachable.map(IpAddr::to_string).collect())
}

/// mihomo compat: component/resolver/hosts/hosts_windows.go, hosts_unix.go.
fn system_hosts_path() -> PathBuf {
    if cfg!(windows) {
        let system = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        return PathBuf::from(system).join(r"System32\drivers\etc\hosts");
    }
    "/etc/hosts".into()
}

/// The system's own hosts file.
///
/// mihomo compat: component/resolver/hosts/hosts.go.
struct SystemHosts {
    path: PathBuf,
    file: Mutex<HostsFile>,
}

#[derive(Default)]
struct HostsFile {
    entries: HashMap<String, Vec<IpAddr>>,
    /// The modification time and the size it had when it was read.
    version: Option<(SystemTime, u64)>,
    checked: Option<Instant>,
}

impl SystemHosts {
    const MAX_AGE: Duration = Duration::from_secs(5);

    fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            file: Mutex::default(),
        }
    }

    fn lookup(&self, name: &str) -> Option<Vec<IpAddr>> {
        let mut file = self.file.lock();
        let is_fresh = |at: Instant| at.elapsed() < Self::MAX_AGE;
        if !file.checked.is_some_and(is_fresh) {
            file.checked = Some(Instant::now());
            let metadata = std::fs::metadata(&self.path).ok();
            let version = metadata.and_then(|file| Some((file.modified().ok()?, file.len())));
            if version != file.version {
                let text = std::fs::read_to_string(&self.path).unwrap_or_default();
                file.entries = parse_hosts_file(&text);
                file.version = version;
            }
        }
        file.entries.get(&name.to_lowercase()).cloned()
    }
}

fn parse_hosts_file(file: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut entries: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in file.lines() {
        let mut fields = line
            .split_once('#')
            .map_or(line, |(entry, _)| entry)
            .split_whitespace();
        let Some(Ok(ip)) = fields.next().map(str::parse::<IpAddr>) else {
            continue;
        };
        for name in fields {
            entries
                .entry(name.trim_end_matches('.').to_lowercase())
                .or_default()
                .push(ip.to_canonical());
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(yaml: &str) -> Result<Hosts> {
        Hosts::new(&serde_yaml::from_str(yaml).unwrap(), false)
    }

    fn ips(list: &[&str]) -> Host {
        Host::Ips(list.iter().map(|ip| ip.parse().unwrap()).collect())
    }

    /// Regression: a list of addresses failed the config load, and an alias —
    /// `services.googleapis.cn: services.googleapis.com` is in many
    /// subscriptions — was ignored without a word.
    #[test]
    fn values_are_addresses_lists_and_aliases() {
        let hosts = hosts(
            "nas.lan: 192.168.1.2
Mixed.Example.com: ['192.0.2.1', '::ffff:192.0.2.2', '2001:db8::1']
'*.wild.example': 192.0.2.3
services.googleapis.cn: services.googleapis.com
chain.example.com: nas-alias.example.com
nas-alias.example.com: nas.lan",
        )
        .unwrap();
        for (name, expected) in [
            ("nas.lan", Some(ips(&["192.168.1.2"]))),
            (
                "mixed.example.COM",
                Some(ips(&["192.0.2.1", "192.0.2.2", "2001:db8::1"])),
            ),
            ("a.wild.example", Some(ips(&["192.0.2.3"]))),
            (
                "services.googleapis.cn",
                Some(Host::Alias("services.googleapis.com".into())),
            ),
            ("chain.example.com", Some(ips(&["192.168.1.2"]))),
            ("localhost", Some(ips(&["127.0.0.1"]))),
            ("other.example.com", None),
        ] {
            assert_eq!(hosts.search(name), expected, "{name}");
        }

        assert_eq!(
            hosts.alias("chain.example.com"),
            Some("nas-alias.example.com")
        );
        assert_eq!(hosts.alias("nas.lan"), None);
        // An alias that leads outside pins nothing.
        assert_eq!(hosts.ips("services.googleapis.cn"), None);
        assert_eq!(hosts.ips("nas.lan").unwrap().len(), 1);
    }

    /// mihomo compat: config.go parseHosts — an invalid value or a cycle of
    /// aliases fails the config load, an invalid name is skipped.
    #[test]
    fn invalid_entries() {
        for (yaml, reason) in [
            ("a.example: nodots", "is not a valid value"),
            (
                "a.example: ['192.0.2.1', b.example]",
                "is not a valid value",
            ),
            ("a.example: []", "is not a valid value"),
            (
                "a.example: 1",
                "value format error, must be string or array",
            ),
            (
                "{a.example: b.example, b.example: a.example}",
                "there is a cycle in domain name mapping",
            ),
            (
                "{'*.a.example': b.a.example}",
                "there is a cycle in domain name mapping",
            ),
        ] {
            let err = hosts(yaml).err().expect(yaml).to_string();
            assert!(err.contains(reason), "{yaml}: {err}");
        }
        assert_eq!(
            hosts("a..example: 192.0.2.1").unwrap().search("a..example"),
            None
        );
    }

    /// `lan` stands for the machine's own addresses, loopback left out.
    #[test]
    fn lan_is_this_machine() {
        let loopback = IpAddr::from([127, 0, 0, 1]);
        assert!(interface_addresses().unwrap().contains(&loopback));
        let addresses = lan_addresses().unwrap();
        assert!(!addresses.iter().any(|ip| ip.starts_with("127.")));
        // Without any address the value is invalid, as in mihomo.
        assert_eq!(hosts("me.lan: lan").is_ok(), !addresses.is_empty());
    }

    /// Regression: the file was parsed every few seconds, all lookups waiting.
    ///
    /// mihomo compat: component/resolver/hosts/hosts.go readHosts.
    #[test]
    fn the_system_file_is_read_again_when_it_changed() {
        let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
        std::fs::write(&path, "192.168.1.2 nas.lan\n").unwrap();
        let system = SystemHosts::new(path.to_path_buf());
        let nas = Some(vec!["192.168.1.2".parse().unwrap()]);
        assert_eq!(system.lookup("NAS.lan"), nas);

        let look_again = || system.file.lock().checked = None;
        system
            .file
            .lock()
            .entries
            .insert("seen".to_string(), Vec::new());
        look_again();
        assert!(system.lookup("seen").is_some());

        std::fs::write(&path, "192.168.1.2 nas.lan\n192.168.1.3 tv.lan\n").unwrap();
        assert_eq!(system.lookup("tv.lan"), None, "too early to look again");
        look_again();
        assert!(system.lookup("tv.lan").is_some() && system.lookup("seen").is_none());

        std::fs::remove_file(&path).unwrap();
        look_again();
        assert_eq!(system.lookup("nas.lan"), None);
    }

    /// mihomo compat: hosts.go readHosts.
    #[test]
    fn hosts_file_format() {
        let entries = parse_hosts_file(
            "# comment
127.0.0.1  localhost
192.0.2.1\tNas.lan nas # the box
::1 localhost
garbage nas
192.0.2.2 nas.lan.",
        );
        let of = |name: &str| {
            let ips = entries.get(name)?;
            Some(ips.iter().map(IpAddr::to_string).collect::<Vec<_>>())
        };
        assert_eq!(of("localhost").unwrap(), ["127.0.0.1", "::1"]);
        assert_eq!(of("nas.lan").unwrap(), ["192.0.2.1", "192.0.2.2"]);
        assert_eq!(of("nas").unwrap(), ["192.0.2.1"]);
        assert_eq!(of("the"), None);
    }
}
