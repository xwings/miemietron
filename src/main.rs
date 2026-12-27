// jemalloc — musl's allocator fragments under high-churn crypto workloads.
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use anyhow::Result;
use clap::Parser;
use futures_util::future::join_all;
#[cfg(unix)]
use nix::sys::resource::{getrlimit, setrlimit, Resource};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

mod api;
mod common;
mod config;
mod conn;
mod dns;
mod inbound;
mod logging;
mod ntp;
mod proxy;
mod proxy_group;
mod resource;
mod rules;
mod sniffer;
#[cfg(unix)]
mod stack;
mod store;
mod transport;
#[cfg_attr(windows, path = "tun/unsupported.rs")]
mod tun;

use config::MiemieConfig;
use resource::http::HttpClient;
use rules::provider::Behavior;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Miemietron - High-performance proxy kernel (Meta compatible)
#[derive(Parser, Debug)]
#[command(name = "mihomo", version, about)]
struct Cli {
    /// Configuration directory (working directory for the core)
    #[arg(short = 'd', env = "CLASH_HOME_DIR")]
    home_dir: Option<PathBuf>,

    /// Configuration file path
    #[arg(short = 'f', env = "CLASH_CONFIG_FILE")]
    config_file: Option<PathBuf>,

    /// Base64-encoded config string
    #[arg(long = "config", env = "CLASH_CONFIG_STRING")]
    config_string: Option<String>,

    /// External controller address
    #[arg(long = "ext-ctl", env = "CLASH_OVERRIDE_EXTERNAL_CONTROLLER")]
    ext_ctl: Option<String>,

    /// External controller unix socket
    #[arg(long = "ext-ctl-unix", env = "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX")]
    ext_ctl_unix: Option<String>,

    /// External controller named pipe (Windows; accepted for parity).
    /// mihomo compat: see `main.go::flag.StringVar(&externalControllerPipe, ...)`.
    /// This flag is accepted but has no effect, which the log says.
    #[arg(long = "ext-ctl-pipe", env = "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE")]
    ext_ctl_pipe: Option<String>,

    /// API secret
    #[arg(long = "secret", env = "CLASH_OVERRIDE_SECRET")]
    secret: Option<String>,

    /// External UI directory
    #[arg(long = "ext-ui", env = "CLASH_OVERRIDE_EXTERNAL_UI_DIR")]
    ext_ui: Option<String>,

    /// Geodata mode
    #[arg(short = 'm', default_value_t = false)]
    geodata_mode: bool,

    /// Test configuration and exit
    #[arg(short = 't', default_value_t = false)]
    test_config: bool,

    /// Age secret key for encrypted-config decryption.
    /// mihomo compat: `main.go::flag.StringVar(&C.EncryptedConfigSecret, ...)`.
    /// OpenClash passes this on every config test (`-age-secret-key "$SECRET_KEY"`,
    /// empty when age encryption is off). Accepted as a no-op; encrypted configs
    /// are not supported (an empty value — the common case — is unaffected).
    #[arg(long = "age-secret-key", env = "CLASH_AGE_SECRET_KEY")]
    age_secret_key: Option<String>,

    /// Print version and exit
    #[arg(short = 'v', long = "version-flag")]
    print_version: bool,
}

fn default_home_dir() -> PathBuf {
    // CLASH_HOME_DIR is handled by clap (`env` attr on -d), so callers only
    // reach here when neither the flag nor the env var is set.
    // mihomo compat: Go's os.UserHomeDir.
    let (variable, otherwise) = match std::env::consts::OS {
        "windows" => ("USERPROFILE", "."),
        "android" => ("HOME", "/sdcard"),
        _ => ("HOME", "/root"),
    };
    let home = std::env::var(variable).unwrap_or_else(|_| otherwise.to_string());
    PathBuf::from(home).join(".config").join("mihomo")
}

/// Decode a `--config <base64>` value and parse it as YAML.
///
/// mihomo compat: `main.go::main()` does
/// `configBytes, err = base64.StdEncoding.DecodeString(configString)` — strict
/// standard base64 (no URL-safe alphabet, no padding tolerance).
fn decode_base64_config(s: &str) -> Result<MiemieConfig> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .map_err(|e| anyhow::anyhow!("--config: base64 decode failed: {e}"))?;
    let yaml = String::from_utf8(bytes)
        .map_err(|e| anyhow::anyhow!("--config: decoded bytes are not valid UTF-8: {e}"))?;
    MiemieConfig::parse_str(&yaml)
}

/// Format version string to match mihomo's output exactly.
/// OpenClash parses: `$CLASH -v 2>/dev/null | awk -F ' ' '{print $3}' | head -1`
/// and also greps for "Meta" or "meta" to detect core type.
fn version_string() -> String {
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    format!("Mihomo Meta v{VERSION} {os}/{arch} (miemietron)")
}

/// Whether this machine has an IPv6 address others could be reached from.
///
/// mihomo compat: config/utils.go verifyIP6.
fn has_ipv6() -> bool {
    let is_usable = |ip: &std::net::IpAddr| ip.is_ipv6() && common::addr::is_global_unicast(ip);
    common::addr::interface_addresses().map_or(true, |ips| ips.iter().any(is_usable))
}

/// What a config is made into.
struct Components {
    dns: dns::DnsResolver,
    rules: Arc<rules::RuleEngine>,
    proxies: proxy::ProxyManager,
    sniffer: sniffer::Policy,
}

/// Build the core components from a config: DNS resolver, rule engine (with
/// geosite + rule-set checkers wired into the resolver for fake-ip-filter
/// bypass), proxy manager (with saved selections restored when
/// store-selected is on) and sniffer policy. Shared by `AppState::boot`,
/// `Engine::validate`, and `AppState::reload_from_config`.
///
/// Missing geo databases are downloaded if `http` has a tunnel to do that
/// through. The rest is left to [`AppState::update_providers`].
async fn build_components(
    config: &MiemieConfig,
    home_dir: &std::path::Path,
    state_store: Arc<proxy_group::proxy_state::ProxyStateStore>,
    http: &HttpClient,
) -> Result<Components> {
    api::ui::download_dir(config, home_dir)?;
    for option in config.options_without_effect() {
        warn!("`{option}` is not supported and has no effect");
    }

    // mihomo compat: executor.go updateDNS — `c.IPv6 && generalIPv6`, and
    // config.go parseIPV6.
    let range6 = config.dns.fake_ip_range6.clone();
    let dns_config = config::DnsConfig {
        ipv6: config.dns.ipv6 && config.ipv6,
        fake_ip_range6: range6.filter(|_| config.ipv6 && has_ipv6()),
        ..config.dns.clone()
    };
    let mut dns_resolver = dns::DnsResolver::with_hosts(&dns_config, &config.hosts).await?;
    dns_resolver.set_ipv6(config.ipv6);
    // At boot there is no tunnel before there are components: `Engine::start`.
    if let Some(tunnel) = http.tunnel() {
        dns_resolver.connect_to(tunnel);
    }
    let rule_engine = Arc::new(rules::RuleEngine::from_config(config, home_dir)?);
    let mut geo_lookups = dns_resolver.geo_lookups();

    // Wire the engine's checkers into the DNS resolver so that "geosite:cn"
    // and "rule-set:..." work in fake-ip-filter (those domains bypass FakeIP)
    // and nameserver-policy, and the fallback filter has a GeoIP database.
    {
        let re = rule_engine.clone();
        dns_resolver.set_geosite_checker(move |domain, code| re.geodata().is_in_site(domain, code));
        let re = rule_engine.clone();
        dns_resolver
            .set_ruleset_checker(move |domain, name| re.provider_domain_match(name, domain));
        let re = rule_engine.clone();
        dns_resolver.set_geoip_checker(move |ip, country| re.is_in_country(ip, country));
        if dns_config.enhanced_mode == "fake-ip" && dns_config.fake_ip_filter_mode == "rule" {
            let rules = rule_engine.parse_fake_ip_rules(&dns_config.fake_ip_filter)?;
            rules
                .iter()
                .for_each(|rule| rule.add_lookups(&mut geo_lookups));
            let re = rule_engine.clone();
            dns_resolver.set_fake_ip_rules(move |domain| re.keeps_real_ip(&rules, domain));
        }
        // mihomo compat: config.go parseDomainRuleSet.
        for name in dns_resolver.rule_sets() {
            rule_engine.check_rule_set(name, Behavior::Domain)?;
        }
    }

    let sniffer = config.sniffer.clone().unwrap_or_default();
    let sniffer = sniffer::Policy::new(&sniffer, &rule_engine)?;
    sniffer.add_lookups(&mut geo_lookups);

    let proxy_manager = proxy::ProxyManager::with_state_store(
        &config.proxies,
        &config.proxy_groups,
        &config.proxy_providers,
        home_dir,
        state_store,
    )?;
    rule_engine.check_targets(config, |name| proxy_manager.is_configured(name))?;
    restore_selections(&proxy_manager, config, home_dir);

    // Last, as it may take a while and nothing can go wrong any more.
    let http = http.tunnel().map(|_| http);
    rule_engine.load_geodata(geo_lookups, http).await;

    Ok(Components {
        dns: dns_resolver,
        rules: rule_engine,
        proxies: proxy_manager,
        sniffer,
    })
}

/// Restore saved proxy selections if store-selected is enabled.
/// mihomo compat: store-selected defaults to true when unset (config.go:568).
fn restore_selections(
    proxy_manager: &proxy::ProxyManager,
    config: &MiemieConfig,
    home_dir: &std::path::Path,
) {
    let store_selected = config
        .profile
        .as_ref()
        .map(|p| p.store_selected)
        .unwrap_or(true);
    if store_selected {
        let saved = store::load_selected(home_dir);
        if !saved.selected.is_empty() {
            proxy_manager.apply_saved_selections(&saved);
            info!("Restored {} saved proxy selections", saved.selected.len());
        }
    }
}

/// Shared application state that supports hot-reload.
///
/// Components behind `parking_lot::RwLock<Arc<T>>` can be swapped atomically
/// on reload. Readers clone the inner `Arc` (cheap) and use it, so existing
/// connections continue with the old state while new connections pick up
/// the new state.
pub struct AppState {
    pub config: parking_lot::RwLock<Arc<MiemieConfig>>,
    pub rule_engine: parking_lot::RwLock<Arc<rules::RuleEngine>>,
    pub proxy_manager: parking_lot::RwLock<Arc<proxy::ProxyManager>>,
    pub dns_resolver: parking_lot::RwLock<Arc<dns::DnsResolver>>,
    pub sniffer: parking_lot::RwLock<Arc<sniffer::Policy>>,
    pub stats: Arc<conn::StatsManager>,
    pub runtime_config: parking_lot::RwLock<api::RuntimeConfig>,
    pub home_dir: PathBuf,
    pub config_path: parking_lot::RwLock<PathBuf>,
    /// Channel for the API to request a config reload (used by POST /restart).
    pub restart_tx: mpsc::Sender<()>,
    /// Per-proxy delay history and alive state (survives config reloads).
    pub proxy_state_store: Arc<proxy_group::proxy_state::ProxyStateStore>,
    /// mihomo compat: skip list for destinations that repeatedly fail sniffing.
    /// Matches mihomo's `skipList` in `component/sniffer/dispatcher.go`.
    pub sniff_cache: Arc<sniffer::SniffCache>,
    /// The health checks of the current groups, and the downloads the current
    /// config asks for. Those of the ones before end when these are replaced.
    pub health_checks: parking_lot::Mutex<JoinSet<()>>,
    pub downloads: parking_lot::Mutex<JoinSet<()>>,
    /// Where clients come in.
    pub listeners: tokio::sync::Mutex<inbound::Listeners>,
    pub tun: tokio::sync::Mutex<tun::Tun>,
    /// Held while components are being replaced, which happens one at a time.
    pub reloading: tokio::sync::Mutex<()>,
}

impl AppState {
    /// What a config boots into, and the requests for a restart.
    async fn boot(
        config: MiemieConfig,
        home_dir: PathBuf,
        config_path: PathBuf,
    ) -> Result<(Arc<Self>, mpsc::Receiver<()>)> {
        let proxy_state_store = Arc::new(proxy_group::proxy_state::ProxyStateStore::new());
        // There is no tunnel yet to download anything through.
        let http = HttpClient::default();
        let new = build_components(&config, &home_dir, proxy_state_store.clone(), &http).await?;
        let (restart_tx, restart_rx) = mpsc::channel(1);
        let state = Self {
            runtime_config: parking_lot::RwLock::new((&config).into()),
            config: parking_lot::RwLock::new(Arc::new(config)),
            rule_engine: parking_lot::RwLock::new(new.rules),
            proxy_manager: parking_lot::RwLock::new(Arc::new(new.proxies)),
            dns_resolver: parking_lot::RwLock::new(Arc::new(new.dns)),
            sniffer: parking_lot::RwLock::new(Arc::new(new.sniffer)),
            stats: Arc::new(conn::StatsManager::new()),
            home_dir,
            config_path: parking_lot::RwLock::new(config_path),
            restart_tx,
            proxy_state_store,
            sniff_cache: Arc::new(sniffer::SniffCache::new()),
            health_checks: Default::default(),
            downloads: Default::default(),
            listeners: Default::default(),
            tun: Default::default(),
            reloading: Default::default(),
        };
        Ok((Arc::new(state), restart_rx))
    }

    /// Snapshot the current config Arc (cheap clone).
    pub fn config(&self) -> Arc<MiemieConfig> {
        self.config.read().clone()
    }

    /// Snapshot the current rule engine Arc.
    pub fn rule_engine(&self) -> Arc<rules::RuleEngine> {
        self.rule_engine.read().clone()
    }

    /// Snapshot the current proxy manager Arc.
    pub fn proxy_manager(&self) -> Arc<proxy::ProxyManager> {
        self.proxy_manager.read().clone()
    }

    /// Snapshot the current DNS resolver Arc.
    pub fn dns_resolver(&self) -> Arc<dns::DnsResolver> {
        self.dns_resolver.read().clone()
    }

    /// Snapshot what is currently sniffed.
    pub fn sniffer(&self) -> Arc<sniffer::Policy> {
        self.sniffer.read().clone()
    }

    /// Get the proxy state store (delay history and alive state).
    pub fn proxy_state_store(&self) -> &Arc<proxy_group::proxy_state::ProxyStateStore> {
        &self.proxy_state_store
    }

    /// Start the health checks of the current groups.
    fn start_health_checks(&self) {
        let checks =
            proxy_group::health::spawn_health_checks(self.proxy_manager(), self.dns_resolver());
        if !checks.is_empty() {
            info!("Spawned {} health check tasks", checks.len());
        }
        *self.health_checks.lock() = checks;
    }

    /// Have the listeners and the TUN that the current config asks for.
    async fn update_inbound(&self, tunnel: &Arc<conn::ConnectionManager>) {
        let config = self.config();
        self.listeners.lock().await.update(&config, tunnel).await;
        self.tun.lock().await.update(&config, tunnel).await;
    }

    /// Change where clients come in and who may, until the next reload.
    ///
    /// mihomo compat: hub/route/configs.go patchConfigs.
    pub async fn change_inbound(
        &self,
        tunnel: &Arc<conn::ConnectionManager>,
        change: impl FnOnce(&mut MiemieConfig),
    ) {
        let _reloading = self.reloading.lock().await;
        let mut config = MiemieConfig::clone(&self.config());
        change(&mut config);
        *self.config.write() = Arc::new(config);
        self.update_inbound(tunnel).await;
    }

    /// Start what works on the current components, or ends what did on the ones
    /// before.
    ///
    /// mihomo compat: executor.go ApplyConfig, from updateDNS on.
    async fn start_services(self: &Arc<Self>, http: &HttpClient) {
        let config = self.config();
        dns::recreate_server(&config.dns, self.dns_resolver()).await;
        ntp::recreate_service(&config.ntp, self.clone());
        if let Some(tunnel) = http.tunnel() {
            self.update_inbound(tunnel).await;
        }
        self.start_background(http);
    }

    /// Start what works on the current components in the background.
    fn start_background(self: &Arc<Self>, http: &HttpClient) {
        self.start_health_checks();
        let mut downloads = JoinSet::new();
        downloads.spawn(self.clone().update_providers(http.clone()));
        downloads.spawn(api::ui::download_if_missing(self.clone(), http.clone()));
        *self.downloads.lock() = downloads;
    }

    /// Keep the lists of the current providers and the geo databases up to
    /// date.
    async fn update_providers(self: Arc<Self>, http: HttpClient) {
        let rules = self.rule_engine();
        let proxies = self.proxy_manager();
        // mihomo compat: executor.go ApplyConfig loads the proxies first. The
        // way to a list of rules may lead through one of them.
        let missing = proxies.providers().values().filter(|p| p.is_pending());
        let loaded = join_all(missing.map(|p| p.next_update(&http))).await;
        if loaded.contains(&Some(true)) {
            self.rebuild_proxies().await;
        }

        let update_rules = rules.providers().values().map(|provider| async {
            while let Some(changed) = provider.next_update(&http).await {
                if changed {
                    // There may be new ones about countries.
                    rules.load_geodata(Default::default(), Some(&http)).await;
                }
            }
        });
        let update_proxies = proxies.providers().values().map(|provider| async {
            while let Some(changed) = provider.next_update(&http).await {
                if changed {
                    self.rebuild_proxies().await;
                }
            }
        });
        let geo_interval = rules::geodata::update_interval(&self.config());
        tokio::join!(
            join_all(update_rules),
            join_all(update_proxies),
            rules.geodata().keep_updated(geo_interval, &http),
        );
    }

    /// Put the groups together anew after the list of a proxy provider
    /// changed. What is chosen in them stays.
    pub async fn rebuild_proxies(&self) {
        let _reloading = self.reloading.lock().await;
        let config = self.config();
        let before = self.proxy_manager();
        let state_store = self.proxy_state_store.clone();
        match before.renewed(&config.proxies, &config.proxy_groups, state_store) {
            Ok(proxies) => {
                proxies.keep_selections(&before);
                restore_selections(&proxies, &config, &self.home_dir);
                *self.proxy_manager.write() = Arc::new(proxies);
                self.start_health_checks();
            }
            Err(e) => error!("Proxy groups stay as they are: {e:#}"),
        }
    }

    /// Replace all components by those of a new config. Unless forced to, this
    /// leaves the listeners alone.
    pub async fn reload_from_config(
        self: &Arc<Self>,
        mut new_config: MiemieConfig,
        http: &HttpClient,
        force: bool,
    ) -> Result<()> {
        let _reloading = self.reloading.lock().await;

        // Build new components from the new config, reusing the existing proxy
        // state store so delay history survives reloads.
        let state_store = self.proxy_state_store.clone();
        let new = build_components(&new_config, &self.home_dir, state_store, http).await?;

        // mihomo compat: executor.go updateDNS calls PatchFrom on the old
        // enhancer — fake-ip pool mappings and the ip→host mapping survive
        // the reload, so fake IPs already handed to clients keep resolving
        // to the same domains instead of being reallocated from scratch.
        new.dns.patch_from(&self.dns_resolver());

        let rule_count = new.rules.rule_count();
        let proxy_count = new.proxies.proxy_count();

        {
            let mut rt = self.runtime_config.write();
            if rt.mode != new_config.mode {
                info!(
                    "Config reload: mode changed {} -> {}",
                    rt.mode, new_config.mode
                );
            }
            if rt.log_level != new_config.log_level {
                info!(
                    "Config reload: log-level changed {} -> {}",
                    rt.log_level, new_config.log_level
                );
                logging::set_level(&new_config.log_level);
            }
            *rt = (&new_config).into();
        }

        transport::tcp::configure(&new_config);
        proxy_group::set_unified_delay(new_config.unified_delay);
        if !force {
            new_config.keep_listeners(&self.config());
        }

        // The old ones go once nobody waits for the locks any more.
        let old = (
            std::mem::replace(&mut *self.dns_resolver.write(), Arc::new(new.dns)),
            std::mem::replace(&mut *self.rule_engine.write(), new.rules),
            std::mem::replace(&mut *self.proxy_manager.write(), Arc::new(new.proxies)),
            std::mem::replace(&mut *self.sniffer.write(), Arc::new(new.sniffer)),
            std::mem::replace(&mut *self.config.write(), Arc::new(new_config)),
        );
        self.start_services(http).await;
        drop(old);
        release_memory();

        info!(
            "Config reload complete: {} rules, {} proxies",
            rule_count, proxy_count
        );

        Ok(())
    }

    /// Perform a full hot-reload from a config file path.
    pub async fn reload_from_path(
        self: &Arc<Self>,
        path: &std::path::Path,
        http: &HttpClient,
        force: bool,
    ) -> Result<()> {
        info!("Reloading config from: {}", path.display());
        let new_config = MiemieConfig::load(path)?;
        self.reload_from_config(new_config, http, force).await
    }

    /// Perform a full hot-reload from a YAML string.
    pub async fn reload_from_str(
        self: &Arc<Self>,
        yaml: &str,
        http: &HttpClient,
        force: bool,
    ) -> Result<()> {
        let new_config = MiemieConfig::parse_str(yaml)?;
        self.reload_from_config(new_config, http, force).await
    }

    /// Read the config anew, whether anything about it changed or not.
    async fn restart(self: &Arc<Self>, http: &HttpClient) {
        let path = self.config_path.read().clone();
        if let Err(e) = self.reload_from_path(&path, http, true).await {
            error!("Config reload failed: {e:#}");
        }
    }
}

/// Give the memory back that nothing uses any more. Setting up a config takes
/// far more than running it, and jemalloc would keep that for a long time.
///
/// mihomo compat: executor.go ApplyConfig, `runtime.GC()`.
fn release_memory() {
    #[cfg(target_os = "linux")]
    {
        // 4096 stands for all arenas (MALLCTL_ARENAS_ALL).
        let name = c"arena.4096.purge".as_ptr();
        let null = std::ptr::null_mut();
        unsafe { tikv_jemalloc_sys::mallctl(name, null, null.cast(), null, 0) };
    }
}

fn main() -> std::io::Result<()> {
    // mihomo compat: OpenClash launches mihomo with `procd_set_param group "nogroup"`
    // (GID 65534). OpenClash's nftables rules use `skgid == 65534` and iptables
    // rules use `-m owner --gid-owner 65534` to bypass the proxy's own outgoing
    // traffic (DNS, proxy server connections). Without this GID, ALL outbound
    // traffic from miemietron gets re-intercepted → DNS timeout + connection loops.
    #[cfg(target_os = "linux")]
    {
        const PROXY_GID: u32 = 65534;
        let current_gid = unsafe { libc::getgid() };
        if current_gid == PROXY_GID {
            // Already running as GID 65534 (set by procd/OpenClash) — nothing to do
        } else {
            // Try to set GID ourselves (requires root or CAP_SETGID)
            let ret = unsafe { libc::setgid(PROXY_GID) };
            if ret != 0 {
                eprintln!(
                    "Warning: Running as GID {current_gid} but need GID {PROXY_GID} for OpenClash firewall bypass."
                );
                eprintln!(
                    "OpenClash should launch this binary with group 'nogroup'. \
                     If running manually, use: sg nogroup -c './miemietron ...'"
                );
            }
        }
    }

    #[cfg(unix)]
    let _ = allow_open_files();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    if let Err(error) = runtime.block_on(async_main()) {
        // mihomo compat: main.go with the error of `hub.Parse`.
        logging::report("fatal", &format!("Parse config error: {error:#}"));
        std::process::exit(1);
    }
    Ok(())
}

/// Let the core have as many files open as it is entitled to. Each connection
/// takes two, and shells tend to start programs with 1024.
///
/// mihomo compat: Go's os package does that to every program (os/rlimit.go).
#[cfg(unix)]
fn allow_open_files() -> nix::Result<()> {
    let (_, most) = getrlimit(Resource::RLIMIT_NOFILE)?;
    setrlimit(Resource::RLIMIT_NOFILE, most, most)
}

/// mihomo/Go `flag` uses single-dash long flags (`-ext-ctl`, `-age-secret-key`,
/// `-secret`, …), while clap expects double-dash. OpenClash and other mihomo
/// wrappers invoke the core with the Go-style forms. Normalize a raw argv so
/// these are accepted verbatim, without disturbing the short flags (`-d`, `-f`,
/// `-t`, `-v`, `-m`) or values.
fn normalize_go_flags<I: IntoIterator<Item = String>>(args: I) -> Vec<String> {
    // Long flags that mihomo exposes with a single dash.
    const GO_LONG: &[&str] = &[
        "config",
        "ext-ctl",
        "ext-ctl-unix",
        "ext-ctl-pipe",
        "ext-ui",
        "secret",
        "age-secret-key",
    ];
    args.into_iter()
        .map(|arg| {
            // Only rewrite `-name` / `-name=value` where `name` is a known Go
            // long flag; leave `--foo`, short flags, and bare values alone.
            if let Some(rest) = arg.strip_prefix('-') {
                if !rest.starts_with('-') {
                    let name = rest.split('=').next().unwrap_or(rest);
                    if GO_LONG.contains(&name) {
                        return format!("-{arg}"); // "-ext-ctl" -> "--ext-ctl"
                    }
                }
            }
            arg
        })
        .collect()
}

async fn async_main() -> Result<()> {
    let cli = Cli::parse_from(normalize_go_flags(std::env::args()));

    // -v: print version in mihomo-compatible format (before logging init)
    if cli.print_version {
        println!("{}", version_string());
        return Ok(());
    }

    // Store home_dir for GeoIP/GeoSite loading. It must not depend on the
    // working directory, which is about to change.
    let home_dir = std::path::absolute(cli.home_dir.clone().unwrap_or_else(default_home_dir))?;

    // -d: set working directory (OpenClash always passes -d /etc/openclash)
    if let Some(ref home) = cli.home_dir {
        if home.exists() {
            if let Err(e) = std::env::set_current_dir(home) {
                eprintln!("Failed to chdir to {}: {}", home.display(), e);
            }
        }
    }

    // Load the config first, logging starts at its log-level.
    let config_path = cli
        .config_file
        .clone()
        .unwrap_or_else(|| home_dir.join("config.yaml"));
    let config = read_config(&cli, &config_path);
    logging::init(config.as_ref().map_or("info", |config| &config.log_level));

    // Log process identity for OpenClash firewall bypass debugging
    #[cfg(target_os = "linux")]
    {
        let gid = unsafe { libc::getgid() };
        let uid = unsafe { libc::getuid() };
        let egid = unsafe { libc::getegid() };
        info!(
            "Process identity: uid={uid} gid={gid} egid={egid} (need gid=65534 for OpenClash bypass)"
        );
    }

    info!("Loading config from: {}", config_path.display());

    // -t: mihomo compat — run the full parse (proxies, groups, rules, providers,
    // DNS), not just a YAML shape check, then exit. This is the pre-switch safety
    // net; a config that would abort at startup must fail `-t` too (main.go:164).
    // OpenClash looks for the words below in what is printed, and installs a
    // subscription it does not find "test failed" for.
    if cli.test_config {
        let file = config_path.display().to_string();
        let tested = match config {
            Ok(config) => Engine::new(config, home_dir, config_path).validate().await,
            Err(e) => Err(e),
        };
        if let Err(e) = tested {
            logging::report("error", &format!("{e:#}"));
            println!("configuration file {file} test failed");
            std::process::exit(1);
        }
        println!("configuration file {file} test is successful");
        return Ok(());
    }

    info!("Starting miemietron {}...", VERSION);

    Engine::new(config?, home_dir, config_path).run().await
}

/// The config the command line asks for, with what that says besides.
///
/// mihomo compat: precedence in main.go::main() is
///   1. `--config <base64>` (or `CLASH_CONFIG_STRING` env) — base64-decode
///      the value into the raw config bytes.
///   2. `-f -` — read raw config from stdin.
///   3. `-f <path>` — read raw config from file.
fn read_config(cli: &Cli, path: &std::path::Path) -> Result<MiemieConfig> {
    let mut config = if let Some(encoded) = &cli.config_string {
        decode_base64_config(encoded)?
    } else if cli.config_file.as_deref() == Some(std::path::Path::new("-")) {
        let yaml = std::io::read_to_string(std::io::stdin())
            .map_err(|e| anyhow::anyhow!("failed to read config from stdin: {e}"))?;
        MiemieConfig::parse_str(&yaml)?
    } else {
        MiemieConfig::load(path)?
    };
    if let Some(addr) = &cli.ext_ctl {
        config.external_controller = Some(addr.clone());
    }
    if let Some(addr) = &cli.ext_ctl_unix {
        config.external_controller_unix = Some(addr.clone());
    }
    if let Some(pipe) = &cli.ext_ctl_pipe {
        let option = "external-controller-pipe".to_string();
        config.extra.insert(option, pipe.as_str().into());
    }
    if let Some(secret) = &cli.secret {
        config.secret = Some(secret.clone());
    }
    if let Some(dir) = &cli.ext_ui {
        config.external_ui = Some(dir.clone());
    }
    // mihomo compat: -m only overrides to true (main.go: `if geodataMode { ... }`)
    if cli.geodata_mode {
        config.geodata_mode = true;
    }
    Ok(config)
}

pub struct Engine {
    config: MiemieConfig,
    home_dir: PathBuf,
    config_path: PathBuf,
}

impl Engine {
    fn new(config: MiemieConfig, home_dir: PathBuf, config_path: PathBuf) -> Self {
        Self {
            config,
            home_dir,
            config_path,
        }
    }

    /// Full semantic validation for `-t`: build the DNS resolver, rule engine,
    /// and proxy manager (the fallible parsers that catch unsupported proxy
    /// types, bad group references, malformed rules and providers) without
    /// starting any listeners or servers. Mirrors mihomo's `executor.Parse`.
    /// Uses the same `build_components` as startup so `-t` fails iff startup
    /// would (including geox-url provider downloads).
    async fn validate(&self) -> Result<()> {
        let state_store = Arc::new(proxy_group::proxy_state::ProxyStateStore::new());
        let http = HttpClient::default();
        let _ = build_components(&self.config, &self.home_dir, state_store, &http).await?;
        Ok(())
    }

    async fn run(self) -> Result<()> {
        let mut core = self.start().await?;
        release_memory();
        info!("Miemietron started successfully");
        core.wait().await;
        info!("Shutting down...");
        core.stop().await;
        info!("Goodbye!");
        Ok(())
    }

    async fn start(self) -> Result<Core> {
        // Must be set before any listener or the TUN starts, and before
        // anything is dialed.
        if let Some(iface) = self.config.interface_name.as_deref() {
            info!("Binding outbound sockets to interface {}", iface);
        }
        transport::tcp::configure(&self.config);
        proxy_group::set_unified_delay(self.config.unified_delay);

        let (app, restart_requests) =
            AppState::boot(self.config, self.home_dir, self.config_path).await?;
        let config = app.config();
        info!(
            "Rule engine loaded with {} rules",
            app.rule_engine().rule_count()
        );
        info!(
            "Proxy manager loaded with {} proxies",
            app.proxy_manager().proxy_count()
        );
        if config.unified_delay {
            info!("unified-delay enabled: delay tests will measure a second HEAD over the established connection");
        }

        // Load FakeIP persistence if enabled
        let store_fake_ip = config.profile.as_ref().is_some_and(|p| p.store_fake_ip);
        let fake_ip_dir = store_fake_ip.then(|| app.home_dir.join("cache"));
        if let Some(dir) = &fake_ip_dir {
            let _ = std::fs::create_dir_all(dir);
            if let Err(e) = app.dns_resolver().load_fakeip(dir) {
                warn!("Failed to load FakeIP cache: {}", e);
            }
        }

        let conn_manager = Arc::new(conn::ConnectionManager::new(app.clone()));
        app.dns_resolver().connect_to(&conn_manager);
        let http = HttpClient::new(conn_manager.clone());

        // The controllers come first, as in mihomo: whatever takes its time
        // can be watched.
        let mut tasks = JoinSet::new();
        let api_state = api::ApiState {
            app: app.clone(),
            conn_manager,
        };
        if let Some(addr) = config.external_controller.clone() {
            let (secret, state) = (config.secret.clone(), api_state.clone());
            tasks.spawn(async move {
                if let Err(e) = api::start_server(&addr, secret, state).await {
                    error!("API server error: {}", e);
                }
            });
        }
        // external-controller-unix / --ext-ctl-unix. mihomo compat:
        // `hub/route/server.go::startUnix` — relative paths resolve against
        // the home dir (`C.Path.Resolve`).
        #[cfg(unix)]
        if let Some(path) = &config.external_controller_unix {
            let path = app.home_dir.join(path);
            tasks.spawn(async move {
                if let Err(e) = api::start_unix_server(&path, api_state).await {
                    error!("API unix server error: {}", e);
                }
            });
        }

        app.start_services(&http).await;

        // Save new fake IPs every 60 s. The resolver is asked for each time, as
        // a reload brings another one.
        if let Some(dir) = fake_ip_dir.clone() {
            let app = app.clone();
            tasks.spawn(async move {
                let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
                loop {
                    interval.tick().await;
                    let (resolver, dir) = (app.dns_resolver(), dir.clone());
                    let saving = tokio::task::spawn_blocking(move || resolver.save_fakeip(&dir));
                    if let Ok(Err(e)) = saving.await {
                        warn!("Failed to save FakeIP cache: {}", e);
                    }
                }
            });
        }

        Ok(Core {
            app,
            http,
            restart_requests,
            tasks,
            fake_ip_dir,
        })
    }
}

/// The core while it runs. It holds no component itself, which would outlive
/// the reload that replaces it.
struct Core {
    app: Arc<AppState>,
    http: HttpClient,
    restart_requests: mpsc::Receiver<()>,
    tasks: JoinSet<()>,
    /// Where the fake IPs are kept, if they are.
    fake_ip_dir: Option<PathBuf>,
}

impl Core {
    /// Reload when somebody asks for it, until it is time to go.
    async fn wait(&mut self) {
        // Signal streams are installed once, outside the loop: a stream
        // created per-iteration would drop signals delivered while a reload
        // is in progress (reloads can take seconds).
        let mut signals = Signals::install();
        loop {
            tokio::select! {
                signal = signals.recv() => match signal {
                    Signal::Shutdown => return,
                    #[cfg(unix)]
                    Signal::Reload => {
                        info!("SIGHUP received, performing full config reload...");
                    }
                },
                _ = self.restart_requests.recv() => {
                    info!("Restart requested via API, performing full config reload...");
                }
            }
            self.app.restart(&self.http).await;
        }
    }

    async fn stop(mut self) {
        if let Some(dir) = &self.fake_ip_dir {
            match self.app.dns_resolver().save_fakeip(dir) {
                Ok(()) => info!("FakeIP cache saved"),
                Err(e) => warn!("Failed to save FakeIP cache on shutdown: {}", e),
            }
        }
        self.tasks.abort_all();
        self.app.health_checks.lock().abort_all();
        self.app.downloads.lock().abort_all();
        self.app.listeners.lock().await.close().await;
        self.app.tun.lock().await.close().await;
    }
}

enum Signal {
    Shutdown,
    #[cfg(unix)]
    Reload,
}

/// Signal streams installed once at startup and polled from the main loop.
#[cfg(unix)]
struct Signals {
    interrupt: signal::unix::Signal,
    terminate: signal::unix::Signal,
    hangup: signal::unix::Signal,
}

#[cfg(unix)]
impl Signals {
    fn install() -> Self {
        Self {
            interrupt: signal::unix::signal(signal::unix::SignalKind::interrupt())
                .expect("failed to install SIGINT handler"),
            terminate: signal::unix::signal(signal::unix::SignalKind::terminate())
                .expect("failed to install SIGTERM handler"),
            hangup: signal::unix::signal(signal::unix::SignalKind::hangup())
                .expect("failed to install SIGHUP handler"),
        }
    }

    async fn recv(&mut self) -> Signal {
        tokio::select! {
            _ = self.interrupt.recv() => Signal::Shutdown,
            _ = self.terminate.recv() => Signal::Shutdown,
            _ = self.hangup.recv() => Signal::Reload,
        }
    }
}

/// What a console tells its programs. All of it means the end.
///
/// mihomo compat: Go's os/signal has SIGINT and SIGTERM for them, none SIGHUP.
#[cfg(windows)]
struct Signals {
    c: signal::windows::CtrlC,
    r#break: signal::windows::CtrlBreak,
    close: signal::windows::CtrlClose,
    logoff: signal::windows::CtrlLogoff,
    shutdown: signal::windows::CtrlShutdown,
}

#[cfg(windows)]
impl Signals {
    fn install() -> Self {
        let failed = "failed to install a console handler";
        Self {
            c: signal::windows::ctrl_c().expect(failed),
            r#break: signal::windows::ctrl_break().expect(failed),
            close: signal::windows::ctrl_close().expect(failed),
            logoff: signal::windows::ctrl_logoff().expect(failed),
            shutdown: signal::windows::ctrl_shutdown().expect(failed),
        }
    }

    async fn recv(&mut self) -> Signal {
        tokio::select! {
            _ = self.c.recv() => {}
            _ = self.r#break.recv() => {}
            _ = self.close.recv() => {}
            _ = self.logoff.recv() => {}
            _ = self.shutdown.recv() => {}
        }
        Signal::Shutdown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::listen::test_support::free_addr;
    use crate::conn::test_support::{app_state, app_state_in};
    use crate::dns::upstream::test_support::counting_nameserver;
    use crate::resource::http::test_support::Server;
    use crate::rules::test_support::{countries, geosite};

    /// Wait up to five seconds for something the background tasks bring about.
    async fn eventually(what: &str, mut is_so: impl FnMut() -> bool) {
        for _ in 0..500 {
            if is_so() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{what}: not within five seconds");
    }

    /// Regression: started from a shell, the core ran out of files at some 500
    /// connections.
    #[cfg(unix)]
    #[test]
    fn the_core_may_open_all_the_files_it_is_entitled_to() {
        let limits = || getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        let (_, most) = limits();
        setrlimit(Resource::RLIMIT_NOFILE, most - 1, most).unwrap();
        allow_open_files().unwrap();
        assert_eq!(limits(), (most, most));
    }

    /// Regression: whatever ran since the start kept the components of the
    /// config it was started with, so that a router had two sets of all lists
    /// in memory from the first reload on.
    #[tokio::test]
    async fn nothing_is_left_of_a_config_after_a_reload() {
        let home = tempfile::tempdir().unwrap();
        let server = Server::start("").await;
        let [mixed, api, dns] = [(); 3].map(|()| free_addr());
        let yaml = format!(
            "mixed-port: {}\nexternal-controller: {api}\ndns: {{enable: true, listen: '{dns}', nameserver: ['127.0.0.1#Auto']}}\nproxies: [{{name: node, type: direct}}]\nproxy-groups: [{{name: Auto, type: url-test, proxies: [node], url: '{}', interval: 1, lazy: false}}]\nrule-providers: {{names: {{type: http, url: '{}', path: names, behavior: domain, interval: 3600}}}}\nrules: ['RULE-SET,names,REJECT', 'MATCH,Auto']\n",
            mixed.port(),
            server.url("/"),
            server.url("/names"),
        );
        let path = home.path().join("config.yaml");
        let config = MiemieConfig::parse_str(&yaml).unwrap();
        let engine = Engine::new(config, home.path().to_path_buf(), path);
        let core = engine.start().await.unwrap();
        let app = core.app.clone();
        eventually("a health check", || !server.requests().is_empty()).await;
        let old = (
            Arc::downgrade(&app.config()),
            Arc::downgrade(&app.rule_engine()),
            Arc::downgrade(&app.proxy_manager()),
            Arc::downgrade(&app.dns_resolver()),
        );
        app.reload_from_str(&yaml, &core.http, true).await.unwrap();
        eventually("the end of the config", || old.0.strong_count() == 0).await;
        eventually("the end of the rules", || old.1.strong_count() == 0).await;
        eventually("the end of the nodes", || old.2.strong_count() == 0).await;
        eventually("the end of the resolver", || old.3.strong_count() == 0).await;
        core.stop().await;
    }

    /// Regression: no reload moved them.
    ///
    /// mihomo compat: executor.go updateListeners.
    #[tokio::test]
    async fn listeners_follow_a_forced_reload_only() {
        let [first, second] = [(); 2].map(|()| free_addr());
        let yaml = |port: std::net::SocketAddr| format!("mode: global\nport: {}", port.port());
        let app = app_state(&format!("port: {}", first.port())).await;
        let http = HttpClient::new(Arc::new(conn::ConnectionManager::new(app.clone())));
        app.start_services(&http).await;
        let is_taken = |addr| move || common::listen::tcp(addr).is_err();
        eventually("a listener", is_taken(first)).await;

        app.reload_from_str(&yaml(second), &http, false)
            .await
            .unwrap();
        let config = app.config();
        assert_eq!((&config.mode[..], config.port), ("global", first.port()));
        assert!(is_taken(first)());
        app.reload_from_str(&yaml(second), &http, true)
            .await
            .unwrap();
        eventually("a listener that moved", is_taken(second)).await;
        assert!(!is_taken(first)());
        app.listeners.lock().await.close().await;
    }

    /// Regression: the health checks started at boot went on after a reload,
    /// on the nodes of the old config, and those of the new were never tested.
    #[tokio::test]
    async fn health_checks_follow_a_reload() {
        let (old, new) = (Server::start("").await, Server::start("").await);
        let config = |server: &Server| {
            format!(
                "proxies: [{{name: node, type: direct}}]\nproxy-groups: [{{name: Auto, type: url-test, proxies: [node], url: '{}', interval: 1, lazy: false}}]\n",
                server.url("/")
            )
        };
        let app = app_state(&config(&old)).await;
        let http = HttpClient::default();
        app.start_background(&http);
        eventually("the first check", || !old.requests().is_empty()).await;

        app.reload_from_str(&config(&new), &http, true)
            .await
            .unwrap();
        eventually("a check after the reload", || !new.requests().is_empty()).await;
        let before = old.requests().len();
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert_eq!(old.requests().len(), before);
    }

    /// The resolver a reload brings reaches its nameservers through the tunnel
    /// just as the one of the boot did.
    #[tokio::test]
    async fn a_reload_connects_the_new_resolver_to_the_tunnel() {
        let (server, _) = counting_nameserver([203, 0, 113, 9]).await;
        let app = app_state("{}").await;
        let tunnel = Arc::new(conn::ConnectionManager::new(app.clone()));
        let yaml = format!(
            "dns: {{enable: true, nameserver: ['{server}#node']}}\nproxies: [{{name: node, type: direct}}]\n"
        );
        let http = HttpClient::new(tunnel.clone());
        app.reload_from_str(&yaml, &http, true).await.unwrap();
        let ip = app.dns_resolver().resolve_real_ip("www.example.com").await;
        assert_eq!(ip.unwrap().to_string(), "203.0.113.9");
    }

    /// The lists of providers are downloaded once the core is up, the proxies
    /// first, and the groups and rules have what is in them.
    #[tokio::test]
    async fn lists_that_are_not_there_yet_arrive_after_the_start() {
        let nodes = Server::start("proxies: [{name: a, type: direct}]").await;
        let names = Server::start("payload: [+.cn]").await;
        let home = tempfile::tempdir().unwrap();
        let app = app_state_in(
            home.path(),
            &format!(
                "proxy-providers: {{nodes: {{type: http, url: '{}', path: nodes}}}}\nrule-providers: {{names: {{type: http, url: '{}', path: names, behavior: domain}}}}\nproxy-groups: [{{name: Pick, type: select, use: [nodes]}}]\nrules: ['RULE-SET,names,DIRECT', 'MATCH,Pick']\n",
                nodes.url("/nodes"),
                names.url("/names"),
            ),
        )
        .await;
        let tunnel = Arc::new(conn::ConnectionManager::new(app.clone()));
        assert!(app.proxy_manager().is_loading() && app.rule_engine().is_loading());

        app.start_background(&HttpClient::new(tunnel));
        let rules = app.rule_engine();
        eventually("the rules", || !rules.is_loading()).await;
        assert!(!app.proxy_manager().is_loading());
        let pick = app.proxy_manager().get_group("Pick").unwrap();
        assert_eq!(
            (pick.all(), pick.now()),
            (vec!["a".to_string()], "a".to_string())
        );
        assert!(rules.provider_domain_match("names", "www.cn"));
        // One download each: the rules waited for the proxies.
        assert_eq!((nodes.requests().len(), names.requests().len()), (1, 1));
    }

    /// Regression: a list was downloaded once and never again.
    #[tokio::test]
    async fn lists_are_kept_up_to_date() {
        let nodes = Server::start("proxies: [{name: a, type: direct}]").await;
        let names = Server::start("payload: [+.a]").await;
        let home = tempfile::tempdir().unwrap();
        let yaml = format!(
            "proxy-providers: {{nodes: {{type: http, url: '{}', path: nodes, interval: 1}}}}\nrule-providers: {{names: {{type: http, url: '{}', path: names, behavior: domain, interval: 1}}}}\nproxy-groups: [{{name: Pick, type: select, use: [nodes]}}]\nrules: ['RULE-SET,names,DIRECT', 'MATCH,Pick']\n",
            nodes.url("/"),
            names.url("/"),
        );
        let app = app_state_in(home.path(), &yaml).await;
        app.start_background(&HttpClient::default());
        let rules = app.rule_engine();
        for list in ["a", "b"] {
            nodes.answer(format!("proxies: [{{name: {list}, type: direct}}]"));
            names.answer(format!("payload: [+.{list}]"));
            let pick = || app.proxy_manager().get_group("Pick").unwrap().all();
            eventually("the nodes", || pick() == [list]).await;
            eventually("the rules", || rules.provider_domain_match("names", list)).await;
        }
    }

    /// Regression: a missing database kept the core from starting for as long
    /// as its download took, and if that failed it was missing until the next
    /// reload.
    #[tokio::test]
    async fn geo_databases_arrive_after_the_start_or_before_a_reload() {
        let sites = Server::start(geosite(&[("a", "a.example"), ("b", "b.example")])).await;
        let list = Server::start("payload: ['GEOSITE,b']").await;
        let home = tempfile::tempdir().unwrap();
        let yaml = |more: &str| {
            format!(
                "geox-url: {{geosite: '{}'}}\ndns: {{enable: true, nameserver: [127.0.0.1], enhanced-mode: fake-ip{more}}}\nrules: ['RULE-SET,list,REJECT', 'MATCH,DIRECT']\nrule-providers: {{list: {{type: http, url: '{}', path: list, behavior: classical}}}}\n",
                sites.url("/"),
                list.url("/"),
            )
        };
        let config = yaml(", fake-ip-filter: ['geosite:a']");
        let app = app_state_in(home.path(), &config).await;
        let rules = app.rule_engine();
        assert!(rules.geodata().is_pending() && rules.is_loading());
        assert!(sites.requests().is_empty());

        let http = HttpClient::new(Arc::new(conn::ConnectionManager::new(app.clone())));
        app.start_background(&http);
        eventually("the database and the list", || !rules.is_loading()).await;
        eventually("the rule about it", || {
            rules.geodata().is_in_site("b.example", "b")
        })
        .await;
        assert!(rules.geodata().is_in_site("a.example", "a"));
        assert!(rules.provider_domain_match("list", "www.b.example"));
        assert_eq!(sites.requests().len(), 1);

        // The core goes on as it was until everything is there.
        std::fs::remove_file(home.path().join("GeoSite.dat")).unwrap();
        let config = yaml(", fake-ip-filter-mode: rule, fake-ip-filter: ['GEOSITE,a,real-ip']");
        app.reload_from_str(&config, &http, false).await.unwrap();
        let rules = app.rule_engine();
        assert!(!rules.is_loading());
        assert!(rules.geodata().is_in_site("a.example", "a"));
        assert!(rules.provider_domain_match("list", "www.b.example"));
        assert_eq!(sites.requests().len(), 2);
    }

    /// Regression: an update of a proxy provider took effect at the next
    /// reload. The choice made in a group outlives it.
    #[tokio::test]
    async fn a_new_list_of_proxies_reaches_the_groups_at_once() {
        let nodes = Server::start("proxies: [{name: a, type: direct}, {name: b, type: direct}]");
        let nodes = nodes.await;
        let home = tempfile::tempdir().unwrap();
        let yaml = format!(
            "profile: {{store-selected: false}}\nproxy-providers: {{nodes: {{type: http, url: '{}', path: nodes}}}}\nproxy-groups: [{{name: Pick, type: select, use: [nodes]}}]\n",
            nodes.url("/")
        );
        let app = app_state_in(home.path(), &yaml).await;
        let update = || async {
            let provider = app.proxy_manager().providers()["nodes"].clone();
            let changed = provider.update(&HttpClient::default()).await.unwrap();
            if changed {
                app.rebuild_proxies().await;
            }
            let pick = app.proxy_manager().get_group("Pick").unwrap();
            (changed, pick.all().join(","), pick.now())
        };
        assert_eq!(update().await, (true, "a,b".to_string(), "a".to_string()));
        assert!(app.proxy_manager().get_group("Pick").unwrap().select("b"));
        assert_eq!(update().await, (false, "a,b".to_string(), "b".to_string()));
        nodes.answer("proxies: [{name: c, type: direct}, {name: b, type: direct}]");
        assert_eq!(update().await, (true, "c,b".to_string(), "b".to_string()));
        assert!(app.proxy_manager().get("a").is_none());
        nodes.answer("proxies: [{name: d, type: direct}]");
        assert_eq!(update().await, (true, "d".to_string(), "d".to_string()));
    }

    /// What each part does is tested where it is; this is about what they need
    /// of each other.
    #[tokio::test]
    async fn the_resolver_has_the_rules_and_databases() {
        let (main, _) = counting_nameserver([1, 0, 1, 1]).await;
        let (fallback, _) = counting_nameserver([192, 0, 2, 9]).await;
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("Country.mmdb"), countries("1.0.1.0/24")).unwrap();
        let yaml = format!(
            "dns: {{enable: true, enhanced-mode: fake-ip, nameserver: ['{main}'], fallback: ['{fallback}'], fallback-filter: {{geoip: true, geoip-code: CN}}, fake-ip-filter-mode: rule, fake-ip-filter: ['DOMAIN,nas.lan,real-ip', 'MATCH,fake-ip']}}\n"
        );
        let dns = app_state_in(home.path(), &yaml).await.dns_resolver();
        // Which is on unless the config says otherwise.
        assert!(dns.ipv6());
        // The main nameserver is trusted with addresses in China.
        let ip = dns.resolve_real_ip("www.example").await.unwrap();
        assert_eq!(ip.to_string(), "1.0.1.1");
        for (query, is_real) in [
            (
                &b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03nas\x03lan\0\0\x01\0\x01"[..],
                true,
            ),
            (
                b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x03www\x03lan\0\0\x01\0\x01",
                false,
            ),
        ] {
            let reply = dns::process_dns_query(query, &dns, None).await.unwrap();
            assert_eq!(reply.ends_with(&[1, 0, 1, 1]), is_real);
        }
    }

    /// The same of the rules and databases themselves.
    #[tokio::test]
    async fn rules_and_databases_belong_to_a_config() {
        let sites = Server::start(geosite(&[("a", "new.example")])).await;
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("GeoSite.dat");
        std::fs::write(&path, geosite(&[("a", "old.example")])).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        let two_hours = std::time::Duration::from_secs(2 * 3600);
        file.set_modified(std::time::SystemTime::now() - two_hours)
            .unwrap();
        // Only the sniffer looks anything up.
        let yaml = format!(
            "geo-auto-update: true\ngeo-update-interval: 1\ngeox-url: {{geosite: '{}'}}\nsniffer: {{enable: true, skip-domain: ['geosite:a']}}\n",
            sites.url("/")
        );
        let app = app_state_in(home.path(), &yaml).await;
        let rules = app.rule_engine();
        assert!(rules.geodata().is_in_site("old.example", "a"));
        app.start_background(&HttpClient::default());
        eventually("the update", || {
            rules.geodata().is_in_site("new.example", "a")
        })
        .await;

        let config = MiemieConfig::parse_str("rules: ['MATCH,nobody']").unwrap();
        let http = HttpClient::default();
        let built = build_components(&config, home.path(), Arc::default(), &http).await;
        let error = built.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(error.contains("[nobody] not found"), "{error}");
    }

    /// Regression: whoever set an option that does nothing here was not told.
    #[tokio::test]
    async fn options_without_effect_are_reported() {
        let home = tempfile::tempdir().unwrap();
        let log = home.path().join("log");
        let file = std::fs::File::create(&log).unwrap();
        let logging = tracing_subscriber::fmt().with_writer(std::sync::Mutex::new(file));
        let _logging = tracing::subscriber::set_default(logging.finish());
        let config = MiemieConfig::parse_str("iptables: {enable: true}").unwrap();
        let http = HttpClient::default();
        let built = build_components(&config, home.path(), Arc::default(), &http).await;
        built.unwrap();
        let log = std::fs::read_to_string(log).unwrap();
        assert!(log.contains("`iptables` is not supported"), "{log}");
    }

    /// mihomo compat: config.go parseDomainRuleSet, for all lists of DNS.
    #[tokio::test]
    async fn dns_must_not_refer_to_rule_sets_there_are_not() {
        let load = |dns: &str| {
            let yaml = format!(
                "dns: {{enable: true, enhanced-mode: fake-ip, nameserver: [127.0.0.1], {dns}}}\nrule-providers: {{cn: {{type: inline, behavior: domain, payload: [+.cn]}}, ip: {{type: inline, behavior: ipcidr, payload: [10.0.0.0/8]}}}}\n"
            );
            async move {
                let config = MiemieConfig::parse_str(&yaml).unwrap();
                let home = tempfile::tempdir().unwrap();
                let http = HttpClient::default();
                let loaded = build_components(&config, home.path(), Arc::default(), &http).await;
                loaded.err().map(|e| e.to_string())
            }
        };
        assert_eq!(load("fake-ip-filter: ['rule-set:cn']").await, None);
        let rules = "fake-ip-filter-mode: rule, fake-ip-filter: ['RULE-SET,cn,real-ip']";
        assert_eq!(load(rules).await, None);
        for (dns, error) in [
            (
                "fake-ip-filter: ['rule-set:gone']",
                "not found rule-set: gone",
            ),
            (
                "nameserver-policy: {'rule-set:cn,gone': 127.0.0.1}",
                "not found rule-set: gone",
            ),
            (
                "proxy-server-nameserver: [127.0.0.1], proxy-server-nameserver-policy: {'rule-set:gone': 127.0.0.1}",
                "not found rule-set: gone",
            ),
            (
                "fake-ip-filter: ['rule-set:ip']",
                "rule provider type error, expect domain,actual IPCIDR",
            ),
            (
                "fake-ip-filter-mode: rule, fake-ip-filter: ['RULE-SET,gone,real-ip']",
                "dns.fake-ip-filter[0] [RULE-SET,gone,real-ip] error: rule set [gone] not found",
            ),
        ] {
            assert_eq!(load(dns).await.as_deref(), Some(error), "{dns}");
        }
    }

    /// mihomo compat: main.go decodes it as base64 with its padding.
    #[test]
    fn a_config_may_come_in_base64() {
        let config = decode_base64_config("bW9kZTogZ2xvYmFs").unwrap();
        assert_eq!(config.mode, "global");
        for (encoded, reason) in [
            ("bW9kZTogcnVsZQ", "--config: base64 decode failed"),
            ("/w==", "--config: decoded bytes are not valid UTF-8"),
        ] {
            let error = decode_base64_config(encoded).unwrap_err().to_string();
            assert!(error.starts_with(reason), "{encoded}: {error}");
        }
    }
}
