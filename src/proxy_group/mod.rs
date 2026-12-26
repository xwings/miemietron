mod fallback;
pub mod health;
mod load_balance;
pub mod proxy_state;
mod selector;
mod url_test;
pub(crate) use health::Probe;
pub(crate) use url_test::set_unified_delay;

pub use fallback::FallbackGroup;
pub use load_balance::{LoadBalanceGroup, LoadBalanceStrategy};
pub use selector::SelectorGroup;
pub use url_test::UrlTestGroup;

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::{debug, warn};

use self::proxy_state::ProxyStateStore;
use crate::common::addr::Address;
use crate::common::ranges;
use crate::dns::DnsResolver;
use crate::proxy::ProxyManager;

/// mihomo compat: constant/adapters.go DefaultTestURL.
pub(crate) const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

/// The connection a group is asked for a member for.
///
/// mihomo compat: what loadbalance.go looks at of a `Metadata`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Flow<'a> {
    pub host: Option<&'a str>,
    pub dst_ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    /// Who the client logged in as.
    pub user: &'a str,
}

impl<'a> Flow<'a> {
    /// A connection of the core itself.
    pub fn to(target: &'a Address) -> Self {
        let host = match target {
            Address::Domain(host, _) => Some(host.as_str()),
            Address::Ip(_) => None,
        };
        Self {
            host,
            dst_ip: target.ip_addr(),
            ..Self::default()
        }
    }
}

/// How the members of a group are checked.
pub struct HealthCheckOpts {
    pub url: String,
    /// 0 for a select group that is not checked at all.
    pub interval_secs: u64,
    pub max_failed_times: Option<u32>,
    pub test_timeout: Option<u64>,
    pub lazy: bool,
    /// Parsed `expected-status` ranges. `None` matches any status ("*").
    pub expected_status: Option<Vec<(u16, u16)>>,
}

/// Parse an `expected-status` string into status ranges; `None` is for any.
pub fn parse_expected_status(s: &str) -> Result<Option<Vec<(u16, u16)>>, String> {
    let ranges = ranges::parse(s, |status| status as u16).map_err(|e| e.to_string())?;
    Ok(Some(ranges).filter(|ranges| !ranges.is_empty()))
}

/// State and behavior that all groups share.
///
/// mihomo compat: adapter/outboundgroup/groupbase.go GroupBase, and what
/// adapter/provider/healthcheck.go keeps for the members of a group.
pub struct GroupBase {
    group_name: String,
    proxy_names: Vec<String>,
    probe: Probe,
    interval: Duration,
    /// Centralized state store for delay/alive tracking.
    state_store: Arc<ProxyStateStore>,
    /// mihomo compat: onDialFailed tracking fields.
    failed_times: AtomicU32,
    failed_time: parking_lot::Mutex<Instant>,
    failed_testing: AtomicBool,
    max_failed_times: u32,
    /// When a connection last went through the group.
    last_touch: parking_lot::Mutex<Option<Instant>>,
    /// Whether the members are only checked while the group is in use.
    lazy: bool,
    /// Wakes the loop in `health.rs` for a check out of turn.
    health_notify: Notify,
}

impl GroupBase {
    /// mihomo compat: a `timeout` or `max-failed-times` of 0 is one that is
    /// not set (NewHealthCheck, NewGroupBase).
    pub(crate) fn new(
        name: String,
        proxies: Vec<String>,
        hc: HealthCheckOpts,
        state_store: Arc<ProxyStateStore>,
    ) -> Self {
        let timeout = hc.test_timeout.filter(|&ms| ms != 0).unwrap_or(5000);
        Self {
            group_name: name,
            proxy_names: proxies,
            probe: Probe {
                url: hc.url,
                timeout: Duration::from_millis(timeout),
                expected_status: hc.expected_status,
            },
            interval: Duration::from_secs(hc.interval_secs),
            state_store,
            failed_times: AtomicU32::new(0),
            failed_time: parking_lot::Mutex::new(Instant::now()),
            failed_testing: AtomicBool::new(false),
            max_failed_times: hc.max_failed_times.filter(|&n| n != 0).unwrap_or(5),
            last_touch: parking_lot::Mutex::default(),
            lazy: hc.lazy,
            health_notify: Notify::new(),
        }
    }

    pub(crate) fn name(&self) -> &str {
        &self.group_name
    }

    pub(crate) fn proxy_names(&self) -> &[String] {
        &self.proxy_names
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        self.proxy_names.iter().any(|n| n == name)
    }

    pub(crate) fn all(&self) -> Vec<String> {
        self.proxy_names.clone()
    }

    /// The test that tells whether a member is alive.
    pub(crate) fn probe(&self) -> &Probe {
        &self.probe
    }

    pub(crate) fn test_url(&self) -> &str {
        &self.probe.url
    }

    /// The configured health check interval.
    pub(crate) fn interval(&self) -> Duration {
        self.interval
    }

    /// Whether this group uses lazy health checks.
    pub(crate) fn lazy(&self) -> bool {
        self.lazy
    }

    /// Whether a connection went through the group within the last interval.
    pub(crate) fn is_in_use(&self) -> bool {
        let last_touch = *self.last_touch.lock();
        last_touch.is_some_and(|at| at.elapsed() < self.interval)
    }

    /// Wait until [`Self::do_health_check`] wants a check.
    pub(crate) async fn health_wanted(&self) {
        self.health_notify.notified().await;
    }

    pub(crate) fn state_store(&self) -> &Arc<ProxyStateStore> {
        &self.state_store
    }

    /// Whether `name` is alive for this group's test URL.
    pub(crate) fn alive(&self, name: &str) -> bool {
        self.state_store.alive_for_url(name, self.test_url())
    }

    /// Test all members.
    pub(crate) async fn check(&self, proxies: &Arc<ProxyManager>, dns: &Arc<DnsResolver>) {
        let (names, store) = (&self.proxy_names, &self.state_store);
        let test = self
            .probe
            .test_all(names, health::AT_ONCE, proxies, dns, store);
        test.await;
    }

    /// Mark whether a triggered health check is currently running.
    /// mihomo compat: `failedTesting` flag in groupbase.go controls whether
    /// `onDialSuccess` resets the failure counter.
    pub(crate) fn set_health_testing(&self, running: bool) {
        self.failed_testing.store(running, Ordering::Relaxed);
        if !running {
            self.failed_times.store(0, Ordering::Relaxed);
        }
    }

    /// Trigger an immediate health check via the background loop.
    /// mihomo compat: matches GroupBase.healthCheck() in groupbase.go —
    /// signals the health.rs loop to run a fresh pass instead of waiting for
    /// the next periodic tick.
    pub(crate) fn do_health_check(&self) {
        if self.failed_testing.load(Ordering::Relaxed) {
            return;
        }
        self.health_notify.notify_one();
    }

    /// mihomo compat: GroupBase.onDialFailed() in groupbase.go. `trigger` is
    /// the owning group's health-check trigger — URLTest wraps the base one to
    /// also drop its `fastSingle` cache (urltest.go:213).
    pub(crate) fn on_dial_failed(&self, proxy_type: &str, err: &str, trigger: impl Fn()) {
        // mihomo compat: skip for built-in adapter types
        match proxy_type {
            "Direct" | "Compatible" | "Reject" | "Pass" | "RejectDrop" => return,
            _ => {}
        }

        // mihomo compat: "connection refused" triggers immediate health check.
        // Go spells the OS error in lower case, Rust capitalises it.
        if err.to_ascii_lowercase().contains("connection refused") {
            trigger();
            return;
        }

        let mut failed_time = self.failed_time.lock();
        let prev = self.failed_times.fetch_add(1, Ordering::Relaxed);
        if prev == 0 {
            // First failure
            debug!("ProxyGroup: {} first failed", self.group_name);
            *failed_time = Instant::now();
        } else {
            // Check if within test_timeout window
            if failed_time.elapsed() > self.probe.timeout {
                self.failed_times.store(0, Ordering::Relaxed);
                return;
            }
            let count = prev + 1;
            debug!("ProxyGroup: {} failed count: {}", self.group_name, count);
            if count >= self.max_failed_times {
                warn!(
                    "because {} failed multiple times, activate health check",
                    self.group_name
                );
                trigger();
            }
        }
    }

    /// mihomo compat: GroupBase.onDialSuccess() in groupbase.go
    pub(crate) fn on_dial_success(&self) {
        if !self.failed_testing.load(Ordering::Relaxed) {
            self.failed_times.store(0, Ordering::Relaxed);
        }
    }

    /// mihomo compat: GroupBase.Touch() in groupbase.go
    pub(crate) fn touch(&self) {
        *self.last_touch.lock() = Some(Instant::now());
    }
}

/// Trait implemented by all proxy group types.
pub trait ProxyGroup: Send + Sync {
    /// What it has in common with every other group.
    fn base(&self) -> &GroupBase;

    /// The display name of this group.
    fn name(&self) -> &str {
        self.base().name()
    }

    /// The group type string (e.g. "Selector", "URLTest").
    fn group_type(&self) -> &str;

    /// The currently selected/active proxy name.
    fn now(&self) -> String;

    /// All proxy names in this group.
    fn all(&self) -> Vec<String> {
        self.base().all()
    }

    /// Manually select a proxy by name. Returns true if the proxy exists in the group.
    /// For Selector: normal selection. For URLTest/Fallback: force-pin (mihomo compat).
    fn select(&self, name: &str) -> bool;

    /// Clear a force-pinned selection (mihomo compat: ForceSet("")).
    /// Only meaningful for URLTest/Fallback. Selector groups ignore this.
    fn clear_selection(&self) {}

    /// The force-pinned proxy name for URLTest/Fallback groups (mihomo's
    /// `fixed` JSON field — urltest.go:181 / fallback.go:90). Empty when
    /// unpinned or for group types without force-pinning.
    fn fixed(&self) -> String {
        String::new()
    }

    /// The member `flow` goes through, unless there is none at all. Without a
    /// connection to make this is only a look at the group.
    ///
    /// mihomo compat: `Unwrap(metadata, touch)`.
    fn pick(&self, flow: Option<&Flow<'_>>) -> Option<String> {
        let _ = flow;
        Some(self.now()).filter(|name| !name.is_empty())
    }

    /// Called when a connection through this group's proxy fails.
    /// mihomo compat: matches GroupBase.onDialFailed() in groupbase.go
    fn on_dial_failed(&self, _proxy_type: &str, _err: &str) {}

    /// Called when a connection through this group's proxy succeeds.
    /// mihomo compat: matches GroupBase.onDialSuccess() in groupbase.go
    fn on_dial_success(&self) {}

    /// Touch the group to mark it as recently used (for lazy health checks).
    /// mihomo compat: matches GroupBase.Touch() in groupbase.go
    fn touch(&self) {
        self.base().touch();
    }

    /// Called when there are new results of a health check.
    fn after_health_check(&self) {}
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use futures_util::FutureExt;

    use super::*;

    fn make_base() -> GroupBase {
        GroupBase::new(
            "grp".to_string(),
            vec!["a".to_string(), "b".to_string()],
            HealthCheckOpts {
                url: "http://test.example/204".to_string(),
                interval_secs: 300,
                max_failed_times: None,
                test_timeout: None,
                lazy: false,
                expected_status: None,
            },
            Arc::new(ProxyStateStore::new()),
        )
    }

    #[test]
    fn defaults_match_mihomo() {
        // mihomo compat: healthcheck.go:202 test timeout 5000ms and
        // groupbase.go maxFailedTimes 5.
        let base = make_base();
        assert_eq!(base.name(), "grp");
        assert_eq!(base.test_url(), "http://test.example/204");
        assert_eq!(base.interval(), Duration::from_secs(300));
        assert_eq!(base.all(), vec!["a".to_string(), "b".to_string()]);
        assert!(base.contains("b"));
        assert!(!base.contains("c"));
        assert_eq!(base.max_failed_times, 5);
        assert_eq!(base.probe().timeout, Duration::from_secs(5));
        assert!(!base.is_in_use());
    }

    /// Regression: with `timeout: 0` every member was dead at once, and with
    /// `max-failed-times: 0` the second failure led to a check.
    ///
    /// mihomo compat: 0 is not set (healthcheck.go NewHealthCheck, groupbase.go
    /// NewGroupBase).
    #[test]
    fn a_limit_of_zero_is_the_default() {
        let hc = HealthCheckOpts {
            url: String::new(),
            interval_secs: 300,
            max_failed_times: Some(0),
            test_timeout: Some(0),
            lazy: false,
            expected_status: None,
        };
        let base = GroupBase::new("grp".to_string(), vec![], hc, Arc::default());
        assert_eq!(base.max_failed_times, 5);
        assert_eq!(base.probe().timeout, Duration::from_secs(5));
    }

    #[test]
    fn on_dial_failed_skips_builtin_adapter_types() {
        // mihomo compat: groupbase.go onDialFailed() returns early for the
        // built-in adapters, so they never arm the health check.
        let base = make_base();
        let fired = Cell::new(0u32);
        for kind in ["Direct", "Compatible", "Reject", "Pass", "RejectDrop"] {
            base.on_dial_failed(kind, "connection refused", || fired.set(fired.get() + 1));
        }
        assert_eq!(fired.get(), 0);
    }

    #[test]
    fn connection_refused_triggers_the_check_immediately() {
        // mihomo compat: groupbase.go onDialFailed() — "connection refused"
        // bypasses the failure counter entirely.
        let base = make_base();
        let fired = Cell::new(0u32);
        base.on_dial_failed("Shadowsocks", "dial tcp: connection refused", || {
            fired.set(fired.get() + 1)
        });
        assert_eq!(fired.get(), 1);
    }

    #[test]
    fn other_errors_trigger_only_at_max_failed_times() {
        // mihomo compat: groupbase.go onDialFailed() — the first failure only
        // stamps failedTime; the trigger fires once the count reaches
        // maxFailedTimes (5) inside the testTimeout window.
        let base = make_base();
        let fired = Cell::new(0u32);
        let bump = || fired.set(fired.get() + 1);
        for _ in 0..4 {
            base.on_dial_failed("Vmess", "i/o timeout", bump);
        }
        assert_eq!(fired.get(), 0, "must not fire before maxFailedTimes");
        base.on_dial_failed("Vmess", "i/o timeout", bump);
        assert_eq!(fired.get(), 1);
    }

    #[test]
    fn on_dial_success_resets_the_counter_unless_a_check_is_running() {
        // mihomo compat: groupbase.go onDialSuccess() is gated on
        // !failedTesting, so probe traffic during a triggered check cannot
        // clear the failures that armed it.
        let base = make_base();
        let fired = Cell::new(0u32);
        let bump = || fired.set(fired.get() + 1);

        for _ in 0..4 {
            base.on_dial_failed("Vmess", "i/o timeout", bump);
        }
        base.on_dial_success();
        // Counter cleared: the next failure is a "first failure" again.
        base.on_dial_failed("Vmess", "i/o timeout", bump);
        assert_eq!(fired.get(), 0);

        // With a triggered check running, on_dial_success is a no-op.
        base.set_health_testing(true);
        for _ in 0..3 {
            base.on_dial_success();
            base.on_dial_failed("Vmess", "i/o timeout", bump);
        }
        base.on_dial_failed("Vmess", "i/o timeout", bump);
        assert_eq!(fired.get(), 1);
    }

    #[test]
    fn clearing_health_testing_resets_the_failure_counter() {
        let base = make_base();
        let fired = Cell::new(0u32);
        let bump = || fired.set(fired.get() + 1);
        for _ in 0..4 {
            base.on_dial_failed("Vmess", "i/o timeout", bump);
        }
        base.set_health_testing(true);
        base.set_health_testing(false);
        // Counter zeroed, so five more failures are needed to fire again.
        for _ in 0..4 {
            base.on_dial_failed("Vmess", "i/o timeout", bump);
        }
        assert_eq!(fired.get(), 0);
        base.on_dial_failed("Vmess", "i/o timeout", bump);
        assert_eq!(fired.get(), 1);
    }

    #[tokio::test]
    async fn do_health_check_is_suppressed_while_a_check_is_running() {
        // mihomo compat: groupbase.go healthCheck() returns early when
        // failedTesting is already set, so a triggered pass is never
        // re-entered.
        let base = make_base();
        let is_wanted = || base.health_wanted().now_or_never().is_some();

        base.set_health_testing(true);
        base.do_health_check();
        assert!(!is_wanted(), "a wanted check is running already");

        base.set_health_testing(false);
        base.do_health_check();
        assert!(is_wanted(), "the loop must be woken");
    }

    /// Regression: this went by the clock on the wall, which jumps by years
    /// when a router without a battery first hears from a time server.
    #[tokio::test(start_paused = true)]
    async fn a_group_is_in_use_for_an_interval_after_a_connection() {
        let base = make_base();
        base.touch();
        assert!(base.is_in_use());
        tokio::time::advance(Duration::from_secs(299)).await;
        assert!(base.is_in_use());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!base.is_in_use());
    }

    #[test]
    fn alive_defaults_to_true_before_the_first_health_check() {
        // A group with no recorded results must not treat every member as
        // dead, or a fresh start would route nowhere.
        let base = make_base();
        assert!(base.alive("a"));
        base.state_store().record_result("a", base.test_url(), None);
        assert!(!base.alive("a"));
    }
}
