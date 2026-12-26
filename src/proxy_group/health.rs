//! Whether proxies work and how fast they are: the test of one, and the
//! background checks of groups.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use futures_util::FutureExt;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{self, error::Elapsed, MissedTickBehavior};
use tracing::{debug, info};

use super::proxy_state::ProxyStateStore;
use super::url_test::url_test;
use super::ProxyGroup;
use crate::common::ranges;
use crate::dns::DnsResolver;
use crate::proxy::ProxyManager;

/// mihomo compat: healthcheck.go check — `SetLimit(10)`. Hundreds of hanging
/// connections at once are too much for a small router.
pub(crate) const AT_ONCE: usize = 10;

/// What a proxy has to manage to count as alive.
#[derive(Clone)]
pub(crate) struct Probe {
    pub url: String,
    pub timeout: Duration,
    /// See [`parse_expected_status`](super::parse_expected_status).
    pub expected_status: Option<Vec<(u16, u16)>>,
}

impl Probe {
    /// Test `name`, a proxy or a group that leads to one, and note the result
    /// for it: the delay, unless it failed or took too long.
    ///
    /// mihomo compat: adapter.go `Proxy.URLTest`, to which groups are proxies.
    /// A status that was not expected is no failure: the proxy stays alive and
    /// keeps the delay, and only for this URL it counts as dead.
    pub async fn test(
        &self,
        name: &str,
        proxies: &ProxyManager,
        dns: &DnsResolver,
        store: &ProxyStateStore,
    ) -> Result<Result<u16>, Elapsed> {
        let url = self.url.as_str();
        let tested = time::timeout(self.timeout, url_test(proxies, name, url, dns)).await;
        match &tested {
            Ok(Ok((delay, status))) => {
                debug!("Tested proxy {name} with {url}: status {status}, delay {delay} ms");
                let expected = self.expected_status.as_deref();
                if expected.is_none_or(|ranges| ranges::contains(ranges, *status)) {
                    store.record_result(name, url, Some(*delay));
                } else {
                    store.record_unexpected_status(name, url, *delay);
                }
            }
            Ok(Err(error)) => {
                debug!("Tested proxy {name} with {url}: {error:#}");
                store.record_result(name, url, None);
            }
            Err(_) => {
                debug!("Tested proxy {name} with {url}: timeout");
                store.record_result(name, url, None);
            }
        }
        tested.map(|result| result.map(|(delay, _)| delay))
    }

    /// Test all of `names`, `at_once` at a time, and return the delays of
    /// those that did not fail.
    pub async fn test_all(
        &self,
        names: &[String],
        at_once: usize,
        proxies: &Arc<ProxyManager>,
        dns: &Arc<DnsResolver>,
        store: &Arc<ProxyStateStore>,
    ) -> Vec<(String, u16)> {
        let permits = Arc::new(Semaphore::new(at_once));
        // The tests end with whoever waits for them.
        let mut tests = JoinSet::new();
        for name in names {
            let (probe, name, permits) = (self.clone(), name.clone(), permits.clone());
            let (proxies, dns, store) = (proxies.clone(), dns.clone(), store.clone());
            tests.spawn(async move {
                let _permit = permits.acquire().await;
                let tested = probe.test(&name, &proxies, &dns, &store).await;
                Some((name, tested.ok()?.ok()?))
            });
        }
        tests.join_all().await.into_iter().flatten().collect()
    }
}

/// Check the members of all groups in the background, except those of select
/// groups without an `interval`. Dropping the `JoinSet` ends that.
pub fn spawn_health_checks(proxies: Arc<ProxyManager>, dns: Arc<DnsResolver>) -> JoinSet<()> {
    let mut tasks = JoinSet::new();
    for group in proxies.list_live_groups().values() {
        if group.base().interval().is_zero() {
            continue;
        }
        let (group, proxies, dns) = (group.clone(), proxies.clone(), dns.clone());
        tasks.spawn(async move {
            keep_checking(group.as_ref(), || group.base().check(&proxies, &dns)).await;
        });
    }
    tasks
}

/// `check` a group at once, then every interval — a lazy one only while it is
/// in use — and whenever too many connections through it failed.
///
/// mihomo compat: healthcheck.go process, groupbase.go healthCheck.
async fn keep_checking<Check: Future<Output = ()>>(
    group: &dyn ProxyGroup,
    check: impl Fn() -> Check,
) {
    let base = group.base();
    info!(
        "Health check loop started for '{}' (interval: {:?}, lazy: {})",
        base.name(),
        base.interval(),
        base.lazy()
    );
    let mut ticker = time::interval(base.interval());
    // A Go ticker drops what a long check missed instead of making up for it.
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    ticker.tick().await;

    let mut is_wanted = false;
    loop {
        if is_wanted {
            base.set_health_testing(true);
        }
        check().await;
        group.after_health_check();
        // Whoever wanted one in the meantime has got it (`singleDo`).
        let was_wanted = base.health_wanted().now_or_never().is_some();
        if is_wanted || was_wanted {
            base.set_health_testing(false);
        }

        is_wanted = loop {
            tokio::select! {
                _ = base.health_wanted() => break true,
                _ = ticker.tick() => {
                    if !base.lazy() || base.is_in_use() {
                        break false;
                    }
                    debug!("Skip health check for '{}' (lazy, idle)", base.name());
                }
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use parking_lot::Mutex;
    use tokio::time::Instant;

    use super::*;
    use crate::proxy_group::{HealthCheckOpts, UrlTestGroup};

    /// Runs the loop for a group with an interval of 100 seconds and notes
    /// when it checks, in seconds since the start.
    struct Loop {
        group: Arc<UrlTestGroup>,
        checks: Arc<Mutex<Vec<u64>>>,
        start: Instant,
        _task: JoinSet<()>,
    }

    impl Loop {
        /// Each check takes as many seconds as `takes` says for its number.
        fn start(lazy: bool, takes: impl Fn(usize) -> u64 + Send + Sync + 'static) -> Self {
            let hc = HealthCheckOpts {
                url: String::new(),
                interval_secs: 100,
                max_failed_times: None,
                test_timeout: None,
                lazy,
                expected_status: None,
            };
            let group = UrlTestGroup::new("Auto".to_string(), Vec::new(), 0, hc, Arc::default());
            let (group, checks) = (Arc::new(group), Arc::<Mutex<Vec<u64>>>::default());
            let start = Instant::now();
            let mut task = JoinSet::new();
            let (checked, noted) = (group.clone(), checks.clone());
            task.spawn(async move {
                let check = || {
                    let mut noted = noted.lock();
                    let time = Duration::from_secs(takes(noted.len()));
                    noted.push(start.elapsed().as_secs());
                    time::sleep(time)
                };
                keep_checking(checked.as_ref(), check).await;
            });
            Self {
                group,
                checks,
                start,
                _task: task,
            }
        }

        async fn at(&self, seconds: u64) {
            time::sleep_until(self.start + Duration::from_secs(seconds)).await;
        }

        fn checks(&self) -> Vec<u64> {
            self.checks.lock().clone()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_lazy_group_is_only_checked_while_in_use() {
        let eager = Loop::start(false, |_| 1);
        let lazy = Loop::start(true, |_| 1);
        eager.at(250).await;
        assert_eq!(eager.checks(), [0, 100, 200]);
        assert_eq!(lazy.checks(), [0]);
        lazy.group.touch();
        lazy.at(550).await;
        assert_eq!(lazy.checks(), [0, 300]);
    }

    /// Regression: after checks that took longer than the interval, all those
    /// that were due in the meantime followed at once, one after the other.
    #[tokio::test(start_paused = true)]
    async fn checks_that_were_missed_are_not_made_up_for() {
        let slow = Loop::start(false, |number| if number == 0 { 450 } else { 1 });
        slow.at(720).await;
        assert_eq!(slow.checks(), [0, 450, 500, 600, 700]);
    }

    /// Regression: whoever wanted a check while one was under way got another
    /// one right after it.
    #[tokio::test(start_paused = true)]
    async fn failures_lead_to_a_check_unless_there_is_one() {
        let checked = Loop::start(true, |_| 5);
        checked.at(20).await;
        checked.group.on_dial_failed("Vless", "connection refused");
        checked.group.on_dial_failed("Vless", "connection refused");
        checked.at(22).await;
        assert_eq!(checked.checks(), [0, 20]);
        checked.group.on_dial_failed("Vless", "connection refused");
        checked.at(50).await;
        assert_eq!(checked.checks(), [0, 20]);

        // One that is due anyway counts as well.
        checked.group.touch();
        checked.at(101).await;
        checked.group.on_dial_failed("Vless", "connection refused");
        checked.at(120).await;
        assert_eq!(checked.checks(), [0, 20, 100]);
        checked.group.on_dial_failed("Vless", "connection refused");
        checked.at(121).await;
        assert_eq!(checked.checks(), [0, 20, 100, 120]);
    }
}
