use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::common::addr::Address;
use crate::common::singledo::SingleDo;
use crate::dns::DnsResolver;
use crate::proxy::{OutboundHandler, ProxyManager};

use super::proxy_state::ProxyStateStore;
use super::{Flow, GroupBase, HealthCheckOpts, ProxyGroup};

/// Auto-select the proxy with the lowest measured latency.
pub struct UrlTestGroup {
    base: GroupBase,
    tolerance: u32,
    /// The member of the last choice, which `tolerance` favours.
    fast_node: parking_lot::Mutex<Option<String>>,
    /// mihomo compat: force-pinned selection via API (Set/ForceSet).
    /// When Some, overrides auto-selection as long as the proxy is alive.
    force_selected: parking_lot::RwLock<Option<String>>,
    /// mihomo compat: SingleDo deduplication for fast() selection.
    /// Prevents thundering herd on concurrent now() calls.
    fast_single: Arc<SingleDo<String>>,
}

impl UrlTestGroup {
    pub fn new(
        name: String,
        proxies: Vec<String>,
        tolerance: u32,
        hc: HealthCheckOpts,
        state_store: Arc<ProxyStateStore>,
    ) -> Self {
        Self {
            base: GroupBase::new(name, proxies, hc, state_store),
            tolerance,
            fast_node: parking_lot::Mutex::new(None),
            force_selected: parking_lot::RwLock::new(None),
            fast_single: Arc::new(SingleDo::new(Duration::from_secs(10))),
        }
    }

    /// The member to go through now, worked out at most every 10 seconds
    /// unless a health check or a pin changes the picture.
    fn fast(&self) -> String {
        let (val, _shared) = self.fast_single.do_sync(|| self.compute_fast());
        val
    }

    /// The fastest member, or the one of the last choice while it is at most
    /// `tolerance` slower.
    ///
    /// mihomo compat: urltest.go fast(). A dead pin is passed over but kept,
    /// and an alive one becomes the last choice. The first member of the list
    /// is never favoured: mihomo looks for the last choice among the others
    /// only (`fastNotExist`). That matters, as everything goes to the first
    /// member until there are results; a slow or lossy one would stay in use.
    fn compute_fast(&self) -> String {
        let mut fast_node = self.fast_node.lock();
        if let Some(ref selected) = *self.force_selected.read() {
            if self.base.contains(selected) && self.base.alive(selected) {
                return fast_node.insert(selected.clone()).clone();
            }
        }

        let delay = |name: &str| {
            let store = self.base.state_store();
            store.last_delay_for_url(name, self.base.test_url())
        };
        let Some((first, others)) = self.base.proxy_names().split_first() else {
            return String::new();
        };
        let (mut fast, mut min_delay) = (first, delay(first));
        for name in others {
            let delay = delay(name);
            if delay < min_delay {
                (fast, min_delay) = (name, delay);
            }
        }

        // uint16 in mihomo: without any result the sum wraps around, and the
        // last choice is given up for the first member.
        let tolerated = min_delay.wrapping_add(self.tolerance as u16);
        match &*fast_node {
            Some(last)
                if others.contains(last) && self.base.alive(last) && delay(last) <= tolerated =>
            {
                last.clone()
            }
            _ => fast_node.insert(fast.clone()).clone(),
        }
    }

    /// Trigger an immediate health check via the background loop.
    /// mihomo compat: urltest.go healthCheck forgets the choice before the
    /// check and, here in `after_health_check`, after it.
    fn do_health_check(&self) {
        self.fast_single.reset();
        self.base.do_health_check();
    }
}

impl ProxyGroup for UrlTestGroup {
    fn base(&self) -> &GroupBase {
        &self.base
    }

    fn group_type(&self) -> &str {
        "URLTest"
    }

    fn now(&self) -> String {
        self.fast()
    }

    fn select(&self, name: &str) -> bool {
        // mihomo compat: URLTest supports force-pinning via Set/ForceSet.
        if self.base.contains(name) {
            *self.force_selected.write() = Some(name.to_string());
            self.fast_single.reset();
            true
        } else {
            false
        }
    }

    fn clear_selection(&self) {
        // mihomo compat: ForceSet("") — clear forced selection, resume auto-select.
        *self.force_selected.write() = None;
        self.fast_single.reset();
    }

    fn fixed(&self) -> String {
        // mihomo compat: urltest.go:181 — `fixed` is the pinned name, kept
        // even while the pinned proxy is dead.
        self.force_selected.read().clone().unwrap_or_default()
    }

    /// mihomo compat: GroupBase.onDialFailed() in groupbase.go — urltest.go
    /// passes `u.healthCheck` as the trigger, so the fastSingle reset runs.
    fn on_dial_failed(&self, proxy_type: &str, err: &str) {
        self.base
            .on_dial_failed(proxy_type, err, || self.do_health_check());
    }

    /// mihomo compat: GroupBase.onDialSuccess() in groupbase.go
    fn on_dial_success(&self) {
        self.base.on_dial_success();
    }

    fn after_health_check(&self) {
        self.fast_single.reset();
    }
}

/// No-verify TLS client config for HTTPS health probes, built once.
static PROBE_TLS_CONFIG: std::sync::LazyLock<Arc<rustls::ClientConfig>> =
    std::sync::LazyLock::new(|| {
        let provider = rustls::crypto::ring::default_provider();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("tls config")
                .dangerous()
                .with_custom_certificate_verifier(
                    Arc::new(crate::transport::tls::NoVerifier::new()),
                )
                .with_no_client_auth(),
        )
    });

/// mihomo compat: adapter.UnifiedDelay is applied at startup and config reload.
static UNIFIED_DELAY: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_unified_delay(enabled: bool) {
    UNIFIED_DELAY.store(enabled, Ordering::Relaxed);
}

/// How long `url` takes through the proxy called `name`, or through whatever
/// a group of that name leads to, and the status it answers with.
pub(super) async fn url_test(
    proxies: &ProxyManager,
    name: &str,
    url: &str,
    dns: &DnsResolver,
) -> anyhow::Result<(u16, u16)> {
    let parsed: url::Url = url.parse()?;
    let flow = Flow {
        host: parsed.host_str(),
        ..Default::default()
    };
    let path = proxies
        .resolve_path(name, Some(&flow))
        .ok_or_else(|| anyhow::anyhow!("nothing to dial through"))?;
    path.touch();
    let unified = UNIFIED_DELAY.load(Ordering::Relaxed);
    measure_delay(&path.handler, url, dns, unified).await
}

async fn measure_delay(
    handler: &Arc<dyn OutboundHandler>,
    url: &str,
    dns: &DnsResolver,
    unified: bool,
) -> anyhow::Result<(u16, u16)> {
    let parsed: url::Url = url.parse()?;
    anyhow::ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "unsupported URL scheme"
    );
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("missing URL host"))?;
    let port = parsed.port_or_known_default().unwrap();
    let target = Address::domain(host, port);
    let start = Instant::now();
    let stream = handler.connect_stream(&target, dns).await?;
    let stream: Box<dyn crate::proxy::ProxyStream> = if parsed.scheme() == "https" {
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())?;
        Box::new(
            tokio_rustls::TlsConnector::from(PROBE_TLS_CONFIG.clone())
                .connect(server_name, stream)
                .await?,
        )
    } else {
        stream
    };

    // A real HTTP connection consumes complete response headers and flushes
    // framed transports before reading. HEAD responses have no response body.
    let (mut sender, connection) = hyper::client::conn::http1::handshake::<_, axum::body::Body>(
        hyper_util::rt::TokioIo::new(stream),
    )
    .await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = || {
        http::Request::builder()
            .method(http::Method::HEAD)
            .uri(&parsed[url::Position::BeforePath..url::Position::AfterQuery])
            .header(
                http::header::HOST,
                &parsed[url::Position::BeforeHost..url::Position::AfterPort],
            )
            .body(axum::body::Body::empty())
    };
    let response = sender.send_request(request()?).await?;
    let mut status = response.status().as_u16();
    drop(response);
    let mut measured_from = start;
    if unified {
        // mihomo compat: adapter.go URLTest measures a second HEAD over the
        // established tunnel. If it fails, retain the first result and timer.
        let second = Instant::now();
        let result = async {
            sender.ready().await?;
            sender
                .send_request(request()?)
                .await
                .map_err(anyhow::Error::from)
        }
        .await;
        if let Ok(response) = result {
            status = response.status().as_u16();
            measured_from = second;
        }
    }
    let delay = measured_from.elapsed().as_millis() as u16;
    Ok((delay.max(1), status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn probes_reuse_the_tunnel_and_measure_the_configured_request() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

        struct ProbeOutbound(std::sync::Mutex<Option<DuplexStream>>);

        #[async_trait::async_trait]
        impl OutboundHandler for ProbeOutbound {
            fn name(&self) -> &str {
                "probe"
            }
            fn proto(&self) -> &str {
                "test"
            }
            fn supports_udp(&self) -> bool {
                false
            }
            async fn connect_stream(
                &self,
                target: &Address,
                _dns: &DnsResolver,
            ) -> anyhow::Result<Box<dyn crate::proxy::ProxyStream>> {
                assert_eq!(target, &Address::domain("probe.example", 8080));
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok(Box::new(
                    self.0.lock().unwrap().take().expect("probe redialed"),
                ))
            }
        }

        let dns = DnsResolver::new(&crate::config::DnsConfig::default())
            .await
            .unwrap();
        for (unified, fail_second, expected_delay, expected_status) in [
            (false, false, 420, 204),
            (true, false, 60, 200),
            (true, true, 470, 204),
        ] {
            let (client, server) = tokio::io::duplex(4096);
            let handler: Arc<dyn OutboundHandler> =
                Arc::new(ProbeOutbound(std::sync::Mutex::new(Some(client))));
            let peer = tokio::spawn(async move {
                let mut stream = BufReader::new(server);
                for request in 0..if unified { 2 } else { 1 } {
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    assert_eq!(line, "HEAD /generate_204?check=1 HTTP/1.1\r\n");
                    let mut headers = String::new();
                    loop {
                        line.clear();
                        stream.read_line(&mut line).await.unwrap();
                        assert!(!line.is_empty(), "request headers truncated");
                        if line == "\r\n" {
                            break;
                        }
                        headers.push_str(&line.to_ascii_lowercase());
                    }
                    assert!(headers.contains("host: probe.example:8080\r\n"));
                    assert!(!headers.contains("connection: close"));
                    if request == 1 && fail_second {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(if request == 0 { 100 } else { 40 }))
                        .await;
                    stream
                        .write_all(if request == 0 {
                            b"HTTP/1.1 204 No Content\r\n"
                        } else {
                            b"HTTP/1.1 200 OK\r\n"
                        })
                        .await
                        .unwrap();
                    // Receiving a status line alone must not complete the probe.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    stream
                        .write_all(b"Content-Length: 0\r\n\r\n")
                        .await
                        .unwrap();
                }
            });
            let (delay, status) = measure_delay(
                &handler,
                "http://probe.example:8080/generate_204?check=1",
                &dns,
                unified,
            )
            .await
            .unwrap();
            assert_eq!(status, expected_status);
            assert_eq!(
                delay, expected_delay,
                "unified={unified}, fail_second={fail_second}"
            );
            peer.await.unwrap();
        }
    }

    fn make_store() -> Arc<ProxyStateStore> {
        Arc::new(ProxyStateStore::new())
    }

    fn make_hc(url: &str) -> HealthCheckOpts {
        HealthCheckOpts {
            url: url.to_string(),
            interval_secs: 300,
            max_failed_times: None,
            test_timeout: None,
            lazy: false,
            expected_status: None,
        }
    }

    #[test]
    fn defaults_are_correct() {
        let group = UrlTestGroup::new(
            "auto".to_string(),
            vec!["a".to_string(), "b".to_string()],
            150,
            make_hc("http://test.example/204"),
            make_store(),
        );
        assert_eq!(group.name(), "auto");
        assert_eq!(group.group_type(), "URLTest");
        assert_eq!(group.base().interval(), Duration::from_secs(300));
        assert_eq!(group.base().test_url(), "http://test.example/204");
        assert_eq!(group.all(), vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn now_before_health_check_returns_first_proxy() {
        let group = UrlTestGroup::new(
            "auto".to_string(),
            vec!["fast".to_string(), "slow".to_string()],
            50,
            make_hc("http://test.example/204"),
            make_store(),
        );
        // No health check has run, delays map is empty.
        assert_eq!(group.now(), "fast");
    }

    #[test]
    fn select_force_pins_proxy() {
        let group = UrlTestGroup::new(
            "auto".to_string(),
            vec!["a".to_string(), "b".to_string()],
            50,
            make_hc("http://test.example/204"),
            make_store(),
        );
        // Can force-pin a proxy that exists in the group
        assert!(group.select("b"));
        assert_eq!(group.now(), "b");
        // Can clear force-selection
        group.clear_selection();
        assert_eq!(group.now(), "a"); // falls back to first
                                      // Can't select a proxy not in the group
        assert!(!group.select("nonexistent"));
    }

    #[test]
    fn dead_pin_falls_through_to_fastest_but_is_kept() {
        // mihomo compat: urltest.go fast() — a dead pinned proxy is skipped
        // (fastest alive wins) but `selected` is NOT cleared, so it resumes
        // when the proxy comes back alive.
        let store = make_store();
        let url = "http://test.example/204";
        store.record_result("a", url, Some(100));
        store.record_result("b", url, Some(200));

        let group = UrlTestGroup::new(
            "auto".to_string(),
            vec!["a".to_string(), "b".to_string()],
            0,
            make_hc(url),
            store.clone(),
        );
        assert!(group.select("b"));
        assert_eq!(group.now(), "b");

        // "b" goes dead: fall through to fastest alive, pin kept.
        store.record_result("b", url, None);
        group.after_health_check();
        assert_eq!(group.now(), "a");
        assert_eq!(group.fixed(), "b");

        // "b" comes back alive: pin resumes.
        store.record_result("b", url, Some(300));
        group.after_health_check();
        assert_eq!(group.now(), "b");
    }

    #[test]
    fn empty_proxies_now_returns_empty_string() {
        let group = UrlTestGroup::new(
            "empty".to_string(),
            vec![],
            50,
            make_hc("http://test.example/204"),
            make_store(),
        );
        assert_eq!(group.now(), "");
    }

    #[test]
    fn now_picks_lowest_delay() {
        let store = make_store();
        let url = "http://test.example/204";
        store.record_result("slow", url, Some(500));
        store.record_result("fast", url, Some(100));
        store.record_result("medium", url, Some(300));

        let group = UrlTestGroup::new(
            "auto".to_string(),
            vec!["slow".to_string(), "fast".to_string(), "medium".to_string()],
            50,
            make_hc(url),
            store,
        );
        assert_eq!(group.now(), "fast");
    }

    #[test]
    fn tolerance_prevents_flapping() {
        let store = make_store();
        let url = "http://test.example/204";
        store.record_result("a", url, Some(100));
        store.record_result("b", url, Some(130));

        let group = UrlTestGroup::new(
            "auto".to_string(),
            // The first member has no tolerance, see below.
            vec!["first".to_string(), "a".to_string(), "b".to_string()],
            50, // tolerance = 50ms
            make_hc(url),
            store.clone(),
        );

        // First call picks "a" (lowest)
        assert_eq!(group.now(), "a");

        // Now "b" becomes slightly faster, but within tolerance.
        store.record_result("a", url, Some(120));
        store.record_result("b", url, Some(110));
        group.after_health_check();

        // Should stick with "a" since 120 <= 110 + 50
        assert_eq!(group.now(), "a");

        // Now "b" becomes much faster, exceeding tolerance
        store.record_result("b", url, Some(50));
        group.after_health_check();

        // Should switch to "b" since 120 > 50 + 50
        assert_eq!(group.now(), "b");
    }

    /// Regression: whoever had the only good result of the first check at boot
    /// stayed in use for as long as the others were not faster by more than
    /// `tolerance`. On the gateways this was a node that lost every fifth
    /// packet, which its delay does not show.
    ///
    /// mihomo compat: urltest.go fast, `fastNotExist`.
    #[test]
    fn the_first_member_of_the_list_is_not_favoured() {
        let store = make_store();
        let url = "http://test.example/204";
        let check = |group: &UrlTestGroup, results: [(&str, Option<u16>); 3]| {
            for (name, delay) in results {
                store.record_result(name, url, delay);
            }
            group.after_health_check();
            group.now()
        };
        let group = UrlTestGroup::new(
            "auto".to_string(),
            ["lossy", "near", "far"].map(str::to_string).to_vec(),
            100,
            make_hc(url),
            store.clone(),
        );
        // Nothing is known yet.
        assert_eq!(group.now(), "lossy");
        let at_boot = [("lossy", Some(135)), ("near", None), ("far", None)];
        assert_eq!(check(&group, at_boot), "lossy");
        let next = [("lossy", Some(135)), ("near", Some(70)), ("far", Some(90))];
        assert_eq!(check(&group, next), "near");
        // Any other member is favoured, over the first one as well.
        let later = [("lossy", Some(60)), ("near", Some(150)), ("far", Some(65))];
        assert_eq!(check(&group, later), "near");
        // Without any result there is no last choice to go by afterwards.
        let outage = [("lossy", None), ("near", None), ("far", None)];
        assert_eq!(check(&group, outage), "lossy");
        let after = [("lossy", Some(135)), ("near", Some(95)), ("far", Some(65))];
        assert_eq!(check(&group, after), "far");
    }

    /// mihomo compat: urltest.go fast — a pin becomes the last choice.
    #[test]
    fn a_former_pin_is_the_last_choice() {
        let store = make_store();
        let url = "http://test.example/204";
        let names = ["a", "b", "c"].map(str::to_string);
        for (name, delay) in [("a", 80), ("b", 60), ("c", 100)] {
            store.record_result(name, url, Some(delay));
        }
        for (pin, afterwards) in [("a", "b"), ("c", "c")] {
            let hc = make_hc(url);
            let group =
                UrlTestGroup::new("auto".to_string(), names.to_vec(), 50, hc, store.clone());
            assert_eq!(group.now(), "b");
            assert!(group.select(pin));
            assert_eq!(group.now(), pin);
            group.clear_selection();
            assert_eq!(group.now(), afterwards);
        }
    }

    /// Stress test: 1000 proxies hammering the state store with concurrent writes.
    ///
    /// Simulates a worst-case router scenario: many proxy groups with overlapping
    /// health checks all writing results simultaneously to the shared store.
    /// Verifies no data races, no panics, history stays bounded at MAX_HISTORY.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stress_state_store_1000_proxies() {
        let store = Arc::new(ProxyStateStore::new());
        let num_proxies = 1000;
        let writes_per_proxy = 100;
        let num_urls = 5; // each proxy tested against 5 URLs

        let mut handles = Vec::new();
        for i in 0..num_proxies {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                for j in 0..writes_per_proxy {
                    let name = format!("proxy-{i}");
                    let url_idx = j % num_urls;
                    let url = format!("http://test-{url_idx}/204");
                    if j % 7 == 0 {
                        // ~14% failure rate
                        store.record_result(&name, &url, None);
                    } else {
                        store.record_result(&name, &url, Some(((j % 500) + 50) as u16));
                    }
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // Verify: every proxy has bounded history, no corruption
        for i in 0..num_proxies {
            let name = format!("proxy-{i}");
            let history = store.delay_history(&name);
            assert!(!history.is_empty(), "proxy-{i} should have history");
            assert!(
                history.len() <= 10,
                "proxy-{i} history {} > MAX_HISTORY",
                history.len()
            );

            // Verify extra (per-URL) histories exist
            let extras = store.extra_delay_histories(&name);
            assert!(
                !extras.is_empty(),
                "proxy-{i} should have extra URL histories"
            );
            for val in extras.values() {
                let h = val.get("history").and_then(|v| v.as_array());
                assert!(h.is_some(), "proxy-{i} extra should have history array");
                assert!(h.unwrap().len() <= 10, "proxy-{i} extra history unbounded");
            }
        }
    }

    /// Stress test: rapid alive/dead toggling under contention.
    ///
    /// 500 tasks flip proxy alive state rapidly while 500 others read it.
    /// Catches data races in the AtomicBool/DashMap interaction.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stress_alive_toggle_contention() {
        let store = Arc::new(ProxyStateStore::new());
        let num_proxies = 200;
        let iterations = 500;

        let mut handles = Vec::new();

        // Writers: toggle alive state rapidly
        for i in 0..num_proxies {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                let name = format!("proxy-{i}");
                let url = "http://test/204";
                for j in 0..iterations {
                    if j % 2 == 0 {
                        store.record_result(&name, url, Some(100));
                    } else {
                        store.record_result(&name, url, None);
                    }
                }
            }));
        }

        // Readers: check alive state concurrently with writes
        for i in 0..num_proxies {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                let name = format!("proxy-{i}");
                let url = "http://test/204";
                for _ in 0..iterations {
                    // These should never panic regardless of concurrent writes
                    let _ = store.alive_for_url(&name, url);
                    let _ = store.last_delay_for_url(&name, url);
                    let _ = store.delay_history(&name);
                    tokio::task::yield_now().await;
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // If we got here without panic/deadlock, the test passes
    }
}
