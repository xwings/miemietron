mod destination;
mod inbound;
pub mod nameserver;
pub mod udp;

use anyhow::Result;
use dashmap::DashMap;
use pin_project_lite::pin_project;
use std::future::Future;
use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tracing::{debug, info, warn};

use crate::common::addr::Address;
use crate::proxy::{reject, ProxyManager, Unsupported};
use crate::proxy_group::Flow;
use crate::rules::process::{self, Process};
use crate::rules::{Action, Outbounds, RuleMetadata};
use crate::sniffer::{self, Policy, Protocol};
use crate::AppState;
use destination::Destination;
pub use inbound::{Inbound, InboundType};

/// Relay buffer pool matching mihomo's sing/bufio sync.Pool pattern.
static RELAY_BUF_POOL: once_cell::sync::Lazy<RelayBufPool> =
    once_cell::sync::Lazy::new(RelayBufPool::new);

struct RelayBufPool {
    pool: parking_lot::Mutex<Vec<Vec<u8>>>,
}

const RELAY_BUF_SIZE: usize = 16 * 1024;

impl RelayBufPool {
    fn new() -> Self {
        Self {
            pool: parking_lot::Mutex::new(Vec::new()),
        }
    }

    fn get(&self) -> Vec<u8> {
        self.pool
            .lock()
            .pop()
            .unwrap_or_else(|| vec![0u8; RELAY_BUF_SIZE])
    }

    fn put(&self, buf: Vec<u8>) {
        // Buffers keep len == RELAY_BUF_SIZE for their whole lifetime (read()
        // never shrinks a Vec), so no re-zeroing or resize is needed.
        if buf.capacity() == RELAY_BUF_SIZE {
            debug_assert_eq!(buf.len(), RELAY_BUF_SIZE);
            let mut pool = self.pool.lock();
            if pool.len() < 64 {
                pool.push(buf);
            }
        }
    }
}

/// The bytes one connection has carried. Each is added to the process totals
/// as it passes, so `/traffic` shows a transfer while it runs.
///
/// mihomo compat: tunnel/statistic tracker.go — every read and write calls
/// `manager.PushDownloaded` / `PushUploaded`.
pub struct Traffic {
    upload: AtomicU64,
    download: AtomicU64,
    totals: Arc<StatsManager>,
}

impl Traffic {
    /// `uploaded` is what already went out before tracking began (mihomo's
    /// `NewTCPTracker(..., uploadTotal, ...)`).
    pub fn new(totals: Arc<StatsManager>, uploaded: u64) -> Arc<Self> {
        totals.add_upload(uploaded);
        Arc::new(Self {
            upload: AtomicU64::new(uploaded),
            download: AtomicU64::new(0),
            totals,
        })
    }

    pub fn uploaded(&self, bytes: u64) {
        self.upload.fetch_add(bytes, Ordering::Relaxed);
        self.totals.add_upload(bytes);
    }

    pub fn downloaded(&self, bytes: u64) {
        self.download.fetch_add(bytes, Ordering::Relaxed);
        self.totals.add_download(bytes);
    }

    pub fn upload(&self) -> u64 {
        self.upload.load(Ordering::Relaxed)
    }

    pub fn download(&self) -> u64 {
        self.download.load(Ordering::Relaxed)
    }
}

pin_project! {
    pub struct CountingStream<T> {
        #[pin]
        inner: T,
        traffic: Arc<Traffic>,
    }
}

impl<T> CountingStream<T> {
    pub fn new(inner: T, traffic: Arc<Traffic>) -> Self {
        Self { inner, traffic }
    }
}

impl<T: AsyncRead> AsyncRead for CountingStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.project();
        let before = buf.filled().len();
        let result = this.inner.poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let n = buf.filled().len() - before;
            if n > 0 {
                this.traffic.downloaded(n as u64);
            }
        }
        result
    }
}

impl<T: AsyncWrite> AsyncWrite for CountingStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.project();
        let result = this.inner.poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            if *n > 0 {
                this.traffic.uploaded(*n as u64);
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

pin_project! {
    /// A stream wrapper that replays `prefix` bytes before reading from `inner`.
    ///
    /// Used for sniffing: we read the first N bytes from the client, inspect them
    /// for TLS SNI / HTTP Host, then construct a PeekableStream so the proxy relay
    /// sees the full original byte sequence.
    pub struct PeekableStream<T> {
        prefix: Vec<u8>,
        prefix_pos: usize,
        #[pin]
        inner: T,
    }
}

impl<T> PeekableStream<T> {
    pub fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            prefix_pos: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PeekableStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.project();

        // First drain the prefix buffer
        if *this.prefix_pos < this.prefix.len() {
            let remaining = &this.prefix[*this.prefix_pos..];
            let to_copy = std::cmp::min(remaining.len(), buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            *this.prefix_pos += to_copy;
            if *this.prefix_pos == this.prefix.len() {
                // Fully drained — free the prefix allocation instead of
                // keeping it around for the connection's lifetime.
                *this.prefix = Vec::new();
                *this.prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        // Then delegate to inner stream
        this.inner.poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PeekableStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.project().inner.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

/// Whether lists the routing depends on have yet to arrive for the first time.
/// Until then clients are turned away: without all the rules and proxies, a
/// connection could go where it must not. The core's own ones go ahead, for
/// they fetch the lists.
///
/// mihomo compat: tunnel.go isHandle, in the state `Inner` that executor.go
/// ApplyConfig sets while it loads the providers.
fn is_loading(rules: &crate::rules::RuleEngine, proxies: &crate::proxy::ProxyManager) -> bool {
    let loading = rules.is_loading() || proxies.is_loading();
    if loading {
        debug!("[Inbound] not accepted: the lists of providers are still being loaded");
    }
    loading
}

/// mihomo compat: `resolver.DefaultDNSTimeout`.
const RULE_DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Resolve a host for the rule walk.
///
/// mihomo compat: tunnel.go resolveMetadata `helper.ResolveIP` — a failure
/// is only logged, and the rules go on without an IP.
async fn resolve_for_rules(
    dns: &crate::dns::DnsResolver,
    host: String,
) -> Option<std::net::IpAddr> {
    match tokio::time::timeout(RULE_DNS_TIMEOUT, dns.resolve_real_ip(&host)).await {
        Ok(Ok(ip)) => {
            debug!("[DNS] {} --> {}", host, ip);
            Some(ip)
        }
        Ok(Err(e)) => {
            debug!("[DNS] resolve {} error: {}", host, e);
            None
        }
        Err(_) => {
            debug!("[DNS] resolve {} error: context deadline exceeded", host);
            None
        }
    }
}

/// How many of the client's first bytes may travel with a request header:
/// mihomo peeks them through a `bufio.Reader`, whose buffer is 4096 bytes.
const EARLY_DATA_SIZE: usize = 4096;

/// mihomo compat: tunnel.go handleTCPConn gives the client 200 ms to speak.
const EARLY_DATA_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

/// The client's first bytes, which a lazily handshaking outbound sends along
/// with its request header (see [`Handshake`]).
///
/// mihomo compat: tunnel.go handleTCPConn — bytes the sniffer already read
/// are the early data; otherwise the client gets 200 ms to speak, counted
/// from the end of sniffing and waited out while the outbound is dialed.
struct EarlyData<S> {
    stream: S,
    bytes: Vec<u8>,
    /// Until when the client may still speak; `None` once it has, or the
    /// wait is over.
    wait_until: Option<tokio::time::Instant>,
}

impl<S: AsyncRead + Unpin> EarlyData<S> {
    fn new(stream: S, sniffed: Vec<u8>) -> Self {
        let wait_until = sniffed
            .is_empty()
            .then(|| tokio::time::Instant::now() + EARLY_DATA_WAIT);
        Self {
            stream,
            bytes: sniffed,
            wait_until,
        }
    }

    fn waiting(&self) -> bool {
        self.wait_until.is_some()
    }

    /// Wait for the client's first bytes, or for its 200 ms to run out.
    ///
    /// Cancel-safe: nothing leaves the stream unless the read completes, and
    /// the wait stays open until it does.
    async fn settle(&mut self) {
        use tokio::io::AsyncReadExt;

        let Some(deadline) = self.wait_until else {
            return;
        };
        let mut bytes = vec![0u8; EARLY_DATA_SIZE];
        let read = tokio::time::timeout_at(deadline, self.stream.read(&mut bytes)).await;
        self.wait_until = None;
        if let Ok(Ok(len)) = read {
            bytes.truncate(len);
            self.bytes = bytes;
        }
    }
}

/// Start a dialed stream: send `early`, with at least one write even when it
/// is empty — an empty write is what makes a lazily handshaking stream send
/// its request header.
async fn write_early<W>(remote: &mut W, early: &[u8]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut written = 0;
    loop {
        let len =
            std::future::poll_fn(|cx| Pin::new(&mut *remote).poll_write(cx, &early[written..]))
                .await?;
        written += len;
        if written >= early.len() {
            break;
        }
        if len == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
    }
    tokio::io::AsyncWriteExt::flush(remote).await
}

/// A connection an outbound opened for one client stream.
struct Dialed {
    remote: Box<dyn crate::proxy::ProxyStream>,
    /// The groups and the outbound the successful attempt went through.
    path: crate::proxy::ResolvedPath,
    /// How many of the client's bytes went out with the request header.
    early_sent: usize,
}

/// mihomo compat: tunnel.go `retry` — at most ten attempts inside one
/// deadline, with slowdown.New()'s jittered backoff between them
/// (`Random(min, min * factor^attempt)`, capped), ended early by the errors
/// `shouldStopRetry` names.
struct Retry {
    deadline: tokio::time::Instant,
    attempt: usize,
    last_error: Option<anyhow::Error>,
}

impl Retry {
    const ATTEMPTS: usize = 10;
    const BACKOFF_MIN_MS: f64 = 10.0;
    const BACKOFF_FACTOR: f64 = 2.0;
    const BACKOFF_MAX_MS: f64 = 1000.0;

    fn new(budget: std::time::Duration) -> Self {
        Self {
            deadline: tokio::time::Instant::now() + budget,
            attempt: 0,
            last_error: None,
        }
    }

    fn time_left(&self) -> Option<std::time::Duration> {
        let left = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        (!left.is_zero()).then_some(left)
    }

    /// How long the next attempt may take; `None` once the attempts or the
    /// time are used up.
    fn remaining(&self) -> Option<std::time::Duration> {
        if self.attempt >= Self::ATTEMPTS {
            return None;
        }
        self.time_left()
    }

    /// Record a failed attempt and wait out the backoff. False when the
    /// error is one another attempt cannot fix, or the time is up.
    async fn again(&mut self, error: anyhow::Error) -> bool {
        use rand::Rng;

        // mihomo compat: shouldStopRetry (tunnel.go) — ONLY resolver
        // couldn't-find-ip, ip-version, ipv6-disabled and reject-loopback
        // errors are terminal. Everything else (including transient
        // DNS-server failures) is retried; each retry re-resolves.
        let text = format!("{error:#}");
        let stop = error.is::<Unsupported>()
            || text.contains("couldn't find ip")
            || text.contains("IP not found")
            || text.contains("ip version error")
            || text.contains("IPv6 disabled")
            || text.contains("reject loopback connection");
        self.last_error = Some(error);
        if stop {
            return false;
        }

        let longest = (Self::BACKOFF_MIN_MS * Self::BACKOFF_FACTOR.powi(self.attempt as i32))
            .min(Self::BACKOFF_MAX_MS);
        let wait = rand::thread_rng().gen_range(Self::BACKOFF_MIN_MS..=longest);
        self.attempt += 1;
        let Some(left) = self.time_left() else {
            return false;
        };
        tokio::time::sleep(std::time::Duration::from_millis(wait as u64).min(left)).await;
        true
    }

    /// The error to report once [`Self::remaining`] or [`Self::again`] gave up.
    fn into_error(self) -> anyhow::Error {
        self.last_error
            .unwrap_or_else(|| anyhow::anyhow!("context deadline exceeded"))
    }
}

/// mihomo compat: tunnel.go handleTCPConn's `retry(ctx, ...)` around
/// `proxy.DialContext`, bounded by DefaultTCPTimeout (5s).
///
/// Every attempt dials through the rule's target again, so each group on the
/// way selects afresh, is touched, and hears how the dial went; a url-test
/// group that only ever sits behind select groups keeps its health check
/// alive this way. A stream that owes the server a handshake (see
/// [`Handshake`]) gets it inside the attempt, and a failure there is a failed
/// dial like any other.
async fn dial_with_retry<S: AsyncRead + Unpin>(
    proxies: &crate::proxy::ProxyManager,
    route: &Route,
    destination: &Destination,
    dns: &crate::dns::DnsResolver,
    inbound: &Inbound,
    early: &mut EarlyData<S>,
) -> Result<Dialed> {
    use crate::proxy::Handshake;
    use tokio::time::timeout;

    let target = destination.stream_target();
    let mut retry = Retry::new(std::time::Duration::from_secs(5)); // C.DefaultTCPTimeout
    loop {
        let Some(remaining) = retry.remaining() else {
            return Err(retry.into_error());
        };

        let path = proxies.resolve_action_path(&route.action, &flow_of(inbound, destination))?;
        path.touch();
        let handler = &path.handler;
        debug!(
            "Connecting via [{}] {} to {}",
            handler.proto(),
            handler.name(),
            target
        );

        let dialed = timeout(remaining, async {
            let connect = handler.connect_stream_from(inbound.client(), &target, dns);
            tokio::pin!(connect);
            // The client's 200 ms run while the outbound is being dialed.
            let mut remote = loop {
                tokio::select! {
                    result = &mut connect => break result?,
                    _ = early.settle(), if early.waiting() => {}
                }
            };
            let early_sent = match handler.handshake() {
                Handshake::Done => 0,
                Handshake::AtDial => {
                    write_early(&mut remote, &[]).await?;
                    0
                }
                Handshake::WithEarlyData => {
                    early.settle().await;
                    write_early(&mut remote, &early.bytes).await?;
                    early.bytes.len()
                }
            };
            Ok::<_, anyhow::Error>((remote, early_sent))
        })
        .await;

        let error = match dialed {
            Ok(Ok((remote, early_sent))) => {
                path.on_dial_success();
                return Ok(Dialed {
                    remote,
                    path,
                    early_sent,
                });
            }
            Ok(Err(error)) => error,
            Err(_elapsed) => anyhow::anyhow!("context deadline exceeded"),
        };
        path.on_dial_failed("tcp", &error);
        warn!(
            "{}",
            format_dial_error("TCP", route, inbound, destination, &error)
        );
        if !retry.again(error).await {
            return Err(retry.into_error());
        }
    }
}

/// mihomo compat: tunnel.go logMetadataErr — the warning for each failed
/// dial attempt. Split out so the wording can be asserted in tests.
fn format_dial_error(
    network: &str,
    route: &Route,
    src: impl std::fmt::Display,
    target: impl std::fmt::Display,
    error: &anyhow::Error,
) -> String {
    // mihomo's `proxy.Name()`: the adapter the rule (or mode) named.
    let proxy = match &route.action {
        Action::Proxy(name) => name.as_str(),
        Action::Direct => "DIRECT",
        Action::Reject => "REJECT",
        Action::RejectDrop => "REJECT-DROP",
    };
    if !route.matched {
        format!("[{network}] dial {proxy} {src} --> {target} error: {error:#}")
    } else {
        format!(
            "[{network}] dial {proxy} (match {}/{}) {src} --> {target} error: {error:#}",
            crate::rules::rule_type_display(&route.rule_type),
            route.rule_payload
        )
    }
}

/// The routing decision for one connection: the matched rule and the adapter
/// it names. Which outbound that adapter dials through is decided per dial
/// attempt (see [`dial_with_retry`]).
struct Route {
    action: Action,
    /// Whether a rule produced `action` (mihomo's `rule != nil`): false in
    /// global and direct mode and when nothing matched.
    matched: bool,
    /// Raw config rule type ("DOMAIN-SUFFIX"); empty when nothing matched.
    rule_type: String,
    rule_payload: String,
}

impl Route {
    fn without_rule(action: Action) -> Self {
        Self {
            action,
            matched: false,
            rule_type: String::new(),
            rule_payload: String::new(),
        }
    }
}

/// What the outbounds are to the connection the rules are asked about.
struct Ways<'a> {
    proxies: &'a ProxyManager,
    udp: bool,
}

impl Outbounds for Ways<'_> {
    fn skips(&self, target: &Action) -> bool {
        self.proxies.leads_to(target, reject::PASS)
            || self.udp && !takes_datagrams(self.proxies, target)
    }

    fn passes_sub_rule(&self, target: &Action) -> bool {
        self.proxies.leads_to(target, reject::PASS_RULE)
    }
}

/// Whether the outbound `action` leads to takes datagrams. A name nothing is
/// known by does: dialing it then says so, where passing over the rule would
/// be a silent fallback.
///
/// mihomo compat: tunnel.go match() — a matched rule whose adapter doesn't
/// support UDP is skipped and evaluation continues with the later rules ("%s
/// UDP is not supported").
fn takes_datagrams(proxies: &ProxyManager, action: &Action) -> bool {
    match action {
        // DIRECT / REJECT support UDP in mihomo.
        Action::Direct | Action::Reject | Action::RejectDrop => true,
        Action::Proxy(name) => proxies.takes_datagrams(name).unwrap_or(true),
    }
}

/// Pick the outbound for a connection. The destination is resolved by the
/// first rule that needs its address, which it then keeps.
///
/// The components are passed in rather than re-read from AppState so a
/// concurrent reload can't split one connection across two generations.
///
/// mihomo compat: tunnel.go resolveMetadata and match.
async fn resolve_route(
    rules: &crate::rules::RuleEngine,
    proxies: &ProxyManager,
    dns: &crate::dns::DnsResolver,
    mut metadata: RuleMetadata,
    destination: &mut Destination,
    mode: &str,
) -> Route {
    match mode {
        "global" => return Route::without_rule(Action::Proxy("GLOBAL".to_string())),
        "direct" => return Route::without_rule(Action::Direct),
        _ => {}
    }
    let ways = Ways {
        proxies,
        udp: metadata.network == "udp",
    };
    let (action, rule_type, rule_payload) = rules
        .match_rules_resolving(&mut metadata, Some(&ways), |host| {
            resolve_for_rules(dns, host)
        })
        .await;
    destination.ip = metadata.dst_ip;
    Route {
        action,
        matched: !rule_type.is_empty(),
        rule_type,
        rule_payload,
    }
}

/// mihomo compat: constant/adapters.go Chain.String() — a connection's chain
/// renders as `last[first]` (e.g. `MyGroup[node]`), or the single element.
fn chain_display(chains: &[String]) -> String {
    match chains.len() {
        0 => String::new(),
        1 => chains[0].clone(),
        n => format!("{}[{}]", chains[n - 1], chains[0]),
    }
}

/// mihomo compat: tunnel.go:633 logMetadata — build the single info-level line
/// emitted per connection/session. Split out from [`log_connection`] so the exact
/// wording (which OpenClash's log parser reads) can be asserted in tests.
///
/// `rule_type` is the raw config type ("DOMAIN-SUFFIX"); the display mapping
/// (`RuleType.String()`) happens here so both callers agree.
fn format_metadata_log(
    network: &str,
    src: impl std::fmt::Display,
    target: impl std::fmt::Display,
    mode: &str,
    rule_type: &str,
    rule_payload: &str,
    chain: &str,
) -> String {
    if mode == "global" {
        format!("[{network}] {src} --> {target} using GLOBAL")
    } else if mode == "direct" {
        format!("[{network}] {src} --> {target} using DIRECT")
    } else if rule_type.is_empty() {
        format!("[{network}] {src} --> {target} doesn't match any rule using {chain}")
    } else {
        let rule = crate::rules::rule_type_display(rule_type);
        if rule_payload.is_empty() {
            format!("[{network}] {src} --> {target} match {rule} using {chain}")
        } else {
            format!("[{network}] {src} --> {target} match {rule}({rule_payload}) using {chain}")
        }
    }
}

/// mihomo compat: the one info log per connection (tunnel.go logMetadata).
fn log_connection(
    source: impl std::fmt::Display,
    destination: &Destination,
    mode: &str,
    route: &Route,
    info: &ConnectionInfo,
) {
    let network = info.metadata.network.to_uppercase();
    let chain = chain_display(&info.chains);
    if !info.metadata.special_proxy.is_empty() {
        info!("[{network}] {source} --> {destination} using {chain}");
        return;
    }
    let line = format_metadata_log(
        &network,
        source,
        destination,
        mode,
        &route.rule_type,
        &route.rule_payload,
        &chain,
    );
    info!("{line}");
}

/// Result of the preHandleMetadata + sniff phase of a TCP connection.
struct SniffOutcome {
    destination: Destination,
    /// Bytes consumed by the peek, to be replayed to the outbound.
    peek_buf: Vec<u8>,
}

/// The connection as the groups on its way see it.
fn flow_of<'a>(inbound: &'a Inbound, destination: &'a Destination) -> Flow<'a> {
    Flow {
        host: destination.host.as_deref(),
        dst_ip: destination.ip,
        src_ip: inbound.src_ip(),
        user: &inbound.user,
    }
}

/// What the rules see of a connection.
fn rule_metadata(
    network: &'static str,
    inbound: &Inbound,
    destination: &Destination,
) -> RuleMetadata {
    RuleMetadata {
        domain: destination.host.clone(),
        sniff_host: destination.sniff_host.clone(),
        dst_ip: destination.ip,
        src_ip: inbound.src_ip(),
        dst_port: destination.port,
        src_port: inbound.src.port(),
        network,
        in_port: inbound.address.map(|address| address.port()),
        in_type: Some(inbound.kind.as_str()),
        in_user: Some(inbound.user.clone()),
        in_name: Some(inbound.name.to_string()),
        dscp: inbound.dscp,
        ..Default::default()
    }
}

/// The process that owns the source socket, bounded by 100 ms so that a slow
/// scan of /proc can't stall the connection.
///
/// mihomo compat: tunnel.go resolveMetadata — `strict`, the default, has the
/// process looked up when a rule asks for it. Whether one does is known
/// beforehand here: the scan would cost every connection something.
async fn detect_process(
    runtime: &crate::api::RuntimeConfig,
    rules: &crate::rules::RuleEngine,
    network: &'static str,
    src: SocketAddr,
) -> Process {
    let wanted = match runtime.find_process_mode.as_str() {
        "off" => false,
        "always" => true,
        _ => rules.asks_for_process(),
    };
    if !wanted {
        return Process::default();
    }
    match tokio::time::timeout(
        std::time::Duration::from_millis(100),
        tokio::task::spawn_blocking(move || process::lookup_process(network, src)),
    )
    .await
    {
        Ok(Ok(Some(process))) => process,
        _ => Process::default(),
    }
}

fn sniff_tcp(data: &[u8], policy: &Policy, port: u16) -> sniffer::SniffAttempt {
    if policy.replaces(Protocol::of_stream(data), port).is_none() {
        return sniffer::SniffAttempt::Fail;
    }
    sniffer::sniff_domain_ex(data)
}

/// mihomo compat: the read errors shouldCacheSniffFailure treats as a closed
/// connection — sing `E.IsClosed` (EPIPE, ECONNRESET, ENOTCONN, closed) and
/// `io.ErrUnexpectedEOF`; a plain EOF is a zero-byte read here.
fn is_closed_error(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        error.kind(),
        UnexpectedEof | BrokenPipe | ConnectionReset | NotConnected
    )
}

/// Maximum number of bytes to peek for sniffing (TLS ClientHello / HTTP headers).
const SNIFF_PEEK_SIZE: usize = 1024;

/// mihomo compat: read deadline for the sniff peek (dispatcher.go uses 1s).
/// Bounds server-speaks-first protocols so they can't stall the dial.
const SNIFF_PEEK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Carry what client and remote send each other. When one of them has nothing
/// more to send the other hears of it, and may go on. When the connection of
/// one breaks, that is the end for both.
///
/// mihomo compat: common/net/sing.go Relay. It also ends when a write to the
/// remote fails; here the client still gets what the remote had sent by then.
async fn relay_bidirectional<A, B>(client: A, remote: B)
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (client_read, client_write) = tokio::io::split(client);
    let (remote_read, remote_write) = tokio::io::split(remote);

    // Both directions run as futures inside THIS task (not detached spawns) so
    // that aborting the relay task genuinely drops both stream halves and
    // closes the connections (close_connection / close_all rely on this).
    let _ = tokio::try_join!(
        pump(client_read, remote_write),
        pump(remote_read, client_write)
    );
}

/// Carry one direction until its end. An error is one of `reader`.
async fn pump(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
) -> std::io::Result<()> {
    let mut buf = RELAY_BUF_POOL.get();
    let end = loop {
        match read_or_flush(&mut reader, &mut buf, &mut writer).await {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if writer.write_all(&buf[..n]).await.is_err() {
                    break Ok(());
                }
            }
            // Many servers close a TLS connection without announcing it.
            //
            // mihomo compat: Go's crypto/tls readRecordOrCCS.
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break Ok(()),
            Err(error) => break Err(error),
        }
    };
    RELAY_BUF_POOL.put(buf);
    end?;
    let _ = writer.shutdown().await;
    Ok(())
}

/// Read what there is. While there is nothing, see to it that all that was
/// written gets sent: an encrypted stream takes a record whole, and keeps what
/// its connection has no room for until it is written to again, or flushed.
async fn read_or_flush(
    reader: &mut (impl AsyncRead + Unpin),
    buf: &mut [u8],
    writer: &mut (impl AsyncWrite + Unpin),
) -> std::io::Result<usize> {
    let mut is_flushed = false;
    std::future::poll_fn(|cx| {
        let mut buf = ReadBuf::new(buf);
        if let Poll::Ready(read) = Pin::new(&mut *reader).poll_read(cx, &mut buf) {
            return Poll::Ready(read.map(|()| buf.filled().len()));
        }
        if !is_flushed {
            is_flushed = Pin::new(&mut *writer).poll_flush(cx).is_ready();
        }
        Poll::Pending
    })
    .await
}

/// Connection manager — mihomo tunnel/tunnel.go equivalent.
pub struct ConnectionManager {
    app: Arc<AppState>,
    connections: DashMap<Arc<str>, ConnEntry>,
}

/// Everything tracked for one live connection: static info for the API,
/// live byte counters, and the relay task's abort handle.
struct ConnEntry {
    info: ConnectionInfo,
    traffic: Arc<Traffic>,
    abort: tokio::task::AbortHandle,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnectionInfo {
    #[serde(serialize_with = "ser_arc_str")]
    pub id: Arc<str>,
    pub metadata: ConnectionMetadata,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    pub chains: Vec<String>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
}

impl ConnectionInfo {
    /// mihomo compat: tunnel/statistic/tracker.go `TrackerInfo`.
    fn new(
        network: &'static str,
        inbound: &Inbound,
        destination: &Destination,
        route: &Route,
        chains: Vec<String>,
    ) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string().into(),
            metadata: ConnectionMetadata {
                network,
                conn_type: inbound.kind.as_str(),
                source_ip: inbound.src_ip(),
                destination_ip: destination.ip,
                source_port: inbound.src.port(),
                destination_port: destination.port,
                inbound_ip: inbound.address.map(|address| address.ip()),
                inbound_port: inbound.address.map_or(0, |address| address.port()),
                inbound_name: inbound.name,
                inbound_user: inbound.user.clone(),
                host: destination.host.clone().unwrap_or_default(),
                dns_mode: destination.dns_mode.as_str(),
                process: Process::default(),
                special_proxy: String::new(),
                special_rules: "",
                remote_destination: destination.stream_target().to_string(),
                dscp: inbound.dscp,
                sniff_host: destination.sniff_host.clone().unwrap_or_default(),
            },
            upload: 0,
            download: 0,
            start: chrono::Utc::now().to_rfc3339(),
            chains,
            // mihomo compat: RuleType.String() ("DomainSuffix"), not the
            // config syntax.
            rule: crate::rules::rule_type_display(&route.rule_type).to_string(),
            rule_payload: route.rule_payload.clone(),
        }
    }
}

/// Lists a connection in `/connections` for as long as this exists, however
/// it ends, and tells when the controller closes it.
struct Tracked<M: Deref<Target = ConnectionManager>> {
    manager: M,
    id: Arc<str>,
    traffic: Arc<Traffic>,
    /// Ends when the controller closes the connection.
    closer: tokio::task::JoinHandle<()>,
}

impl<M: Deref<Target = ConnectionManager>> Tracked<M> {
    fn new(manager: M, info: ConnectionInfo) -> Self {
        let id = info.id.clone();
        let traffic = Traffic::new(manager.app.stats.clone(), 0);
        let closer = tokio::spawn(std::future::pending::<()>());
        manager.connections.insert(
            id.clone(),
            ConnEntry {
                info,
                traffic: traffic.clone(),
                abort: closer.abort_handle(),
            },
        );
        manager.app.stats.add_connection();
        Self {
            manager,
            id,
            traffic,
            closer,
        }
    }

    /// Whether the controller closed the connection. Until then `cx` is woken
    /// when it does.
    fn poll_closed(&mut self, cx: &mut Context<'_>) -> bool {
        self.closer.is_finished() || Pin::new(&mut self.closer).poll(cx).is_ready()
    }
}

impl<M: Deref<Target = ConnectionManager>> Drop for Tracked<M> {
    fn drop(&mut self) {
        self.closer.abort();
        self.manager.connections.remove(&self.id);
        self.manager.app.stats.remove_connection();
    }
}

/// Serialize Arc<str> as a plain string.
fn ser_arc_str<S: serde::Serializer>(val: &Arc<str>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(val)
}

/// Serialize IpAddr as string without intermediate String allocation.
fn ser_known_ip<S: serde::Serializer>(
    ip: &Option<std::net::IpAddr>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match ip {
        Some(ip) => s.collect_str(ip),
        None => s.serialize_str(""),
    }
}

/// Serialize u16 as string without intermediate String allocation.
fn ser_port_str<S: serde::Serializer>(port: &u16, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(port)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnectionMetadata {
    pub network: &'static str,
    #[serde(rename = "type")]
    pub conn_type: &'static str,
    /// None (an empty string) for the core's own connections.
    #[serde(rename = "sourceIP", serialize_with = "ser_known_ip")]
    pub source_ip: Option<std::net::IpAddr>,
    /// Unknown (an empty string) while only the host is.
    #[serde(rename = "destinationIP", serialize_with = "ser_known_ip")]
    pub destination_ip: Option<std::net::IpAddr>,
    #[serde(rename = "sourcePort", serialize_with = "ser_port_str")]
    pub source_port: u16,
    #[serde(rename = "destinationPort", serialize_with = "ser_port_str")]
    pub destination_port: u16,
    #[serde(rename = "inboundIP", serialize_with = "ser_known_ip")]
    pub inbound_ip: Option<std::net::IpAddr>,
    #[serde(rename = "inboundPort", serialize_with = "ser_port_str")]
    pub inbound_port: u16,
    #[serde(rename = "inboundName")]
    pub inbound_name: &'static str,
    #[serde(rename = "inboundUser")]
    pub inbound_user: String,
    pub host: String,
    #[serde(rename = "dnsMode")]
    pub dns_mode: &'static str,
    #[serde(flatten)]
    pub process: Process,
    #[serde(rename = "specialProxy")]
    pub special_proxy: String,
    #[serde(rename = "specialRules")]
    pub special_rules: &'static str,
    #[serde(rename = "remoteDestination")]
    pub remote_destination: String,
    pub dscp: u8,
    #[serde(rename = "sniffHost")]
    pub sniff_host: String,
}

impl ConnectionManager {
    pub fn new(app: Arc<AppState>) -> Self {
        Self {
            app,
            connections: DashMap::new(),
        }
    }

    /// Carry the connection of a client to `target`.
    pub async fn handle_tcp(
        &self,
        inbound: Inbound,
        target: Address,
        stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    ) -> Result<()> {
        self.carry(inbound, target, stream, None).await
    }

    /// Carry a connection the core makes for itself. It goes where the rules
    /// send it, or through the outbound `special_proxy` names.
    ///
    /// mihomo compat: listener/inner/tcp.go HandleTcp.
    pub async fn handle_inner(
        &self,
        stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        target: Address,
        special_proxy: Option<String>,
    ) -> Result<()> {
        self.carry(Inbound::of_the_core(), target, stream, special_proxy)
            .await
    }

    /// The running config.
    pub fn config(&self) -> Arc<crate::config::MiemieConfig> {
        self.app.config()
    }

    pub fn dns_resolver(&self) -> Arc<crate::dns::DnsResolver> {
        self.app.dns_resolver()
    }

    async fn carry(
        &self,
        inbound: Inbound,
        target: Address,
        mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        special_proxy: Option<String>,
    ) -> Result<()> {
        let src = inbound.src;
        let (dst, host) = match target {
            // mihomo compat: fixMetadata — unmap IPv4-mapped IPv6 addresses.
            Address::Ip(addr) => (SocketAddr::new(addr.ip().to_canonical(), addr.port()), None),
            Address::Domain(host, port) => {
                ((std::net::Ipv4Addr::UNSPECIFIED, port).into(), Some(host))
            }
        };

        // Snapshot current state from AppState (cheap Arc clones).
        // Existing connections keep their snapshot; new connections get the latest.
        let dns = self.app.dns_resolver();
        let rules = self.app.rule_engine();
        let proxies = self.app.proxy_manager();
        let policy = self.app.sniffer();
        if !inbound.is_the_core() && is_loading(&rules, &proxies) {
            return Ok(());
        }

        let runtime = self.app.runtime_config.read().clone();

        let Some(SniffOutcome {
            mut destination,
            peek_buf,
        }) = self
            .sniff_and_override(&inbound, dst, &mut stream, &policy, &dns, host)
            .await
        else {
            return Ok(());
        };

        // mihomo compat: the client's 200 ms to speak first start here, as
        // soon as sniffing is over, and run while the outbound is dialed.
        let mut early = EarlyData::new(stream, peek_buf);

        let source = inbound.to_string();
        // mihomo compat: listener/inner/tcp.go — the core is the process, too.
        let process = match inbound.is_the_core() {
            true => Process {
                name: source.clone(),
                ..Default::default()
            },
            false => detect_process(&runtime, &rules, "tcp", src).await,
        };
        destination.apply_hosts(&dns);
        let metadata = RuleMetadata {
            process: process.clone(),
            ..rule_metadata("tcp", &inbound, &destination)
        };
        let mut route = match &special_proxy {
            Some(name) => Route::without_rule(Action::Proxy(name.clone())),
            None => {
                let mode = &runtime.mode;
                resolve_route(&rules, &proxies, &dns, metadata, &mut destination, mode).await
            }
        };
        // The list that fills a group may have no other way than through that
        // group. Clients get an error from an empty one instead, for which
        // mihomo dials them directly as well (`COMPATIBLE`, groupbase.go
        // GetProxies).
        if inbound.is_the_core() && proxies.is_empty_group(&route.action) {
            route.action = Action::Direct;
        }
        debug!(
            "TCP {} -> {} => {:?} [{}]",
            source, destination, route.action, route.rule_type
        );

        let Dialed {
            remote,
            path,
            early_sent,
        } = dial_with_retry(&proxies, &route, &destination, &dns, &inbound, &mut early).await?;

        let mut conn_info =
            ConnectionInfo::new("tcp", &inbound, &destination, &route, path.chains());
        conn_info.metadata.process = process;
        conn_info.metadata.special_proxy = special_proxy.unwrap_or_default();
        log_connection(&source, &destination, &runtime.mode, &route, &conn_info);

        // What went out with the request header is done with; anything else
        // the client already sent is replayed ahead of the stream.
        let EarlyData { stream, bytes, .. } = early;
        let unsent = if early_sent > 0 { Vec::new() } else { bytes };
        let local = PeekableStream::new(unsent, stream);
        self.register_and_relay(conn_info, local, remote, early_sent as u64)
            .await;

        Ok(())
    }

    /// Register the connection so `/connections` can see and close it, relay
    /// both directions to completion, then deregister.
    async fn register_and_relay<L, R>(
        &self,
        info: ConnectionInfo,
        local: L,
        remote: R,
        early_sent: u64,
    ) where
        L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let conn_id = info.id.clone();
        // mihomo compat: NewTCPTracker starts the upload count at the bytes
        // already written with the handshake.
        let traffic = Traffic::new(self.app.stats.clone(), early_sent);
        let remote_counted = CountingStream::new(remote, traffic.clone());

        let relay_handle = tokio::spawn(async move {
            relay_bidirectional(local, remote_counted).await;
        });
        self.connections.insert(
            conn_id.clone(),
            ConnEntry {
                info,
                traffic,
                abort: relay_handle.abort_handle(),
            },
        );
        let stats = &self.app.stats;
        stats.add_connection();

        // Wait for the relay to complete (normally or via abort from close_connection)
        let _ = relay_handle.await;

        stats.remove_connection();
        self.connections.remove(&conn_id);
    }

    /// mihomo compat: preHandleMetadata + the sniffing flow (tunnel.go
    /// handleTCPConn + component/sniffer/dispatcher.go).
    ///
    /// 1. Try FakeIP / redir-host reverse lookup (preHandleMetadata)
    /// 2. If that failed AND the sniffing gates allow, sniff TLS SNI / HTTP Host
    /// 3. Only drop if BOTH failed for a FakeIP destination
    ///
    /// `None` means the connection must be dropped: the destination is a FakeIP
    /// whose domain neither step found. A client that says nothing within the
    /// peek deadline is no reason to.
    async fn sniff_and_override<S>(
        &self,
        inbound: &Inbound,
        dst: SocketAddr,
        stream: &mut S,
        policy: &Policy,
        dns: &crate::dns::DnsResolver,
        host: Option<String>,
    ) -> Option<SniffOutcome>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let src = inbound.src;
        let mut destination = Destination::new(dst, host);
        let mut pre_handle_failed = false;
        if let Err(e) = destination.recover_host(dns) {
            debug!("[Metadata PreHandle] error: {}", e);
            pre_handle_failed = true;
        }

        let sniffing = self.app.runtime_config.read().sniffing;
        let should_sniff = sniffing
            && policy.sniffs_streams(dst.port())
            && destination.wants_sniffing(inbound.src_ip(), policy);

        // mihomo compat: check if the existing domain is in the force-domain list.
        // If so, never skip sniffing and never cache failures.
        // Matches mihomo's `forceSniffer := sd.forceSniff(metadata)`.
        let host = destination.host.as_deref();
        let force_sniffer = should_sniff && host.is_some_and(|host| policy.insists_on(host));

        // mihomo compat: skip list check — skip sniffing for destinations that
        // have repeatedly failed, unless forced. Matches mihomo's skipList check
        // in TCPSniff: `if count, ok := sd.skipList.Get(dst); ok && count > 5`.
        let sniff_cache = &self.app.sniff_cache;
        let skip_sniff = should_sniff && !force_sniffer && sniff_cache.should_skip(dst);

        let mut peek_buf: Vec<u8> = Vec::new();
        if should_sniff && !skip_sniff {
            use tokio::io::AsyncReadExt;
            let mut tmp = [0u8; SNIFF_PEEK_SIZE];
            // mihomo compat: dispatcher.go sniffDomain — the first peek has a
            // 1s deadline. A timeout means the peer sent nothing yet, which is
            // valid for a server-speaks-first protocol (SMTP/IMAP/FTP/SSH/…),
            // so sniffing must NOT close the connection merely because this
            // deadline expired: fall through and relay without a sniffed
            // domain. Failure accounting belongs to the shared Fail arm below.
            let first = tokio::time::timeout(
                SNIFF_PEEK_TIMEOUT,
                AsyncReadExt::read(&mut *stream, &mut tmp),
            )
            .await;
            // mihomo compat: dispatcher.go shouldCacheSniffFailure — a
            // connection closed or reset before its first byte (e.g. a
            // speculative pre-connect) is no evidence that the destination
            // is unsniffable, so that failure stays out of the skip list.
            // sniffDomain logs every failed first read the same way.
            let (mut verdict, cache_failure) = match first {
                Ok(Ok(n)) if n > 0 => {
                    peek_buf.extend_from_slice(&tmp[..n]);
                    (sniff_tcp(&peek_buf, policy, dst.port()), true)
                }
                failed => {
                    let (error, cache_failure) = match failed {
                        Ok(Err(e)) => (e.to_string(), !is_closed_error(&e)),
                        Ok(Ok(_)) => ("EOF".to_string(), false),
                        Err(_) => ("i/o timeout".to_string(), true),
                    };
                    debug!(
                        "[Sniffer] [{}] the data length not enough, error: {}",
                        dst.ip(),
                        error
                    );
                    (sniffer::SniffAttempt::Fail, cache_failure)
                }
            };

            // All further reads share one deadline and a bounded buffer.
            // TLS records, HTTP headers and h2 CONTINUATION frames may each
            // require several reads before the domain becomes available.
            let deadline = tokio::time::Instant::now() + SNIFF_PEEK_TIMEOUT;
            while let sniffer::SniffAttempt::NeedMore(needed) = verdict {
                if needed <= peek_buf.len() || needed > 64 * 1024 {
                    verdict = sniffer::SniffAttempt::Fail;
                    break;
                }
                let limit = (needed - peek_buf.len()).min(tmp.len());
                match tokio::time::timeout_at(
                    deadline,
                    AsyncReadExt::read(&mut *stream, &mut tmp[..limit]),
                )
                .await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                        verdict = sniffer::SniffAttempt::Fail;
                        break;
                    }
                    Ok(Ok(n)) => peek_buf.extend_from_slice(&tmp[..n]),
                }
                verdict = sniff_tcp(&peek_buf, policy, dst.port());
            }

            match verdict {
                sniffer::SniffAttempt::Found(sniffed) => {
                    if policy.accepts(&sniffed) {
                        sniff_cache.record_success(dst);
                        let protocol = Protocol::of_stream(&peek_buf);
                        let override_dst = policy.replaces(protocol, dst.port()) == Some(true);
                        if override_dst {
                            debug!(
                                "[Sniffer] Sniff TCP [{}]-->[{}] success, replace domain [{}]-->[{}]",
                                src,
                                destination,
                                destination.host.as_deref().unwrap_or(""),
                                sniffed
                            );
                            pre_handle_failed = false;
                        }
                        destination.sniffed(sniffed, override_dst);
                    } else {
                        debug!("[Sniffer] Skip sni[{}]", sniffed);
                    }
                }
                _ => {
                    if !force_sniffer && cache_failure {
                        sniff_cache.record_failure(dst);
                    }
                    debug!(
                        "[Sniffer] All sniffing sniff failed from [{}] to [{}]",
                        src, dst
                    );
                }
            }
        } else if should_sniff {
            debug!("[Sniffer] Skip sniffing[{}] due to multiple failures", dst);
        }

        // Unlike mihomo, a sniffed host that does not replace the destination
        // is no way out: what is left to dial would be the fake IP.
        if pre_handle_failed {
            debug!(
                "[Metadata PreHandle] failed to sniff a domain for connection {} --> {}, give up",
                src, destination
            );
            return None;
        }

        Some(SniffOutcome {
            destination,
            peek_buf,
        })
    }

    /// Get a snapshot of all active connections (for API).
    /// Reads live byte counters so upload/download values reflect real-time traffic.
    pub fn snapshot(&self) -> ConnectionSnapshot {
        let connections: Vec<ConnectionInfo> = self
            .connections
            .iter()
            .map(|entry| {
                let e = entry.value();
                let mut info = e.info.clone();
                // Read live counter values instead of the stale zeros stored at insert time
                info.upload = e.traffic.upload();
                info.download = e.traffic.download();
                info
            })
            .collect();

        ConnectionSnapshot {
            download_total: self.app.stats.download_total(),
            upload_total: self.app.stats.upload_total(),
            connections,
            memory: crate::common::mem::get_memory_usage(),
        }
    }

    /// Close all active connections by aborting their relay tasks.
    /// Both relay directions run inside the aborted task (no detached inner
    /// spawns), so aborting drops both stream halves and closes the TCP
    /// connections immediately.
    pub fn close_all(&self) {
        self.connections.retain(|_, entry| {
            entry.abort.abort();
            false
        });
    }

    /// Close a specific connection by ID, aborting its relay task.
    pub fn close_connection(&self, id: &str) -> bool {
        if let Some((_, entry)) = self.connections.remove(id) {
            entry.abort.abort();
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnectionSnapshot {
    #[serde(rename = "downloadTotal")]
    pub download_total: u64,
    #[serde(rename = "uploadTotal")]
    pub upload_total: u64,
    pub connections: Vec<ConnectionInfo>,
    pub memory: u64,
}

/// Global traffic and connection statistics.
#[derive(Default)]
pub struct StatsManager {
    upload_total: AtomicU64,
    download_total: AtomicU64,
    active_connections: AtomicU64,
}

impl StatsManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_upload(&self, bytes: u64) {
        self.upload_total.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_download(&self, bytes: u64) {
        self.download_total.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn upload_total(&self) -> u64 {
        self.upload_total.load(Ordering::Relaxed)
    }

    pub fn download_total(&self) -> u64 {
        self.download_total.load(Ordering::Relaxed)
    }

    pub fn add_connection(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn remove_connection(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn active_connections(&self) -> u64 {
        self.active_connections.load(Ordering::Relaxed)
    }
}

/// A [`ConnectionManager`] over the components a config builds, for tests of
/// the inbounds and the tunnel.
#[cfg(test)]
pub(crate) mod test_support {
    use super::ConnectionManager;
    use std::sync::Arc;

    /// A client at 127.0.0.1:40000.
    pub(crate) fn client(kind: super::InboundType) -> super::Inbound {
        super::Inbound::new(kind, "test", ([127, 0, 0, 1], 40000).into())
    }

    pub(crate) async fn manager(yaml: &str) -> ConnectionManager {
        ConnectionManager::new(app_state(yaml).await)
    }

    /// The shared state a config boots into.
    pub(crate) async fn app_state(yaml: &str) -> Arc<crate::AppState> {
        let home = tempfile::tempdir().unwrap();
        app_state_in(home.path(), yaml).await
    }

    /// The same with a home directory that stays.
    pub(crate) async fn app_state_in(home: &std::path::Path, yaml: &str) -> Arc<crate::AppState> {
        let config = crate::MiemieConfig::parse_str(yaml).unwrap();
        let (home, path) = (home.to_path_buf(), home.join("config.yaml"));
        crate::AppState::boot(config, home, path).await.unwrap().0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const VLESS_UUID: &str = "11111111-2222-3333-4444-555555555555";

    /// A manager whose every connection goes through a VLESS outbound to
    /// `port` on loopback, over plain TCP.
    async fn manager_via_vless(port: u16) -> ConnectionManager {
        test_support::manager(&format!(
            "proxies:\n  - {{name: node, type: vless, server: 127.0.0.1, port: {port}, uuid: {VLESS_UUID}, udp: false}}\nrules: ['MATCH,node']\n"
        ))
        .await
    }

    /// The VLESS request for TCP 10.1.2.3:25: version, UUID, addon length,
    /// command, port, address type, address.
    fn vless_request() -> Vec<u8> {
        let mut request = vec![0u8];
        request.extend_from_slice(&[0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33]);
        request.extend_from_slice(&[0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55]);
        request.extend_from_slice(&[0, 1, 0, 25, 1, 10, 1, 2, 3]);
        request
    }

    /// Regression: `PASS`, which OpenClash offers for groups and rules, was a
    /// name nobody knew, so every connection it was chosen for failed.
    ///
    /// mihomo compat: tunnel.go match() and logic.go matchSubRules.
    #[tokio::test]
    async fn a_rule_may_leave_the_connection_to_the_next_one() {
        let manager = test_support::manager(
            "proxies: [{name: node, type: http, server: 127.0.0.1, port: 1}]
proxy-groups:
- {name: Off, type: select, proxies: [PASS, node]}
- {name: Outer, type: select, proxies: [Off]}
- {name: SubOff, type: select, proxies: [PASS-RULE, node]}
sub-rules:
  some: ['DOMAIN,a.sub.example,PASS-RULE', 'DOMAIN,b.sub.example,SubOff', 'DOMAIN,c.sub.example,PASS', 'MATCH,REJECT']
rules:
- DOMAIN,one.example,PASS
- DOMAIN,two.example,Outer
- DOMAIN,three.example,PASS-RULE
- SUB-RULE,(DOMAIN-SUFFIX,sub.example),some
- DOMAIN,four.example,COMPATIBLE
- NETWORK,udp,node
- MATCH,DIRECT
",
        )
        .await;
        let (rules, proxies) = (manager.app.rule_engine(), manager.app.proxy_manager());
        let dns = manager.app.dns_resolver();
        let way = |network: &'static str, host: &'static str| {
            let (rules, proxies, dns) = (&rules, &proxies, &dns);
            async move {
                let mut destination = Destination::of(&Address::Domain(host.into(), 443));
                let inbound = test_support::client(InboundType::Http);
                let metadata = rule_metadata(network, &inbound, &destination);
                let route =
                    resolve_route(rules, proxies, dns, metadata, &mut destination, "rule").await;
                let outbound = proxies.resolve_action(&route.action).unwrap();
                (route.rule_type, outbound.proto().to_string())
            }
        };
        let check = |host, rule: &'static str, proto: &'static str| {
            let way = way("tcp", host);
            async move { assert_eq!(way.await, (rule.into(), proto.into()), "{host}") }
        };
        check("one.example", "MATCH", "Direct").await;
        check("two.example", "MATCH", "Direct").await;
        check("a.sub.example", "SUB-RULE", "Reject").await;
        check("b.sub.example", "SUB-RULE", "Reject").await;
        check("c.sub.example", "MATCH", "Direct").await;
        check("four.example", "DOMAIN", "Compatible").await;
        // It means nothing outside of sub-rules, and dialing it is a refusal.
        check("three.example", "DOMAIN", "PassRule").await;
        // The other reason to go on: the node takes no datagrams.
        assert_eq!(way("udp", "one.example").await.0, "MATCH");

        proxies.get_group("Off").unwrap().select("node");
        proxies.get_group("SubOff").unwrap().select("node");
        check("two.example", "DOMAIN", "Http").await;
        check("b.sub.example", "SUB-RULE", "Http").await;
    }

    /// Hand `inbound` to the tunnel as a connection to 10.1.2.3:25.
    fn relay(
        manager: ConnectionManager,
        inbound: tokio::io::DuplexStream,
    ) -> tokio::task::JoinHandle<Result<()>> {
        tokio::spawn(async move {
            manager
                .handle_tcp(
                    test_support::client(InboundType::Socks5),
                    Address::Ip("10.1.2.3:25".parse().unwrap()),
                    inbound,
                )
                .await
        })
    }

    /// mihomo compat: tunnel.go handleTCPConn forces the request of a
    /// `NeedHandshake` outbound out after its 200 ms peek, so a server that
    /// speaks first is reached although the client says nothing.
    #[tokio::test]
    async fn a_server_that_speaks_first_is_reached_through_a_lazy_outbound() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let manager = manager_via_vless(listener.local_addr().unwrap().port()).await;
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 26];
            conn.read_exact(&mut request).await.unwrap();
            assert_eq!(request.as_slice(), vless_request());
            conn.write_all(b"\x00\x00220 ready\r\n").await.unwrap();
            let mut line = [0u8; 6];
            conn.read_exact(&mut line).await.unwrap();
            line
        });

        let (mut client, inbound) = tokio::io::duplex(4096);
        let _relay = relay(manager, inbound);
        let mut banner = [0u8; 11];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut banner),
        )
        .await
        .expect("the banner arrives without the client speaking")
        .unwrap();
        assert_eq!(&banner, b"220 ready\r\n");
        client.write_all(b"EHLO\r\n").await.unwrap();
        assert_eq!(&server.await.unwrap(), b"EHLO\r\n");
    }

    /// mihomo compat: adapter/outbound/reject.go. Taken for a failed dial, a
    /// rejection kept the client waiting for ten attempts, some two seconds.
    #[tokio::test(start_paused = true)]
    async fn a_rejected_client_does_not_wait() {
        for (outbound, seconds) in [("REJECT", 0), ("Ads", 0), ("REJECT-DROP", 60)] {
            let manager = test_support::manager(&format!(
                "proxy-groups: [{{name: Ads, type: select, proxies: [REJECT]}}]\nrules: ['MATCH,{outbound}']\n"
            ))
            .await;
            let (mut client, inbound) = tokio::io::duplex(4096);
            let started = tokio::time::Instant::now();
            let relay = relay(manager, inbound);
            assert_eq!(client.read(&mut [0; 16]).await.unwrap(), 0);
            assert_eq!(
                started.elapsed().as_secs_f64().round() as u64,
                seconds,
                "{outbound}"
            );
            drop(client);
            relay.await.unwrap().unwrap();
        }
    }

    /// What the client says within the peek leaves in the same write as the
    /// request header, and is not relayed a second time.
    #[tokio::test]
    async fn early_client_bytes_travel_with_the_request_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let manager = manager_via_vless(listener.local_addr().unwrap().port()).await;
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut first = [0u8; 64];
            let len = conn.read(&mut first).await.unwrap();
            conn.write_all(b"\x00\x00").await.unwrap();
            let mut rest = Vec::new();
            conn.read_to_end(&mut rest).await.unwrap();
            (first[..len].to_vec(), rest)
        });

        let (mut client, inbound) = tokio::io::duplex(4096);
        client.write_all(b"hello").await.unwrap();
        let _relay = relay(manager, inbound);
        // Give the tunnel time to send the first write before saying more.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        client.write_all(b" again").await.unwrap();
        client.shutdown().await.unwrap();

        let (first, rest) = server.await.unwrap();
        assert_eq!(first, [vless_request().as_slice(), b"hello"].concat());
        assert_eq!(rest, b" again");
    }

    /// Regression: with `override-destination: false` the rules were not shown
    /// the sniffed host. A connection to the address of a domestic site then
    /// matched no domain rule, and took the way of whatever came after them.
    ///
    /// mihomo compat: metadata.go RuleHost puts the sniffed host first; the
    /// setting only decides on where the connection goes.
    #[tokio::test]
    async fn the_rules_see_the_sniffed_host_whether_or_not_it_replaces_the_destination() {
        const HELLO: &[u8] = b"GET / HTTP/1.1\r\nHost: www.domestic.example\r\n\r\n";
        const NAME: &str = "www.domestic.example";
        // The last one with sniffing turned off through the controller.
        for (option, sniffing, host, sniff_host, rule) in [
            (
                "override-destination: false",
                true,
                "",
                NAME,
                "DomainSuffix",
            ),
            (
                "override-destination: true",
                true,
                NAME,
                NAME,
                "DomainSuffix",
            ),
            ("override-destination: true", false, "", "", "Match"),
            ("skip-src-address: [127.0.0.0/24]", true, "", "", "Match"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let port = addr.port();
            let manager = Arc::new(
                test_support::manager(&format!(
                    "hosts: {{www.domestic.example: 127.0.0.1}}\nsniffer: {{enable: true, parse-pure-ip: true, {option}, sniff: {{HTTP: {{ports: [{port}]}}}}}}\nrules: ['DOMAIN-SUFFIX,domestic.example,DIRECT', 'MATCH,DIRECT']\n"
                ))
                .await,
            );
            manager.app.runtime_config.write().sniffing = sniffing;
            let (mut client, inbound) = tokio::io::duplex(4096);
            client.write_all(HELLO).await.unwrap();
            let tunnel = manager.clone();
            let relay = tokio::spawn(async move {
                let client = test_support::client(InboundType::Redir);
                tunnel.handle_tcp(client, addr.into(), inbound).await
            });

            let (mut server, _) =
                tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                    .await
                    .expect("goes direct")
                    .unwrap();
            let mut request = [0; HELLO.len()];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(request, HELLO);
            let listed = manager.snapshot().connections;
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].rule, rule);
            assert_eq!(listed[0].metadata.host, host);
            assert_eq!(listed[0].metadata.sniff_host, sniff_host);
            relay.abort();
        }
    }

    /// See `hosts_decide_where_a_name_leads`. The rules get to know.
    #[tokio::test]
    async fn rules_see_the_address_a_host_is_pinned_to() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let manager = test_support::manager("hosts: {nas.lan: 127.0.0.1}\nrules: ['IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'MATCH,REJECT']\n").await;
        let limit = std::time::Duration::from_secs(5);
        let (_near, far) = tokio::io::duplex(64);
        let client = test_support::client(InboundType::Http);
        let relay = manager.handle_tcp(client, Address::domain("nas.lan", port), far);
        tokio::select! {
            ended = relay => panic!("{ended:?}"),
            accepted = tokio::time::timeout(limit, server.accept()) => {
                accepted.expect("goes direct").unwrap();
            }
        }

        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let (packets, queue) = tokio::sync::mpsc::channel(1);
        let packet = udp::UdpPacket {
            host: Some("nas.lan".to_string()),
            ..udp::UdpPacket::new(([0, 0, 0, 0], port).into(), b"hello".to_vec())
        };
        packets.send(packet).await.unwrap();
        let client = test_support::client(InboundType::Socks5);
        let relay = manager.handle_udp(client, queue, |_, _| async { Ok(()) });
        let mut buf = [0; 8];
        tokio::select! {
            ended = relay => panic!("{ended:?}"),
            arrived = tokio::time::timeout(limit, sink.recv_from(&mut buf)) => {
                arrived.expect("goes direct").unwrap();
            }
        }
    }

    /// Regression: `find-process-mode` was only shown as changed after `PATCH
    /// /configs`.
    #[tokio::test]
    async fn processes_are_looked_up_as_the_controller_says() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = server.local_addr().unwrap();
        let config = "{find-process-mode: 'off', rules: ['MATCH,DIRECT']}";
        let manager = &test_support::manager(config).await;
        // The process of a client, as the connection list has it.
        let look_up = |mode: &'static str| async move {
            manager.app.runtime_config.write().find_process_mode = mode.to_string();
            let client = tokio::net::TcpStream::connect(destination).await.unwrap();
            let source = client.local_addr().unwrap();
            let (_near, far) = tokio::io::duplex(64);
            let inbound = Inbound::new(InboundType::Redir, "test", source);
            let listed = async {
                loop {
                    let listed = manager.snapshot().connections.into_iter();
                    let mut listed = listed.map(|connection| connection.metadata);
                    if let Some(found) = listed.find(|found| found.source_port == source.port()) {
                        return found.process.name;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            };
            tokio::select! {
                ended = manager.handle_tcp(inbound, destination.into(), far) => panic!("{ended:?}"),
                name = listed => name
            }
        };
        assert_eq!(look_up("off").await, "");
        // A lookup that takes too long is given up.
        for _ in 0..5 {
            if !look_up("always").await.is_empty() {
                return;
            }
        }
        panic!("not looked up");
    }

    /// mihomo compat: tunnel.go isHandle, in the state executor.go sets while
    /// the providers load. Without all rules a client could be sent the wrong
    /// way; the core itself has to get the lists.
    #[tokio::test]
    async fn clients_are_turned_away_until_the_first_lists_are_there() {
        use crate::resource::http::{test_support::Server, HttpClient};

        let server = Server::start("list").await;
        let port = server.port();
        let manager = Arc::new(
            test_support::manager(&format!(
                "rule-providers: {{names: {{type: http, url: 'http://127.0.0.1:{port}/', path: names, behavior: domain}}}}\nrules: ['MATCH,DIRECT']\n"
            ))
            .await,
        );
        let connect = || async {
            let (mut client, inbound) = tokio::io::duplex(4096);
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let dst = SocketAddr::from(([127, 0, 0, 1], port));
            let socks = test_support::client(InboundType::Socks5);
            let relay = manager.handle_tcp(socks, dst.into(), inbound);
            let read = async move {
                let mut answer = String::new();
                client.read_to_string(&mut answer).await.unwrap();
                answer
            };
            let (relayed, answer) = tokio::join!(relay, read);
            relayed.unwrap();
            answer
        };
        assert_eq!(connect().await, "");

        let http = HttpClient::new(manager.clone());
        let timeout = std::time::Duration::from_secs(5);
        let content = http.get(&server.url("/"), timeout).await.unwrap();
        assert_eq!(content, b"list");

        // One failed attempt is enough to go on without the list: it may be
        // long until there is one.
        let provider = manager.app.rule_engine().providers()["names"].clone();
        assert!(provider.update(&http).await.is_err());
        assert!(connect().await.ends_with("list"));
    }

    /// mihomo compat: listener/inner/tcp.go, constant/metadata.go — how the
    /// connections of the core itself are listed.
    #[tokio::test]
    async fn the_connections_of_the_core_are_listed_as_its_own() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let manager = Arc::new(
            test_support::manager(
                "hosts: {list.example: 127.0.0.1}\nproxies: [{name: node, type: direct}]\nproxy-providers: {later: {type: http, url: 'http://127.0.0.1:1/'}}\nproxy-groups: [{name: Empty, type: select, use: [later]}]\nrules: ['PROCESS-NAME,mihomo,DIRECT', 'MATCH,REJECT']\n",
            )
            .await,
        );
        for (special_proxy, chain) in [
            (None, "DIRECT"),
            (Some("node"), "node"),
            (Some("Empty"), "DIRECT"),
        ] {
            let (_ours, theirs) = tokio::io::duplex(4096);
            let tunnel = manager.clone();
            let special_proxy = special_proxy.map(str::to_string);
            let proxy = special_proxy.clone();
            let relay = tokio::spawn(async move {
                let target = Address::domain("list.example", port);
                tunnel.handle_inner(theirs, target, proxy).await
            });
            let _server = listener.accept().await.unwrap();
            // The dial is over before the connection is listed.
            while manager.connections.is_empty() {
                tokio::task::yield_now().await;
            }
            let listed = manager.snapshot().connections;
            assert_eq!(listed[0].chains, [chain]);
            let metadata = serde_json::to_value(&listed[0].metadata).unwrap();
            for (field, expected) in [
                ("type", "Inner"),
                ("sourceIP", ""),
                ("sourcePort", "0"),
                ("host", "list.example"),
                ("specialProxy", special_proxy.as_deref().unwrap_or_default()),
            ] {
                assert_eq!(metadata[field], expected, "{field}");
            }
            let rule = if special_proxy.is_some() {
                ""
            } else {
                "Process"
            };
            assert!(listed[0].rule.starts_with(rule));
            relay.abort();
            while !manager.connections.is_empty() {
                manager.close_all();
                tokio::task::yield_now().await;
            }
        }
    }

    /// mihomo compat: every group dials through its member, so a rule's
    /// target is resolved — and reported in `chains` — through each of them.
    #[tokio::test]
    async fn a_rule_target_resolves_through_every_nested_group() {
        let manager = test_support::manager(&format!(
            "proxies:\n  - {{name: node, type: vless, server: 127.0.0.1, port: 1, uuid: {VLESS_UUID}}}\nproxy-groups:\n  - {{name: Auto, type: url-test, proxies: [node]}}\n  - {{name: Outer, type: select, proxies: [Auto]}}\nrules: ['MATCH,Outer']\n"
        ))
        .await;
        let proxies = manager.app.proxy_manager();
        let path = proxies.resolve_path("Outer", None).unwrap();
        assert_eq!(path.chains(), ["node", "Auto", "Outer"]);
        let kinds: Vec<_> = path.groups.iter().map(|group| group.group_type()).collect();
        assert_eq!(kinds, ["Selector", "URLTest"]);
    }

    /// mihomo compat: executor.go patchSelectGroup restores what the
    /// controller recorded for a group, and nothing else.
    #[tokio::test]
    async fn only_recorded_choices_are_restored() {
        let manager = test_support::manager(&format!(
            "proxies:\n  - {{name: a, type: vless, server: 127.0.0.1, port: 1, uuid: {VLESS_UUID}}}\n  - {{name: b, type: vless, server: 127.0.0.1, port: 2, uuid: {VLESS_UUID}}}\nproxy-groups:\n  - {{name: Auto, type: url-test, proxies: [a, b]}}\n  - {{name: Pick, type: select, proxies: [a, b]}}\n"
        ))
        .await;
        let proxies = manager.app.proxy_manager();
        let (auto, pick) = (
            proxies.get_group("Auto").unwrap(),
            proxies.get_group("Pick").unwrap(),
        );
        let recorded = |pairs: &[(&str, &str)], legacy| crate::store::Selections {
            selected: pairs
                .iter()
                .map(|(group, member)| (group.to_string(), member.to_string()))
                .collect(),
            legacy,
        };

        // A file from before the `selected` bucket names a member for every
        // group, chosen or not: it must not pin the url-test group.
        proxies.apply_saved_selections(&recorded(&[("Auto", "b"), ("Pick", "b")], true));
        assert_eq!(auto.fixed(), "");
        assert_eq!(pick.now(), "b");

        // A recorded choice pins it; an emptied one unpins it again.
        proxies.apply_saved_selections(&recorded(&[("Auto", "b"), ("Gone", "x")], false));
        assert_eq!(auto.fixed(), "b");
        proxies.apply_saved_selections(&recorded(&[("Auto", "")], false));
        assert_eq!(auto.fixed(), "");
        // A member that no longer exists leaves the group as it was.
        proxies.apply_saved_selections(&recorded(&[("Pick", "removed")], false));
        assert_eq!(pick.now(), "b");
    }

    /// Sniff one connection from 127.0.0.1:40000 to `dst`.
    async fn sniff_once<S>(manager: &ConnectionManager, dst: &str, stream: &mut S)
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let (policy, dns) = (manager.app.sniffer(), manager.app.dns_resolver());
        let (client, dst) = (
            test_support::client(InboundType::Redir),
            dst.parse().unwrap(),
        );
        manager
            .sniff_and_override(&client, dst, stream, &policy, &dns, None)
            .await;
    }

    /// mihomo compat: dispatcher.go shouldCacheSniffFailure
    /// (TestDispatcherSkipList) — a connection closed or reset before its
    /// first byte leaves the skip list alone; an unrecognized payload, or a
    /// truncated one followed by EOF, counts toward it.
    #[tokio::test]
    async fn sniff_failures_without_data_do_not_poison_the_skip_list() {
        use std::io::ErrorKind::*;
        let manager =
            test_support::manager("sniffer: {enable: true, sniff: {TLS: {ports: [443]}}}\n").await;
        let skipped = |dst: &str| manager.app.sniff_cache.should_skip(dst.parse().unwrap());
        let (ssh, partial_tls) = (b"SSH-2.0-OpenSSH_9.0\r\n", [0x16, 0x03, 0x01]);

        for _ in 0..8 {
            sniff_once(&manager, "192.0.2.1:443", &mut &b""[..]).await;
            for kind in [UnexpectedEof, BrokenPipe, ConnectionReset, NotConnected] {
                let mut reset = tokio_test::io::Builder::new()
                    .read_error(kind.into())
                    .build();
                sniff_once(&manager, "192.0.2.1:443", &mut reset).await;
            }
        }
        assert!(!skipped("192.0.2.1:443"));

        for _ in 0..6 {
            sniff_once(&manager, "192.0.2.2:443", &mut &ssh[..]).await;
        }
        assert!(skipped("192.0.2.2:443"));

        // Five failures plus a zero-byte EOF stay below the threshold.
        for _ in 0..5 {
            sniff_once(&manager, "192.0.2.3:443", &mut &partial_tls[..]).await;
        }
        sniff_once(&manager, "192.0.2.3:443", &mut &b""[..]).await;
        assert!(!skipped("192.0.2.3:443"));
        sniff_once(&manager, "192.0.2.3:443", &mut &partial_tls[..]).await;
        assert!(skipped("192.0.2.3:443"));
    }

    /// mihomo compat: dispatcher_test.go "caches an initial read failure
    /// once" — a first read that times out (a silent, server-first client)
    /// or fails without the connection closing counts toward the skip list.
    #[tokio::test(start_paused = true)]
    async fn silent_or_failed_first_reads_count_toward_the_skip_list() {
        let manager =
            test_support::manager("sniffer: {enable: true, sniff: {TLS: {ports: [443]}}}\n").await;
        let skipped = |dst: &str| manager.app.sniff_cache.should_skip(dst.parse().unwrap());

        for _ in 0..6 {
            // The client end stays open, so the read waits out the deadline.
            let (mut silent, _client) = tokio::io::duplex(64);
            sniff_once(&manager, "192.0.2.4:443", &mut silent).await;
            let mut failed = tokio_test::io::Builder::new()
                .read_error(std::io::ErrorKind::Other.into())
                .build();
            sniff_once(&manager, "192.0.2.5:443", &mut failed).await;
        }
        assert!(skipped("192.0.2.4:443"));
        assert!(skipped("192.0.2.5:443"));
    }

    /// mihomo compat: tunnel.go logMetadataErr.
    #[test]
    fn dial_error_lines_match_mihomo() {
        let error = anyhow::anyhow!("connection refused").context("127.0.0.1:443 connect error");
        let route = |action, matched, rule_type: &str, rule_payload: &str| Route {
            action,
            matched,
            rule_type: rule_type.to_string(),
            rule_payload: rule_payload.to_string(),
        };
        let line = |route: &Route| {
            format_dial_error("TCP", route, "192.168.1.2:5555", "example.com:443", &error)
        };
        assert_eq!(
            line(&route(Action::Proxy("PROXY".into()), true, "DOMAIN-SUFFIX", "example.com")),
            "[TCP] dial PROXY (match DomainSuffix/example.com) 192.168.1.2:5555 --> example.com:443 error: 127.0.0.1:443 connect error: connection refused"
        );
        assert_eq!(
            line(&route(Action::Proxy("PROXY".into()), true, "MATCH", "")),
            "[TCP] dial PROXY (match Match/) 192.168.1.2:5555 --> example.com:443 error: 127.0.0.1:443 connect error: connection refused"
        );
        // Global mode, direct mode and no match: there is no rule to name.
        assert_eq!(
            line(&route(Action::Proxy("GLOBAL".into()), false, "MATCH", "")),
            "[TCP] dial GLOBAL 192.168.1.2:5555 --> example.com:443 error: 127.0.0.1:443 connect error: connection refused"
        );
        assert_eq!(
            line(&route(Action::Direct, false, "", "")),
            "[TCP] dial DIRECT 192.168.1.2:5555 --> example.com:443 error: 127.0.0.1:443 connect error: connection refused"
        );
    }

    /// mihomo compat: tunnel.go:633 logMetadata — OpenClash's log parser reads
    /// these lines, so the wording is pinned byte-for-byte. The TCP and UDP
    /// paths share one formatter; the only difference is the `[TCP]`/`[UDP]` tag.
    #[test]
    fn metadata_log_lines_match_mihomo() {
        let src = "192.168.1.2:5555";
        let dst = "example.com:443";
        let chain = "Proxy[HK-01]";

        assert_eq!(
            format_metadata_log("TCP", src, dst, "global", "MATCH", "", chain),
            "[TCP] 192.168.1.2:5555 --> example.com:443 using GLOBAL"
        );
        assert_eq!(
            format_metadata_log("TCP", src, dst, "direct", "DIRECT", "", chain),
            "[TCP] 192.168.1.2:5555 --> example.com:443 using DIRECT"
        );
        // No rule matched: mihomo's default branch still names the chain.
        assert_eq!(
            format_metadata_log("TCP", src, dst, "rule", "", "", "DIRECT"),
            "[TCP] 192.168.1.2:5555 --> example.com:443 doesn't match any rule using DIRECT"
        );
        // Payload present -> `Type(payload)`; raw config type is display-mapped.
        assert_eq!(
            format_metadata_log("TCP", src, dst, "rule", "DOMAIN-SUFFIX", "example.com", chain),
            "[TCP] 192.168.1.2:5555 --> example.com:443 match DomainSuffix(example.com) using Proxy[HK-01]"
        );
        // MATCH carries no payload -> bare type.
        assert_eq!(
            format_metadata_log("UDP", src, "1.1.1.1:53", "rule", "MATCH", "", "DIRECT"),
            "[UDP] 192.168.1.2:5555 --> 1.1.1.1:53 match Match using DIRECT"
        );
    }

    /// mihomo compat: constant/adapters.go Chain.String().
    #[test]
    fn chain_display_renders_last_first() {
        assert_eq!(chain_display(&[]), "");
        assert_eq!(chain_display(&["DIRECT".to_string()]), "DIRECT");
        assert_eq!(
            chain_display(&["HK-01".to_string(), "Proxy".to_string()]),
            "Proxy[HK-01]"
        );
        // Deeper chains render outermost[innermost], dropping the middle.
        assert_eq!(
            chain_display(&["HK-01".to_string(), "Auto".to_string(), "Proxy".to_string()]),
            "Proxy[HK-01]"
        );
    }

    #[tokio::test]
    async fn peekable_stream_replays_prefix_then_inner() {
        let prefix = b"hello".to_vec();
        let inner_data = b"world";
        let inner = tokio_test::io::Builder::new().read(inner_data).build();
        let mut stream = PeekableStream::new(prefix, inner);

        let mut buf = vec![0u8; 10];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");

        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"world");
    }

    #[tokio::test]
    async fn peekable_stream_partial_prefix_read() {
        let prefix = b"abcdef".to_vec();
        let inner = tokio_test::io::Builder::new().build();
        let mut stream = PeekableStream::new(prefix, inner);

        // Read only 3 bytes at a time
        let mut buf = vec![0u8; 3];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abc");

        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"def");
    }

    #[tokio::test]
    async fn peekable_stream_empty_prefix() {
        let inner_data = b"data";
        let inner = tokio_test::io::Builder::new().read(inner_data).build();
        let mut stream = PeekableStream::new(vec![], inner);

        let mut buf = vec![0u8; 10];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"data");
    }

    #[tokio::test(start_paused = true)]
    async fn retry_gives_up_after_ten_attempts_or_when_time_is_up() {
        // tunnel.go retry: `for i := 0; i < 10; i++` inside one context.
        let mut retry = Retry::new(std::time::Duration::from_secs(60));
        let mut attempts = 0;
        while retry.remaining().is_some() {
            attempts += 1;
            if !retry.again(anyhow::anyhow!("connection refused")).await {
                break;
            }
        }
        assert_eq!(attempts, 10);
        assert_eq!(retry.into_error().to_string(), "connection refused");

        let mut retry = Retry::new(std::time::Duration::from_millis(25));
        let mut attempts = 0;
        while retry.remaining().is_some() {
            attempts += 1;
            if !retry.again(anyhow::anyhow!("timeout")).await {
                break;
            }
        }
        assert!((2..10).contains(&attempts), "{attempts} attempts in 25 ms");

        // Nothing was tried: the deadline is the error.
        let retry = Retry::new(std::time::Duration::ZERO);
        assert!(retry.remaining().is_none());
        assert_eq!(retry.into_error().to_string(), "context deadline exceeded");
    }

    #[tokio::test(start_paused = true)]
    async fn retry_stops_at_errors_another_attempt_cannot_fix() {
        // tunnel.go shouldStopRetry.
        for text in [
            "couldn't find ip",
            "ip version error",
            "IPv6 disabled",
            "reject loopback connection",
        ] {
            let mut retry = Retry::new(std::time::Duration::from_secs(5));
            assert!(
                !retry.again(anyhow::anyhow!("dial: {text}")).await,
                "{text}"
            );
        }
        // Regression: a cause under a description of what failed was missed.
        let mut retry = Retry::new(std::time::Duration::from_secs(5));
        let error = anyhow::anyhow!("couldn't find ip").context("failed to create session");
        assert!(!retry.again(error).await);

        // Regression: a node with an option that is missing here was dialed
        // ten times before the client heard of it.
        let error = anyhow::Error::from(Unsupported("vless: flow".to_string()));
        let mut retry = Retry::new(std::time::Duration::from_secs(5));
        assert!(!retry.again(error.context("dial")).await);
    }

    #[tokio::test]
    async fn counting_stream_tracks_download_bytes() {
        let totals = Arc::new(StatsManager::new());
        let traffic = Traffic::new(totals.clone(), 0);
        let inner = tokio_test::io::Builder::new().read(b"hello world").build();
        let mut stream = CountingStream::new(inner, traffic.clone());

        let mut buf = vec![0u8; 20];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 11);
        assert_eq!((traffic.upload(), traffic.download()), (0, 11));
        // Counted for the process as it passes, not when the stream ends.
        assert_eq!((totals.upload_total(), totals.download_total()), (0, 11));
    }

    #[tokio::test]
    async fn counting_stream_tracks_upload_bytes() {
        let totals = Arc::new(StatsManager::new());
        let traffic = Traffic::new(totals.clone(), 0);
        let inner = tokio_test::io::Builder::new().write(b"outgoing").build();
        let mut stream = CountingStream::new(inner, traffic.clone());

        let n = stream.write(b"outgoing").await.unwrap();
        assert_eq!(n, 8);
        assert_eq!((traffic.upload(), traffic.download()), (8, 0));
        assert_eq!((totals.upload_total(), totals.download_total()), (8, 0));
    }

    #[tokio::test]
    async fn counting_stream_accumulates_multiple_ops() {
        let totals = Arc::new(StatsManager::new());
        let traffic = Traffic::new(totals.clone(), 0);
        let inner = tokio_test::io::Builder::new()
            .read(b"abc")
            .read(b"defgh")
            .write(b"12")
            .write(b"3456")
            .build();
        let mut stream = CountingStream::new(inner, traffic.clone());

        let mut buf = vec![0u8; 10];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 3);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 5);
        assert_eq!(stream.write(b"12").await.unwrap(), 2);
        assert_eq!(stream.write(b"3456").await.unwrap(), 4);

        assert_eq!(traffic.download(), 8); // 3 + 5
        assert_eq!(traffic.upload(), 6); // 2 + 4
        assert_eq!((totals.upload_total(), totals.download_total()), (6, 8));
    }

    #[test]
    fn connection_info_serializes_correctly() {
        let info = ConnectionInfo {
            id: Arc::from("test-id"),
            metadata: ConnectionMetadata {
                network: "tcp",
                conn_type: "tun",
                source_ip: Some("192.168.1.1".parse().unwrap()),
                destination_ip: Some("1.2.3.4".parse().unwrap()),
                source_port: 12345,
                destination_port: 443,
                inbound_ip: Some("1.2.3.4".parse().unwrap()),
                inbound_port: 7893,
                inbound_name: "DEFAULT-MIXED",
                inbound_user: "me".to_string(),
                host: "example.com".to_string(),
                dns_mode: "fake-ip",
                process: Process {
                    uid: 1000,
                    name: "curl".to_string(),
                    path: "/usr/bin/curl".to_string(),
                },
                special_proxy: String::new(),
                special_rules: "",
                remote_destination: "example.com:443".to_string(),
                dscp: 46,
                sniff_host: "example.com".to_string(),
            },
            upload: 100,
            download: 200,
            start: "2024-01-01T00:00:00Z".to_string(),
            chains: vec!["proxy-a".to_string(), "Group".to_string()],
            rule: "DOMAIN-SUFFIX".to_string(),
            rule_payload: "example.com".to_string(),
        };

        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["id"], "test-id");
        assert_eq!(json["metadata"]["network"], "tcp");
        assert_eq!(json["metadata"]["type"], "tun");
        assert_eq!(json["metadata"]["sourceIP"], "192.168.1.1");
        assert_eq!(json["metadata"]["destinationIP"], "1.2.3.4");
        assert_eq!(json["metadata"]["sourcePort"], "12345");
        assert_eq!(json["metadata"]["destinationPort"], "443");
        assert_eq!(json["metadata"]["inboundIP"], "1.2.3.4");
        assert_eq!(json["metadata"]["inboundPort"], "7893");
        assert_eq!(json["metadata"]["inboundName"], "DEFAULT-MIXED");
        assert_eq!(json["metadata"]["inboundUser"], "me");
        assert_eq!(json["metadata"]["host"], "example.com");
        assert_eq!(json["metadata"]["dnsMode"], "fake-ip");
        assert_eq!(json["metadata"]["uid"], 1000);
        assert_eq!(json["metadata"]["process"], "curl");
        assert_eq!(json["metadata"]["processPath"], "/usr/bin/curl");
        assert_eq!(json["metadata"]["specialProxy"], "");
        assert_eq!(json["metadata"]["specialRules"], "");
        assert_eq!(json["metadata"]["remoteDestination"], "example.com:443");
        assert_eq!(json["metadata"]["dscp"], 46);
        assert_eq!(json["metadata"]["sniffHost"], "example.com");
        assert_eq!(json["upload"], 100);
        assert_eq!(json["download"], 200);
        assert_eq!(json["rulePayload"], "example.com");
    }

    #[test]
    fn connection_snapshot_serializes_with_renamed_fields() {
        let snap = ConnectionSnapshot {
            download_total: 1000,
            upload_total: 500,
            connections: vec![],
            memory: 4096,
        };

        let json = serde_json::to_value(&snap).unwrap();
        assert_eq!(json["downloadTotal"], 1000);
        assert_eq!(json["uploadTotal"], 500);
        assert!(json["connections"].as_array().unwrap().is_empty());
        assert_eq!(json["memory"], 4096);
    }

    #[test]
    fn stats_manager_tracks_traffic() {
        let stats = StatsManager::new();
        stats.add_upload(100);
        stats.add_upload(50);
        stats.add_download(200);
        assert_eq!(stats.upload_total(), 150);
        assert_eq!(stats.download_total(), 200);
    }

    #[test]
    fn stats_manager_tracks_connections() {
        let stats = StatsManager::new();
        assert_eq!(stats.active_connections(), 0);
        stats.add_connection();
        stats.add_connection();
        assert_eq!(stats.active_connections(), 2);
        stats.remove_connection();
        assert_eq!(stats.active_connections(), 1);
    }

    /// Stress test: 200 concurrent bidirectional relays.
    ///
    /// Each relay transfers 8KB of data both directions simultaneously.
    /// Verifies all relays complete, no task leaks, no deadlocks.
    /// This simulates a busy router with many active TCP connections.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stress_relay_200_concurrent() {
        let num_relays = 200;
        let chunk_size = 1024;
        let chunks_per_direction = 8; // 8KB total per direction

        let mut handles = Vec::new();

        for i in 0..num_relays {
            handles.push(tokio::spawn(async move {
                let (a_client, a_server) = tokio::io::duplex(8192);
                let (b_client, b_server) = tokio::io::duplex(8192);

                let payload: Vec<u8> = (0..chunk_size).map(|j| ((i + j) % 256) as u8).collect();

                // Side A: send chunks then close write side
                let payload_a = payload.clone();
                let writer_a = tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(a_client);
                    for _ in 0..chunks_per_direction {
                        if w.write_all(&payload_a).await.is_err() {
                            break;
                        }
                    }
                    let _ = w.shutdown().await;
                    // Drain reads
                    let mut sink = vec![0u8; 4096];
                    while let Ok(n) = r.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                    }
                });

                // Side B: echo everything back then close
                let echo_b = tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(b_client);
                    let mut buf = vec![0u8; 4096];
                    loop {
                        let n = match r.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(_) => break,
                        };
                        if w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        if w.flush().await.is_err() {
                            break;
                        }
                    }
                    let _ = w.shutdown().await;
                });

                relay_bidirectional(a_server, b_server).await;
                let _ = writer_a.await;
                let _ = echo_b.await;
            }));
        }

        let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for h in handles {
                h.await.unwrap();
            }
        })
        .await;

        assert!(
            result.is_ok(),
            "200 concurrent relays (8KB each) should complete within 10s"
        );
    }

    /// A stream that keeps what it is given until it is flushed, as an
    /// encrypted one does with the end of it when its connection is full.
    struct Hoarder {
        stream: tokio::io::DuplexStream,
        kept: Vec<u8>,
    }

    impl tokio::io::AsyncRead for Hoarder {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for Hoarder {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.kept.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let this = &mut *self;
            while !this.kept.is_empty() {
                let written =
                    std::task::ready!(Pin::new(&mut this.stream).poll_write(cx, &this.kept))?;
                this.kept.drain(..written);
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    /// Regression: only a read that did not fill the buffer was followed by a
    /// flush, so the end of a request of just the wrong size never left.
    #[tokio::test]
    async fn the_end_of_a_message_is_not_held_back() {
        for size in [1, RELAY_BUF_SIZE - 1, RELAY_BUF_SIZE, 2 * RELAY_BUF_SIZE] {
            let (mut client, inbound) = tokio::io::duplex(4 * RELAY_BUF_SIZE);
            let (stream, mut server) = tokio::io::duplex(1000);
            let kept = Vec::new();
            tokio::spawn(relay_bidirectional(inbound, Hoarder { stream, kept }));
            client.write_all(&vec![7; size]).await.unwrap();
            let mut request = vec![0; size];
            let arrived = server.read_exact(&mut request);
            let arrived = tokio::time::timeout(std::time::Duration::from_secs(1), arrived).await;
            assert!(arrived.is_ok(), "{size} bytes");
        }
    }

    /// Regression: the connection to a server that keeps silent outlived the
    /// client, for as long as the kernel took to give it up.
    ///
    /// mihomo compat: common/net/sing.go Relay.
    #[tokio::test]
    async fn a_connection_that_breaks_ends_the_other_one() {
        async fn connected() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
            (client.await.unwrap(), listener.accept().await.unwrap().0)
        }
        for client_breaks in [true, false] {
            let (client, inbound) = connected().await;
            let (remote, server) = connected().await;
            let relay = tokio::spawn(relay_bidirectional(inbound, remote));
            let (broken, mut other) = match client_breaks {
                true => (client, server),
                false => (server, client),
            };
            // Reset it instead of closing it.
            socket2::SockRef::from(&broken)
                .set_linger(Some(std::time::Duration::ZERO))
                .unwrap();
            drop(broken);
            let ended = async {
                relay.await.unwrap();
                other.read(&mut [0; 1]).await
            };
            let end = tokio::time::timeout(std::time::Duration::from_secs(1), ended).await;
            assert!(matches!(end, Ok(Ok(0))), "{client_breaks}: {end:?}");
        }
    }

    /// Many servers just close the connection below TLS, which is no error to
    /// Go either (crypto/tls readRecordOrCCS).
    #[tokio::test]
    async fn a_tls_server_need_not_announce_the_end() {
        struct Answer(Option<&'static [u8]>);
        impl AsyncRead for Answer {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                let Some(data) = self.0.take() else {
                    return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                };
                buf.put_slice(data);
                Poll::Ready(Ok(()))
            }
        }
        let answer = Answer(Some(b"answer"));
        let (request, mut server) = tokio::io::duplex(100);
        let (mut client, inbound) = tokio::io::duplex(100);
        let remote = tokio::io::join(answer, request);
        tokio::spawn(relay_bidirectional(inbound, remote));
        let mut received = Vec::new();
        let answered = client.read_to_end(&mut received);
        let end = tokio::time::timeout(std::time::Duration::from_secs(1), answered).await;
        assert_eq!((end.is_ok(), &received[..]), (true, &b"answer"[..]));

        client.write_all(b"more").await.unwrap();
        let mut more = [0; 4];
        server.read_exact(&mut more).await.unwrap();
        assert_eq!(&more, b"more");
    }

    /// Stress test: relay with one side that drops immediately.
    ///
    /// Simulates connection reset / client disconnect — the relay must
    /// clean up both directions without hanging.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stress_relay_abrupt_close() {
        for _ in 0..200 {
            let (a_client, a_server) = tokio::io::duplex(4096);
            let (b_client, b_server) = tokio::io::duplex(4096);

            // Drop side A immediately — simulates client disconnect
            drop(a_client);
            // Drop side B immediately — simulates server disconnect
            drop(b_client);

            // Relay should detect both sides closed and return quickly
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                relay_bidirectional(a_server, b_server),
            )
            .await;

            assert!(result.is_ok(), "relay should handle abrupt close within 1s");
        }
    }

    /// Stress test: counting stream accuracy under high throughput.
    ///
    /// Sends 10MB through a CountingStream and verifies byte counts match exactly.
    #[tokio::test]
    async fn stress_counting_stream_accuracy() {
        let total_bytes: usize = 10 * 1024 * 1024; // 10MB
        let chunk_size = 8192;
        let num_chunks = total_bytes / chunk_size;

        let totals = Arc::new(StatsManager::new());
        let traffic = Traffic::new(totals.clone(), 0);

        // Create a duplex where we write through CountingStream and read from the other end
        let (client, server) = tokio::io::duplex(65536);
        let mut counted = CountingStream::new(client, traffic.clone());

        let reader = tokio::spawn(async move {
            let mut server = server;
            let mut total = 0usize;
            let mut buf = vec![0u8; 16384];
            loop {
                let n = match server.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                total += n;
            }
            total
        });

        // Write 10MB in chunks
        let data = vec![0xABu8; chunk_size];
        for _ in 0..num_chunks {
            counted.write_all(&data).await.unwrap();
        }
        counted.shutdown().await.unwrap();

        let received = reader.await.unwrap();

        assert_eq!(
            received, total_bytes,
            "receiver should get all {total_bytes} bytes"
        );
        assert_eq!(
            traffic.upload() as usize,
            total_bytes,
            "upload counter should match {total_bytes} bytes"
        );
        assert_eq!(totals.upload_total() as usize, total_bytes);
    }
}
