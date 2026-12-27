//! UDP sessions.
//!
//! mihomo compat: tunnel.go `handleUDPConn` + tunnel/connection.go. There is
//! one session per client socket (the NAT table is keyed by the packet's
//! local address). Its first datagram is sniffed, matched against the rules
//! and dialed; every later datagram, whatever its destination, leaves through
//! the same outbound packet connection, and replies go back to the client
//! from the address they came from.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::sync::{mpsc, watch};
use tokio::time::{timeout, timeout_at, Instant};
use tracing::{debug, warn};

use super::destination::Destination;
use super::{
    detect_process, flow_of, format_dial_error, is_loading, log_connection, resolve_route,
    rule_metadata, ConnectionInfo, ConnectionManager, Inbound, Retry, Tracked, Traffic,
};
use crate::common::addr::Address;
use crate::dns::DnsResolver;
use crate::proxy::{OutboundHandler, OutboundPacketConn};
use crate::rules::RuleMetadata;
use crate::sniffer::{quic::QuicSniffer, Protocol, SniffAttempt};

/// mihomo compat: tunnel.go `senderCapacity` — datagrams a session may have
/// waiting; one that finds the queue full is dropped.
pub const UDP_QUEUE_SIZE: usize = 128;
/// mihomo compat: tunnel.go `udpTimeout` — a session with nothing sent or
/// received for this long ends.
pub const UDP_TIMEOUT: Duration = Duration::from_secs(60);
/// mihomo compat: `C.DefaultUDPTimeout`, the budget for dialing the outbound.
const UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the end of a session may take to reach a server.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SNIFF_BYTES: usize = 256 * 1024;
const MAX_SNIFF_PACKETS: usize = 64;
// mihomo compat: component/sniffer/quic_sniffer.go quicWaitConn.
const QUIC_WAIT: Duration = Duration::from_secs(3);

/// A datagram as the client addressed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacket {
    pub dst: SocketAddr,
    /// The name the client gave instead of an address (SOCKS5 domain
    /// target); `dst` then carries the port and an unspecified IP.
    pub host: Option<String>,
    pub data: Vec<u8>,
}

impl UdpPacket {
    pub fn new(dst: SocketAddr, data: Vec<u8>) -> Self {
        Self {
            dst,
            host: None,
            data,
        }
    }
}

/// Queue `packet` for the session of `key`, creating the queue when there is
/// none. Returns the new queue's ends when a session has to be started for
/// it. A full queue drops the datagram; a closed one is replaced without
/// losing the datagram.
pub fn enqueue<K: Eq + Hash, P>(
    sessions: &dashmap::DashMap<K, mpsc::Sender<P>>,
    key: K,
    packet: P,
) -> Option<(mpsc::Sender<P>, mpsc::Receiver<P>)> {
    let create = |packet| {
        let (tx, rx) = mpsc::channel(UDP_QUEUE_SIZE);
        let _ = tx.try_send(packet);
        (tx, rx)
    };
    match sessions.entry(key) {
        dashmap::mapref::entry::Entry::Occupied(mut entry) => match entry.get().try_send(packet) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => None,
            Err(mpsc::error::TrySendError::Closed(packet)) => {
                let (tx, rx) = create(packet);
                entry.insert(tx.clone());
                Some((tx, rx))
            }
        },
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            let (tx, rx) = create(packet);
            entry.insert(tx.clone());
            Some((tx, rx))
        }
    }
}

struct SniffedPackets {
    packets: Vec<UdpPacket>,
    host: Option<String>,
}

/// mihomo compat: quic_sniffer.go `quicPacketSender` — every datagram of the
/// client socket feeds the sniffer until it has an answer or gives up.
async fn sniff_packets(first: UdpPacket, rx: &mut mpsc::Receiver<UdpPacket>) -> SniffedPackets {
    let deadline = Instant::now() + QUIC_WAIT;
    let mut sniffer = QuicSniffer::new();
    let mut bytes = first.data.len();
    let mut packets = vec![first];
    let host = loop {
        match sniffer.sniff(&packets.last().unwrap().data) {
            SniffAttempt::Found(host) => break Some(host),
            SniffAttempt::Fail => break None,
            SniffAttempt::NeedMore(_) => {}
        }
        if packets.len() >= MAX_SNIFF_PACKETS || bytes >= MAX_SNIFF_BYTES {
            break None;
        }
        match timeout_at(deadline, rx.recv()).await {
            Ok(Some(packet)) => {
                bytes += packet.data.len();
                packets.push(packet);
            }
            _ => break None,
        }
    };
    SniffedPackets { packets, host }
}

/// Where the destinations a client socket addresses really go, and back.
///
/// mihomo compat: tunnel/connection.go `packetSender` — `originToTarget`
/// keyed by the metadata's host-or-address, `targetToOrigin` for the reply
/// path, each record written only while it is missing.
struct Targets {
    dns: Arc<DnsResolver>,
    handler: Arc<dyn OutboundHandler>,
    map: parking_lot::Mutex<Mapping>,
    /// The first datagram's target, for a reply that names no address.
    first: SocketAddr,
}

#[derive(Default)]
struct Mapping {
    origin_to_target: HashMap<String, IpAddr>,
    target_to_origin: HashMap<IpAddr, IpAddr>,
}

/// mihomo compat: `metadata.String()` — the host, else the address.
fn origin_key(packet: &UdpPacket) -> String {
    match &packet.host {
        Some(host) => host.clone(),
        None => packet.dst.ip().to_string(),
    }
}

/// The address a datagram was sent to, if the client gave one.
fn origin_ip(packet: &UdpPacket) -> Option<IpAddr> {
    packet.host.is_none().then(|| packet.dst.ip())
}

impl Targets {
    fn new(
        dns: Arc<DnsResolver>,
        handler: Arc<dyn OutboundHandler>,
        first: &UdpPacket,
        target: IpAddr,
    ) -> Self {
        let targets = Self {
            dns,
            handler,
            map: parking_lot::Mutex::new(Mapping::default()),
            first: SocketAddr::new(target, first.dst.port()),
        };
        targets.add(first, target);
        targets
    }

    fn add(&self, packet: &UdpPacket, target: IpAddr) {
        let mut map = self.map.lock();
        map.origin_to_target
            .entry(origin_key(packet))
            .or_insert(target);
        if let Some(origin) = origin_ip(packet) {
            map.target_to_origin.entry(target).or_insert(origin);
        }
    }

    /// Where `packet` goes. The rules have had their say with the session's
    /// first datagram.
    ///
    /// mihomo compat: `processPacket` — a destination seen before goes where
    /// it went before.
    async fn target_of(&self, packet: &UdpPacket) -> Result<SocketAddr> {
        let known = self
            .map
            .lock()
            .origin_to_target
            .get(&origin_key(packet))
            .copied();
        if let Some(ip) = known {
            return Ok(SocketAddr::new(ip, packet.dst.port()));
        }
        let mut destination = Destination::new(packet.dst, packet.host.clone());
        destination.recover_host(&self.dns)?;
        let target = destination
            .datagram_target(self.handler.as_ref(), &self.dns)
            .await?;
        self.add(packet, target.ip());
        Ok(target)
    }

    /// mihomo compat: `RestoreReadFrom` — a reply from an address a
    /// destination was mapped to is shown as coming from that destination.
    fn restore(&self, from: SocketAddr) -> SocketAddr {
        let ip = from.ip().to_canonical();
        let ip = self
            .map
            .lock()
            .target_to_origin
            .get(&ip)
            .copied()
            .unwrap_or(ip);
        SocketAddr::new(ip, from.port())
    }
}

impl ConnectionManager {
    /// Run the session of one client socket: sniff, route and dial with its
    /// first datagram, then relay until it has been idle for [`UDP_TIMEOUT`],
    /// the outbound fails, or `rx` closes. `reply` delivers a datagram to the
    /// client as coming from the given address.
    pub async fn handle_udp<F, Fut>(
        &self,
        inbound: Inbound,
        mut rx: mpsc::Receiver<UdpPacket>,
        reply: F,
    ) -> Result<()>
    where
        F: Fn(Vec<u8>, SocketAddr) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let src = inbound.src;
        let Some(first) = rx.recv().await else {
            return Ok(());
        };
        // One generation of the components serves the whole session.
        let policy = self.app.sniffer();
        let dns = self.app.dns_resolver();
        let rules = self.app.rule_engine();
        let proxies = self.app.proxy_manager();
        if is_loading(&rules, &proxies) {
            return Ok(());
        }
        let runtime = self.app.runtime_config.read().clone();

        // mihomo compat: tunnel.go handleUDPConn — the sniffer gets the
        // destination as the client gave it. The name behind the address is
        // recovered after it, only that there is one is checked now.
        let mut destination = Destination::new(first.dst, first.host.clone());
        destination.clone().recover_host(&dns)?;
        let replace = policy
            .replaces(Protocol::Quic, destination.port)
            .filter(|_| runtime.sniffing)
            .filter(|_| destination.wants_sniffing(inbound.src_ip(), &policy));
        let packets = if let Some(replace) = replace {
            let sniffed = sniff_packets(first, &mut rx).await;
            if let Some(host) = sniffed.host.filter(|host| policy.accepts(host)) {
                debug!(
                    "[Sniffer] Sniff UDP [{}]-->[{}] success, domain [{}]",
                    src, destination, host
                );
                destination.sniffed(host, replace);
            }
            sniffed.packets
        } else {
            vec![first]
        };
        destination.recover_host(&dns)?;
        destination.apply_hosts(&dns);

        let process = detect_process(&runtime, &rules, "udp", src).await;
        let metadata = RuleMetadata {
            process: process.clone(),
            ..rule_metadata("udp", &inbound, &destination)
        };
        let route = resolve_route(
            &rules,
            &proxies,
            &dns,
            metadata,
            &mut destination,
            &runtime.mode,
        )
        .await;

        // mihomo compat: `retry(ctx, proxy.ListenPacketContext, logMetadataErr)`
        // under DefaultUDPTimeout. Each attempt goes through the rule's target
        // again, so the groups on the way select afresh, are touched, and
        // hear about a failure.
        let mut retry = Retry::new(UDP_DIAL_TIMEOUT);
        let (outbound, path, target) = loop {
            let Some(remaining) = retry.remaining() else {
                return Err(retry.into_error());
            };
            let flow = flow_of(&inbound, &destination);
            let path = proxies.resolve_action_path(&route.action, &flow)?;
            path.touch();
            let dialed = timeout(remaining, async {
                let target = destination
                    .datagram_target(path.handler.as_ref(), &dns)
                    .await?;
                let outbound = path
                    .handler
                    .connect_datagram_from(Some(src), &Address::ip(target), dns.clone())
                    .await?;
                Ok((outbound, target))
            })
            .await;
            let error = match dialed {
                Ok(Ok((outbound, target))) => break (outbound, path, target),
                Ok(Err(error)) => error,
                Err(_elapsed) => anyhow!("context deadline exceeded"),
            };
            // A session that works is not reported to the groups.
            path.on_dial_failed("udp", &error);
            warn!(
                "{}",
                format_dial_error("UDP", &route, src, &destination, &error)
            );
            if !retry.again(error).await {
                return Err(retry.into_error());
            }
        };

        // mihomo compat: statistic.NewUDPTracker — the session is listed in
        // /connections and counted like a TCP connection.
        let mut info = ConnectionInfo::new("udp", &inbound, &destination, &route, path.chains());
        info.metadata.destination_ip = Some(target.ip());
        info.metadata.remote_destination = target.to_string();
        info.metadata.process = process;
        log_connection(src, &destination, &runtime.mode, &route, &info);
        let mut tracked = Tracked::new(self, info);

        let targets = Targets::new(dns, path.handler, &packets[0], target.ip());
        let outbound: Arc<dyn OutboundPacketConn> = Arc::from(outbound);
        let result = tokio::select! {
            result = relay_packets(outbound.as_ref(), &targets, packets, &mut rx, &tracked.traffic, reply) => result,
            // Closed through the controller.
            _ = &mut tracked.closer => Ok(()),
        };
        // The client's next datagram begins a new session, whether this server
        // still listens to a farewell or not.
        drop((rx, tracked));
        let _ = timeout(CLOSE_TIMEOUT, outbound.close()).await;
        result
    }
}

async fn relay_packets<F, Fut>(
    outbound: &dyn OutboundPacketConn,
    targets: &Targets,
    packets: Vec<UdpPacket>,
    rx: &mut mpsc::Receiver<UdpPacket>,
    traffic: &Traffic,
    reply: F,
) -> Result<()>
where
    F: Fn(Vec<u8>, SocketAddr) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let (activity, mut last_activity) = watch::channel(Instant::now());
    let forward = async {
        let mut sniffed = packets.into_iter();
        loop {
            let packet = match sniffed.next() {
                Some(packet) => packet,
                None => match rx.recv().await {
                    Some(packet) => packet,
                    None => break,
                },
            };
            let target = match targets.target_of(&packet).await {
                Ok(target) => target,
                Err(error) => {
                    warn!("[UDP] Resolve Ip error: {}", error);
                    continue;
                }
            };
            // mihomo compat: processPacket drops handleUDPToRemote's error;
            // only a write that worked pushes the idle deadline out.
            match outbound.send_to(&packet.data, &Address::ip(target)).await {
                Ok(_) => {
                    traffic.uploaded(packet.data.len() as u64);
                    activity.send_replace(Instant::now());
                }
                Err(error) => debug!("UDP write to {} failed: {}", target, error),
            }
        }
    };
    let reverse = async {
        let mut buf = vec![0; 65535];
        loop {
            let (len, from) = outbound.recv_from(&mut buf).await?;
            activity.send_replace(Instant::now());
            traffic.downloaded(len as u64);
            let from = match from {
                Address::Ip(from) => from,
                other => {
                    warn!(
                        "server return a [{}] which isn't a UDP address, force replace to ({}), \
                         this may be caused by a wrongly implemented server",
                        other, targets.first
                    );
                    targets.first
                }
            };
            reply(buf[..len].to_vec(), targets.restore(from)).await?;
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    };
    let idle = async {
        loop {
            let deadline = *last_activity.borrow_and_update() + UDP_TIMEOUT;
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                changed = last_activity.changed() => if changed.is_err() { break },
            }
        }
    };
    // Poll both directions even while replaying the buffered Initial packets.
    // Waiting for a write before reading can deadlock UDP-over-stream peers
    // whose response fills their transport before they consume another packet.
    tokio::select! {
        _ = forward => Ok(()),
        result = reverse => result,
        _ = idle => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{client, manager};
    use super::super::InboundType;
    use super::*;
    use crate::proxy::direct::DirectOutbound;
    use crate::sniffer::quic::test_support::initial_fragments;
    use crate::transport::tls;
    use tokio::net::{TcpListener, UdpSocket};

    /// The queue feeding a session, the replies it delivers, and its task.
    type Session = (
        mpsc::Sender<UdpPacket>,
        mpsc::Receiver<(Vec<u8>, SocketAddr)>,
        tokio::task::JoinHandle<Result<()>>,
    );

    /// A session of `cm` for a client socket.
    fn session(cm: ConnectionManager) -> Session {
        session_of(cm, client(InboundType::Tun))
    }

    fn session_of(cm: ConnectionManager, inbound: Inbound) -> Session {
        let (tx, rx) = mpsc::channel(UDP_QUEUE_SIZE);
        let (reply_tx, reply_rx) = mpsc::channel(16);
        let task = tokio::spawn(async move {
            cm.handle_udp(inbound, rx, |data, from| {
                let tx = reply_tx.clone();
                async move {
                    tx.send((data, from)).await?;
                    Ok(())
                }
            })
            .await
        });
        (tx, reply_rx, task)
    }

    async fn within<T>(what: impl Future<Output = T>) -> T {
        timeout(Duration::from_secs(2), what).await.unwrap()
    }

    #[tokio::test]
    async fn fragmented_quic_routes_by_sni_and_replays_every_packet_in_order() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let cm = manager(&format!(
            "hosts: {{quic.example.com: 127.0.0.1}}\nsniffer:\n  enable: true\n  sniff: {{QUIC: {{ports: [{port}]}}}}\nrules: ['IP-CIDR,203.0.113.0/24,REJECT,no-resolve', 'DOMAIN,quic.example.com,DIRECT', 'MATCH,REJECT']\n"
        )).await;
        let dst: SocketAddr = format!("203.0.113.1:{port}").parse().unwrap();
        let mut packets = initial_fragments("quic.example.com");
        packets.reverse(); // UDP fragments can arrive in either order.
        let expected = packets.clone();
        let (tx, mut replies, task) = session(cm);
        for packet in packets {
            tx.send(UdpPacket::new(dst, packet)).await.unwrap();
        }
        let mut buf = [0; 2048];
        let mut from = None;
        for packet in expected {
            let (len, peer) = within(sink.recv_from(&mut buf)).await.unwrap();
            assert_eq!(&buf[..len], &packet);
            from = Some(peer);
        }
        sink.send_to(b"response", from.unwrap()).await.unwrap();
        // The answer is shown as coming from the address the client wrote
        // to, not the one the sniffed name resolved to.
        assert_eq!(
            within(replies.recv()).await.unwrap(),
            (b"response".to_vec(), dst)
        );
        // Later client packets use the same routed flow without sniffing.
        tx.send(UdpPacket::new(dst, b"application".to_vec()))
            .await
            .unwrap();
        let (len, _) = within(sink.recv_from(&mut buf)).await.unwrap();
        assert_eq!(&buf[..len], b"application");
        task.abort();
    }

    /// mihomo compat: dispatcher.go replaceDomain, metadata.go RuleHost — the
    /// sniffed name counts for domain rules whatever `override-destination`
    /// says, which decides about the destination alone.
    ///
    /// This used to expect "Match" in every case, and got it because no case
    /// sniffed: without `ports` only port 443 is looked at.
    #[tokio::test]
    async fn quic_override_and_skip_domain_control_routing() {
        for (policy, rule, sniff_host) in [
            ("override-destination: false", "Domain", "quic.example.com"),
            ("skip-domain: ['+.example.com']", "Match", ""),
            ("parse-pure-ip: false", "Match", ""),
            ("skip-src-address: [127.0.0.0/24]", "Match", ""),
        ] {
            let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = sink.local_addr().unwrap().port();
            let cm = Arc::new(manager(&format!(
                "sniffer:\n  enable: true\n  {policy}\n  sniff: {{QUIC: {{ports: [{port}]}}}}\nrules: ['DOMAIN,quic.example.com,DIRECT', 'MATCH,DIRECT']\n"
            )).await);
            let (tx, rx) = mpsc::channel(UDP_QUEUE_SIZE);
            for packet in initial_fragments("quic.example.com") {
                tx.send(UdpPacket::new(
                    format!("127.0.0.1:{port}").parse().unwrap(),
                    packet,
                ))
                .await
                .unwrap();
            }
            let running = cm.clone();
            let task = tokio::spawn(async move {
                let client = client(InboundType::Socks5);
                running
                    .handle_udp(client, rx, |_, _| async { Ok(()) })
                    .await
            });
            // The sniffed name must not have become the destination.
            let mut buf = [0; 2048];
            within(sink.recv_from(&mut buf)).await.unwrap();
            let listed = cm.snapshot().connections;
            assert_eq!(listed.len(), 1, "{policy}");
            assert_eq!(listed[0].rule, rule, "{policy}");
            assert_eq!(listed[0].metadata.host, "", "{policy}");
            assert_eq!(listed[0].metadata.sniff_host, sniff_host, "{policy}");
            task.abort();
        }
    }

    /// See `clients_are_turned_away_until_the_first_lists_are_there` for TCP.
    #[tokio::test]
    async fn datagrams_are_dropped_until_the_first_lists_are_there() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cm = manager("rule-providers: {names: {type: http, url: 'http://127.0.0.1:1/', path: names, behavior: domain}}\nrules: ['MATCH,DIRECT']\n").await;
        let (tx, _replies, task) = session(cm);
        let packet = UdpPacket::new(sink.local_addr().unwrap(), b"hello".to_vec());
        tx.send(packet).await.unwrap();
        within(task).await.unwrap().unwrap();
        assert!(sink.try_recv(&mut [0; 16]).is_err());
    }

    /// mihomo compat: tunnel.go resolveMetadata `FindProcess`, for datagrams
    /// like for connections.
    #[tokio::test]
    async fn process_rules_match_datagrams() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let this = std::env::current_exe().unwrap();
        let this = this.file_name().unwrap().to_string_lossy();
        let cm = manager(&format!(
            "rules: ['PROCESS-NAME,{this},DIRECT', 'MATCH,REJECT']\n"
        ))
        .await;
        let inbound = Inbound::new(InboundType::Tun, "test", client.local_addr().unwrap());
        let (tx, _replies, task) = session_of(cm, inbound);
        let packet = UdpPacket::new(sink.local_addr().unwrap(), b"hello".to_vec());
        tx.send(packet).await.unwrap();
        within(sink.recv_from(&mut [0; 16])).await.unwrap();
        task.abort();
    }

    /// mihomo compat: tunnel.go match() skips a rule whose outbound has no UDP.
    /// REJECT has, so a group set to it must not let datagrams on to the next
    /// rules.
    #[tokio::test]
    async fn a_group_set_to_reject_rejects_datagrams() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cm = manager("proxy-groups: [{name: Ads, type: select, proxies: [REJECT]}]\nrules: ['IP-CIDR,127.0.0.0/8,Ads', 'MATCH,DIRECT']\n").await;
        let (tx, _replies, task) = session(cm);
        let packet = UdpPacket::new(sink.local_addr().unwrap(), b"hello".to_vec());
        tx.send(packet).await.unwrap();
        assert!(within(task).await.unwrap().is_err());
        assert!(sink.try_recv(&mut [0; 16]).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn incomplete_quic_times_out_and_replays_original_datagram() {
        let (tx, mut rx) = mpsc::channel(UDP_QUEUE_SIZE);
        let first = UdpPacket::new(
            "203.0.113.1:443".parse().unwrap(),
            initial_fragments("quic.example.com").remove(0),
        );
        let started = Instant::now();
        let sniffed = sniff_packets(first.clone(), &mut rx).await;
        assert!(started.elapsed() >= QUIC_WAIT);
        assert!(started.elapsed() < QUIC_WAIT + Duration::from_secs(1));
        assert!(sniffed.host.is_none());
        assert_eq!(sniffed.packets, vec![first]);
        drop(tx);
    }

    #[tokio::test]
    async fn non_quic_fails_immediately_and_bounded_collection_keeps_originals() {
        let dst: SocketAddr = "203.0.113.1:443".parse().unwrap();
        let (tx, mut rx) = mpsc::channel(UDP_QUEUE_SIZE);
        let query = UdpPacket::new(dst, b"DNS query".to_vec());
        let sniffed = timeout(
            Duration::from_millis(100),
            sniff_packets(query.clone(), &mut rx),
        )
        .await
        .unwrap();
        assert!(sniffed.host.is_none());
        assert_eq!(sniffed.packets, vec![query]);
        let first = UdpPacket::new(dst, initial_fragments("quic.example.com").remove(0));
        let copies = first.clone();
        let sender = tokio::spawn(async move {
            for _ in 1..MAX_SNIFF_PACKETS {
                if tx.send(copies.clone()).await.is_err() {
                    break;
                }
            }
        });
        let sniffed = timeout(
            Duration::from_secs(1),
            sniff_packets(first.clone(), &mut rx),
        )
        .await
        .unwrap();
        assert!(sniffed.host.is_none());
        assert_eq!(sniffed.packets.len(), MAX_SNIFF_PACKETS);
        assert!(sniffed.packets.iter().all(|packet| packet == &first));
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn one_session_serves_every_destination_of_a_client_socket() {
        // mihomo's NAT table is keyed by the client socket: one outbound
        // packet conn, used for whatever the socket sends to, and open to
        // whoever answers it.
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cm = manager("rules: ['MATCH,DIRECT']\n").await;
        let (tx, mut replies, task) = session(cm);
        let mut buf = [0; 64];

        tx.send(UdpPacket::new(a.local_addr().unwrap(), b"to a".to_vec()))
            .await
            .unwrap();
        let (len, outbound) = within(a.recv_from(&mut buf)).await.unwrap();
        assert_eq!(&buf[..len], b"to a");

        tx.send(UdpPacket::new(b.local_addr().unwrap(), b"to b".to_vec()))
            .await
            .unwrap();
        let (len, same_outbound) = within(b.recv_from(&mut buf)).await.unwrap();
        assert_eq!(&buf[..len], b"to b");
        assert_eq!(same_outbound, outbound);

        // Each reply names where it came from, including a peer the client
        // never wrote to.
        for peer in [&b, &a, &stranger] {
            peer.send_to(b"hello", outbound).await.unwrap();
            assert_eq!(
                within(replies.recv()).await.unwrap(),
                (b"hello".to_vec(), peer.local_addr().unwrap())
            );
        }
        task.abort();
    }

    #[tokio::test]
    async fn a_session_is_listed_and_counted_while_it_runs() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cm = Arc::new(manager("rules: ['MATCH,DIRECT']\n").await);
        let (tx, rx) = mpsc::channel(UDP_QUEUE_SIZE);
        let (reply_tx, mut replies) = mpsc::channel(1);
        let running = cm.clone();
        let task = tokio::spawn(async move {
            running
                .handle_udp(client(InboundType::Tproxy), rx, |data, _| {
                    let tx = reply_tx.clone();
                    async move {
                        tx.send(data).await?;
                        Ok(())
                    }
                })
                .await
        });
        tx.send(UdpPacket::new(sink.local_addr().unwrap(), vec![7; 100]))
            .await
            .unwrap();
        let mut buf = [0; 128];
        let (_, outbound) = within(sink.recv_from(&mut buf)).await.unwrap();
        sink.send_to(&[9; 40], outbound).await.unwrap();
        within(replies.recv()).await.unwrap();

        let snapshot = cm.snapshot();
        assert_eq!(snapshot.connections.len(), 1);
        let listed = &snapshot.connections[0];
        assert_eq!(listed.metadata.network, "udp");
        assert_eq!(listed.metadata.conn_type, "TProxy");
        assert_eq!(listed.chains, vec!["DIRECT".to_string()]);
        assert_eq!((listed.upload, listed.download), (100, 40));
        // The process totals move with the session, not at its end.
        assert_eq!((snapshot.upload_total, snapshot.download_total), (100, 40));

        // Closing it through the controller ends the session.
        assert!(cm.close_connection(&listed.id));
        within(task).await.unwrap().unwrap();
        assert!(cm.snapshot().connections.is_empty());
    }

    /// Regression: the end of a session waited for a server that takes nothing
    /// anymore, without a limit, and what the client sent was still queued for
    /// that session.
    #[tokio::test]
    async fn a_dead_server_does_not_keep_the_client() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (stream, _) = server.accept().await.unwrap();
            let _never_read = tls::test_support::acceptor(&[]).accept(stream).await;
            std::future::pending::<()>().await;
        });
        let cm = Arc::new(manager(&format!(
            "proxies: [{{name: node, type: vless, server: 127.0.0.1, port: {port}, uuid: 11111111-2222-3333-4444-555555555555, udp: true, tls: true, skip-cert-verify: true}}]\nrules: ['MATCH,node']\n"
        )).await);
        let (tx, rx) = mpsc::channel(UDP_QUEUE_SIZE);
        let running = cm.clone();
        let task = tokio::spawn(async move {
            let client = client(InboundType::Tun);
            running
                .handle_udp(client, rx, |_, _| async { Ok(()) })
                .await
        });
        // More than there is room for on the way.
        let packet = UdpPacket::new("192.0.2.1:9".parse().unwrap(), vec![0; 60_000]);
        let patience = Duration::from_millis(300);
        let is_listed = || !cm.snapshot().connections.is_empty();
        within(async {
            while timeout(patience, tx.send(packet.clone())).await.is_ok() || !is_listed() {}
        })
        .await;

        assert!(cm.close_connection(&cm.snapshot().connections[0].id));
        within(tx.closed()).await;
        assert!(cm.snapshot().connections.is_empty());
        tokio::time::pause(); // No need to really wait for the rest.
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn replies_from_a_mapped_target_show_the_address_the_client_used() {
        let cm = manager("mode: rule\n").await;
        let fake: SocketAddr = "198.18.0.7:443".parse().unwrap();
        let real: IpAddr = "203.0.113.9".parse().unwrap();
        let targets = Targets::new(
            cm.app.dns_resolver(),
            Arc::new(DirectOutbound::default()),
            &UdpPacket::new(fake, Vec::new()),
            real,
        );
        assert_eq!(
            targets
                .target_of(&UdpPacket::new(fake, Vec::new()))
                .await
                .unwrap(),
            SocketAddr::new(real, 443)
        );
        // Another port of the same destination goes to the same address.
        let other_port = UdpPacket::new("198.18.0.7:8443".parse().unwrap(), Vec::new());
        assert_eq!(
            targets.target_of(&other_port).await.unwrap(),
            SocketAddr::new(real, 8443)
        );
        assert_eq!(targets.restore(SocketAddr::new(real, 443)), fake);
        // An IPv4-mapped source is the IPv4 address.
        assert_eq!(
            targets.restore("[::ffff:203.0.113.9]:443".parse().unwrap()),
            fake
        );
        // Anyone else is who they are.
        let stranger: SocketAddr = "192.0.2.1:5000".parse().unwrap();
        assert_eq!(targets.restore(stranger), stranger);

        // A destination given by name has no address to restore: its
        // replies carry the resolved one.
        let named = UdpPacket {
            dst: "0.0.0.0:53".parse().unwrap(),
            host: Some("dns.example".to_string()),
            data: Vec::new(),
        };
        let resolved: IpAddr = "192.0.2.53".parse().unwrap();
        targets.add(&named, resolved);
        assert_eq!(
            targets.target_of(&named).await.unwrap(),
            SocketAddr::new(resolved, 53)
        );
        assert_eq!(
            targets.restore(SocketAddr::new(resolved, 53)),
            SocketAddr::new(resolved, 53)
        );
    }

    #[tokio::test]
    async fn buffered_udp_writes_and_replies_progress_under_backpressure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Backpressured {
            responses: tokio::sync::Notify,
            reads: AtomicUsize,
            writes: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl OutboundPacketConn for Backpressured {
            async fn send_to(&self, data: &[u8], _: &Address) -> Result<usize> {
                // A peer can consume another request only once its response
                // has been read. This models bounded duplex stream buffers.
                self.responses.notified().await;
                self.writes.fetch_add(1, Ordering::SeqCst);
                Ok(data.len())
            }
            async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Address)> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.responses.notify_one();
                tokio::task::yield_now().await;
                buf[0] = 1;
                Ok((1, Address::ip("127.0.0.1:443".parse().unwrap())))
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }
        let outbound = Backpressured {
            responses: tokio::sync::Notify::new(),
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
        };
        let cm = manager("mode: rule\n").await;
        let dst: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let packet = |byte: u8| UdpPacket::new(dst, vec![byte]);
        let handler = Arc::new(DirectOutbound::default());
        let targets = Targets::new(cm.app.dns_resolver(), handler, &packet(1), dst.ip());
        let traffic = Traffic::new(cm.app.stats.clone(), 0);
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(packet(3)).await.unwrap();
        drop(tx);
        timeout(
            Duration::from_secs(1),
            relay_packets(
                &outbound,
                &targets,
                vec![packet(1), packet(2)],
                &mut rx,
                &traffic,
                |_, _| async { Ok(()) },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(outbound.writes.load(Ordering::SeqCst), 3);
        assert!(outbound.reads.load(Ordering::SeqCst) >= 3);
        assert_eq!(traffic.upload(), 3);
    }

    #[tokio::test]
    async fn a_failed_write_does_not_end_the_session() {
        // tunnel/connection.go processPacket: `_ = handleUDPToRemote(...)`.
        struct Flaky {
            sent: parking_lot::Mutex<Vec<Vec<u8>>>,
        }
        #[async_trait::async_trait]
        impl OutboundPacketConn for Flaky {
            async fn send_to(&self, data: &[u8], _: &Address) -> Result<usize> {
                if data == b"lost" {
                    return Err(anyhow!("network unreachable"));
                }
                self.sent.lock().push(data.to_vec());
                Ok(data.len())
            }
            async fn recv_from(&self, _: &mut [u8]) -> Result<(usize, Address)> {
                std::future::pending().await
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }
        let outbound = Flaky {
            sent: parking_lot::Mutex::new(Vec::new()),
        };
        let cm = manager("mode: rule\n").await;
        let dst: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let packet = |data: &[u8]| UdpPacket::new(dst, data.to_vec());
        let targets = Targets::new(
            cm.app.dns_resolver(),
            Arc::new(DirectOutbound::default()),
            &packet(b""),
            dst.ip(),
        );
        let traffic = Traffic::new(cm.app.stats.clone(), 0);
        let (tx, mut rx) = mpsc::channel(4);
        tx.send(packet(b"second")).await.unwrap();
        drop(tx);
        relay_packets(
            &outbound,
            &targets,
            vec![packet(b"first"), packet(b"lost")],
            &mut rx,
            &traffic,
            |_, _| async { Ok(()) },
        )
        .await
        .unwrap();
        assert_eq!(
            *outbound.sent.lock(),
            vec![b"first".to_vec(), b"second".to_vec()]
        );
        assert_eq!(traffic.upload(), 11);
    }
}
