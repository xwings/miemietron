pub mod device;
mod ping;
pub mod route;

use anyhow::Result;
use dashmap::DashMap;
use nix::sys::socket::{
    recvmsg, ControlMessageOwned, MsgFlags, SockaddrIn, SockaddrIn6, SockaddrStorage,
};
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::io::Interest;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::sleep;
use tracing::{debug, error, info};

use crate::config::{MiemieConfig, TunConfig};
use crate::conn::{
    udp::{self, UdpPacket},
    ConnectionManager, Inbound, InboundType,
};
use crate::dns::{serve_stream, ResolverProvider};
use crate::stack::engine::Stack;
use crate::stack::packet::Datagram;
use crate::stack::system;
use crate::transport::tcp;
use device::TunDevice;
use ping::Pinger;

/// How long a client may take for each query of a hijacked DNS connection
/// (mihomo component/resolver/relay.go `DefaultDnsReadTimeout`).
const DNS_QUERY_WAIT: Duration = Duration::from_secs(10);

/// The TUN of the core, for as long as the config wants one.
#[derive(Default)]
pub struct Tun {
    config: TunConfig,
    device: Weak<TunDevice>,
    task: JoinSet<()>,
}

impl Tun {
    /// Have the TUN `config` asks for, or none. One that is up stays if nothing
    /// about it changed.
    ///
    /// mihomo compat: listener/listener.go ReCreateTun.
    pub async fn update(&mut self, config: &MiemieConfig, conn_manager: &Arc<ConnectionManager>) {
        let config = settings(config);
        let has_ended = self.task.try_join_next().is_some();
        if config == self.config && !has_ended {
            return;
        }
        self.close().await;
        if config.enable {
            if let Err(error) = self.open(config, conn_manager).await {
                error!("Start TUN listening error: {error:#}");
                self.close().await;
            }
        } else {
            info!("TUN mode disabled");
            self.config = config;
        }
    }

    /// Open the device, route traffic into it if the config says so, and have
    /// a task see to what comes out of it.
    async fn open(
        &mut self,
        config: TunConfig,
        conn_manager: &Arc<ConnectionManager>,
    ) -> Result<()> {
        self.config = config.clone();
        let device = Arc::new(TunDevice::open(&config)?);
        self.device = Arc::downgrade(&device);
        info!("TUN device {} opened (MTU {})", config.device, config.mtu);

        // mihomo compat: the proxy's own outbound sockets must bypass the TUN.
        // mihomo binds them to a physical interface (dialer.DefaultInterfaceFinder),
        // not a firewall mark; an explicit `interface-name` outranks what is found.
        if config.auto_detect_interface {
            tcp::bypass_tun(Some(&config.device));
        }

        // Only set up routes when auto-route is enabled. When auto-route is false,
        // an external manager (e.g. OpenClash) directs traffic into the TUN.
        //
        // mihomo compat: the userspace stack terminates packets read directly from
        // the TUN device — it needs NO iptables REDIRECT (sing-tun installs none).
        // Loop avoidance is handled by binding outbound sockets to the physical
        // interface (auto-detect-interface), set above.
        if config.auto_route {
            route::setup_routes(&config).await?;
            info!("Auto-route configured");
        } else {
            info!("Auto-route disabled — skipping route setup (external manager expected)");
        }

        let stack = Stack::start(device, config.mtu as usize)?;
        let (device, conn_manager) = (self.device.clone(), conn_manager.clone());
        self.task.spawn(serve(stack, device, config, conn_manager));
        Ok(())
    }

    /// Take the TUN down, and its connections and routes with it.
    pub async fn close(&mut self) {
        let config = std::mem::take(&mut self.config);
        self.task.shutdown().await;
        // The device closes with the stack, which takes a moment. Until then
        // there cannot be another one of its name.
        for _ in 0..200 {
            if self.device.strong_count() == 0 {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        if config.enable {
            tcp::bypass_tun(None);
            if config.auto_route {
                route::cleanup_routes(&config).await;
            }
            info!("TUN device {} closed", config.device);
        }
    }
}

/// The TUN settings, whose address is that of the fake IPs.
///
/// mihomo compat: config.go parseTun — with /30, so that the network of the TUN
/// has none of the addresses that OpenClash redirects to a port.
fn settings(config: &MiemieConfig) -> TunConfig {
    let mut tun = config.tun.clone();
    let range = config.dns.fake_ip_range.split('/').next();
    if let Some(address) = range.filter(|address| !address.is_empty()) {
        if config.dns.enhanced_mode == "fake-ip" {
            tun.inet4_address = vec![format!("{address}/30")];
        }
    }
    tun
}

/// Parse dns-hijack entries into socket addresses.
///
/// mihomo compat (sing_tun/server.go:273-284): each entry may carry a
/// `udp://` / `tcp://` scheme (stripped) and the literal `any` (replaced with
/// `0.0.0.0`). Unparseable entries are skipped.
fn parse_dns_hijack_targets(entries: &[String]) -> Vec<SocketAddr> {
    entries
        .iter()
        .filter_map(|entry| {
            let e = entry.rsplit("://").next().unwrap_or(entry);
            let e = e.replacen("any", "0.0.0.0", 1);
            e.parse::<SocketAddr>().ok()
        })
        .collect()
}

/// Whether a destination should have its DNS hijacked to the internal resolver.
///
/// mihomo compat (sing_tun/dns.go ShouldHijackDns): match if the destination
/// equals a hijack entry, or the entry's address is unspecified and the
/// destination port is 53.
fn dns_hijack_matches(hijack: &[SocketAddr], dst: SocketAddr) -> bool {
    hijack
        .iter()
        .any(|h| *h == dst || (h.ip().is_unspecified() && dst.port() == 53))
}

/// Hand what the userspace stack makes of the packets to the
/// ConnectionManager, the resolver (`dns-hijack`) or the pinger.
///
/// mihomo compat: what `stack: gvisor` does. "system" and "mixed" leave TCP to
/// the kernel there; here it ends in the same userspace stack, which makes no
/// difference to the tunnel.
async fn serve(
    mut stack: Stack,
    tun: Weak<TunDevice>,
    config: TunConfig,
    conn_manager: Arc<ConnectionManager>,
) {
    // The TUN outlives reloads: this asks for the resolver of the moment.
    let dns: ResolverProvider = {
        let conn_manager = conn_manager.clone();
        Arc::new(move || conn_manager.dns_resolver())
    };
    let pinger = Arc::new(Pinger::new(&config, dns.clone(), tun.clone()));
    // mihomo compat: the tunnel's NAT table — one UDP session per client
    // socket, whatever it sends to.
    let udp_nat: Arc<DashMap<SocketAddr, mpsc::Sender<UdpPacket>>> = Arc::new(DashMap::new());

    // dns-hijack: destinations matching an entry are answered by the internal
    // resolver in-stack, both TCP and UDP (mihomo sing_tun/dns.go ShouldHijackDns).
    let hijack = Arc::new(parse_dns_hijack_targets(&config.dns_hijack));
    if !hijack.is_empty() {
        info!("TUN dns-hijack active for: {:?}", hijack);
    }

    info!(
        "TUN {} ready — {} stack, in userspace",
        config.device,
        config.stack.to_lowercase()
    );

    loop {
        tokio::select! {
            tcp = stack.connections.recv() => {
                let Some(stream) = tcp else {
                    error!("TUN stack: no more connections");
                    break;
                };
                let src = stream.src;
                let dst = stream.dst;
                let cm = conn_manager.clone();
                let dns = dns.clone();
                let hijack = hijack.clone();
                tokio::spawn(async move {
                    if dns_hijack_matches(&hijack, dst) {
                        debug!("[DNS] hijack tcp:{}", dst);
                        let served = serve_stream(stream, || dns(), DNS_QUERY_WAIT, DNS_QUERY_WAIT);
                        if let Err(e) = served.await {
                            debug!("DNS hijack tcp:{} error: {}", dst, e);
                        }
                        return;
                    }
                    // mihomo compat: sing-tun's gVisor connections have the
                    // destination for their local address.
                    let inbound = Inbound::new(InboundType::Tun, "DEFAULT-TUN", src).at(dst);
                    if let Err(e) = cm.handle_tcp(inbound, dst.into(), stream).await {
                        debug!("TUN TCP {} -> {} error: {}", src, dst, e);
                    }
                });
            }
            udp = stack.datagrams.recv() => {
                let Some(packet) = udp else {
                    error!("TUN stack: no more datagrams");
                    break;
                };
                if dns_hijack_matches(&hijack, packet.dst) {
                    let dns = dns.clone();
                    let tun = tun.clone();
                    tokio::spawn(async move {
                        handle_hijacked_dns_udp(packet, &dns, &tun).await;
                    });
                    continue;
                }
                let src = packet.src;
                let queued = udp::enqueue(&udp_nat, src, UdpPacket::new(packet.dst, packet.data));
                let Some((tx, rx)) = queued else {
                    continue;
                };
                let cm = conn_manager.clone();
                let nat = udp_nat.clone();
                let tun = tun.clone();
                let inbound = Inbound::new(InboundType::Tun, "DEFAULT-TUN", src);
                tokio::spawn(async move {
                    let session = cm.handle_udp(inbound, rx, |data, from| {
                        let datagram = Datagram { src: from, dst: src, data };
                        deliver(&tun, datagram.into_packet());
                        std::future::ready(Ok(()))
                    });
                    if let Err(e) = session.await {
                        debug!("TUN UDP session {} error: {}", src, e);
                    }
                    nat.remove_if(&src, |_, existing| existing.same_channel(&tx));
                });
            }
            ping = stack.pings.recv() => {
                let Some(request) = ping else {
                    error!("TUN stack: no more pings");
                    break;
                };
                pinger.send(request);
            }
        }
    }
}

/// Write a packet for a client. Like anywhere else on its way it may get
/// lost: when no packet can hold what was to be sent, or the TUN takes none or
/// is gone.
fn deliver(tun: &Weak<TunDevice>, packet: Option<Vec<u8>>) {
    let Some(packet) = packet else {
        debug!("TUN: nothing the client could receive, dropped");
        return;
    };
    let Some(tun) = tun.upgrade() else {
        return;
    };
    if let Err(e) = tun.write(&packet) {
        debug!("TUN write error: {e}");
    }
}

/// Answer a hijacked DNS-over-UDP query from the internal resolver, back
/// from the address it was sent to.
///
/// mihomo compat: `resolver.RelayDnsPacket` serves from the resolver of the
/// running config — the one a reload swapped in, asked for per query.
async fn handle_hijacked_dns_udp(packet: Datagram, dns: &ResolverProvider, tun: &Weak<TunDevice>) {
    debug!("[DNS] hijack udp:{} from {}", packet.dst, packet.src);
    let reply_limit = Some(crate::dns::SAFE_DNS_PACKET_SIZE);
    if let Some(resp) = crate::dns::process_dns_query(&packet.data, &dns(), reply_limit).await {
        let answer = Datagram {
            src: packet.dst,
            dst: packet.src,
            data: resp,
        };
        deliver(tun, answer.into_packet());
    }
}

/// What is known of a datagram that TPROXY brought.
#[derive(Debug, PartialEq)]
struct Redirected {
    len: usize,
    source: SocketAddr,
    target: SocketAddr,
    dscp: u8,
}

/// Receive a datagram with the addresses it came from and was sent to. TPROXY
/// leaves the latter as it was, and the kernel tells it in a control message.
///
/// mihomo compat: listener/tproxy/udp_linux.go getOrigDst and getDSCP.
fn recvmsg_orig_dst(fd: RawFd, buf: &mut [u8]) -> io::Result<Redirected> {
    let mut control = nix::cmsg_space!(libc::sockaddr_in6, libc::c_int);
    let mut data = [IoSliceMut::new(buf)];
    let datagram = recvmsg(fd, &mut data, Some(&mut control), MsgFlags::empty())?;
    let mut target = None;
    let mut dscp = 0;
    for message in datagram.cmsgs()? {
        match message {
            ControlMessageOwned::Ipv4OrigDstAddr(addr) => target = Some(ipv4(addr.into())),
            ControlMessageOwned::Ipv6OrigDstAddr(addr) => target = Some(ipv6(addr.into())),
            ControlMessageOwned::Ipv4Tos(tos) => dscp = tos >> 2,
            ControlMessageOwned::Ipv6TClass(class) => dscp = class as u8 >> 2,
            _ => {}
        }
    }
    let source = datagram.address.and_then(|addr: SockaddrStorage| {
        let v4 = addr.as_sockaddr_in().copied().map(ipv4);
        v4.or_else(|| addr.as_sockaddr_in6().copied().map(ipv6))
    });
    let source = source.ok_or_else(|| io::Error::other("a datagram from nowhere"))?;
    let target = target.ok_or_else(|| io::Error::other("no original destination"))?;
    Ok(Redirected {
        len: datagram.bytes,
        source,
        target,
        dscp,
    })
}

fn ipv4(addr: SockaddrIn) -> SocketAddr {
    SocketAddrV4::from(addr).into()
}

/// An IPv4-mapped address stands for the IPv4 one.
fn ipv6(addr: SockaddrIn6) -> SocketAddr {
    let addr = SocketAddrV6::from(addr);
    match addr.ip().to_ipv4_mapped() {
        Some(ip) => (ip, addr.port()).into(),
        None => addr.into(),
    }
}

/// Wait for a datagram and receive it, see [`recvmsg_orig_dst`].
async fn recv_orig_dst(
    socket: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<Redirected> {
    let fd = socket.as_raw_fd();
    // Only this tells tokio when there is nothing left to receive. A loop
    // around `readable()` never sleeps again after the first datagram.
    socket
        .async_io(Interest::READABLE, || recvmsg_orig_dst(fd, buf))
        .await
}

/// UDP relay for TPROXY'd datagrams.
///
/// Uses `recvmsg` with `IP_RECVORIGDSTADDR` to recover the original
/// destination. Every client socket gets one session (mihomo's NAT table);
/// replies go back through sockets bound to the address they come from.
///
/// It runs on `tproxy-port` and `redir-port`, independently of the TUN device.
pub async fn run_tproxy_udp_listener(
    addr: SocketAddr,
    conn_manager: Arc<ConnectionManager>,
) -> Result<()> {
    let socket = system::create_udp_tproxy_socket(addr)?;
    let addr = socket.local_addr()?;

    let nat_table: Arc<DashMap<SocketAddr, mpsc::Sender<UdpPacket>>> = Arc::new(DashMap::new());

    let mut buf = vec![0u8; 65535];

    loop {
        let datagram = match recv_orig_dst(&socket, &mut buf).await {
            Ok(v) => v,
            Err(e) => {
                debug!("UDP recvmsg error: {}", e);
                continue;
            }
        };

        let src_addr = datagram.source;
        let packet = UdpPacket::new(datagram.target, buf[..datagram.len].to_vec());
        let Some((tx, rx)) = udp::enqueue(&nat_table, src_addr, packet) else {
            continue;
        };
        let nat = nat_table.clone();
        let cm = conn_manager.clone();
        let mut inbound = Inbound::new(InboundType::Tproxy, "DEFAULT-TPROXY", src_addr).at(addr);
        inbound.dscp = datagram.dscp;
        tokio::spawn(async move {
            let local = LocalConns::new(src_addr, tx.clone());
            let session = cm.handle_udp(inbound, rx, |data, from| {
                let local = &local;
                async move { local.write_back(from, &data).await }
            });
            if let Err(error) = session.await {
                debug!("UDP session {} error: {}", src_addr, error);
            }
            nat.remove_if(&src_addr, |_, existing| existing.same_channel(&tx));
        });
    }
}

/// The sockets one TPROXY client is answered through, one per address it is
/// answered from.
///
/// mihomo compat: listener/tproxy/packet.go `createOrGetLocalConn` — a
/// socket is bound (transparently) to the remote address and connected to
/// the client, kept for the life of the NAT entry, and read as well: once it
/// exists the kernel hands it the client's datagrams for that remote instead
/// of the TPROXY listener.
struct LocalConns {
    client: SocketAddr,
    session: mpsc::Sender<UdpPacket>,
    conns: tokio::sync::Mutex<std::collections::HashMap<SocketAddr, LocalConn>>,
}

struct LocalConn {
    socket: Arc<tokio::net::UdpSocket>,
    reader: tokio::task::JoinHandle<()>,
}

impl Drop for LocalConn {
    fn drop(&mut self) {
        debug!(
            "Closing TProxy local conn... rAddr={:?}",
            self.socket.local_addr().ok()
        );
        self.reader.abort();
    }
}

impl LocalConns {
    fn new(client: SocketAddr, session: mpsc::Sender<UdpPacket>) -> Self {
        Self {
            client,
            session,
            conns: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Send `data` to the client as coming from `from`.
    async fn write_back(&self, from: SocketAddr, data: &[u8]) -> Result<()> {
        let socket = {
            let mut conns = self.conns.lock().await;
            match conns.get(&from) {
                Some(conn) => conn.socket.clone(),
                None => {
                    let socket = match dial_transparent_udp(from, self.client) {
                        Ok(socket) => Arc::new(socket),
                        Err(e) => {
                            error!(
                                "listenLocalConn failed with error: {}, packet loss (rAddr={} lAddr={})",
                                e, from, self.client
                            );
                            return Err(e.into());
                        }
                    };
                    debug!(
                        "TProxy listenLocalConn rAddr={} lAddr={}",
                        from, self.client
                    );
                    let reader =
                        tokio::spawn(read_local_conn(socket.clone(), from, self.session.clone()));
                    conns.insert(
                        from,
                        LocalConn {
                            socket: socket.clone(),
                            reader,
                        },
                    );
                    socket
                }
            }
        };
        socket.send(data).await?;
        Ok(())
    }
}

/// Feed what the client sends to `remote` through a local conn into its
/// session.
async fn read_local_conn(
    socket: Arc<tokio::net::UdpSocket>,
    remote: SocketAddr,
    session: mpsc::Sender<UdpPacket>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        match socket.recv(&mut buf).await {
            // A full queue drops the datagram, as on the listener.
            Ok(n) => {
                let _ = session.try_send(UdpPacket::new(remote, buf[..n].to_vec()));
            }
            // An ICMP error surfacing on the connected socket is not the end
            // of it; anything else is.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
            Err(e) => {
                debug!("TProxy local conn listener exit.. rAddr={}: {}", remote, e);
                break;
            }
        }
    }
}

/// A UDP socket bound to the non-local `from` and connected to `to`.
///
/// mihomo compat: listener/tproxy/udp_linux.go `dialUDP` — SO_REUSEADDR and
/// IP_TRANSPARENT, and no SO_MARK: OpenClash routes its own mark to `lo`,
/// which a marked reply would follow instead of reaching the client.
fn dial_transparent_udp(
    from: SocketAddr,
    to: SocketAddr,
) -> std::io::Result<tokio::net::UdpSocket> {
    let (domain, level, option) = if from.is_ipv4() && to.is_ipv4() {
        (socket2::Domain::IPV4, libc::SOL_IP, libc::IP_TRANSPARENT)
    } else {
        (
            socket2::Domain::IPV6,
            libc::SOL_IPV6,
            libc::IPV6_TRANSPARENT,
        )
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    system::set_flag(&sock, level, option)?;
    sock.bind(&socket2::SockAddr::from(from))?;
    sock.connect(&socket2::SockAddr::from(to))?;
    sock.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(sock.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Regression: from the first datagram on the TPROXY listener spun, which
    /// took a CPU and stopped the timers of the runtime.
    #[test]
    fn the_tproxy_listener_sleeps_between_datagrams() {
        let (result, received) = std::sync::mpsc::channel();
        // A runtime of its own: one that is stuck cannot be left any more.
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let any = "0.0.0.0:0".parse().unwrap();
                let listener = system::create_udp_tproxy_socket(any).unwrap();
                let port = listener.local_addr().unwrap().port();
                let mut buf = [0; 16];
                // Clients of both address families, and only of theirs.
                for ip in ["127.0.0.1", "::1"] {
                    let target = SocketAddr::new(ip.parse().unwrap(), port);
                    let client = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
                    // Regression: the class of service was not looked at. The
                    // lowest two bits are not part of it.
                    let options = socket2::SockRef::from(&client);
                    for (traffic_class, dscp) in [(0, 0), (0xb9, 46)] {
                        match target.is_ipv4() {
                            true => options.set_tos(traffic_class).unwrap(),
                            false => options.set_tclass_v6(traffic_class).unwrap(),
                        }
                        client.send_to(b"hello", target).await.unwrap();
                        let datagram = recv_orig_dst(&listener, &mut buf).await.unwrap();
                        let expected = Redirected {
                            len: b"hello".len(),
                            source: client.local_addr().unwrap(),
                            target,
                            dscp,
                        };
                        assert_eq!(datagram, expected);
                        assert_eq!(&buf[..datagram.len], b"hello");
                    }
                }

                let next = recv_orig_dst(&listener, &mut buf);
                let next = tokio::time::timeout(Duration::from_millis(50), next).await;
                result.send(next.is_err()).unwrap();
            });
        });
        assert_eq!(received.recv_timeout(Duration::from_secs(5)), Ok(true));
    }
}
