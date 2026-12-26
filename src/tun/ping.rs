//! The pings of the TUN's clients.
//!
//! mihomo compat: listener/sing_tun/prepare.go and sing-tun's ping package. A
//! ping goes out DIRECT, whatever the rules say, so that the client measures
//! the way to the host and not the way to us.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use dashmap::DashMap;
use ipnet::IpNet;
use socket2::Type;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use super::deliver;
use super::device::TunDevice;
use crate::config::TunConfig;
use crate::conn::udp::enqueue;
use crate::dns::ResolverProvider;
use crate::stack::packet::{self, Echo, Packet, HOP_LIMIT};
use crate::transport::tcp::icmp_socket;

/// mihomo compat: `sing.ICMPTimeout` — a session without a message for this
/// long ends, unless `icmp-timeout` says otherwise.
const TIMEOUT: Duration = Duration::from_secs(10);
/// mihomo compat: sing-tun NewDirectRouteMapping. Each session has a socket.
const MAX_SESSIONS: usize = 1024;
/// mihomo compat: sing-tun `maxICMPPacketSize`.
const MAX_PACKET_SIZE: usize = 2048;

/// The client, the host and the identifier of the pings of one program.
type Session = (IpAddr, IpAddr, u16);

/// Sends the pings of clients on and brings the replies back.
pub struct Pinger {
    forwarding: bool,
    timeout: Duration,
    /// The networks the TUN itself has an address in.
    own: Vec<IpNet>,
    dns: ResolverProvider,
    tun: Weak<TunDevice>,
    sessions: DashMap<Session, mpsc::Sender<Echo>>,
}

impl Pinger {
    pub fn new(config: &TunConfig, dns: ResolverProvider, tun: Weak<TunDevice>) -> Self {
        let addresses = config.inet4_address.iter().chain(&config.inet6_address);
        Self {
            forwarding: !config.disable_icmp_forwarding,
            timeout: match config.icmp_timeout {
                0 => TIMEOUT,
                seconds => Duration::from_secs(seconds),
            },
            own: addresses.filter_map(|a| a.parse().ok()).collect(),
            dns,
            tun,
            sessions: DashMap::new(),
        }
    }

    /// Take a ping from a client. One too many is lost.
    pub fn send(self: &Arc<Self>, request: Echo) {
        let session = (request.src, request.dst, request.identifier());
        if self.sessions.len() >= MAX_SESSIONS && !self.sessions.contains_key(&session) {
            return;
        }
        let Some((tx, rx)) = enqueue(&self.sessions, session, request) else {
            return;
        };
        let pinger = self.clone();
        tokio::spawn(async move {
            pinger.serve(session, rx).await;
            pinger
                .sessions
                .remove_if(&session, |_, existing| existing.same_channel(&tx));
        });
    }

    async fn serve(&self, session: Session, mut requests: mpsc::Receiver<Echo>) {
        let (client, host, identifier) = session;
        let (from, to) = (SocketAddr::new(client, 0), SocketAddr::new(host, 0));
        let socket = if self.answers_for(host) {
            info!("[ICMP] icmp {from} --> {to} using fake ping echo");
            None
        } else {
            info!("[ICMP] icmp {from} --> {to} using DIRECT");
            match PingSocket::connect(host) {
                Ok(socket) => Some(socket),
                Err(e) => {
                    warn!("[ICMP] failed to connect to {to}: {e}");
                    // mihomo compat: the client gets an answer all the same.
                    // Its next ping is a new attempt.
                    while let Ok(request) = requests.try_recv() {
                        deliver(&self.tun, request.into_reply().into_packet());
                    }
                    return;
                }
            }
        };

        let mut buf = [0; MAX_PACKET_SIZE];
        loop {
            let reply = async {
                match &socket {
                    Some(socket) => socket.recv(&mut buf).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                request = timeout(self.timeout, requests.recv()) => match (request, &socket) {
                    (Ok(Some(request)), Some(socket)) => socket.send(request).await,
                    (Ok(Some(request)), None) => {
                        deliver(&self.tun, request.into_reply().into_packet());
                    }
                    _ => return,
                },
                reply = reply => match reply {
                    Ok(mut reply) => {
                        reply.dst = client;
                        reply.set_identifier(identifier);
                        deliver(&self.tun, reply.into_packet());
                    }
                    Err(e) => {
                        debug!("[ICMP] {from} --> {to}: {e}");
                        return;
                    }
                },
            }
        }
    }

    /// Whether we have to answer the pings to `host`.
    fn answers_for(&self, host: IpAddr) -> bool {
        !self.forwarding
            || self.own.iter().any(|network| network.contains(&host))
            || (self.dns)().is_fake_ip(&host)
    }
}

/// A socket for pinging one host.
struct PingSocket {
    socket: UdpSocket,
    host: IpAddr,
    /// It hands us whole IP packets.
    with_header: bool,
    /// What tells our pings from those of everyone else on this machine.
    identifier: u16,
}

impl PingSocket {
    /// mihomo compat: sing-tun ping.ConnectDestination — a raw socket, or
    /// where that is not allowed one for unprivileged processes.
    fn connect(host: IpAddr) -> io::Result<Self> {
        match icmp_socket(host, Type::RAW) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                let socket = icmp_socket(host, Type::DGRAM)?;
                Ok(Self {
                    // The kernel writes it into every message.
                    identifier: socket.local_addr()?.port(),
                    socket,
                    host,
                    with_header: false,
                })
            }
            socket => Ok(Self {
                socket: socket?,
                host,
                with_header: host.is_ipv4(),
                identifier: rand::random(),
            }),
        }
    }

    /// mihomo compat: a failure is not reported to the client, which finds
    /// that there is no reply.
    async fn send(&self, mut request: Echo) {
        request.set_identifier(self.identifier);
        if let Err(e) = self.socket.send(request.message()).await {
            debug!("[ICMP] ping to {}: {e}", self.host);
        }
    }

    /// Wait for a reply to one of our pings.
    async fn recv(&self, buf: &mut [u8]) -> io::Result<Echo> {
        loop {
            let len = self.socket.recv(buf).await?;
            let echo = if self.with_header {
                match packet::parse(&buf[..len]) {
                    Some(Packet::Echo(echo)) => Some(echo),
                    _ => None,
                }
            } else {
                Echo::new(self.host, self.host, HOP_LIMIT, &buf[..len])
            };
            match echo {
                Some(echo) if !echo.is_request() && echo.identifier() == self.identifier => {
                    return Ok(echo)
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsResolver;
    use std::os::unix::net::UnixDatagram;

    const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 100));
    /// Kept in an answer from us; the kernel starts its own at 64.
    const HOP_LIMIT_OF_CLIENT: u8 = 57;

    /// A pinger with fake IPs from 198.18.0.0/16, its TUN, and the other end of
    /// that.
    async fn pinger(tun_config: &str) -> (Arc<Pinger>, Arc<TunDevice>, UnixDatagram) {
        let dns = "{enable: true, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/16}";
        let dns = serde_yaml::from_str(dns).unwrap();
        let dns = Arc::new(DnsResolver::new(&dns).await.unwrap());
        let (tun, wire) = TunDevice::mock();
        wire.set_nonblocking(true).unwrap();
        let config = serde_yaml::from_str(tun_config).unwrap();
        let tun = Arc::new(tun);
        let pinger = Pinger::new(&config, Arc::new(move || dns.clone()), Arc::downgrade(&tun));
        (Arc::new(pinger), tun, wire)
    }

    fn ping(host: &str, identifier: u16) -> Echo {
        let host: IpAddr = host.parse().unwrap();
        let request = if host.is_ipv4() { 8 } else { 128 };
        let message = [request, 0, 0, 0, 0, 0, 0, 9, b'h', b'i'];
        let mut ping = Echo::new(CLIENT, host, HOP_LIMIT_OF_CLIENT, &message).unwrap();
        ping.set_identifier(identifier);
        ping
    }

    /// The reply that arrives at the client.
    async fn reply(wire: &UnixDatagram) -> Echo {
        let mut buf = [0; 100];
        let received = async {
            loop {
                match wire.recv(&mut buf) {
                    Ok(len) => return len,
                    Err(_) => tokio::time::sleep(Duration::from_millis(1)).await,
                }
            }
        };
        let len = timeout(Duration::from_secs(5), received).await.unwrap();
        match packet::parse(&buf[..len]) {
            Some(Packet::Echo(echo)) => echo,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn some_pings_are_answered_here() {
        for (tun, host) in [
            ("{}", "198.18.0.2"),
            ("{}", "198.18.7.7"),
            ("{disable-icmp-forwarding: true}", "127.0.0.1"),
        ] {
            let (pinger, _tun, wire) = pinger(tun).await;
            pinger.send(ping(host, 5));
            let mut expected = ping(host, 5).into_reply();
            assert_eq!(reply(&wire).await, expected);
            expected = ping(host, 6).into_reply();
            pinger.send(ping(host, 6));
            assert_eq!(reply(&wire).await, expected);
        }
    }

    #[tokio::test]
    async fn other_pings_reach_their_host() {
        if PingSocket::connect("127.0.0.1".parse().unwrap()).is_err() {
            eprintln!("skipped: this process may not open an ICMP socket");
            return;
        }
        let (pinger, _tun, wire) = pinger("{}").await;
        for identifier in [5, 6, 5] {
            pinger.send(ping("127.0.0.1", identifier));
            let reply = reply(&wire).await;
            assert_eq!(reply, {
                let mut expected = ping("127.0.0.1", identifier).into_reply();
                expected.hop_limit = 64;
                expected
            });
        }
        assert_eq!(pinger.sessions.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn sessions_are_limited_and_end() {
        for (tun, idle) in [
            ("{disable-icmp-forwarding: true}", TIMEOUT),
            (
                "{disable-icmp-forwarding: true, icmp-timeout: 40}",
                TIMEOUT * 4,
            ),
        ] {
            let (pinger, _tun, _wire) = pinger(tun).await;
            for identifier in 0..MAX_SESSIONS as u16 + 10 {
                pinger.send(ping("8.8.8.8", identifier));
            }
            assert_eq!(pinger.sessions.len(), MAX_SESSIONS);
            tokio::time::sleep(idle / 2).await;
            pinger.send(ping("8.8.8.8", 0));
            tokio::time::sleep(idle * 3 / 4).await;
            assert_eq!(pinger.sessions.len(), 1, "the one still in use");
            tokio::time::sleep(idle).await;
            assert!(pinger.sessions.is_empty());
        }
    }
}
