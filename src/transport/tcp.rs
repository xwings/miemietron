//! Outbound sockets: their options, and TCP connects.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, Result};
use futures_util::stream::{FuturesUnordered, StreamExt};
use parking_lot::RwLock;
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpStream, UdpSocket};

#[cfg(unix)]
use super::egress::Finder;
use crate::common::addr::is_global_unicast;
use crate::config::MiemieConfig;

/// Go's `net.KeepAliveConfig` defaults, for a setting of 0 in the config.
const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(15);
#[cfg(unix)]
const KEEP_ALIVE_PROBES: u32 = 9;

/// What a connect says that has only begun.
#[cfg(unix)]
const IN_PROGRESS: i32 = libc::EINPROGRESS;
#[cfg(windows)]
const IN_PROGRESS: i32 = windows_sys::Win32::Networking::WinSock::WSAEWOULDBLOCK;

/// The settings of the running config that apply to every socket.
///
/// mihomo compat: they are process-wide there as well (component/dialer,
/// component/keepalive): stored by hub/executor/executor.go updateGeneral at
/// config load and on every reload, changed by `PATCH /configs`.
struct Settings {
    /// `interface-name` (`dialer.DefaultInterface`).
    interface: Option<String>,
    /// `routing-mark` (`dialer.DefaultRoutingMark`). Without it no socket is
    /// marked: OpenClash's firewall rules know our traffic by its GID.
    routing_mark: Option<u32>,
    /// `tcp-concurrent`.
    tcp_concurrent: bool,
    keep_alive: KeepAlive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeepAlive {
    /// `disable-keep-alive`, inverted.
    enabled: bool,
    idle: Duration,
    interval: Duration,
}

static SETTINGS: RwLock<Settings> = RwLock::new(Settings {
    interface: None,
    routing_mark: None,
    tcp_concurrent: false,
    keep_alive: KeepAlive {
        enabled: true,
        idle: DEFAULT_KEEP_ALIVE,
        interval: DEFAULT_KEEP_ALIVE,
    },
});

/// mihomo compat: `dialer.DefaultInterfaceFinder`, set by a TUN with
/// `auto-detect-interface`. Sockets without a configured interface are bound to
/// the one it finds, so that the proxy's own traffic bypasses the TUN; this is
/// how mihomo avoids routing loops, NOT via a firewall mark on our sockets.
#[cfg(unix)]
static FINDER: parking_lot::Mutex<Option<Finder>> = parking_lot::Mutex::new(None);

/// Take the socket settings over from a config.
pub fn configure(config: &MiemieConfig) {
    *SETTINGS.write() = Settings::of(config);
}

impl Settings {
    fn of(config: &MiemieConfig) -> Self {
        let seconds = |setting: u64| match setting {
            0 => DEFAULT_KEEP_ALIVE,
            seconds => Duration::from_secs(seconds),
        };
        Self {
            interface: config.interface_name.clone().filter(|i| !i.is_empty()),
            routing_mark: config.routing_mark.filter(|mark| *mark != 0),
            tcp_concurrent: config.tcp_concurrent,
            keep_alive: KeepAlive {
                // mihomo compat: component/keepalive — never on Android.
                enabled: !config.disable_keep_alive && !cfg!(target_os = "android"),
                idle: seconds(config.keep_alive_idle),
                interval: seconds(config.keep_alive_interval),
            },
        }
    }
}

/// The `interface-name` in force.
pub fn configured_interface() -> Option<String> {
    SETTINGS.read().interface.clone()
}

/// Change `interface-name`; an empty name clears it.
pub fn set_configured_interface(name: &str) {
    SETTINGS.write().interface = (!name.is_empty()).then(|| name.to_string());
}

/// The `tcp-concurrent` in force.
pub fn tcp_concurrent() -> bool {
    SETTINGS.read().tcp_concurrent
}

/// Change `tcp-concurrent`.
pub fn set_tcp_concurrent(enabled: bool) {
    SETTINGS.write().tcp_concurrent = enabled;
}

/// From now on find out which interface leads to a destination, other than the
/// TUN called `name`. Without one there is nothing to stay clear of.
#[cfg(unix)]
pub fn bypass_tun(name: Option<&str>) {
    *FINDER.lock() = name.map(Finder::new);
}

/// The interface sockets that don't name one themselves leave through, unless
/// their destination is on a network of this machine.
///
/// mihomo compat: dialer.go dialContext — `DefaultInterface`, then the finder.
pub fn default_interface() -> Option<String> {
    let interface = configured_interface();
    #[cfg(unix)]
    let interface = interface.or_else(|| FINDER.lock().as_mut()?.default_interface());
    interface
}

/// Options for an outbound socket, set per proxy.
#[derive(Default)]
pub struct ConnectOpts {
    pub interface: Option<String>,
    pub routing_mark: Option<u32>,
    pub tfo: bool,
}

impl ConnectOpts {
    /// Build ConnectOpts from a proxy config's common fields.
    pub fn from_proxy_config(config: &crate::config::proxy::ProxyConfig) -> Self {
        Self {
            routing_mark: config.routing_mark,
            interface: config.interface_name.clone(),
            tfo: config.tfo.unwrap_or(false),
        }
    }

    /// Give a socket for traffic with `remote` its firewall mark and its
    /// interface: the proxy's own setting, else the default one.
    #[cfg(unix)]
    fn set_egress(&self, socket: &Socket, remote: IpAddr) -> io::Result<()> {
        if let Some(mark) = self.routing_mark.or(SETTINGS.read().routing_mark) {
            socket.set_mark(mark)?;
        }
        let configured = self.interface.clone().or_else(configured_interface);
        let interface = match (configured, &mut *FINDER.lock()) {
            (None, Some(finder)) => Some(finder.interface_to(remote)?),
            (configured, _) => configured,
        };
        if let Some(interface) = interface {
            socket.bind_device(Some(interface.as_bytes()))?;
        }
        Ok(())
    }

    /// mihomo compat: component/dialer/mark_nonlinux.go — a socket has no mark
    /// here, which the log says once.
    #[cfg(windows)]
    fn set_egress(&self, socket: &Socket, remote: IpAddr) -> io::Result<()> {
        static TOLD: std::sync::Once = std::sync::Once::new();
        if self.routing_mark.or(SETTINGS.read().routing_mark).is_some() {
            TOLD.call_once(|| {
                tracing::warn!("Routing mark on socket is not supported on current platform");
            });
        }
        match self.interface.clone().or_else(configured_interface) {
            Some(name) => crate::common::windows::bind_to_adapter(socket, &name, remote),
            None => Ok(()),
        }
    }
}

/// An unconnected UDP socket for traffic with `remote`.
///
/// mihomo compat: dialer.go ListenPacket — everything that speaks UDP dials
/// through it, the DNS client included, so all of it leaves through
/// `interface-name`. A local peer is not to be reached through that one.
pub fn udp_socket(remote: IpAddr, opts: &ConnectOpts) -> Result<UdpSocket> {
    Ok(bound_udp_socket(remote.is_ipv6(), remote, opts)?)
}

/// An unconnected UDP socket for traffic with `remote` first and then with
/// others, whatever their address family, and whether it is an IPv6 one. That
/// one knows IPv4 addresses as `::ffff:a.b.c.d`.
///
/// mihomo compat: Go's net.ListenPacket("udp", ""), as DIRECT calls it.
pub fn dual_stack_udp_socket(remote: IpAddr, opts: &ConnectOpts) -> Result<(UdpSocket, bool)> {
    match bound_udp_socket(true, remote, opts) {
        // There is no IPv6 on this system, or it is out of order.
        Err(_) if remote.is_ipv4() => Ok((udp_socket(remote, opts)?, false)),
        socket => Ok((socket?, true)),
    }
}

fn bound_udp_socket(is_ipv6: bool, remote: IpAddr, opts: &ConnectOpts) -> io::Result<UdpSocket> {
    let (domain, unspecified) = match is_ipv6 {
        false => (Domain::IPV4, IpAddr::from(Ipv4Addr::UNSPECIFIED)),
        true => (Domain::IPV6, IpAddr::from(Ipv6Addr::UNSPECIFIED)),
    };
    let socket = packet_socket(domain, remote, Type::DGRAM, Protocol::UDP, opts)?;
    socket.bind(&SocketAddr::new(unspecified, 0).into())?;
    UdpSocket::from_std(socket.into())
}

/// A socket for ICMP messages with `remote`: a raw one, or as `Type::DGRAM`
/// the kind that unprivileged processes may open.
///
/// mihomo compat: dialer.go ICMPControl.
#[cfg(unix)]
pub fn icmp_socket(remote: IpAddr, kind: Type) -> io::Result<UdpSocket> {
    let (domain, protocol) = match remote {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6),
    };
    let socket = packet_socket(domain, remote, kind, protocol, &ConnectOpts::default())?;
    socket.connect(&SocketAddr::new(remote, 0).into())?;
    UdpSocket::from_std(socket.into())
}

fn packet_socket(
    domain: Domain,
    remote: IpAddr,
    kind: Type,
    protocol: Protocol,
    opts: &ConnectOpts,
) -> io::Result<Socket> {
    let socket = Socket::new(domain, kind, Some(protocol))?;
    #[cfg(windows)]
    crate::common::windows::ignore_undelivered(&socket);
    if domain == Domain::IPV6 && protocol == Protocol::UDP {
        // Before the interface, which Windows takes for IPv6 alone otherwise.
        socket.set_only_v6(false)?;
    }
    if !remote.is_loopback() {
        opts.set_egress(&socket, remote)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Connect to one of `ips`, whichever way `tcp-concurrent` says.
pub async fn connect_any(ips: &[IpAddr], port: u16, opts: &ConnectOpts) -> Result<TcpStream> {
    let dial = |ip: &IpAddr| connect(SocketAddr::new(*ip, port), opts);
    dial_any(ips, tcp_concurrent(), dial).await
}

/// Dial all of `ips` at once, the first to answer wins, or those of a family
/// one after the other until one does.
///
/// mihomo compat: dialer.go parallelDialContext, dualStackDialContext and
/// serialDialContext — when all fail, every error is reported (`errors.Join`).
async fn dial_any<'a, T, F>(
    ips: &'a [IpAddr],
    at_once: bool,
    dial: impl Fn(&'a IpAddr) -> F,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    let of_family = |is_ipv4| ips.iter().filter(move |ip| ip.is_ipv4() == is_ipv4);
    let dial = |ip: &'a IpAddr| {
        let dial = dial(ip);
        async move { (ip.is_ipv4(), dial.await) }
    };
    let (mut ipv4, mut ipv6) = (of_family(true), of_family(false));
    let first = if at_once { ips.len() } else { 1 };
    let mut dials = FuturesUnordered::new();
    dials.extend(
        ipv4.by_ref()
            .take(first)
            .chain(ipv6.by_ref().take(first))
            .map(dial),
    );
    let mut errors = Vec::new();
    while let Some((is_ipv4, outcome)) = dials.next().await {
        match outcome {
            Ok(connection) => return Ok(connection),
            Err(e) => errors.push(e.to_string()),
        }
        let next = if is_ipv4 { ipv4.next() } else { ipv6.next() };
        dials.extend(next.map(dial));
    }
    Err(anyhow!(errors.join("\n")))
}

/// Create a TCP connection with the given options.
pub async fn connect(addr: SocketAddr, opts: &ConnectOpts) -> Result<TcpStream> {
    let dial = async {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        // mihomo compat: Go's net.Dialer enables TCP_NODELAY by default. Delaying
        // small TLS records here stalls REALITY and nested TLS handshakes.
        socket.set_nodelay(true)?;
        // mihomo compat: component/dialer/bind_linux.go, mark_linux.go leave
        // the sockets of loopback and link-local destinations alone.
        if is_global_unicast(&addr.ip()) {
            opts.set_egress(&socket, addr.ip())?;
        }

        // Set TCP Fast Open
        if opts.tfo {
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                // TCP_FASTOPEN_CONNECT = 30
                let fd = socket.as_raw_fd();
                let val: libc::c_int = 1;
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::IPPROTO_TCP,
                        30, // TCP_FASTOPEN_CONNECT
                        &val as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
        }

        // mihomo compat: keepalive.SetNetDialer in dialer.go. Go does not mind
        // times the system refuses.
        let _ = set_keep_alive(&socket, SETTINGS.read().keep_alive);
        socket.set_nonblocking(true)?;

        match socket.connect(&addr.into()) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(IN_PROGRESS) => {}
            Err(e) => return Err(e),
        }
        let stream = TcpStream::from_std(socket.into())?;

        // Wait for connection to complete
        stream.writable().await?;
        match stream.take_error()? {
            Some(e) => Err(e),
            None => Ok(stream),
        }
    };
    dial.await.map_err(|e| anyhow!("dial tcp {addr}: {e}"))
}

/// Give an accepted connection the options it should have.
///
/// mihomo compat: Go turns TCP_NODELAY on for accepted connections as well. The
/// end of an answer that comes in small pieces would wait for the client to
/// acknowledge the beginning, which it does after 40 ms and more. The keepalive
/// is that of keepalive.TCPKeepAlive (redir, tproxy) and inbound.Listen; without
/// it, half-dead client connections linger in /connections forever.
pub fn configure_accepted(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let _ = set_keep_alive(&SockRef::from(stream), SETTINGS.read().keep_alive);
}

fn set_keep_alive(socket: &Socket, keep_alive: KeepAlive) -> io::Result<()> {
    if !keep_alive.enabled {
        return socket.set_keepalive(false);
    }
    let probes = TcpKeepalive::new()
        .with_time(keep_alive.idle)
        .with_interval(keep_alive.interval);
    #[cfg(unix)]
    let probes = probes.with_retries(KEEP_ALIVE_PROBES);
    socket.set_tcp_keepalive(&probes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: accepted connections delayed small segments, so that the end
    /// of many an answer reached clients 40 ms late.
    #[tokio::test]
    async fn no_connection_delays_small_segments() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let outbound = connect(addr, &ConnectOpts::default()).await.unwrap();
        let (inbound, _) = listener.accept().await.unwrap();
        configure_accepted(&inbound);
        assert!(outbound.nodelay().unwrap() && inbound.nodelay().unwrap());
    }

    /// Regression: the idle time and interval reached neither DIRECT
    /// connections nor accepted ones, which kept the kernel's two hours, and a
    /// config without the options got 600 s instead of Go's 15.
    ///
    /// mihomo compat: component/keepalive — one setting for every socket.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn every_connection_gets_the_configured_keepalive() {
        let keep_alive = SETTINGS.read().keep_alive;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let outbound = connect(addr, &ConnectOpts::default()).await.unwrap();
        let (inbound, _) = listener.accept().await.unwrap();
        configure_accepted(&inbound);
        for stream in [&outbound, &inbound] {
            let socket = SockRef::from(stream);
            assert!(socket.keepalive().unwrap());
            assert_eq!(socket.keepalive_time().unwrap(), keep_alive.idle);
            assert_eq!(socket.keepalive_interval().unwrap(), keep_alive.interval);
            assert_eq!(socket.keepalive_retries().unwrap(), KEEP_ALIVE_PROBES);
        }

        let disabled = KeepAlive {
            enabled: false,
            ..keep_alive
        };
        set_keep_alive(&SockRef::from(&outbound), disabled).unwrap();
        assert!(!SockRef::from(&outbound).keepalive().unwrap());

        for (yaml, enabled, idle, interval) in [
            ("{}", true, 15, 15),
            ("{keep-alive-idle: 120}", true, 120, 15),
            ("{keep-alive-interval: 30}", true, 15, 30),
            ("{disable-keep-alive: true}", false, 15, 15),
        ] {
            let config = MiemieConfig::parse_str(yaml).unwrap();
            let settings = Settings::of(&config).keep_alive;
            assert_eq!(settings.enabled, enabled, "{yaml}");
            assert_eq!(settings.idle.as_secs(), idle, "{yaml}");
            assert_eq!(settings.interval.as_secs(), interval, "{yaml}");
        }

        // Regression: with a time the kernel does not take, over nine hours, no
        // connection was made at all.
        SETTINGS.write().keep_alive.idle = Duration::from_secs(40_000);
        let outcome = connect(addr, &ConnectOpts::default()).await;
        SETTINGS.write().keep_alive = keep_alive;
        outcome.unwrap();
    }

    /// Regression: `interface-name` was applied to loopback destinations too,
    /// so a resolver on the router itself (`nameserver: 127.0.0.1:5335`) or a
    /// local proxy could not be reached.
    ///
    /// mihomo compat: component/dialer/bind_linux.go bindControl, dialer.go
    /// listenConfig.
    #[tokio::test]
    async fn loopback_peers_are_not_reached_through_the_interface() {
        // Binding to it fails: there is no such device.
        let opts = ConnectOpts {
            interface: Some("no-such-dev0".to_string()),
            ..Default::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        connect(local, &opts).await.unwrap();
        udp_socket(local.ip(), &opts).unwrap();

        let elsewhere: SocketAddr = "192.0.2.1:9".parse().unwrap();
        connect(elsewhere, &opts).await.unwrap_err();
        udp_socket(elsewhere.ip(), &opts).unwrap_err();

        // Through that of loopback, nobody else can be reached.
        #[cfg(windows)]
        {
            let opts = ConnectOpts {
                interface: Some("Loopback Pseudo-Interface 1".to_string()),
                ..Default::default()
            };
            connect(elsewhere, &opts).await.unwrap_err();
            let ipv4 = udp_socket(elsewhere.ip(), &opts).unwrap();
            ipv4.send_to(b"x", elsewhere).await.unwrap_err();
            let (both, is_ipv6) = dual_stack_udp_socket(elsewhere.ip(), &opts).unwrap();
            assert!(is_ipv6);
            for remote in ["[::ffff:192.0.2.1]:9", "[2001:db8::1]:9"] {
                both.send_to(b"x", remote).await.unwrap_err();
            }
        }
    }

    /// mihomo compat: dialer.go parallelDialContext, dualStackDialContext and
    /// serialDialContext.
    #[tokio::test(start_paused = true)]
    async fn addresses_are_dialed_at_once_or_in_turn() {
        // 192.0.2.N answers after N seconds, 198.51.100.N refuses at once,
        // and IPv6 addresses never do either.
        let dial = |ip: &IpAddr| {
            let ip = *ip;
            async move {
                let IpAddr::V4(v4) = ip else {
                    return std::future::pending().await;
                };
                let [first, .., last] = v4.octets();
                if first == 198 {
                    return Err(anyhow!("{ip} refused"));
                }
                tokio::time::sleep(Duration::from_secs(last.into())).await;
                Ok(ip.to_string())
            }
        };
        let ips =
            |list: &[&str]| -> Vec<IpAddr> { list.iter().map(|ip| ip.parse().unwrap()).collect() };

        let mixed = ips(&["198.51.100.1", "192.0.2.9", "192.0.2.1"]);
        let started = tokio::time::Instant::now();
        assert_eq!(dial_any(&mixed, true, dial).await.unwrap(), "192.0.2.1");
        assert_eq!(started.elapsed().as_secs(), 1);
        let started = tokio::time::Instant::now();
        assert_eq!(dial_any(&mixed, false, dial).await.unwrap(), "192.0.2.9");
        assert_eq!(started.elapsed().as_secs(), 9);

        // A family that leads nowhere does not hold up the other.
        let both = ips(&["2001:db8::1", "2001:db8::2", "192.0.2.2"]);
        for at_once in [true, false] {
            assert_eq!(dial_any(&both, at_once, dial).await.unwrap(), "192.0.2.2");
        }

        let dead = ips(&["198.51.100.1", "198.51.100.2"]);
        for at_once in [true, false] {
            let err = dial_any(&dead, at_once, dial).await.unwrap_err();
            assert_eq!(
                err.to_string(),
                "198.51.100.1 refused\n198.51.100.2 refused"
            );
        }
    }
}
