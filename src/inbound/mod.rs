//! Inbound listeners: HTTP, SOCKS and both on the mixed port for clients that
//! know of the proxy, redir and TPROXY for those that do not.
//!
//! These listeners accept connections from local applications (as an
//! alternative to TUN) and hand them to the ConnectionManager for
//! rule-matching and proxying.

mod http;
#[cfg(unix)]
mod redir;
mod socks;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{bail, Result};
use ipnet::IpNet;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tracing::{debug, error, info};

use crate::common::listen;
use crate::config::MiemieConfig;
use crate::conn::{ConnectionManager, Inbound, InboundType};
use crate::transport::tcp::configure_accepted;
#[cfg(unix)]
use {crate::tun, tokio::try_join, tracing::warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Listener {
    Http,
    Socks,
    Mixed,
    Redir,
    Tproxy,
}

/// The listeners that run, each with the address it was asked for.
#[derive(Default)]
pub struct Listeners(HashMap<Listener, (SocketAddr, JoinSet<()>)>);

impl Listeners {
    /// Have the listeners `config` asks for. Connections stay, whatever
    /// happens to the listener they came through, and so does a listener that
    /// is where it should be.
    ///
    /// mihomo compat: listener/listener.go ReCreateHTTP and those after it.
    pub async fn update(&mut self, config: &MiemieConfig, conn_manager: &Arc<ConnectionManager>) {
        let mut wanted = Vec::new();
        for (listener, port) in [
            (Listener::Http, config.port),
            (Listener::Socks, config.socks_port),
            (Listener::Redir, config.redir_port),
            (Listener::Tproxy, config.tproxy_port),
            (Listener::Mixed, config.mixed_port),
        ] {
            if port == 0 {
                continue;
            }
            match listen_address(config, port) {
                Ok(addr) => wanted.push((listener, addr)),
                Err(error) => error!("Start {} server error: {error:#}", listener.label()),
            }
        }

        // What ends goes first, as another may want its port.
        let mut ended = Vec::new();
        for (listener, (addr, task)) in &mut self.0 {
            let has_failed = task.try_join_next().is_some();
            if has_failed || !wanted.contains(&(*listener, *addr)) {
                ended.push(*listener);
            }
        }
        for listener in ended {
            self.end(listener).await;
        }
        for (listener, addr) in wanted {
            self.0.entry(listener).or_insert_with(|| {
                let conn_manager = conn_manager.clone();
                let mut task = JoinSet::new();
                task.spawn(async move {
                    if let Err(error) = listener.run(addr, conn_manager).await {
                        error!("Start {} server error: {error:#}", listener.label());
                    }
                });
                (addr, task)
            });
        }
    }

    /// End a listener. Its port is free after that.
    async fn end(&mut self, listener: Listener) {
        if let Some((addr, mut task)) = self.0.remove(&listener) {
            task.shutdown().await;
            info!("{} listener at {addr} closed", listener.label());
        }
    }

    pub async fn close(&mut self) {
        for listener in self.0.keys().copied().collect::<Vec<_>>() {
            self.end(listener).await;
        }
    }
}

/// mihomo compat: listener/listener.go genAddr, and adapter/inbound/listen.go
/// preResolve, which knows no name but `localhost`.
fn listen_address(config: &MiemieConfig, port: u16) -> Result<SocketAddr> {
    let is_ip = |host: &str| host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok();
    let host = match config.bind_address.as_str() {
        _ if !config.allow_lan => "127.0.0.1",
        "*" => "",
        host if host == "localhost" || is_ip(host) => host,
        host => bail!("invalid network address: {host}:{port}"),
    };
    listen::address(&format!("{host}:{port}"))
}

/// The users a client may log in as, of whom there are none if it need not.
/// `None` turns it away.
///
/// mihomo compat: adapter/inbound/ipfilter.go and auth.go.
fn admit(config: &MiemieConfig, client: IpAddr) -> Option<&[String]> {
    let is_in = |prefixes: &[IpNet]| prefixes.iter().any(|prefix| prefix.contains(&client));
    if !is_in(&config.lan_allowed_ips) || is_in(&config.lan_disallowed_ips) {
        return None;
    }
    match is_in(&config.skip_auth_prefixes) {
        true => Some(&[]),
        false => Some(&config.authentication),
    }
}

impl Listener {
    /// What the log calls it.
    fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Socks => "SOCKS",
            Self::Mixed => "Mixed(http+socks)",
            Self::Redir => "Redir",
            Self::Tproxy => "TProxy",
        }
    }

    async fn run(self, addr: SocketAddr, conn_manager: Arc<ConnectionManager>) -> Result<()> {
        match self {
            Self::Http | Self::Socks | Self::Mixed => self.run_proxy(addr, conn_manager).await,
            #[cfg(windows)]
            Self::Redir | Self::Tproxy => bail!("not supported on current platform"),
            // mihomo compat: listener.go ReCreateRedir and ReCreateTProxy —
            // TPROXY datagrams are taken on either port.
            #[cfg(unix)]
            Self::Redir | Self::Tproxy => {
                let datagrams = async {
                    let listener = tun::run_tproxy_udp_listener(addr, conn_manager.clone());
                    if let Err(error) = listener.await {
                        warn!("Failed to start {} UDP Listener: {error}", self.label());
                    }
                    Ok(())
                };
                let conn_manager = conn_manager.clone();
                match self {
                    Self::Redir => try_join!(redir::run_redir(addr, conn_manager), datagrams)?,
                    _ => try_join!(redir::run_tproxy(addr, conn_manager), datagrams)?,
                };
                Ok(())
            }
        }
    }

    /// Accept clients that ask for a proxy.
    async fn run_proxy(self, addr: SocketAddr, conn_manager: Arc<ConnectionManager>) -> Result<()> {
        let listener = listen::tcp(addr)?;
        // mihomo compat: listener.go ReCreateSocks and ReCreateMixed — UDP on
        // the same address, without which there is no listener either.
        let datagrams = match self {
            Self::Http => None,
            _ => Some(listen::udp(addr)?),
        };
        let addr = listener.local_addr()?;
        info!("{} proxy listening at: {addr}", self.label());
        let clients = self.accept(listener, conn_manager.clone());
        match datagrams {
            Some(socket) => {
                let datagrams = socks::relay_udp(socket, addr, conn_manager);
                tokio::join!(clients, datagrams);
            }
            None => clients.await,
        }
        Ok(())
    }

    async fn accept(self, listener: TcpListener, conn_manager: Arc<ConnectionManager>) {
        loop {
            let (stream, peer) = listen::accept(&listener).await;
            configure_accepted(&stream);
            let conn_manager = conn_manager.clone();
            tokio::spawn(async move {
                if let Err(error) = self.serve(stream, peer, conn_manager).await {
                    debug!("{} connection from {peer} ended: {error:#}", self.label());
                }
            });
        }
    }

    /// Find out what the client speaks, and leave the rest to that protocol.
    async fn serve(
        self,
        stream: TcpStream,
        peer: SocketAddr,
        conn_manager: Arc<ConnectionManager>,
    ) -> Result<()> {
        let config = conn_manager.config();
        let Some(users) = admit(&config, peer.ip().to_canonical()) else {
            bail!("not allowed to connect");
        };
        let (name, speaks_http) = match self {
            Self::Http => ("DEFAULT-HTTP", true),
            Self::Mixed => ("DEFAULT-MIXED", true),
            _ => ("DEFAULT-SOCKS", false),
        };
        let address = stream.local_addr()?;
        let inbound = |kind| Inbound::new(kind, name, peer).at(address);

        let mut first = [0; 1];
        if self != Self::Http && stream.peek(&mut first).await? == 0 {
            bail!("closed before it sent anything");
        }
        match first[0] {
            socks::VERSION_4 => {
                socks::serve_v4(stream, inbound(InboundType::Socks4), users, &conn_manager).await
            }
            socks::VERSION_5 => {
                socks::serve_v5(stream, inbound(InboundType::Socks5), users, &conn_manager).await
            }
            _ if speaks_http => {
                http::serve(stream, inbound(InboundType::Http), users, conn_manager).await
            }
            version => bail!("unsupported SOCKS version: {version}"),
        }
    }
}

#[cfg(test)]
mod test_support {
    use super::*;
    use crate::conn::test_support::manager;

    /// A port on loopback with `listener` behind it and the config `yaml`,
    /// where `<port>` stands for that port.
    pub(super) async fn start(
        listener: Listener,
        yaml: &str,
    ) -> (SocketAddr, Arc<ConnectionManager>) {
        let clients = listen::tcp(([127, 0, 0, 1], 0).into()).unwrap();
        let addr = clients.local_addr().unwrap();
        let yaml = yaml.replace("<port>", &addr.port().to_string());
        let manager = Arc::new(manager(&yaml).await);
        tokio::spawn(listener.accept(clients, manager.clone()));
        (addr, manager)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::start;
    use super::*;
    use crate::common::listen::test_support::free_addr;
    use crate::conn::test_support::manager;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;
    use tokio::time::{sleep, timeout};

    fn config(yaml: &str) -> MiemieConfig {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn the_config_says_who_may_connect() {
        let everything = config("authentication: ['me:secret']\nskip-auth-prefixes: [127.0.0.0/8, 'fd00::/8']\nlan-allowed-ips: [127.0.0.1/32, 192.168.0.0/16, 'fd00::/8']\nlan-disallowed-ips: [192.168.1.0/24]\n");
        let defaults = config("authentication: ['me:secret']\n");
        // mihomo compat: config.go parseAuthentication, auth.go NewAuthenticator.
        let odd = config("authentication: ['', me, 'me:old', 'me:secret']\n");
        let no_users = config("authentication: ['', me]\n");
        let (nobody, me) = (None, ["me:secret".to_string()]);
        for (config, client, users) in [
            (&everything, "127.0.0.1", Some(&[][..])),
            (&everything, "127.0.0.2", nobody),
            (&everything, "fd00::1", Some(&[])),
            (&everything, "192.168.2.1", Some(&me)),
            (&everything, "192.168.1.1", nobody),
            (&everything, "2001:db8::1", nobody),
            (&defaults, "127.0.0.1", Some(&me)),
            (&defaults, "2001:db8::1", Some(&me)),
            (&odd, "127.0.0.3", Some(&me)),
            (&no_users, "127.0.0.4", Some(&[])),
        ] {
            assert_eq!(admit(config, client.parse().unwrap()), users, "{client}");
        }
        assert!(serde_yaml::from_str::<MiemieConfig>("lan-allowed-ips: [lan]").is_err());
    }

    /// mihomo compat: listener.go genAddr, inbound/listen.go preResolve — a
    /// `bind-address` that makes no sense does not open the port to everyone.
    #[test]
    fn listeners_are_where_the_config_wants_them() {
        for (yaml, addr) in [
            ("allow-lan: false", Some("127.0.0.1:7890")),
            ("allow-lan: true", Some("0.0.0.0:7890")),
            (
                "{allow-lan: true, bind-address: 192.0.2.1}",
                Some("192.0.2.1:7890"),
            ),
            (
                "{allow-lan: true, bind-address: '[::1]'}",
                Some("[::1]:7890"),
            ),
            (
                "{allow-lan: true, bind-address: localhost}",
                Some("127.0.0.1:7890"),
            ),
            ("{allow-lan: true, bind-address: 192.0.2.300}", None),
        ] {
            let expected = addr.map(|addr| addr.parse().unwrap());
            assert_eq!(listen_address(&config(yaml), 7890).ok(), expected, "{yaml}");
        }
    }

    /// A connection to `addr`, where somebody is about to listen.
    async fn connect(addr: SocketAddr) -> TcpStream {
        let connected = async {
            loop {
                match TcpStream::connect(addr).await {
                    Ok(client) => return client,
                    Err(_) => sleep(Duration::from_millis(5)).await,
                }
            }
        };
        let connected = timeout(Duration::from_secs(5), connected).await;
        connected.unwrap_or_else(|_| panic!("nobody listens at {addr}"))
    }

    /// The answer of whoever listens at `addr` to a client that says `hello`.
    async fn answer(addr: SocketAddr, hello: &[u8]) -> Vec<u8> {
        let mut client = connect(addr).await;
        client.write_all(hello).await.unwrap();
        let mut answer = [0; 16];
        let len = client.read(&mut answer).await.unwrap_or(0);
        answer[..len].to_vec()
    }

    /// Regression: the listeners stayed as the config of the start had them,
    /// whatever a reload or the dashboard said.
    ///
    /// mihomo compat: listener.go ReCreateHTTP and those after it.
    #[tokio::test]
    async fn listeners_move_with_the_config() {
        const SOCKS5: &[u8] = b"\x05\x01\x00";
        let manager = Arc::new(manager("rules: ['MATCH,DIRECT']").await);
        let (first, second) = (free_addr(), free_addr());
        let mut listeners = Listeners::default();
        let mixed = config(&format!("mixed-port: {}", first.port()));
        listeners.update(&mixed, &manager).await;
        assert_eq!(answer(first, SOCKS5).await, [5, 0]);

        // Clients that are there when it moves: one over TCP, one over UDP.
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = connect(first).await;
        let request = format!("CONNECT {} HTTP/1.1\r\n\r\n", server.local_addr().unwrap());
        client.write_all(request.as_bytes()).await.unwrap();
        let (mut accepted, _) = server.accept().await.unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port().to_be_bytes();
        let datagram = [&[0, 0, 0, 1, 127, 0, 0, 1][..], &port, b"x"].concat();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.send_to(&datagram, first).await.unwrap();
        let arrived = timeout(Duration::from_secs(5), echo.recv_from(&mut [0; 8])).await;
        arrived.expect("the datagram is lost").unwrap();

        // What was the mixed port is the HTTP port now, without UDP.
        let moved = format!("{{port: {}, mixed-port: {}}}", first.port(), second.port());
        listeners.update(&config(&moved), &manager).await;
        assert_eq!(answer(second, SOCKS5).await, [5, 0]);
        assert_ne!(answer(first, SOCKS5).await, [5, 0]);
        assert!(listen::udp(first).is_ok());
        client.write_all(b"still here").await.unwrap();
        accepted.read_exact(&mut [0; 10]).await.unwrap();

        listeners.close().await;
        for addr in [first, second] {
            assert!(listen::tcp(addr).is_ok() && listen::udp(addr).is_ok());
        }
    }

    #[tokio::test]
    async fn a_listener_that_failed_gets_another_chance() {
        let manager = Arc::new(manager("{}").await);
        let addr = free_addr();
        let occupied = listen::tcp(addr).unwrap();
        let mut listeners = Listeners::default();
        let http = config(&format!("port: {}", addr.port()));
        listeners.update(&http, &manager).await;
        sleep(Duration::from_millis(50)).await;
        drop(occupied);
        listeners.update(&http, &manager).await;
        connect(addr).await;
    }

    /// Regression: the port, taken from the config, was the one of the HTTP or
    /// SOCKS listener for clients of the mixed port, and there was no name.
    #[tokio::test]
    async fn rules_and_the_connection_list_know_where_a_client_came_in() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let (proxy, manager) = start(Listener::Mixed, "{port: 7890, mixed-port: <port>, rules: ['AND,((IN-PORT,<port>),(IN-NAME,DEFAULT-MIXED),(IN-TYPE,HTTPS)),DIRECT', 'MATCH,REJECT']}").await;
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let request = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let accepted = timeout(Duration::from_secs(5), server.accept()).await;
        let (mut accepted, _) = accepted.expect("goes direct").unwrap();
        client.write_all(b"x").await.unwrap();
        // It is listed before anything is relayed.
        accepted.read_exact(&mut [0; 1]).await.unwrap();
        let listed = &manager.snapshot().connections[0];
        let metadata = serde_json::to_value(&listed.metadata).unwrap();
        for (field, expected) in [
            ("type", "HTTPS"),
            ("inboundIP", "127.0.0.1"),
            ("inboundPort", &proxy.port().to_string()),
            ("inboundName", "DEFAULT-MIXED"),
            ("inboundUser", ""),
        ] {
            assert_eq!(metadata[field], expected, "{field}");
        }
    }

    /// Whether this process has the other end of the connection of `client`, and
    /// sends small segments over it at once.
    #[cfg(unix)]
    fn sends_at_once(client: SocketAddr) -> bool {
        use std::os::fd::BorrowedFd;
        let mut files = std::fs::read_dir("/proc/self/fd").unwrap();
        files.any(|file| {
            let fd = file.unwrap().file_name().into_string().unwrap();
            // SAFETY: it is only asked for its options. If another test closes
            // it in the meantime, there is no answer.
            let socket = unsafe { BorrowedFd::borrow_raw(fd.parse().unwrap()) };
            let socket = socket2::SockRef::from(&socket);
            let peer = socket.peer_addr().ok().and_then(|peer| peer.as_socket());
            peer == Some(client) && socket.nodelay().unwrap_or(false)
        })
    }

    /// Regression: the end of an answer that comes in small pieces reached the
    /// client 40 ms late.
    #[cfg(unix)]
    #[tokio::test]
    async fn clients_get_small_segments_at_once() {
        for listener in [Listener::Http, Listener::Socks, Listener::Mixed] {
            let (proxy, _manager) = start(listener, "{}").await;
            let client = TcpStream::connect(proxy).await.unwrap();
            let address = client.local_addr().unwrap();
            let configured = async {
                while !sends_at_once(address) {
                    sleep(Duration::from_millis(5)).await;
                }
            };
            let configured = timeout(Duration::from_secs(5), configured).await;
            assert!(configured.is_ok(), "{listener:?}");
        }
    }

    /// Regression: for a client of the port itself the core dialed itself, and
    /// so again for that connection, without end.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_core_is_no_client_of_its_own() {
        let manager = Arc::new(manager("rules: ['MATCH,DIRECT']").await);
        let addr = free_addr();
        tokio::spawn(Listener::Tproxy.run(addr, manager.clone()));
        let mut client = connect(addr).await;
        let end = timeout(Duration::from_secs(2), client.read(&mut [0; 1])).await;
        assert!(matches!(end, Ok(Ok(0) | Err(_))), "{end:?}");
        drop(client);

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"x", addr).await.unwrap();
        sleep(Duration::from_millis(200)).await;
        // The client's own session, which has sent the datagram on.
        assert_eq!(manager.snapshot().connections.len(), 1);
    }

    #[tokio::test]
    async fn a_port_only_speaks_its_own_protocols() {
        for (listener, hello, is_served) in [
            (Listener::Mixed, &b"\x05\x01\x00"[..], true),
            (Listener::Socks, b"\x05\x01\x00", true),
            (Listener::Socks, b"GET / HTTP/1.1\r\n\r\n", false),
            (Listener::Mixed, b"GET / HTTP/1.1\r\n\r\n", true),
            (Listener::Http, b"GET / HTTP/1.1\r\n\r\n", true),
            // Turned away before anything else.
            (Listener::Mixed, b"\x04\x01", false),
        ] {
            let allowed = if hello == b"\x04\x01" {
                "192.0.2.0/24"
            } else {
                "127.0.0.0/8"
            };
            let config = format!("lan-allowed-ips: [{allowed}]\n");
            let (proxy, _manager) = start(listener, &config).await;
            let mut client = TcpStream::connect(proxy).await.unwrap();
            client.write_all(hello).await.unwrap();
            let answer = client.read(&mut [0; 64]).await.unwrap_or(0);
            assert_eq!(answer > 0, is_served, "{listener:?} {hello:?}");
        }
    }
}
