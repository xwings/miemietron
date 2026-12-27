//! Sockets to listen on.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;
#[cfg(unix)]
use std::{
    io::{IoSlice, IoSliceMut},
    os::fd::AsRawFd,
};

use anyhow::{anyhow, Result};
#[cfg(unix)]
use nix::sys::socket::{
    recvmsg, sendmsg, setsockopt, sockopt, ControlMessage, ControlMessageOwned, MsgFlags,
    SockaddrStorage,
};
use socket2::{Domain, Socket, Type};
#[cfg(unix)]
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::sleep;
use tracing::warn;

/// How many connections may wait to be accepted.
const BACKLOG: i32 = 1024;
/// How long to wait before asking again a system that can take no connection.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The address `text` stands for, which is a host and a port, or a port after a
/// colon for all addresses of the system.
pub fn address(text: &str) -> Result<SocketAddr> {
    let addrs: Vec<SocketAddr> = match text.strip_prefix(':') {
        Some(port) => port
            .parse()
            .map(|port| (Ipv4Addr::UNSPECIFIED, port).into())
            .into_iter()
            .collect(),
        None => text.to_socket_addrs().into_iter().flatten().collect(),
    };
    // mihomo compat: of a name, Go's net.Listen takes the first IPv4 address.
    let preferred = addrs.iter().find(|addr| addr.is_ipv4()).or(addrs.first());
    let addr = preferred.ok_or_else(|| anyhow!("invalid network address: {text}"))?;
    Ok(*addr)
}

pub fn tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind(addr, Type::STREAM)?;
    socket.listen(BACKLOG)?;
    TcpListener::from_std(socket.into())
}

/// The next client of `listener`.
///
/// mihomo compat: net/http Server.Serve — when the system has no file or memory
/// left, that passes, and until then it says so at once whenever it is asked.
pub async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(client) => return client,
            Err(e) => match e.kind() {
                // The client has left, for which Windows has a name of its own.
                io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset => {}
                _ => {
                    warn!("accept error: {e}");
                    sleep(ACCEPT_PAUSE).await;
                }
            },
        }
    }
}

pub fn udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::from_std(bind(addr, Type::DGRAM)?.into())
}

/// A socket bound to `addr`. A wildcard address, the IPv4 one as well, stands
/// for all addresses of both families where the system has IPv6. IPv4 clients
/// then show up with IPv4-mapped addresses.
///
/// mihomo compat: Go's net/ipsock_posix.go favoriteAddrFamily.
fn bind(mut addr: SocketAddr, kind: Type) -> io::Result<Socket> {
    let dual_stack = match addr.ip().is_unspecified() {
        true => Socket::new(Domain::IPV6, kind, None).ok(),
        false => None,
    };
    let socket = match dual_stack {
        Some(socket) => {
            socket.set_only_v6(false)?;
            addr.set_ip(Ipv6Addr::UNSPECIFIED.into());
            socket
        }
        None => Socket::new(Domain::for_address(addr), kind, None)?,
    };
    // Connections of the process before this one may still linger. On Windows
    // they do not matter, and this would let other programs take the port.
    #[cfg(unix)]
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    #[cfg(windows)]
    if kind == Type::DGRAM {
        super::windows::ignore_undelivered(&socket);
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

/// A UDP socket whose replies leave from the address the client asked. The
/// kernel would take the one that the route to the client prefers, and what
/// comes from another address than the one asked is dropped by the client, or
/// by the NAT that redirected its query to us.
///
/// mihomo compat: github.com/miekg/dns udp.go `correctSource`, and udp_windows.go,
/// where the system does choose.
pub struct UdpServer(UdpSocket);

/// Who sent a datagram, and the address it was sent to.
#[cfg(unix)]
pub struct Exchange {
    client: SockaddrStorage,
    asked: Option<Asked>,
}

/// Who sent a datagram.
#[cfg(windows)]
pub type Exchange = SocketAddr;

#[cfg(unix)]
enum Asked {
    V4(libc::in_pktinfo),
    /// Also of an IPv4 client, if the socket serves both families.
    V6(libc::in6_pktinfo),
}

impl UdpServer {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        Self::new(udp(addr)?)
    }

    fn new(socket: UdpSocket) -> io::Result<Self> {
        #[cfg(unix)]
        match socket.local_addr()? {
            SocketAddr::V4(_) => setsockopt(&socket, sockopt::Ipv4PacketInfo, &true)?,
            SocketAddr::V6(_) => setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?,
        }
        Ok(Self(socket))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    #[cfg(windows)]
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Exchange)> {
        self.0.recv_from(buf).await
    }

    #[cfg(windows)]
    pub async fn reply(&self, data: &[u8], to: &Exchange) -> io::Result<()> {
        self.0.send_to(data, to).await.map(|_| ())
    }

    #[cfg(unix)]
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Exchange)> {
        let receive = || {
            let mut control = nix::cmsg_space!(libc::in6_pktinfo);
            let mut data = [IoSliceMut::new(buf)];
            let fd = self.0.as_raw_fd();
            let datagram = recvmsg(fd, &mut data, Some(&mut control), MsgFlags::empty())?;
            let asked = datagram.cmsgs()?.find_map(|message| match message {
                ControlMessageOwned::Ipv4PacketInfo(info) => Some(Asked::V4(libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ..info
                })),
                ControlMessageOwned::Ipv6PacketInfo(info) => Some(Asked::V6(libc::in6_pktinfo {
                    ipi6_ifindex: 0,
                    ..info
                })),
                _ => None,
            });
            let client = datagram.address.ok_or(io::ErrorKind::InvalidData)?;
            Ok((datagram.bytes, Exchange { client, asked }))
        };
        self.0.async_io(Interest::READABLE, receive).await
    }

    #[cfg(unix)]
    pub async fn reply(&self, data: &[u8], to: &Exchange) -> io::Result<()> {
        let source = to.asked.as_ref().map(|asked| match asked {
            Asked::V4(info) => ControlMessage::Ipv4PacketInfo(info),
            Asked::V6(info) => ControlMessage::Ipv6PacketInfo(info),
        });
        let send = || {
            let (fd, data) = (self.0.as_raw_fd(), [IoSlice::new(data)]);
            let client = Some(&to.client);
            sendmsg(fd, &data, source.as_slice(), MsgFlags::empty(), client)?;
            Ok(())
        };
        self.0.async_io(Interest::WRITABLE, send).await
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use rand::Rng;

    /// A listener and a UDP socket on one port of loopback.
    pub(crate) fn tcp_and_udp() -> (TcpListener, UdpSocket) {
        loop {
            let port = rand::thread_rng().gen_range(10_000..30_000);
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            if let (Ok(tcp), Ok(udp)) = (tcp(addr), udp(addr)) {
                return (tcp, udp);
            }
        }
    }

    /// A loopback address to listen on whose TCP and UDP ports are free. The
    /// system gives no such port to a socket of another test in the meantime.
    pub(crate) fn free_addr() -> SocketAddr {
        tcp_and_udp().0.local_addr().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use {
        std::future::{poll_fn, Future},
        std::pin::pin,
        tokio::time::timeout,
    };

    /// Regression: `0.0.0.0` was taken for IPv4 only, so that nothing answered
    /// what OpenClash redirects there from IPv6 clients.
    #[tokio::test]
    async fn a_wildcard_address_stands_for_both_families() {
        for any in ["0.0.0.0:0", "[::]:0"] {
            let any = any.parse().unwrap();
            let listener = tcp(any).unwrap();
            let port = listener.local_addr().unwrap().port();
            let datagrams = udp(any).unwrap();
            let udp_port = datagrams.local_addr().unwrap().port();
            for client in ["127.0.0.1", "::1"] {
                let _connected = TcpStream::connect((client, port)).await.unwrap();
                let (_, peer) = listener.accept().await.unwrap();
                assert_eq!(peer.ip().to_canonical().to_string(), client);

                let sender = UdpSocket::bind((client, 0)).await.unwrap();
                sender.send_to(b"hello", (client, udp_port)).await.unwrap();
                let (_, peer) = datagrams.recv_from(&mut [0; 8]).await.unwrap();
                assert_eq!(peer.ip().to_canonical().to_string(), client);
                datagrams.send_to(b"hello", peer).await.unwrap();
                sender.recv_from(&mut [0; 8]).await.unwrap();
            }
        }
    }

    /// Regression: the kernel chose where a reply came from. A LAN client that
    /// asked another address of the router than the one its route prefers — a
    /// second subnet, the ULA next to the provider's prefix — never got one.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_reply_comes_from_the_address_asked() {
        let any = "0.0.0.0:0";
        let ipv4_only = UdpSocket::bind(any).await.unwrap();
        for socket in [udp(any.parse().unwrap()).unwrap(), ipv4_only] {
            let server = UdpServer::new(socket).unwrap();
            let port = server.local_addr().unwrap().port();
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            // It takes nothing that comes from elsewhere.
            client.connect(("127.0.0.2", port)).await.unwrap();
            client.send(b"question").await.unwrap();

            let mut buf = [0; 16];
            let (n, exchange) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"question");
            server.reply(b"answer", &exchange).await.unwrap();
            let answer = timeout(Duration::from_secs(1), client.recv(&mut buf));
            let n = answer.await.expect("an answer").unwrap();
            assert_eq!(&buf[..n], b"answer");
        }
    }

    /// Regression: while the system had no file left for a connection, most
    /// listeners asked for one, and told the log, as fast as they could.
    #[cfg(unix)] // Windows tells of no client if the socket is watched first.
    #[tokio::test]
    async fn a_listener_that_cannot_accept_takes_its_time() {
        // Any error will do: this one does not listen yet.
        let socket = bind("127.0.0.1:0".parse().unwrap(), Type::STREAM).unwrap();
        let listener = TcpListener::from_std(socket.try_clone().unwrap().into()).unwrap();
        let mut polls = 0;
        let mut client = pin!(accept(&listener));
        let counted = poll_fn(|cx| {
            polls += 1;
            client.as_mut().poll(cx)
        });
        let wait = Duration::from_millis(250);
        assert!(timeout(wait, counted).await.is_err());
        assert!(polls < 10, "{polls}");

        socket.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let connected = TcpStream::connect(addr).await.unwrap();
        let (_, peer) = timeout(Duration::from_secs(5), client).await.unwrap();
        assert_eq!(peer, connected.local_addr().unwrap());
    }

    #[test]
    fn addresses_are_written_as_for_mihomo() {
        for (text, addr) in [
            (":7874", "0.0.0.0:7874"),
            ("0.0.0.0:7874", "0.0.0.0:7874"),
            ("[::1]:53", "[::1]:53"),
            ("localhost:53", "127.0.0.1:53"),
        ] {
            assert_eq!(address(text).unwrap(), addr.parse().unwrap());
        }
        for text in ["", "7874", ":dns", ":70000", "::1:53:"] {
            assert!(address(text).is_err(), "{text}");
        }
    }

    #[tokio::test]
    async fn any_other_address_is_taken_as_it_is() {
        let listener = tcp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(addr.ip().is_loopback());
        assert!(TcpStream::connect(("::1", addr.port())).await.is_err());
        // Two of them cannot have the same one.
        assert_eq!(tcp(addr).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        let datagrams = udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let taken = datagrams.local_addr().unwrap();
        assert_eq!(udp(taken).unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }
}
