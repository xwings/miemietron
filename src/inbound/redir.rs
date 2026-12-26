//! Transparent proxy (redir-port) listener.
//!
//! Listens on the configured redir-port for TCP connections that have been
//! redirected via iptables REDIRECT / nftables redirect. Uses
//! `getsockopt(SO_ORIGINAL_DST)` to recover the original destination,
//! then hands the connection to the ConnectionManager for rule-matching
//! and proxying.
//!
//! This is the mechanism OpenClash uses to funnel FakeIP TCP traffic into
//! the proxy core.

use anyhow::Result;
use socket2::SockRef;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::common::listen;
use crate::conn::{ConnectionManager, Inbound, InboundType};
use crate::transport::tcp::configure_accepted;

/// SO_ORIGINAL_DST constant (not always in libc).
const SO_ORIGINAL_DST: libc::c_int = 80;

/// Run a transparent TCP proxy listener on the given address.
///
/// For each accepted connection:
/// 1. Recover the original destination via `getsockopt(SO_ORIGINAL_DST)`
/// 2. Hand the connection to `ConnectionManager::handle_tcp`
pub async fn run_redir(addr: SocketAddr, conn_manager: Arc<ConnectionManager>) -> Result<()> {
    // mihomo compat: simple TCP listener, no IP_TRANSPARENT (that's for TPROXY).
    // iptables REDIRECT changes the destination to localhost:port, so a regular
    // TCP listener is sufficient. SO_ORIGINAL_DST recovers the original destination.
    let listener = listen::tcp(addr)?;
    info!("Redirect proxy listening at: {}", listener.local_addr()?);

    loop {
        let (stream, src) = listen::accept(&listener).await;
        let orig_dst = match get_original_dst(stream.as_raw_fd()) {
            Ok(dst) => dst,
            Err(e) => {
                warn!("Redir: failed to get SO_ORIGINAL_DST for {}: {}", src, e);
                continue;
            }
        };
        let Ok(address) = stream.local_addr() else {
            continue;
        };
        let inbound = Inbound::new(InboundType::Redir, "DEFAULT-REDIR", src).at(address);
        carry(&conn_manager, inbound, orig_dst, stream);
    }
}

/// Run a transparent TCP proxy listener using TPROXY on the given address.
///
/// Unlike REDIRECT (redir-port), TPROXY preserves the original destination
/// on the socket itself. The kernel delivers packets to the listening socket
/// with the original destination intact, so `stream.local_addr()` returns
/// the original destination. The socket must have `IP_TRANSPARENT`.
pub async fn run_tproxy(addr: SocketAddr, conn_manager: Arc<ConnectionManager>) -> Result<()> {
    let listener = listen::tcp(addr)?;
    // The kernel only delivers TPROXY-redirected packets to such a socket.
    crate::stack::system::set_ip_transparent(&SockRef::from(&listener));
    let address = listener.local_addr()?;
    info!("TProxy server listening at: {address}");

    loop {
        let (stream, src) = listen::accept(&listener).await;
        // For TPROXY, local_addr() IS the original destination
        let orig_dst = match stream.local_addr() {
            Ok(dst) => dst,
            Err(e) => {
                warn!("TPROXY TCP: failed to get local_addr for {}: {}", src, e);
                continue;
            }
        };
        let inbound = Inbound::new(InboundType::Tproxy, "DEFAULT-TPROXY", src).at(address);
        carry(&conn_manager, inbound, orig_dst, stream);
    }
}

/// Leave a connection to the ConnectionManager, in a task of its own.
///
/// mihomo compat: no SO_MARK on accepted inbound sockets. GID 65534 handles
/// firewall bypass for outbound.
fn carry(
    conn_manager: &Arc<ConnectionManager>,
    inbound: Inbound,
    orig_dst: SocketAddr,
    stream: TcpStream,
) {
    configure_accepted(&stream);
    let what = format!("{} TCP {inbound} -> {orig_dst}", inbound.kind.as_str());
    debug!("{what} (original)");
    let conn_manager = conn_manager.clone();
    tokio::spawn(async move {
        if let Err(e) = conn_manager
            .handle_tcp(inbound, orig_dst.into(), stream)
            .await
        {
            debug!("{what} error: {e}");
        }
    });
}

/// Retrieve the original destination address of a redirected TCP connection
/// using `getsockopt(SOL_IP, SO_ORIGINAL_DST)`.
fn get_original_dst(fd: std::os::unix::io::RawFd) -> std::io::Result<SocketAddr> {
    let mut addr: MaybeUninit<libc::sockaddr_in> = MaybeUninit::zeroed();
    let mut addr_len: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            addr.as_mut_ptr() as *mut libc::c_void,
            &mut addr_len,
        )
    };

    if ret == 0 {
        let addr = unsafe { addr.assume_init() };
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        let port = u16::from_be(addr.sin_port);
        return Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)));
    }

    // Try IPv6 (IP6T_SO_ORIGINAL_DST = 80 on SOL_IPV6)
    let mut addr6: MaybeUninit<libc::sockaddr_in6> = MaybeUninit::zeroed();
    let mut addr6_len: libc::socklen_t =
        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IPV6,
            SO_ORIGINAL_DST,
            addr6.as_mut_ptr() as *mut libc::c_void,
            &mut addr6_len,
        )
    };

    if ret == 0 {
        let addr6 = unsafe { addr6.assume_init() };
        let ip = std::net::Ipv6Addr::from(addr6.sin6_addr.s6_addr);
        let port = u16::from_be(addr6.sin6_port);
        // sockaddr_in6.sin6_flowinfo is in network byte order; SocketAddrV6
        // takes host order.
        return Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
            ip,
            port,
            u32::from_be(addr6.sin6_flowinfo),
            addr6.sin6_scope_id,
        )));
    }

    Err(std::io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::test_support::manager;
    use tokio::net::TcpListener;

    /// Regression: the end of an answer that comes in small pieces reached the
    /// client 40 ms late.
    #[tokio::test]
    async fn clients_get_small_segments_at_once() {
        let manager = Arc::new(manager("{}").await);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(addr).await.unwrap();
        let (stream, src) = listener.accept().await.unwrap();
        let socket = SockRef::from(&stream).try_clone().unwrap();
        assert!(!socket.nodelay().unwrap());
        let inbound = Inbound::new(InboundType::Redir, "DEFAULT-REDIR", src);
        carry(&manager, inbound, addr, stream);
        assert!(socket.nodelay().unwrap());
    }
}
