//! Transparent (TPROXY) UDP socket helper for the standalone `tproxy-port`
//! inbound listener. The TUN datapath itself uses the userspace stack
//! (`crate::stack::engine`) and needs none of this.

use std::io;
use std::net::SocketAddr;
use std::os::unix::io::AsRawFd;

use socket2::{SockRef, Socket};
use tokio::net::UdpSocket;
use tracing::warn;

use crate::common::listen;

/// Set IP_TRANSPARENT on a socket (allows binding to non-local addresses).
/// Shared by the TPROXY UDP socket here and the TPROXY TCP listener in
/// `inbound::redir`. The kernel has one flag for both address families.
pub fn set_ip_transparent(socket: &Socket) {
    if let Err(err) = set_flag(socket, libc::SOL_IP, libc::IP_TRANSPARENT) {
        // IP_TRANSPARENT requires CAP_NET_ADMIN; warn but don't fail hard
        // since REDIRECT mode works without it.
        warn!(
            "setsockopt IP_TRANSPARENT failed (need CAP_NET_ADMIN?): {}",
            err
        );
    }
}

/// Turn a socket option on.
pub fn set_flag(socket: &Socket, level: libc::c_int, option: libc::c_int) -> io::Result<()> {
    let on: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            &on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    match ret {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Create a transparent UDP socket bound to the given address.
///
/// Uses IP_TRANSPARENT + IP_RECVORIGDSTADDR so we can recover the original
/// destination of TPROXY'd UDP packets.
pub fn create_udp_tproxy_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    let udp = listen::udp(addr)?;
    let socket = SockRef::from(&udp);
    // For the sockets that answer from a port that is the same as this one.
    socket.set_reuse_address(true)?;
    set_ip_transparent(&socket);
    // These let us read the original destination from ancillary data.
    set_flag(&socket, libc::SOL_IP, libc::IP_RECVORIGDSTADDR)?;
    // And these the class of service, which is of less importance.
    let _ = set_flag(&socket, libc::SOL_IP, libc::IP_RECVTOS);
    if udp.local_addr()?.is_ipv6() {
        set_flag(&socket, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)?;
        let _ = set_flag(&socket, libc::SOL_IPV6, libc::IPV6_RECVTCLASS);
    }
    Ok(udp)
}
