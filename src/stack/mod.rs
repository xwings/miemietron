// Network stack abstraction.
//
// Whatever `tun.stack` says, the packets from the TUN device end in a
// userspace TCP/IP stack (`engine`), the equivalent of mihomo's sing-tun
// gVisor stack: TCP connections in state machines of their own (`tcp`), UDP
// datagrams and pings as the IP packets they come in (`packet`, `fragments`).
// `system` has the sockets of the kernel datapath, that is of the TPROXY
// listeners.

pub mod engine;
mod fragments;
pub mod packet;
pub mod system;
mod tcp;
