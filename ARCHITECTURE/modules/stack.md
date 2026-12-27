---
eatmycode_version: "3.0.0"
---
# Userspace Network Stack

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/stack/, raw TUN packets, the TCP implementation, datagram/ping packets, fragments or transparent UDP sockets.

## Responsibility and Status

Owns the packets behind the TUN: a TCP of its own, UDP and ICMP echo as packets,
IPv4 reassembly; and the sockets of the TPROXY listeners. Status: `in progress`,
lacking what Known Gaps lists.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/stack/engine.rs` / `Stack`, `TcpStream` | The thread that reads the TUN; a client's connection as a stream |
| `src/stack/tcp.rs` / `Connection` | One TCP connection, without I/O or clock |
| `src/stack/packet.rs`, `fragments.rs` | Packets taken apart and put together; reassembly |
| `src/stack/system.rs` | Sockets of TPROXY, not on the TUN's data path |

## Local Conventions

The reference is gVisor's netstack as sing-tun sets it up; constants taken from
it say so. `smoltcp` only reads and writes headers. `Connection` is told the
time, so that its tests take none.

## Contracts and Invariants

- Whatever a client sends must never panic: release builds abort.
- No packet of the stack may start a loop. Its own come back to it from forged
  addresses that lead into the TUN, so what makes no sense is objected to at most
  twice a second unless it has payload (`OBJECTION_PAUSE`).
- What can be made to grow is bounded (`MAX_*`, `BACKLOG`, `DATAGRAM_CHAN_CAP`),
  but for the number of established connections.
- App and thread share a connection behind a lock. Wakers are taken under it and
  woken after it, also by whatever removes a connection (`Engine`).
- The doorbell rings only if the thread has to act (`take_news`), and the thread
  sleeps until a packet, a ring or a deadline: an idle core uses no CPU.
- A full buffer closes the window or leaves `poll_write` pending. Backpressure
  and EOF must survive a cancelled task (`TcpStream`).
- Buffers grow only where they hold a connection up, so that memory follows the
  bandwidth-delay product (`MAX_BUFFER`).
- A link that is merely slow must not cause repeats (`Sender`): losses are found
  by SACK and RACK-TLP, by duplicate acknowledgements of clients without SACK, and
  only then by the timeout.
- The app reads EOF only from a client that closed its side and an error from a
  connection that broke, on which [conn](conn.md) drops the server.
- Once the app is gone, a client still gets what was written before and has 60 s
  to close its side (`LINGER`).
- Datagrams and pings bypass the thread's state: the app writes replies straight
  to the device, from any source address. All packets are checked first
  (`packet::parse`).

## Dependencies and Boundaries

[TUN](tun.md) owns the device, routes and what becomes of connections, datagrams
and pings. The stack knows neither rules nor DNS nor proxies.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| TCP | `Receiver`, `Sender`, `Congestion` | `cargo test stack::tcp`; a slow, a lossy and a long link |
| Thread, channels, wakeups | `Engine`, `Link` | `cargo test stack::engine`; idle CPU stays 0 |
| Datagrams, pings, fragments | `packet.rs`, `fragments.rs` | `cargo test stack`; large and burst datagrams through a TUN |
| Transparent sockets | `system.rs` | `cargo test tproxy`, IPv4 and IPv6 |

## Verification

`cargo test stack`. After a change of `tcp.rs`, run `everything_arrives_in_the_end`
and `nonsense_does_no_harm` with many more cases and other seeds. Then compare
rate, retransmissions and CPU with mihomo through a [TUN](tun.md), over links with
netem delay, loss and small queues.

## Known Gaps

IPv6 extension headers are not walked and IPv6 fragments not reassembled. No TCP
timestamps, ECN or D-SACK. TIME-WAIT lasts 10 s (gVisor: 60 s). `system` and
`mixed` do not leave TCP to the kernel.
