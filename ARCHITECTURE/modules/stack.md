---
eatmycode_version: "2.0.0"
---
# Userspace Network Stack

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/stack/, raw TUN packets, the TCP implementation, datagram/ping packets, fragments or transparent UDP sockets.

## Responsibility and Status

Owns packet handling behind the TUN device and TPROXY UDP socket helpers. Status: `implemented`: TCP of its own, UDP and ICMP echo as packets, IPv4 reassembly. smoltcp only reads and writes packet headers (`smoltcp::wire`).

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/stack/engine.rs` / `Stack::start`, `serve_device` | The thread that reads the TUN; channels of connections, datagrams and pings |
| `src/stack/engine.rs` / `TcpStream`, `Doorbell` | AsyncRead/AsyncWrite of a client's connection; how it wakes the thread |
| `src/stack/tcp.rs` / `Connection` | State machine of one TCP connection, without I/O or clock |
| `src/stack/packet.rs` / `parse`, `segment`, `Datagram`, `Echo` | IP packets taken apart and put together |
| `src/stack/fragments.rs` / `Reassembler` | IPv4 packets that arrive in fragments |
| `src/stack/system.rs` | Sockets of the TPROXY listeners |

## Local Conventions

The reference is gVisor's netstack as sing-tun sets it up; constants copied
from it say so. Tests live beside their owning implementation. `Connection`
is told the time, so its tests take none.

## Contracts and Invariants

Every `tun.stack` value uses this userspace stack. The system.rs helpers serve
TPROXY; they are not the TUN data path.

A SYN for any destination makes a connection, which the app gets once the
handshake is complete; at most 1024 may be in the middle of it, for 127 s at
most. What belongs to no connection, or confirms another handshake, is answered
with RST. What makes no sense is answered with where things are: always if it
has payload, otherwise at most twice a second. The stack's own packets come
back to it from forged addresses that lead into the TUN; none may start a loop.

The app and the thread share a connection behind a lock: the app reads and
writes the buffers directly and rings the doorbell only when that calls for a
segment. The thread sleeps in poll(2) until a packet, a ring or the next
deadline. Wakers are taken under the lock and woken after it, also by whatever
removes a connection from the table. Both buffers
start at 64 KiB and grow to 512 KiB only where they hold a connection up, so
memory follows the bandwidth-delay product. A full buffer closes the window or
leaves `poll_write` pending: preserve backpressure and EOF across task
cancellation.

What was lost is found by selective acknowledgements and RACK-TLP and sent once
more, never on the mere suspicion of a full channel; CUBIC and proportional
rate reduction decide how much is under way. Clients without SACK or window
scaling are served with duplicate acknowledgements and 64 KiB.

A connection lasts as long as its client. One that has nothing to acknowledge,
also because its window is closed, is probed every 15 s and given up after
150 s of silence; one that does not acknowledge what was sent to it, after 15
retries (a quarter of an hour). Once the app is gone, a client still gets what
was written before, and may send until then; after that it has 60 s to close
its side, and more data is answered with RST. The app reads EOF only from a
client that closed its side and an error from a connection that broke, on
which [conn](conn.md) drops the server too. Dropping `Stack` ends the thread,
all connections and, with the last reference, the device.

UDP datagrams and pings skip all of that: they go to the app as they come in
(1024 may wait, more are lost), and whoever has a reply writes its packet to
the device, from any source address. Packets are checked (checksums, unicast)
before anyone sees them. IPv4 packets sent may be fragmented by the kernel.
Reassembly waits for at most 64 packets of up to 128 fragments, 30 s each.

Whatever a client sends must never panic: release builds abort on it.

## Dependencies and Boundaries

[TUN](tun.md) owns the device, routes and what happens to connections,
datagrams and pings; [conn](conn.md) owns routing and relay. Stack code knows
nothing of rules, DNS or proxies.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| TCP behavior | `Receiver`, `Sender`, `Congestion` in tcp.rs | `cargo test stack::tcp`; rates over a slow, lossy and long link |
| Thread, channels, wakeups | `Engine`, `Link` | `cargo test stack::engine`; idle CPU stays 0 |
| Datagrams/pings/fragments | packet.rs, fragments.rs | `cargo test stack`; large and burst datagrams through a TUN |
| Transparent socket | system.rs options, `recvmsg_orig_dst` in [TUN](tun.md) | `cargo test tproxy`, IPv4 and IPv6 |

## Verification

`cargo test stack` at root. `everything_arrives_in_the_end` (random networks)
and `nonsense_does_no_harm` (random clients) run a few hundred cases; run many
more of both after changing tcp.rs, with other seeds. Unit tests do not
replace a TUN test (see [TUN](tun.md)): compare rate, retransmissions and CPU
with mihomo over links with netem delay, loss and small queues.

## Known Gaps

IPv6 extension headers are not walked and IPv6 fragments not reassembled. No
TCP timestamps, ECN or D-SACK. TIME-WAIT lasts 10 s (gVisor: 60 s). `system`
and `mixed` do not leave TCP to the kernel as upstream does.
