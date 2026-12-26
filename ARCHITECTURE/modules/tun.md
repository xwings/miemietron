---
eatmycode_version: "2.0.0"
---
# TUN Device and Routing

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/tun/, device setup, auto-route/interface detection, DNS hijack, clients' pings or standalone TPROXY UDP.

## Responsibility and Status

Owns Linux TUN device lifecycle/routing, what happens to the traffic out of it, and the TPROXY UDP listener. Status: `in progress` toward full parity; implemented for the userspace datapath, with parsed routing-option gaps below.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/tun/mod.rs` / `Tun::update`, `Tun::close` | The TUN follows the config: device, detected interface, routes |
| `src/tun/mod.rs` / `serve` | What the stack yields goes to conn, the resolver or the pinger |
| `src/tun/mod.rs` / `dns_hijack_matches` | TCP/UDP DNS interception |
| `src/tun/mod.rs` / `run_tproxy_udp_listener`, `recvmsg_orig_dst` | Standalone transparent UDP queue/relay; destination and DSCP of a datagram |
| `src/tun/ping.rs` / `Pinger` | Clients' pings, sent on DIRECT or answered here |
| `src/tun/device.rs` / `TunDevice` | TUNSETIFF, MTU/flags, address; packets in and out |
| `src/tun/route.rs` | ip-based setup/cleanup and physical default-interface detection |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.

## Contracts and Invariants

`Tun::update` runs at start, on each reload and on `PATCH /configs`. A TUN
nothing changed about stays, with its connections; any other is taken down
first: stack, device, then routes. It asks for the resolver of the moment,
because it outlives reloads. In fake-ip mode its address is that of
`fake-ip-range` with /30.

The thread of the stack reads the device; whoever has a packet for a client
writes it there (`deliver`), and one the device has no room for is lost. With
`auto-detect-interface` outbound sockets are bound to the interface that leads
to their destination (`transport::egress`); an explicit `interface-name` takes
precedence. Only install routes for auto-route. If disabled, an external
manager (OpenClash) owns routes. This userspace TUN path installs no
iptables/nftables redirects.

Every stack selector maps to the same engine here. TCP connections feed
ConnectionManager. UDP datagrams are queued per client socket for conn's
session (see [conn](conn.md)), and replies are written to the device from the
address they came from.

A ping goes out DIRECT whatever the rules say, so that the client measures the
way to the host: one raw ICMP socket (unprivileged where raw is not allowed)
per client, host and identifier, at most 1024, for `icmp-timeout` (10 s)
without a message. Only fake IPs, the TUN's own networks,
`disable-icmp-forwarding` and a host that cannot be dialed get a local answer.

Standalone TPROXY UDP serves `tproxy-port` and `redir-port` for both families,
independently of the device; a reply leaves through a socket bound
transparently to its source and connected to the client, kept for the session,
read as well (the kernel hands it the client's later datagrams for that
address), and never marked: OpenClash routes its own mark to `lo`. Destination
and DSCP come in control messages; the latter is for `DSCP` rules. Wait for
datagrams with `async_io`: a `readable()` loop around a raw `recvmsg` never
sleeps again and starves the runtime.

DNS hijack strips tcp/udp scheme, normalizes `any` to 0.0.0.0 and matches exact
target or unspecified address plus destination port 53. Both TCP and UDP feed
internal DNS, TCP through `dns::serve_stream`. Cleanup removes routes only for
the configured auto-route setup.

## Dependencies and Boundaries

Read [stack](stack.md) for raw packet/flow changes, [conn](conn.md)/[sniffer](sniffer.md)
for UDP queue changes, [DNS](dns.md) for hijacked query handling,
[transport](transport.md) for socket loop avoidance and ICMP sockets, and
[config](config.md) for TUN options. Route setup must not override external
route ownership.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Device/routes/interface | device.rs, route.rs, `Tun`, `transport::egress` | `cargo test tun`; reload and PATCH with a TUN in a namespace |
| DNS hijack | parse targets/match and TCP/UDP handlers | DNS/TUN boundary tests |
| Pings | `Pinger`, `stack::packet::Echo` | `cargo test tun::ping`; TUN test with a dead address |
| UDP acceptance/replies | Queue installation and shared conn relay | `cargo test conn::udp`; `cargo test tun` |

## Verification

`cargo test tun` and `cargo test stack` at root cover helper contracts and
userspace packets on a stand-in device (`TunDevice::mock`). Root requires
real-config integration for changes here. An isolated TUN test must show an
intercepted flow reaching controller connection state and actual
payload/reply; it requires /dev/net/tun and `ip`, and no root inside
`unshare -Urnm` with a namespace each for client and server. Do not alter
active host routes just to run tests.

## Known Gaps

Routes and the address shell out to `ip`; an external binary is required.
Only the first `inet4-address` is assigned and no `inet6-address`.
auto-redirect, strict-route, UID/package filtering and route-address-sets are
not applied. `auto-route` sets one rule and table where upstream sets a rule
per kind of traffic. All stack selectors share one userspace stack rather than
upstream-specific engines.
