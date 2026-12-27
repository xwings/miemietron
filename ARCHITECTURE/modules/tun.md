---
eatmycode_version: "3.0.0"
---
# TUN Device and Routing

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/tun/, device setup, auto-route/interface detection, DNS hijack, clients' pings or standalone TPROXY UDP.

## Responsibility and Status

Owns the Linux TUN device and its routes, what becomes of the traffic out of it,
and the TPROXY UDP listener. Status: `in progress` toward full parity.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/tun/mod.rs` / `Tun`, `serve` | Lifecycle; what the stack yields goes to conn, DNS or the pinger |
| `src/tun/mod.rs` / `run_tproxy_udp_listener` | UDP of the redirect ports |
| `src/tun/ping.rs` / `Pinger` | Clients' pings |
| `src/tun/{device,route}.rs` | TUNSETIFF, address, packets; `ip` rules and routes |

## Local Conventions

[Root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- A TUN nothing changed about survives reloads with its connections; any other is
  taken down first: stack, device, routes (`Tun::update`).
- As it survives, it asks for the resolver of the moment (`ResolverProvider`)
  and keeps no component.
- Routes are installed only for `auto-route`: otherwise OpenClash owns them.
  Never install iptables or nftables rules.
- With `auto-detect-interface`, outgoing sockets keep clear of the device by
  their interface (`tcp::bypass_tun`), never by a mark.
- In fake-ip mode the address is that of `fake-ip-range`, but with /30: a route for
  the whole range would take fake IPs away from OpenClash's redirects
  (`settings`).
- A ping goes out DIRECT whatever the rules say, as it is to measure the way.
  `Pinger` has the few that are answered here.
- TPROXY UDP does not need the device. A reply leaves through a socket bound to
  its source and connected to the client; the kernel hands that socket later
  datagrams, so it is read as well (`LocalConns`). Never mark it: OpenClash
  routes its mark to `lo`.
- Wait for datagrams with `async_io` (`recv_orig_dst`): a `readable()` loop
  around a raw `recvmsg` never sleeps again and starves the runtime.
- `deliver` drops a packet the device has no room for; it must not wait.

## Dependencies and Boundaries

[Stack](stack.md) owns packets and TCP, [conn](conn.md) sessions and routing,
[DNS](dns.md) hijacked queries, [transport](transport.md) interfaces and ICMP
sockets, [config](config.md) the options.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Device, routes | `device.rs`, `route.rs`, `Tun` | `cargo test tun`; reload and PATCH with a TUN in a namespace |
| DNS hijack | `parse_dns_hijack_targets`, `serve` | [DNS](dns.md); a query over UDP and TCP |
| Pings | `Pinger`, `stack::packet::Echo` | `cargo test tun::ping`; a dead address through a TUN |
| TPROXY UDP | `run_tproxy_udp_listener` | `cargo test tproxy`, `cargo test conn::udp` |

## Verification

`cargo test tun` and `cargo test stack` use a stand-in (`TunDevice::mock`). No test
opens a TUN, sets routes, hijacks DNS or sends a TPROXY reply (`LocalConns`): a
change there needs `/dev/net/tun`, `ip`, and `unshare -Urnm` with a namespace each
for client and server. A flow must show up in `/connections` and get its reply.
Never alter routes of the host.

## Known Gaps

Without fake-ip the address is `inet4-address`, in mihomo always `fake-ip-range`; no
`inet6-address` is assigned. A device that was there before works only once, as its
address stays (`set_address`). `auto-route` covers IPv4 only, and unlike sing-tun
leads the router's own answers into the TUN (`setup_routes`): LAN clients reach none
of its services or proxy ports unless `route-exclude-address` has the LAN. Ignored
silently, among others: all else that narrows `auto-route`, `strict-route`,
`auto-redirect`, `iproute2-table-index` and `-rule-index` (`ip-route2-` here, with 0
no default), `udp-timeout`, `gso`, `dns-mode`, and entries of `dns-hijack` that are no
address. mihomo also hijacks port 53 of the address after the TUN's own, whatever
`dns-hijack` says. `stack` has no effect.
