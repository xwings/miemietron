---
eatmycode_version: "3.0.0"
---
# Connection Routing and Relay

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/conn/, retry, domain recovery, per-connection routing, connections of the core itself, UDP queues or relay.

## Responsibility and Status

Owns the way of a connection from an inbound to an outbound: recovering the
host, sniffing, matching, dialing and the counted relay of TCP and UDP.
Status: `in progress` toward full parity.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/conn/mod.rs` / `carry`, `resolve_route`, `dial_with_retry` | The way of a stream |
| `src/conn/mod.rs` / `relay_bidirectional`, `Traffic` | Relay; byte counts and `/connections` |
| `src/conn/destination.rs`, `inbound.rs` / `Destination`, `Inbound` | Where to, and what the outbound is told; who and through what |
| `src/conn/udp.rs` / `handle_udp`, `Targets` | One session per client socket |
| `src/conn/nameserver.rs` | Connections to nameservers that rules or an outbound carry |

## Local Conventions

[Root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- One generation of resolver, rules and proxies serves a connection to its end:
  take each from `AppState` once (`carry`).
- Until the first attempt to fetch missing lists and databases is over
  (`is_loading`), clients are turned away, as rules without lists misroute them.
  The core's own connections pass: they fetch the lists.
- Host and address of a `Destination` belong together: a fake IP is dropped, a
  sniffed host that replaces the host blanks the address, `hosts` sets it. A
  sniffed host counts for domain rules even if it does not replace.
- The first rule that needs the address has it resolved, inside the walk
  ([rules](rules.md)); a failure goes on without one.
- A rule that leads to PASS, or for UDP to an outbound without it, leaves the
  connection to the next rule (`Ways`).
- Each attempt to dial resolves the path of groups again, so that every group
  selects afresh and hears the result. `Retry` bounds attempts and time;
  `Unsupported` ends it (`dial_with_retry`).
- An outbound that owes its server a header is written to inside the attempt,
  VMess and VLESS with what the client sent within 200 ms (`EarlyData`).
- A relay flushes whenever there is nothing to read, as encrypted streams hold on
  to what was written (`pump`).
- The end of one direction, `UnexpectedEof` included, leaves the other, and so
  does a failed write, unlike in mihomo; any other failed read ends both. Streams
  must keep the two apart, or a server takes a part of an upload for all of it.
- A UDP session belongs to a client socket, not to a destination, and keeps the
  outbound of its first datagram. `Targets` maps replies back to the address the
  client wrote to. Its queue closes before the outbound, so that the next
  datagram begins a new session.
- Replay of sniffed datagrams must not hold up replies (`udp.rs`).
- The log lines of connections are mihomo's word for word, as OpenClash and
  dashboards show them: `format_metadata_log`, `chain_display`, `format_dial_error`.

## Dependencies and Boundaries

Inbounds ([inbound](inbound.md), [TUN](tun.md)) hand over accepted flows. Read
[DNS](dns.md) and [rules](rules.md) when metadata or resolution change,
[outbounds](outbounds.md) and [groups](proxy-groups.md) for dialing, and
[sniffer](sniffer.md) for collecting and replay. `resource::http` downloads
through `handle_inner`.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Metadata, rules, retry | `carry`, `Destination`, `Retry` | [DNS](dns.md), [rules](rules.md); real-config check |
| Relay, queues | `pump`, `udp.rs` | `cargo test conn`; cancellation and backpressure |
| Log lines, `/connections` | `format_metadata_log`, `ConnectionMetadata` | Exact strings and field names of upstream |

## Verification

`cargo test conn` and always the real-config check of the
[root](../../ARCHITECTURE.md#verification): chains, rule, byte counts. For UDP,
send to several destinations from one socket through SOCKS5: one egress port, each
reply from its own address. Tests know the wording of the log lines, not that they
are logged (`log_connection`).

## Known Gaps

Missing in `/connections`: `sourceGeoIP`, `destinationGeoIP`, `sourceIPASN`,
`destinationIPASN`, `providerChains` and `rematchName`. `remoteDestination` repeats
the destination instead of naming the server dialed. Log lines name neither
process nor user. Totals include connections to nameservers, which mihomo leaves
out.
