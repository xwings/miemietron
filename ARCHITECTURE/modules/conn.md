---
eatmycode_version: "2.0.0"
---
# Connection Routing and Relay

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/conn/, retry, domain recovery, per-connection routing, connections of the core itself, UDP queues or relay.

## Responsibility and Status

Owns inbound-to-outbound coordination and byte-counted TCP/UDP relay.
Status: `in progress` toward full parity; implemented; real-config checks remain necessary for routing changes.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/conn/mod.rs` / `handle_tcp`, `handle_inner`, `carry` | A client's or the core's own stream: recovery, sniffing, route, dial, relay |
| `src/conn/mod.rs` / `resolve_route`, `Ways` | Mode/rule match with in-walk host resolution; targets the walk passes over |
| `src/conn/mod.rs` / `dial_with_retry`, `Retry` | Per-attempt group path, early handshake, retry budget |
| `src/conn/mod.rs` / `relay_bidirectional`, `pump` | Pooled 16 KiB copy buffers, flush while there is nothing to read |
| `src/conn/mod.rs` / `Traffic`, `CountingStream`, `Tracked` | Byte counts; entry in `/connections` for as long as it exists |
| `src/conn/inbound.rs` / `Inbound` | Who opened a connection and how it came in |
| `src/conn/destination.rs` / `Destination`, `DnsMode` | Host, address and what the outbound is told of them |
| `src/conn/nameserver.rs` / `dial_nameserver` | Connections to nameservers that rules or an outbound carry |
| `src/conn/udp.rs` / `handle_udp`, `enqueue` | One session per client socket: sniff, route, dial, relay |
| `src/conn/udp.rs` / `Targets` | Destination mapping per session, both directions |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.

## Contracts and Invariants

One generation of resolver, rules and proxies serves a connection from start to
end. While the first lists of providers or geo databases are missing
(`is_loading`), clients are turned away: rules without their lists would send
them where they must not go. The core's own connections go ahead, since they
fetch the lists; through an empty group they go DIRECT.

`Destination` is recovered before matching. Host and real address belong
together: a fake IP goes, one found by sniffing that replaces the host blanks
the address, `hosts` sets it. The sniffed host always counts for domain rules.
The host is resolved inside the rule walk
(`RuleEngine::match_rules_resolving`), by the first rule that asks for the
destination IP: rules before it, `no-resolve` ones included, saw none. One
5 s resolution at most; an error continues with no real IP. Rules that lead to
PASS, or for UDP to an adapter without it, leave the connection to the next one
(`Ways`). Preserve first-match and mode semantics.

Dialing mirrors mihomo's `retry`: at most ten attempts inside 5 s with jittered
backoff, ended early by the `shouldStopRetry` errors and by
`proxy::Unsupported`. Every attempt resolves the rule's target again with the
connection's `Flow`, so each group on the path selects afresh, is touched and
hears the result; each failure is one `[TCP] dial ...` / `[UDP] dial ...`
warning. A TCP outbound that owes its server a request header
(`OutboundHandler::handshake`) is written to inside the attempt, with the
client bytes that arrived within 200 ms. `/connections` chains list the
outbound and every group on the path. The process of a client is only looked up
if a rule asks for it (`find-process-mode: strict`), in `spawn_blocking` for at
most 100 ms; unknown is empty, uid 0.

The end of one direction is passed on and the other goes on; a connection that
breaks ends both at once. While a side has nothing to say, what was written to
the other is flushed: an encrypted stream may hold on to it.

UDP has one session per client socket, as mihomo's NAT table: inbounds key
their queue (128 datagrams, overflow dropped) by the source address and pass
each datagram with its destination. The first datagram is sniffed, matched and
dialed (`connect_datagram_from`, 5 s retry budget); later ones use the same
outbound packet connection whatever their destination. `Targets` maps each
destination the client used to the address dialed (hosts, mapped real
addresses dialed as they are, names resolved once) and maps reply sources
back, so a reply reaches the client from the address it wrote to and an
unsolicited peer from its own. A failed write is dropped; a read error, 60 s
without traffic, a closed queue or a controller close end the session. The
queue closes before the outbound does (5 s at most), so that the client's next
datagram begins a new session. Forward and reverse run concurrently, including
replay of collected packets. Sniffer collection bounds belong to
[sniffer](sniffer.md).

Exact info-log strings are tested because OpenClash consumes them
(`format_metadata_log`, `chain_display`, `format_dial_error`).

## Dependencies and Boundaries

Read [DNS](dns.md) and [rules](rules.md) when metadata/resolution changes;
[outbounds](outbounds.md)/[groups](proxy-groups.md) for dial/selection changes;
[sniffer](sniffer.md) for its policy and read-ahead/replay and [inbound](inbound.md) or
[TUN](tun.md) for accepted-flow contracts. `resource::http` downloads through
`handle_inner`.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Metadata/rules/retry | `carry`, `Destination`, UDP route, route/retry tests | DNS/rules + root real-config checks |
| Relay/queues | `pump`, `udp.rs` | `cargo test conn`; cancellation/backpressure coverage |
| Info logging, `/connections` | `format_metadata_log`, `chain_display`, `ConnectionMetadata` | Exact-string tests, field names of upstream |

## Verification

`cargo test conn` at root covers relay/counting stress, log formatting, the
retry budget, early handshake and group path. `cargo test conn::udp` covers
fragmented QUIC, sniff policy, multi-destination sessions with reply sources,
listing/closing and backpressure; `cargo test rules::tests` covers in-walk
resolution. Run the root real-config smoke check for every connection change
and inspect controller chains, rule and upload/download counters. For UDP,
compare with mihomo through a SOCKS5 UDP client sending to several destinations
from one socket: one egress port, each reply from its own address.

## Known Gaps

`remoteDestination`, `sourceGeoIP`, `destinationGeoIP`, `sourceIPASN` and
`destinationIPASN` of `/connections` are not filled in as upstream, and log
lines name neither process nor user. DIRECT UDP resolves names with the default
resolver rather than a separate direct one. TCP sniff failure cache is an
approximation (see sniffer).
