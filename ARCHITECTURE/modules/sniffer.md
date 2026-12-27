---
eatmycode_version: "3.0.0"
---
# Protocol Sniffing

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/sniffer/, HTTP/TLS/QUIC parsing, sniffer options, fragmentation or replay bounds.

## Responsibility and Status

Owns finding the host in the first bytes of a connection (HTTP/1, cleartext H2,
TLS, QUIC Initial) and the policy that says for which. Status: `in progress`
toward full parity.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/sniffer/policy.rs` / `Policy` | What the options say |
| `src/sniffer/mod.rs` / `sniff_domain_ex`, `SniffCache` | Found, need more or fail; TLS; destinations to skip |
| `src/sniffer/{http,quic}.rs` / `QuicSniffer` | HTTP and H2; decrypted QUIC Initials |
| `src/sniffer/testdata/` | Encrypted Initials of RFC 9001 and RFC 9369 |

## Local Conventions

[Root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- The input is hostile and arrives before any rule: every length is checked
  against its parent, and what is buffered is bounded (64 KiB for TLS, H2 and
  CRYPTO data).
- A connection waits for the verdict: parsers answer as soon as the host is
  complete, without waiting for trailing padding, and fail at once on what cannot
  become one of their protocols.
- `Destination::wants_sniffing` keeps mihomo's order of the options. The host of
  the inbound, and for TCP that of a fake IP, keeps its authority unless an option
  says otherwise. UDP is sniffed before the fake IP is looked up, so that there
  the found name wins (`handle_udp`): keep that order.
- Without override the connection goes where the client sent it, but domain rules
  and `sniffHost` see the found name. With it, the address is blanked before IP
  rules.
- Names that are IP addresses, invalid or in `skip-domain` are no result.
- QUIC payload must authenticate before its CRYPTO frames count; the keys of two
  epochs are kept for Retry and late packets (`QuicSniffer`).
- Collected datagrams are replayed unchanged, with their boundaries, by
  [conn](conn.md).
- A TCP destination is skipped after repeated failures (`SniffCache`), but not
  under `force-domain`. A connection that ended before its first byte is no
  failure, a timeout is. UDP does not use the cache.
- `Policy` is built once per generation, and an invalid option fails the load.
  Of the running config only `sniffing` counts, which cannot switch on what
  `sniffer.enable: false` left out.

## Dependencies and Boundaries

Sniffing must not depend on the outbound. [Conn](conn.md) collects, replays and
applies the result, [rules](rules.md) own the lists of the filters.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Parsers, crypto, bounds | The parser and its fixtures | `cargo test sniffer` |
| Options, override | `Policy`, `Destination` | `cargo test sniffer::policy`, `cargo test conn::destination` |
| Collecting, replay | `QuicSniffer`, `conn/udp.rs` | `cargo test conn::udp` |

## Verification

`cargo test sniffer`, `cargo test conn` and the real-config check of the
[root](../../ARCHITECTURE.md#verification). An encrypted Initial through SOCKS UDP
and a ClientHello split over several writes must reach the server unchanged.

Not tested: that a ClientHello is refused whose lengths contradict each other, but
for a name longer than its list (`read_client_hello`), and `sniffing: false` for
QUIC.

## Known Gaps

TCP to a fake IP nobody knows is dropped even if a host was found, unless that
replaces the destination; mihomo dials the fake IP. An invalid name does not count
as a failure (`SniffCache`), and the skip list outlives a reload.
