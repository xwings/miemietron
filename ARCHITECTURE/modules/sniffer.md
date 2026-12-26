---
eatmycode_version: "2.0.0"
---
# Protocol Sniffing

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/sniffer/, HTTP/TLS/QUIC parsing, sniffer options, fragmentation or replay bounds.

## Responsibility and Status

Owns destination-domain extraction before routing and the policy that says for
which connections; independent of the chosen outbound, including Reality. Status: `in progress` toward full parity; implemented HTTP/1, cleartext H2, TLS and
QUIC Initial inspection with RFC fixtures and fragmented traffic tests.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/sniffer/policy.rs` / `Policy`, `Protocol` | What the options say: protocols, ports, hosts and addresses |
| `src/sniffer/mod.rs` / `sniff_domain_ex` | Found/NeedMore/Fail dispatch and TLS parser |
| `src/sniffer/http.rs` / `sniff_http` | HTTP Host/request target and H2 HPACK authority |
| `src/sniffer/quic.rs` / `QuicSniffer::sniff` | Authenticated Initial/CRYPTO assembly |
| `src/sniffer/testdata/` | Independent encrypted RFC9001/RFC9369 fixtures |
| `src/conn/{mod,udp,destination}.rs` | Callers: collection, replay, what a found host changes (owned by conn) |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.

## Contracts and Invariants

HTTP/TLS inspect TCP; QUIC inspects UDP. `Policy` is built once per generation;
unknown protocols, malformed ports and patterns, and unknown rule sets fail the
load. `sniffing` with `port-whitelist` counts only without `sniff`. Sniff only
allowed contexts, in mihomo's order (`Destination::wants_sniffing`): nothing to
`skip-dst-address` or from `skip-src-address`; no host + parse-pure-ip,
mapping-recovered host + force-dns-mapping, or force-domain. Inbound/FakeIP hosts
otherwise retain authority. Reject invalid/IP hostnames and skip-domain.
Domain lists take patterns, `geosite:` and `rule-set:`; address lists networks,
`geoip:` and `rule-set:` (`rules::filter`, whose lists follow their updates).

With override disabled the connection still goes where the client sent it, but
domain rules and `sniffHost` in the connection list see the observed name. Host
replacement clears destination IP before IP rules. The `sniffing` switch of the
running config (PATCH `/configs`) turns all of it off and on.

HTTP returns as soon as authority is complete. H2 limits frames to 16 KiB,
HPACK table to 4096 and buffered block to 64 KiB. TLS reassembles ClientHello
across records, ignoring unrelated trailing padding. TCP read-ahead is bounded
to 64 KiB with initial one-second deadline and bounded subsequent reads.

QUIC draft29/v1/v2 use specified salts/labels/type mappings and authenticate
Initial payload before accepting CRYPTO. Retain two key epochs for Retry/delayed
packets, reconstruct packet numbers, handle coalesced/out-of-order/overlapping
fragments and cap CRYPTO to 64 KiB. Application traffic is not decrypted.

UDP collection stops after three seconds or 64 packets/256 KiB plus the final
datagram; malformed/non-QUIC falls back promptly. Replay original datagrams and
boundaries unchanged. UDP does not use TCP failure cache. TCP skips a
destination after six failures for 600 seconds and remembers the 128 used last
(`SniffCache`); force-domain bypasses that cache. A connection
closed or reset before its first byte is not a failure; a peek timeout or bad
payload is.

## Dependencies and Boundaries

Read [conn](conn.md) for peek/collection/replay and route timing changes,
[rules](rules.md) for the lists of the filters, [inbound](inbound.md) or
[TUN](tun.md) for UDP acceptance, and [outbounds](outbounds.md) when datagram
transport contracts change. Sniffing must not depend on selected protocol.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Parser/crypto/bounds | Protocol parser and independent fixtures | `cargo test sniffer` |
| Options, domain override | `Policy` and `Destination` | `cargo test sniffer::policy`; `cargo test conn::destination` |
| Fragmented UDP/replay | QuicSniffer state and conn queue | `cargo test conn::udp`; exact datagrams and duplex tests |

## Verification

At root `cargo test sniffer` covers HTTP/h2c, TLS fragments, independent QUIC
versions/fixtures, Retry, packet numbers, corruption and bounds.
`cargo test conn::udp` covers domain routing, original replay/order, policy,
timeout/budget fallback and duplex backpressure.
Root real-config integration is required for changes here;
a SOCKS UDP test with encrypted Initial and local sink must preserve bytes
and replies, and split TCP headers/records must preserve application traffic.

## Known Gaps

QUIC sniffing does not imply QUIC outbound transport support.
