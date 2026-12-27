---
eatmycode_version: "3.0.0"
---
# Common Primitives

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/common/, destination encoding, domain/network/number sets, listening sockets, delay history, SingleDo or memory reporting.

## Responsibility and Status

Owns the leaf types and utilities that routing, outbounds, listeners and the
controller share. Status: `in progress` toward full parity.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/common/addr.rs` / `Address` | Destination with port, its wire encodings, which address to use |
| `src/common/{domain_set,trie}.rs` / `DomainSet`, `DomainTrie` | Domain patterns as a set; as keys of values |
| `src/common/{cidr,ranges,pattern}.rs` | Sets of networks and numbers; users' regular expressions |
| `src/common/listen.rs` / `UdpServer` | Every TCP and UDP socket the core listens on; `test_support` has free ports |
| `src/common/{cycle,delay_history,singledo,mem}.rs` | Name loops; bounded history; cached computation; memory |
| `src/common/windows.rs` | What other modules ask of Windows, where `/proc`, `nix` and `libc` have it on Linux |

## Local Conventions

[Root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- Keep a domain name a name: only the responsible DNS boundary resolves it.
- Protocols share two framings of a destination (`addr.rs`) and do not encode
  them themselves. SOCKS5, Trojan and Shadowsocks use `type·address·port` with
  domain 3 and IPv6 4; VMess and VLESS `port·type·address` with domain 2 and
  IPv6 3. UoT, packetaddr, Snell and the SOCKS inbound have code of their own.
- `any_of` prefers IPv4, as mihomo does wherever one address is enough.
- What users write is to be read as Go reads it, and in one place
  (`pattern_paths`, `cidr::parse_prefix`, `ranges::parse`, `Pattern`): a second
  parser disagrees with the first, as it does for the networks of Known Gaps.
- Lists come from others and may be hostile: `DomainSet` answers without
  recursion, and a `Pattern` that takes too many steps does not match.
- `UdpServer` replies from the address the client asked, else NAT drops the
  reply. `listen::accept` survives a system that is out of files without
  spinning.
- A delay of zero stands for a failed test (`DelayQueue`).
- `SingleDo::do_sync` holds its mutex across the closure, which must neither
  block nor await. DNS shares lookups by a mechanism of its own.

## Dependencies and Boundaries

Nothing here may depend on a protocol, on rules or on `AppState`. Nearly all
modules use `Address`; [rules](rules.md), [DNS](dns.md), [sniffer](sniffer.md) and
[groups](proxy-groups.md) the sets; groups and [API](api.md) the history.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Address layout | Encoders and decoders of `addr.rs` | `cargo test common`; tests of the protocols that use it |
| Patterns, sets, ranges | Owning file, upstream's parser of the option | `cargo test common`, `cargo test rules`, `cargo test dns` |
| Listening sockets | `listen.rs` | `cargo test listen`; IPv4, IPv6 and a machine without IPv6 |
| History, SingleDo | `delay_history.rs`, `singledo.rs` | `cargo test proxy_group`, `cargo test api` |

## Verification

`cargo test common` and the [root checks](../../ARCHITECTURE.md#verification).

## Known Gaps

Only `src/rules/` reads networks with `parse_prefix`. The fake-IP ranges,
`fallback-filter`, `skip-auth-prefixes`, `lan-(dis)allowed-ips` and
`route-exclude-address` leave them to `ipnet`, which takes `10.0.0.01/8`, where
mihomo fails the load.
