---
eatmycode_version: "2.0.0"
---
# Common Primitives

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/common/, destination encoding, domain/network/number sets, listening sockets, delay history, SingleDo or memory reporting.

## Responsibility and Status

Owns leaf utilities shared by routing, outbounds, listeners and controller. Status: `in progress` toward full parity; implemented; source-level contracts below supersede broader upstream APIs.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/common/addr.rs` / `Address`, `encode_*`, `decode_*` | Destination with port; canonical protocol encodings |
| `src/common/addr.rs` / `any_of`, `is_global_unicast`, `interface_addresses` | Go's idea of which address to use |
| `src/common/{domain_set,trie}.rs` | Domain patterns as a set; as keys of values |
| `src/common/{cidr,ranges,pattern}.rs` | Sets of networks and of numbers; users' regular expressions |
| `src/common/cycle.rs` / `find` | Names that lead back to themselves |
| `src/common/listen.rs` / `tcp`, `accept`, `UdpServer` | Every socket the core listens on |
| `src/common/{delay_history,singledo,mem}.rs` | Bounded history; cached computation; process memory |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.
`listen::test_support` has free ports for the tests of all modules.

## Contracts and Invariants

Preserve domain names through routing; resolve only at the responsible DNS
boundary. SOCKS5 encoding is `atyp·address·port` with domain tag 3/IPv6 tag 4;
VMess/VLESS is `port·atyp·address` with domain tag 2/IPv6 tag 3. Do not copy
encoders or decoders into each protocol: Trojan/SS/SOCKS use the SOCKS order.
`any_of` prefers IPv4, as mihomo does wherever one address is enough.

What users write is read as Go reads it, and in one place: a second parser of
domains, networks, numbers or patterns would disagree with the first.

- `DomainSet` and `DomainTrie` share `pattern_paths`: case-insensitive, `*` is
  exactly one label, `+.x` is x and its subdomains, `.x` subdomains only. The
  set answers from a compact trie without recursion, since lists come from
  others and may be hostile; the trie returns the value of the most specific
  pattern.
- `cidr::parse_prefix` wants an address and a number of bits; `IpCidrSet` merges
  networks and ranges and is searched by halving.
- `ranges` holds ports, status codes and the like: `80/443,8000-8100`, no range
  for everything, ends in either order, too large numbers wrap.
- `Pattern` may look ahead and behind (regexp2). One that takes too many steps
  does not match.

Listeners follow Go: `:port` and wildcard addresses take both families. `accept`
survives a system out of files without spinning. `UdpServer` replies from the
address the client asked, else NAT drops the reply.

`DelayQueue` is thread-safe, evicts oldest and holds at most 10 samples. A delay
of zero represents failed/timeout state (`delay_history.rs`).

`SingleDo` is synchronous, not an async singleflight API. `do_sync` holds its
mutex across the closure, caches for `wait`, and returns `(value, shared)`;
callers must not block or await within the closure. `reset` forces recompute.
DNS uses its own async deduplication mechanism.

## Dependencies and Boundaries

[Outbounds](outbounds.md) consume address encoders; [conn](conn.md) and
[inbound](inbound.md) exchange `Address`. [Rules](rules.md), [DNS](dns.md) and
[sniffer](sniffer.md) match with the sets. [Groups](proxy-groups.md) own how
history/SingleDo influence selection, and [API](api.md) exposes history/memory.
Do not introduce upward protocol/state dependencies into shared primitives.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Address layout | `addr.rs` encoders + dependent protocol header tests | `cargo test common`; affected outbound tests |
| Patterns/sets/ranges | Owning file, upstream's parser of the same option | `cargo test common`; `cargo test rules`, `cargo test dns` |
| Listening sockets | `listen.rs` | `cargo test listen`; IPv4, IPv6 and a machine without IPv6 |
| History/cache semantics | `delay_history.rs`, `singledo.rs` tests | Group/API tests for public behavior changes |

## Verification

`cargo test common` at root covers encodings both ways, patterns, sets, ranges,
listening sockets and replies, history bounding/eviction, and SingleDo caching,
expiration and reset. Aggregate build/tests are in root Verification.

## Known Gaps

No dedicated common error module; errors live with owners. Some helpers are
allowed dead code to preserve currently unused utility surface. Delay history
capacity is fixed to mihomo's 10 samples, not a configurable setting.
