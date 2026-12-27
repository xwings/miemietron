---
eatmycode_version: "3.0.0"
---
# DNS and FakeIP

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/dns/, FakeIP, hosts, bootstrap DNS, nameserver policy or answer mapping.

## Responsibility and Status

Owns resolution (UDP, TCP, DoT, DoH, system), its cache, hosts, FakeIP and the
embedded DNS server. Status: `in progress` toward full parity.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/dns/mod.rs` / `DnsResolver`, `recreate_server` | Answers for clients, lookups of the core; the listener across reloads |
| `src/dns/upstream.rs` / `Upstream` | Which nameservers are asked: racing, policy, fallback, shared lookups |
| `src/dns/{dialer,doh}.rs` | The way to a nameserver; DoH |
| `src/dns/message.rs` | Wire format |
| `src/dns/{hosts,fakeip,cache}.rs` | Pinned names; pools and what keeps its address; LRUs |

## Local Conventions

[Root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- A client is answered by hosts, FakeIP, cache, nameservers, in this order
  (`serve`). FakeIP comes before the cache because `resolve_real_ip` fills it.
- `resolve_real_ip` never records ip→host: looking up an address shared by a CDN
  must not rename the connections of other hosts. Real addresses served to
  clients are recorded, fake ones never, and `reverse_lookup` asks the pools
  first. Flushing the cache keeps both.
- Replies of nameservers are passed on with CNAMEs, SOA and code, but without OPT.
  SERVFAIL and REFUSED are failures.
- An expired reply still answers, with TTL 1, while a new one is fetched. A
  lookup is shared by all who ask the same and goes on when they leave
  (`Upstream::exchange`).
- `DNS_TIMEOUT` bounds main and fallback servers together. A UDP query is
  repeated after 1, 2 ... s, which mihomo does not do (`exchange_udp`).
- `nameserver-policy` goes by order, but neighbouring domain patterns form one
  trie whose most specific pattern wins (`add_policy`).
- With `fallback-filter.geoip`, which is the default, and no database, every
  address but those of a LAN counts as foreign, so that `fallback` answers
  (`Fallback::distrusts`).
- Nameservers given by name are looked up in hosts, then with
  `default-nameserver`; the system's resolver leads back here (`dialer.rs`).
- What a resolver needs of others is wired from outside: `Matchers` for filters and
  policies and `set_fake_ip_rules` by `build_components`, the tunnel (`connect_to`)
  by that on a reload, by `Engine::start` at boot. Without it servers with `#proxy`
  or `respect-rules` fail. What filters look up in geo databases must be in
  `geo_lookups`, or it is not loaded.
- Whatever outlives a reload asks for the resolver per query (`Service` of the
  listener, `ResolverProvider` of the TUN): an old one answers from a pool that
  connections no longer look up.
- `dns.ipv6` is about clients; lookups of the core follow the general `ipv6`.

## Dependencies and Boundaries

[Conn](conn.md) recovers hosts, resolves for [rules](rules.md) and carries
connections to nameservers (`dial_nameserver`). Patterns and listening sockets are
those of [common](common.md), sockets to nameservers those of
[transport](transport.md). Read [config](config.md) for defaults and [TUN](tun.md)
for hijacked queries.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Answers, cache, mapping | `serve`, `lookup`, `Upstream::exchange` | `cargo test dns`; [conn](conn.md) for recovery |
| Fallback, filter, policy | `Plan`, `Fallback`, `parse_policies` | `cargo test dns::upstream`, `cargo test fakeip` |
| Nameserver transports | `NameServer`, `dialer.rs`, `doh.rs` | A real DoT and DoH server |
| Listener, reload | `recreate_listener` | `cargo test listener`; ask an address the route does not prefer |

## Verification

`cargo test dns` and the real-config check of the
[root](../../ARCHITECTURE.md#verification): domestic fake-ip traffic must match
DIRECT/IP rules by its real addresses, foreign traffic must take its proxy.
Compare the answers for many names with mihomo's.

Not tested: that a reload keeps ip→host (`patch_from`), and that a flush empties the
cache (`flush_cache`).

## Known Gaps

Nameservers by QUIC, `dhcp://` (but `system`), `tailscale://` or `easytier://` load
and fail every query; `h3=true` becomes HTTP/2. `prefer-h3`, `ecs`,
`cache-algorithm` and `listen-routing-mark` are ignored. There is no DoH server.
Behind the CNAME of a `hosts` alias only addresses are answered. A client's DNS
connection has no limit of queries.
