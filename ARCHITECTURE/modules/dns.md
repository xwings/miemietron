---
eatmycode_version: "2.0.0"
---
# DNS and FakeIP

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/dns/, FakeIP, hosts, bootstrap DNS, nameserver policy or answer mapping.

## Responsibility and Status

Owns upstream UDP/TCP/DoT/DoH/system resolution, caching, hosts, FakeIP and
embedded DNS serving. Status: `in progress` toward full parity; implemented with known parity gaps below.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/dns/mod.rs` / `DnsResolver::serve`, `process_dns_query` | What a client gets: hosts, FakeIP, nameservers; mappings |
| `src/dns/mod.rs` / `resolve_real_ip`, `resolve_proxy_server`, `resolve_direct` | Lookups of the core: for rules, node servers, DIRECT |
| `src/dns/mod.rs` / `recreate_server`, `serve_stream`, `ResolverProvider` | Listener across reloads; DNS over a stream; live resolver for long-lived tasks |
| `src/dns/upstream.rs` / `Upstreams`, `Upstream`, `NameServer` | Which servers are asked, racing, policy, fallback, cache, shared lookups |
| `src/dns/dialer.rs`, `doh.rs` | Direct, by rules or through an outbound; DoH over HTTP/1.1 and 2 |
| `src/dns/message.rs` / `Query`, `Message` | Wire format; replies pass through with all their records |
| `src/dns/hosts.rs`, `fakeip.rs`, `cache.rs` | Pinned names and aliases; pools and what keeps its address; LRUs |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.

## Contracts and Invariants

Client answer order is hosts → FakeIP/filter → cache → upstream (`serve`).
FakeIP must precede the cache because `resolve_real_ip` shares it. Replies of
nameservers are passed on whole (CNAMEs, SOA, response code), with the TTLs
left; hosts and fake answers are made here (`fake-ip-ttl`, at least 1).

An expired reply still answers, with TTL 1, while a new one is fetched, so
nobody waits because a record expired. One lookup serves everyone who asks the
same question meanwhile; it goes on when they leave, and a failed one is
repeated once in the background. `DNS_TIMEOUT` (5 s) bounds a lookup across
main and fallback servers. A UDP query without reply is sent again after 1, 2
... s, which mihomo does not do. Only SERVFAIL/REFUSED fail a nameserver;
truncated replies are asked for again over TCP.

`nameserver-policy` comes first: entries in order, but neighbouring domain
patterns form one trie whose most specific pattern wins. `fallback` is asked
together with the main servers (`fallback-lazy-query`: after them) and wins if
an address of theirs is of another country than `geoip-code` or in `ipcidr`;
without a database every country is another one. Policies and filters look at
the rule engine through `Matchers`, wired once it exists; `geo_lookups` says
what they need of the databases.

Nameservers given by name are looked up in hosts, then with
`default-nameserver`, never by the system, which leads back here. `#name` sends
an entry through an outbound, group or interface; `respect-rules` has the rules
decide for all but `proxy-server-nameserver`, which it requires.

`resolve_real_ip` does not populate ip→host: rule-only lookups of shared CDN
addresses must not rewrite unrelated hosts. ip→host is an LRU of 4096 entries
without expiry, written for every real address served to a client, never for
fake IPs; `fake-ip-disable-mapping` stops it for resolver answers. Reverse
lookup consults the FakeIP pools first. Flushing the DNS cache keeps both.
With general `ipv6` on, a lookup asks for A and AAAA at once and waits for the
latter `ipv6-timeout` (100 ms) longer; `dns.ipv6` is about clients only.

Entries of filters and policies are patterns ([common](common.md)), `geosite:`
or `rule-set:` (`rules::filter::FilterEntry`); an invalid pattern or unknown rule
set fails the load. `fake-ip-filter-mode` is blacklist, whitelist or rule, in
which the entries are rules ending in `fake-ip` or `real-ip`.

UDP replies leave from the address the client asked, else NAT drops them, and
fit its EDNS size (512 without). `recreate_server` runs at boot and on every
reload: an unchanged `dns.listen` keeps the sockets and swaps the resolver
unless one of them could not be bound; `:port` binds every address of both
families. Tasks outliving a reload
(listener, TUN dns-hijack) fetch the resolver per query: one kept from boot
answers from a pool that connections no longer look up.

## Dependencies and Boundaries

[Conn](conn.md) recovers hosts, asks for real IPs when [rules](rules.md)
need them and carries connections to nameservers (`dial_nameserver`).
Read [config](config.md) for defaults/filter shapes and [TUN](tun.md) when
changing DNS hijack behavior.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Resolve/cache/mapping | `serve`, `lookup`, `Upstream::exchange` | `cargo test dns`; conn/rules integration |
| Fallback/filter/policy | `Plan`, `Fallback`, `parse_policies` | `cargo test fallback`; `cargo test fakeip` |
| Transports of nameservers | `NameServer`, `dialer.rs`, `doh.rs` | `cargo test dns::upstream`; a real DoT and DoH server |
| Listener/reload | `recreate_listener`, `common::listen::UdpServer` | `cargo test listener`; ask an address the route does not prefer |

## Verification

`cargo test dns` at root. Preserve tests proving real-IP lookup does not
corrupt mappings and cache population cannot shadow FakeIP. Root requires a
real-config smoke check for DNS changes: fake-ip domestic traffic must match
DIRECT/IP rules using real destinations, with foreign traffic selecting its
configured proxy. Compare the answers for many names with mihomo's.

## Known Gaps

Nameservers over QUIC or named by `dhcp://` (other than `system`) load and fail
every query, as do those without a usable address; `h3=true` falls back to
HTTP/2 and `ecs` is ignored, each with a warning. There is no DoH server. `cache-algorithm` is ignored, the cache is an
LRU. Hosts of fallback servers may get fake IPs. A DNS connection of a client
has no limit of queries.
