---
eatmycode_version: "3.0.0"
---
# Inbound Listeners

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/inbound/, listen addresses, HTTP/SOCKS authentication, access lists, mixed dispatch, redir or TPROXY listeners.

## Responsibility and Status

Owns the HTTP, SOCKS, mixed, redir and TPROXY listeners: who may connect, and
where to. Status: `in progress` toward full parity.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/inbound/mod.rs` / `Listeners::update`, `listen_address`, `admit` | Listeners following the config; addresses; access |
| `src/inbound/http.rs` / `Session` | CONNECT, plain requests, upgrades, login |
| `src/inbound/socks.rs` / `relay_udp` | SOCKS4/4a, SOCKS5 with UDP |
| `src/inbound/redir.rs` | Redirected and TPROXY TCP |

## Local Conventions

[Root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- `Listeners::update` runs at the start, on `PATCH /configs` and on every reload,
  which brings new options only if forced. A listener that is where it should be
  stays, others end first, connections go on, and one that failed is tried again.
- With `allow-lan: false` all listen on 127.0.0.1. A `bind-address` other than
  `*`, an address or `localhost` is an error, never a wildcard
  (`listen_address`).
- Every connection is judged by the running config: `admit` applies the access
  lists and `skip-auth-prefixes` to TCP clients of HTTP, SOCKS and mixed ports.
  As in mihomo, redir, TPROXY and all UDP are neither filtered nor authenticated.
- Inbounds parse and authenticate; they never choose an outbound. An `Inbound`
  tells [conn](conn.md) who came in where, which `IN-*` rules match.
- A proxy connection may reach many servers: plain HTTP requests are routed one
  by one, by `Host`, and hop-by-hop headers end here.
- A request is repeated on another connection only where that does no harm, as
  Go's `shouldRetryRequest` has it.
- A client that logged in stays so for its connection. Wrong credentials get
  403, missing ones 407 (`Session::log_in`).
- Accepted sockets never get SO_MARK; `configure_accepted` sets the rest.
- Redir asks for the original destination, TPROXY's is the address of the socket.
  Both ports also take UDP through [TUN](tun.md), and failing to is a warning.
- A SOCKS5 or mixed listener that cannot bind UDP fails as a whole. A UDP session
  belongs to the address that sends, not to the TCP connection, which a client
  merely holds open. Fragments are dropped (`decode_udp_packet`).

## Dependencies and Boundaries

Sockets come from [common](common.md), the encodings of SOCKS are its own. Read
[conn](conn.md) for the handoff, [config](config.md) for the options and
[sniffer](sniffer.md) for read-ahead. DIRECT refuses connections of the core that
a redirect port brings back ([outbounds](outbounds.md)).

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| HTTP, SOCKS, login | `http.rs`, `socks.rs` | `cargo test inbound`; `curl` through the mixed port |
| Listeners, addresses, access | `Listeners`, `listen_address`, `admit` | `cargo test inbound::tests`, `cargo test listen` |
| UDP associate | `relay_udp` | `cargo test socks`; [conn](conn.md) for sessions |
| Transparent TCP | `redir.rs` | Real nft rules in a namespace |

## Verification

`cargo test inbound`, then HTTP and SOCKS5 requests with right, wrong and no
credentials ([root checks](../../ARCHITECTURE.md#verification)). Transparent
listeners need real redirect and TPROXY rules, which `unshare -Urnm` allows
without root; unit tests do not prove them.

## Known Gaps

An HTTP connection lasts as HTTP/1.1 has it; mihomo closes it after a request
without `Proxy-Connection: keep-alive`. A URL with raw `<` or `>`, a backtick in
the path, a `"` in the query or bytes that are not UTF-8 gets 400, and so do
folded headers. Windows has neither redir nor TPROXY.
