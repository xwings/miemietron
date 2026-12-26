---
eatmycode_version: "2.0.0"
---
# Inbound Listeners

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/inbound/, listen addresses, HTTP/SOCKS authentication, access lists, mixed dispatch, redir or TPROXY listeners.

## Responsibility and Status

Owns local proxy listeners and transparent TCP acceptance. Status: `in progress` toward full parity; implemented HTTP (CONNECT, plain requests, upgrades), SOCKS4/4a CONNECT, SOCKS5 CONNECT/UDP ASSOCIATE,
mixed, redir and TPROXY for both address families; gaps below remain.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/inbound/mod.rs` / `Listeners::update` | A task per configured port, started and ended as the config changes |
| `src/inbound/mod.rs` / `Listener::serve` | First-byte dispatch |
| `src/inbound/mod.rs` / `listen_address`, `admit` | `allow-lan`/`bind-address`; access lists and who has to log in |
| `src/inbound/http.rs` / `serve`, `Session` | Login, CONNECT tunnels, one route per plain request |
| `src/inbound/socks.rs` / `serve_v4`, `serve_v5`, `relay_udp` | SOCKS4/4a, RFC1928/1929, UDP relay |
| `src/inbound/redir.rs` / `run_redir`, `run_tproxy` | SO_ORIGINAL_DST redir and IP_TRANSPARENT TCP |
| `src/config/mod.rs` | Top-level listener port, address, authentication and access options |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.

## Contracts and Invariants

`Listeners::update` runs at start, on reloads (`PUT /configs` only with
`force=true`, as upstream) and on `PATCH /configs`. A listener that is where
it should be stays, any other ends first; its connections go on. One that
failed is tried again next time. Sockets come from [common](common.md)
`listen`: a wildcard address, the IPv4 one too, serves both families, and IPv4
clients are shown as IPv4. With
`allow-lan: false` every listener is on 127.0.0.1; a `bind-address` that is
neither an address nor `localhost` is an error, not a wildcard.

Every connection is judged by the running config: `admit` applies
`lan-allowed-ips`, `lan-disallowed-ips` and `skip-auth-prefixes` to HTTP, SOCKS
and mixed clients only. The mixed port peeks one byte: 4 and 5 are SOCKS, the
rest is HTTP.

Parse/auth belongs to ingress; rule matching/dialing belongs to conn. Each
connection carries an `Inbound` (type, client, address, listener name, user),
which `IN-*` rules and `/connections` show. Names end in no dot, and IP
literals are addresses (`Address::of_host`).

Plain HTTP requests are routed one by one: hyper serves the client, and the
session's own HTTP client keeps the connections to the servers, so that one
proxy connection may reach many of them. `Host` names the server. Hop-by-hop
headers go no further. A server may end a connection that was kept for it: the
request is then sent once more if that can do no harm (Go's
`shouldRetryRequest`). Once logged in, a client stays so for its connection;
wrong credentials get 403, missing ones 407.

`transport::tcp::configure_accepted` gives accepted connections keepalive and
TCP_NODELAY. Do not add SO_MARK to them;
OpenClash outbound bypass uses process GID. Redir reads the original
destination; TPROXY's is the socket's own address, requiring Linux privileges.
Both ports also take TPROXY UDP through [TUN](tun.md); failing to is only a
warning. A client of these ports themselves is refused by DIRECT, see
[outbounds](outbounds.md), or the core would dial itself without end.

A SOCKS5 or mixed listener also binds UDP on its own address; failing to bind
it fails the listener. CONNECT and UDP ASSOCIATE both answer with the address
the TCP connection was accepted on. A UDP session belongs to the address a
client sends from, not to the TCP connection, which is only held open until
the client closes it. Datagrams with nonzero reserved bytes or a fragment
number are dropped; replies carry the address they came from. Session lifetime
and queueing belong to [conn](conn.md).

Listeners are driven by top-level port fields. Nonempty custom `listeners:` is
outside scope and rejected at config load.

## Dependencies and Boundaries

Read [conn](conn.md) for host/stream/UDP handoff changes, [config](config.md)
for port/auth shapes, [sniffer](sniffer.md) for lookahead/replay and
[TUN](tun.md) for transparent UDP. Protocol encoders come from
[common](common.md); inbounds do not choose outbounds themselves.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| HTTP/SOCKS wire/auth | Owning parser and socket tests | `cargo test inbound`; root live proxy smoke |
| Listeners, address, access | `Listeners`, `listen_address`, `admit`, `common::listen` | `cargo test inbound::tests`, `cargo test common::listen` |
| UDP associate/lifecycle | `relay_udp`, packet codec, queue install | Conn UDP + SOCKS datagram tests |
| Transparent acceptance | Original-dst and socket options | Linux CAP_NET_ADMIN integration |

## Verification

`cargo test inbound` at root covers local listener protocol tests. A configured
HTTP mixed-port request and SOCKS5 request must reach domestic/foreign targets
using fixture credentials; root Verification gives the common process recipe.
Transparent IPv4/IPv6 behavior needs real nft redirect/TPROXY rules, which a
user and network namespace (`unshare -Urnm`) allows without root.

## Known Gaps

A client's HTTP connection lasts as HTTP/1.1 has it; mihomo closes it after a
request without `Proxy-Connection: keep-alive`. URLs with raw `<`, `>`,
backtick or non-UTF-8 bytes are refused with 400, which mihomo passes on, and
so are folded headers. PATCH `/configs` does not take the access lists.
