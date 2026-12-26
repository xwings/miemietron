---
eatmycode_version: "2.0.0"
---
# Outbound Protocols

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/proxy/, outbound traits/registry/provider membership or protocol wire behavior.

## Responsibility and Status

Owns outbound stream/datagram protocols, proxy/provider registry and action
resolution. Status: `in progress` toward full parity; implemented for the types below, all but ssr
checked against a running mihomo as the server; what mihomo has beyond that is listed at the end.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/proxy/mod.rs` / `OutboundHandler`, `OutboundPacketConn`, `Handshake` | Stream/datagram contracts |
| `src/proxy/mod.rs` / `ProxyManager`, `ResolvedPath` | Constructors, groups, name → outbound with the groups on the way |
| `src/proxy/names.rs`, `provider.rs` | What a name may stand for; lists kept outside the config |
| `src/proxy/carrier.rs` / `Carrier` | The way to the server of VMess, VLESS and Trojan |
| `src/proxy/datagrams.rs`, `uot.rs` | Datagrams over a stream: XUDP, packetaddr, UDP-over-TCP |
| `src/proxy/{direct,reject,loopback}.rs` | Built-ins; connections of the core to itself |
| `src/proxy/{http,socks5,snell}.rs`, `src/proxy/{shadowsocks,ssr,vmess,vless,trojan,anytls}/` | Protocol framing and crypto |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation. VMess
is tested on recordings of a mihomo server in `vmess/testdata/`.

## Contracts and Invariants

Types are direct, reject, ss, ssr, socks5, http, vmess, vless, trojan, snell and
anytls. Built in are DIRECT, COMPATIBLE, REJECT, REJECT-DROP, PASS, PASS-RULE.
What is missing here must never go DIRECT without a word:

- An unsupported type (`UNSUPPORTED_TYPES`) in `proxies:` fails the load as
  `unsupport proxy type: <T>`; so does an unsupported cipher, plugin, obfs,
  version of snell or variant of XHTTP. A provider leaves such nodes out with a
  warning; any other error in its list keeps the old one.
- A node of VMess, VLESS, Trojan or AnyTLS that asks for a security layer, flow
  or network there is none of here stays in the list, warns at load and refuses
  every dial (`carrier::unusable`).
- The errors are `Unsupported`: whoever gets one knows that trying again is of
  no use.

Names are checked as in mihomo (`names::check`): duplicates, loops of groups and
unknown members fail the load. A provider never replaces a name of the config,
and its node named like a group is left out. `ProxyManager` is rebuilt when the
list of a provider changes (`renewed`); choices are carried over. A group left
empty dials through its `empty-fallback`, else fails, where mihomo goes DIRECT.

`ResolvedPath` keeps the groups on the way: chains for the API, `touch` and the
result of the dial for each. `takes_datagrams` is mihomo's `SupportUDP`; `udp`
is off unless the node says so. PASS and PASS-RULE leave a connection to the
next rule ([rules](rules.md)); dialed as such they refuse, like REJECT.
REJECT-DROP holds the client for 60 s.

A handler that owes its server a request header says so with `handshake`; an
empty `poll_write` sends it. The server must hear of the destination without
waiting for the client, or protocols where the server speaks first hang.

`Carrier` reads the options the three protocols share. Differences are
upstream's: VMess/VLESS force http/1.1 on WebSocket, Trojan only without `alpn`;
VMess/VLESS name the server's address as WebSocket `Host`, not `servername`;
gRPC and H2 always offer h2; `tls: false` adds no security. `fingerprint` pins a
certificate, `client-fingerprint` names a browser.

One datagram connection serves all destinations of a client socket. VLESS uses
XUDP unless told `packetaddr`; VMess sends everything to the first destination
unless told either; AnyTLS uses UDP-over-TCP v2, Shadowsocks too if asked. A
reply comes with its sender's address. `StreamPacketConn` keeps what it has read
when a receive is cancelled. DIRECT has one socket for both address families.

DIRECT refuses a connection whose client is a socket of its own (`loopback`):
one to a redirect port itself would lead back in without end.

AnyTLS pools TLS sessions and sweeps idle ones. Frames are
`[command:1][stream-id:4][length:2][payload]` BE; padding follows the server's
scheme.

## Dependencies and Boundaries

Read [transport](transport.md) for security/wrapper composition, [DNS](dns.md)
for proxy-server bootstrap, [groups](proxy-groups.md) for selection/history and
[conn](conn.md) for route/dial callers. Address wire encoders belong to
[common](common.md), files of providers to [runtime](runtime.md). Read
[XHTTP contract](../topics/xhttp.md) when changing XHTTP options or framing.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Protocol framing | Owning header/stream/packet tests | `cargo test proxy::`; a real server for streams, one-way ends and datagrams to several destinations |
| Options of nodes | `Carrier`, constructor, `ProxyConfig::option` | `cargo test carrier`; the same config with `mihomo -t` |
| Registry/provider/filter | `assemble`, `group_members`, `names::check` | `cargo test group_members`, `cargo test provider` |
| AnyTLS lifecycle | `anytls/session.rs`, frames/padding/pool | `cargo test anytls` |

## Verification

`cargo test proxy::` at root covers framing, options, names and providers;
`cargo test group_members` pins inclusion/exclusion order and scope. Tests with
our own server prove less than one connection to a real mihomo listener: run
every changed protocol against one, with large transfers in both directions.
Root real-config smoke checks confirm the outbound actually chosen.

## Known Gaps

Not implemented, refused as said above: Vision (`flow: xtls-rprx-vision`) and
`encryption` of VLESS; ECH, ShadowTLS, RestLS, JLS, client certificates;
`network: http` and mKCP; XHTTP over other versions than HTTP/2 and
`download-settings`; Trojan `ss-opts`; ss ciphers of `UNIMPLEMENTED_METHODS` and
plugins gost-plugin, kcptun, v2ray-plugin with mux; ssr obfs but `plain` and
protocols but `origin`; snell versions 2, 4, 5; VMess aes-128-cfb.

Not in effect: `dialer-proxy` (warned, the server is dialed directly),
`ip-version`, UDP of ssr (warned, dropped), `alterId` above 0 (warned, AEAD),
stream reuse options of gRPC, H2 and XHTTP (one connection per stream), provider
`override` and all of its `health-check` but the URL, client certificates of
http/socks5.
Shadowsocks AEAD and Snell take about twice mihomo's time for bulk data.
