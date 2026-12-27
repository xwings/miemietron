---
eatmycode_version: "3.0.0"
---
# Outbound Protocols

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/proxy/, outbound traits/registry/provider membership or protocol wire behavior.

## Responsibility and Status

Owns outbound protocols, the registry of proxies, providers and groups, and what
a name leads to. Status: `in progress` toward full parity; all types but ssr were
checked against a running mihomo as the server.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/proxy/mod.rs` / `OutboundHandler`, `ProxyManager`, `ResolvedPath` | Contracts; registry; a name followed to its outbound |
| `src/proxy/names.rs`, `provider.rs` | What a name may stand for; lists outside the config |
| `src/proxy/carrier.rs` / `Carrier` | The way to the server of VMess, VLESS and Trojan |
| `src/proxy/{datagrams,uot}.rs` | Datagrams over a stream |
| `src/proxy/{direct,reject,loopback}.rs` | Built-ins; connections of the core to itself |
| `src/proxy/{http,socks5,snell}.rs`, `{shadowsocks,ssr,vmess,vless,trojan,anytls}/` | Framing and crypto |

## Local Conventions

VMess is tested on recordings of a mihomo server (`vmess/testdata/`). Otherwise
[root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- What is missing here never goes DIRECT. An unsupported type, cipher, plugin or
  version fails the load; a provider leaves such a node out with a warning, if the
  error is `Unsupported`. Any other fails its whole list, that of an unknown type
  too: every type of mihomo without a handler belongs in `UNSUPPORTED_TYPES`.
- A node whose security layer, flow or network is missing loads with a warning and
  refuses every dial with `Unsupported` (`carrier::unusable`): the dial is not
  repeated and groups do not count it, but a delay test finds the node dead.
- A provider never replaces a name of the config (`assemble`). When its list
  changes, `AppState::rebuild_proxies` replaces the registry and keeps choices.
- An empty group dials its `empty-fallback` or fails. In mihomo all go DIRECT
  then, here only connections of the core itself and to nameservers.
- `takes_datagrams` is mihomo's `SupportUDP`: `udp` is off unless the node says
  so, and rules depend on it.
- A handler that owes its server a header says so with `handshake`, and an empty
  `poll_write` sends it: else protocols in which the server speaks first hang.
- `Carrier` differs by protocol where upstream does: ALPN, SNI, `Host`, the
  authority of gRPC. Do not even it out.
- One datagram connection serves all destinations of a client socket, and each
  reply names its sender, but for VMess without `packet-encoding`, which stays
  with the first. A cancelled receive must not lose what was read
  (`StreamPacketConn`).
- DIRECT refuses a client that is a socket of its own (`loopback.rs`): one to a
  redirect port itself would come back without end.

## Dependencies and Boundaries

Read [transport](transport.md) for security and wrappers, [DNS](dns.md) for
addresses of servers, [groups](proxy-groups.md) for choices, [conn](conn.md) for
callers, [common](common.md) for address encodings, and the
[XHTTP contract](../topics/xhttp.md) when changing XHTTP options or framing.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Framing | Header, stream and packet files | `cargo test proxy::`; streams and datagrams through a real server |
| Options of nodes | `Carrier`, constructor, `ProxyConfig::option` | `cargo test carrier`; the same config with `mihomo -t` |
| Registry, providers, filters | `assemble`, `group_members`, `names::check` | `cargo test proxy::tests`, `cargo test provider` |
| AnyTLS sessions | `anytls/session.rs` | `cargo test anytls` |

## Verification

`cargo test proxy::` and the [root checks](../../ARCHITECTURE.md#verification),
then a real mihomo listener for every changed protocol, with large transfers both
ways: tests against our own server prove less.

Not tested: that salts, nonces, IVs and keys are random; that a Shadowsocks or
Snell stream refuses a wrong authentication tag, and one of SS2022 a stale response
or one to another request; that Trojan and VMess owe their header (`handshake`);
the data path of ssr; CONNECT of the http outbound.

## Known Gaps

Refused: Vision and `encryption` of VLESS; ECH, ShadowTLS, RestLS, JLS, client
certificates; `network: http` of VMess and VLESS; mKCP, `mekya`, `tlsmirror-opts`
and aes-128-cfb of VMess; XHTTP but over HTTP/2; Trojan `ss-opts`; ss ciphers of
`UNIMPLEMENTED_METHODS`, gost-plugin, kcptun, v2ray-plugin without `mux: false`;
ssr but `plain` with `origin` and a cipher of `SsrCipher`; snell but 1 and 3.

Providers: a list of share links instead of YAML fails (`ProxyProvider::load`).
Nodes of equal name in two providers become one, that of the first provider by name
(`assemble`); mihomo keeps them apart. mihomo also closes what runs through a
provider when a config is loaded.

Without effect: `dialer-proxy` (the server is dialed directly), UDP of ssr,
`alterId` above 0 (all warned); `ip-version`, `mptcp`, `smux`, stream reuse of
gRPC, H2 and XHTTP; client certificates of http, socks5 and v2ray-plugin, and ECH
of the last; an ss plugin of an unknown name, as in mihomo; of providers
`override`, `dialer-proxy`, `age-secret-key` and all of `health-check` but the URL.

mihomo speaks plain TLS for Trojan with `network: h2`, and makes up a `Host` and a
browser's User-Agent for VLESS over WebSocket without TLS. Shadowsocks AEAD and
Snell take about twice mihomo's time for bulk data.
