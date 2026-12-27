---
eatmycode_version: "3.0.0"
---
# Stream Transports

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/transport/, socket options, TLS verification, Reality, browser presets or stream wrappers.

## Responsibility and Status

Owns outgoing sockets and what is layered on them: TLS or Reality, then WebSocket,
gRPC, H2 or XHTTP. Status: `in progress` toward full parity; interoperation needs
the live checks below.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/transport/tcp.rs` / `connect_any`, `ConnectOpts` | Settings of the process; TCP, UDP and ICMP sockets |
| `src/transport/egress.rs` / `Finder` | The interface to a destination, for `auto-detect-interface` |
| `src/transport/stack.rs` / `wrap_transport` | Security, then transport |
| `src/transport/{tls,fingerprint}.rs` / `TlsConfigKey` | rustls: verification, pins, cached configs |
| `src/transport/reality.rs`, `reality/`, `x25519mlkem768.rs` | Reality and its own TLS 1.3 client |
| `src/transport/{ws,grpc,h2_transport,xhttp,http}.rs` | Wrappers; connections of hyper's client |

## Local Conventions

[Root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- SO_MARK is set only if configured: the way past OpenClash's rules is the GID
  ([runtime](runtime.md)), the way past the TUN is the interface.
- The interface of the node wins, then the global one, then the one `Finder`
  sees leading to the destination. Loopback is never bound.
- Listeners for proxy clients call `configure_accepted`: TCP_NODELAY and the
  configured keepalive, as in Go. The controller and the DNS server do not yet.
- A stream may hold written data until it is flushed. Whoever waits for an
  answer flushes first.
- No wrapper waits for the server unless its protocol does: `connect_grpc`
  returns before the response header, which servers send with their first
  message.
- gRPC, H2 and XHTTP announce Go's windows (`h2_transport::handshake`).
- TLS configs are cached for the process: whatever goes into one must be part of
  `TlsConfigKey`, or a node gets the verification of another.
- `fingerprint` pins a certificate; a browser's name in it pins nothing, where
  mihomo refuses it (`server_pin`). Validity is judged by `ntp::now()`.
- Reality has neither the cache nor the pin. Read the
  [Reality contract](../topics/reality.md) before changing its hello, presets, TLS
  client, certificates or key exchange: TLS success alone never means
  authenticated.
- What is not supported is an error, never a weaker layer, but for what Known Gaps
  say. An unknown `network` is plain TCP, as in mihomo.
- Read the [XHTTP contract](../topics/xhttp.md) before changing XHTTP modes,
  options or framing.

## Dependencies and Boundaries

This module knows neither rules nor outbounds. [Outbounds](outbounds.md) choose
layers, ALPN and what makes a node unusable, [DNS](dns.md) resolves servers,
[runtime](runtime.md) sets the global options, [TUN](tun.md) says which device to
stay clear of.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Sockets, interface | `tcp.rs`, `egress.rs` | `cargo test transport`; [TUN](tun.md) in a namespace |
| TLS, browsers, Reality | `TlsConfigKey`, `fingerprint.rs`, `reality/` | [Reality](../topics/reality.md); offline and live authentication |
| Wrappers | The file of the wrapper, `Carrier` | `cargo test transport`; a matching real server |

## Verification

`cargo test transport` and the [root checks](../../ARCHITECTURE.md#verification).
Offline tests prove nothing about a remote server: a live Reality node must
authenticate, download and upload.

Not tested: the trust anchors and the clock that certificates are judged by, a
pinned authority, and that windows are given back (`release_capacity`), without
which a long stream stalls.

## Known Gaps

Outside Reality, browser fingerprints only order ciphers and key-exchange groups
and give a default ALPN; Edge, 360, QQ and versioned names are unknown there.
Certificates are checked against webpki-roots, never the system's store;
`name-cert-verify` is ignored. Every stream has a connection of its own, so
`max-connections`, `min-streams`, `max-streams`, `ping-interval` and
`h-keep-alive-period` are ignored.
