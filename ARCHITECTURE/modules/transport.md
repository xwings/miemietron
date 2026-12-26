---
eatmycode_version: "2.0.0"
---
# Stream Transports

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/transport/, socket options, TLS verification, Reality, browser presets or stream wrappers.

## Responsibility and Status

Owns protocol-independent TCP/security/wrapper composition. Status: `in progress` toward full parity; implemented for TCP, TLS, WS (with early data and `v2ray-http-upgrade`), gRPC, H2, H2-XHTTP and Reality. Reality sends
mihomo's uTLS ClientHellos; plain TLS does not. Protocol interoperation needs the targeted checks below.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/transport/tcp.rs` / `configure`, `connect_any`, `ConnectOpts` | Process-wide socket settings; TCP, UDP and ICMP sockets |
| `src/transport/tcp.rs` / `configure_accepted` | Options of a client's connection |
| `src/transport/egress.rs` / `Finder` | The interface to a destination while a TUN runs |
| `src/transport/stack.rs` / `wrap_transport` | Shared security then transport layering |
| `src/transport/tls.rs`, `fingerprint.rs` | rustls config cache, connectors, verification, pins, cipher/group ordering |
| `src/transport/http.rs` / `HttpConnection` | Connections for hyper's HTTP client (DoH, HTTP proxy) |
| `src/transport/reality.rs`, `reality/{hello,tls13,cert,fallback}.rs`, `x25519mlkem768.rs` | Reality: uTLS-preset hello, session-ID auth, its own TLS 1.3 client, fallback fetch |
| `src/transport/{ws,grpc,h2_transport,xhttp}.rs` | Async wrappers and framing |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.

## Contracts and Invariants

Each wrapper accepts AsyncRead/AsyncWrite; `proxy::carrier` chooses spec/ALPN.
`Secured`/`Layered` enums keep composition statically dispatched. Security wraps
TCP before WS/gRPC/H2/XHTTP. Unsupported paths error rather than degrade.

TCP uses configured SO_MARK only. OpenClash bypass is a process-GID contract;
TUN loop avoidance uses physical-interface binding. Per-proxy interface wins,
then explicit global interface, then the one `Finder` sees leading to the
destination: a neighbour's own interface, else that of the default route,
looked up again after a second. Loopback destinations are never bound. Apply
configured keepalive to outbound and accepted sockets; disable when requested.
Outbound and accepted sockets enable TCP_NODELAY as Go does: small records and
the end of an answer must not wait for Nagle/delayed-ACK interactions.

`connect_any` dials the first address of each family at once and goes on to
the next of a family when one fails; `tcp-concurrent` dials all.

gRPC, H2 and XHTTP announce Go's receive windows (4 MiB per stream), which is
the rate a long way allows, and set h2's budget for small unread frames to the
same: its default closes the connection of a slow reader. No wrapper waits for
the server unless its protocol does: `connect_grpc` returns before the
response header, which servers send with their first message. Each stream has a
connection of its own; nothing is shared or pooled.

`fingerprint` of a node pins the SHA-256 of a certificate; a browser's name in
it is let through and pins nothing. Normal TLS config is cached process-wide by
verification mode, pin, fingerprint and effective ALPN. ServerName remains per
dial. Certificate validity is judged by
`ntp::now()`. Reality shares none of this: it does not use rustls, and every
connection builds its own hello and keys.

Read [Reality contract](../topics/reality.md) for any Reality hello, preset,
TLS 1.3 client, certificate or key-exchange change. Authentication is inside
the TLS 1.3 ClientHello session ID, not an application header. An ordinary
camouflage certificate must fail proxy authentication. A stream may hold
written data until flushed: relays must flush before waiting on a read. Read
[XHTTP contract](../topics/xhttp.md) when editing XHTTP modes/options or H2
request framing; it owns that expanded wrapper contract.

## Dependencies and Boundaries

[Outbounds](outbounds.md) own protocol headers and which options make a node
unusable, [DNS](dns.md) owns proxy host resolution, [runtime](runtime.md) sets
global options and GID, [TUN](tun.md) says when to stay clear of its device.
Transport must not depend on rule evaluation or concrete outbound types.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| TCP/interface/keepalive | `tcp.rs`, `egress.rs`, runtime/TUN setters, socket tests | `cargo test transport`; inbound/TUN partner tests |
| TLS/browser/Reality | TLS config keys, fingerprint, Reality hello/verifier | Reality topic and offline/live auth checks |
| WS/gRPC/H2/XHTTP | Wrapper read/write/flow control and adapter ALPN | Transport tests + matching real endpoint |

## Verification

`cargo test transport` at root covers the wrappers and TLS config behavior.
`cargo test transport::reality` verifies preset layouts, session-ID auth, full
handshakes against a rustls server on every suite and the hybrid group, and
rejection of a wrong authentication key. These do not prove a remote server.
Live Reality checks must show successful authentication, a proxied download
and a proxied upload; a hello comparison against a current mihomo binary
guards the presets. See topic for exact invariants.

## Known Gaps

Outside Reality, browser fingerprints are a rustls crypto/ALPN shim rather
than uTLS wire presets, and Edge/360/QQ and the historical preset names are
unrecognized there. Reality lacks only uTLS `randomized`. QUIC/h3 transport is
out of scope. XHTTP restrictions are documented in its topic.
Do not claim XTLS-Vision from this layer; VLESS currently lacks its framing.
Certificates are checked against webpki-roots; neither the system's store nor
`name-cert-verify` is used. A new connection per stream costs gRPC and H2 a
handshake each that upstream saves; `max-connections`, `min-streams`,
`max-streams`, `ping-interval` and `h-keep-alive-period` are ignored.
