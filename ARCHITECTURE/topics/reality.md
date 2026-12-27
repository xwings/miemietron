---
eatmycode_version: "3.0.0"
---
# Reality Handshake and Authentication

Owner: [Transport](../modules/transport.md)

Read when: changing Reality, its ClientHello presets, the TLS 1.3 client under
it, hybrid key exchange, certificate checks or the fallback fetch.

## Contract

mihomo builds the hello with uTLS and runs the handshake on uTLS's fork of Go's
`crypto/tls`. rustls cannot send a hello it did not build, so that stack is
written anew here, file by file:

| File | Upstream it mirrors |
| --- | --- |
| `src/transport/reality.rs` | `adapter/outbound/reality.go`, `component/tls/reality.go` |
| `reality/hello.rs` | `component/tls/utls.go`; uTLS `u_parrots.go` of the version mihomo pins |
| `reality/tls13.rs` | uTLS `handshake_client_tls13.go`, `conn.go` |
| `reality/cert.rs` | `realityVerifier.VerifyConnection`, uTLS `decompressCert` |
| `reality/fallback.rs` | `realityClientFallback` |

- A completed handshake is not an authenticated one. Only a certificate whose
  signature is the HMAC of its Ed25519 key under the auth key is the server's. Any
  other chain must verify for the camouflage name; then `fallback::browse` acts
  like a browser, and the dial fails with `REALITY authentication failed`.
- CertificateVerify is checked for every certificate, of the server as well.
- The session ID is all there is of the protocol: the sealed version, time
  (`ntp::now()`) and short ID, with the hello around it as associated data. Any
  byte of the hello changed after sealing breaks it. There is no preamble and no
  acknowledgement.
- The auth key comes from the plain X25519 share, from the X25519 half of the
  hybrid share only if there is no plain one. Chrome and Safari use different
  keys for the two, Firefox the same.
- The hello is the preset's: neither the transport nor `alpn` changes its ALPN.
  Without `support-x25519mlkem768` the hybrid group leaves both groups and
  shares.
- Presets that Reality cannot run on (TLS 1.2 only, pre_shared_key) fail before
  anything is sent, with mihomo's texts; so does a node without a usable
  `client-fingerprint`.
- `tls13.rs` deviates from RFC 8446 where `crypto/tls` does so on the wire: look
  there before simplifying record sizes, ChangeCipherSpec or alerts.
- `RealityStream` holds up to one written record until the next write or flush.

## Change and Verify

Before changing a preset, read the uTLS version in mihomo's `go.mod` and its
`u_parrots.go`: a bump upstream changes what `chrome`, `firefox` and `safari`
mean. Read [outbounds](../modules/outbounds.md) when options change.

Run `cargo test transport` and the
[root checks](../../ARCHITECTURE.md#verification). After a change of presets, point
this core and a current mihomo at a listener that prints cipher suites, extension
types and contents, key shares and lengths: all presets must match but for random
lengths, and the same ones must send nothing.

A live check uses a Reality node, a delay test through the controller, an upload
and a download. The debug log says `REALITY Authentication: true` and whether
X25519MLKEM768 was negotiated.

## Evidence and Gaps

Compared on the wire with mihomo v1.19.34 (uTLS v1.9.0-alpha.1): of 32
combinations of preset and `support-x25519mlkem768`, 22 are identical in structure
and 10 send nothing in both. No test notices a hello or a key whose random parts
are not random (`random_bytes`, `HybridKeyShare::generate`).
`randomized` is not ported and counts as an unknown name. A HelloRetryRequest of
the camouflage site ends the handshake. The camouflage chain is checked against
bundled roots, where Go uses the system's.
