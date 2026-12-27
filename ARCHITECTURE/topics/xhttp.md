---
eatmycode_version: "3.0.0"
---
# XHTTP over HTTP/2

Owner: [Transport](../modules/transport.md)

Read when: changing XHTTP normalization, H2 request shaping, upload/download
modes or adapter ALPN selection.

## Contract

`src/transport/xhttp.rs` is a client of mihomo Meta's XHTTP transport, which is
the wire specification; `XHttpConfig::from_options` checks the options.

- `auto` is `stream-one` with `reality-opts`, else `packet-up`. Read upstream
  before changing what a mode or a default means: servers expect its shape of
  paths, padding and headers.
- The order of the stream, the framing of bodies and backpressure in both
  directions must survive any change of batching.
- The windows are Go's; `max-receive-buffer-per-stream: 0` means its default.
  The budget of h2 for small frames follows the window
  (`h2_transport::handshake`): a larger one costs memory twice.
- A node whose `alpn` is exactly `http/1.1` or `h3`, or that has
  `download-settings`, is `Unsupported` (`carrier.rs`). Never replace what is
  missing by something else.

## Change and Verify

Read [outbounds](../modules/outbounds.md) for the choice of transport by VLESS and
[config](../modules/config.md) for the options. Run
`cargo test transport::xhttp`, `cargo test proxy::carrier` and the
[root checks](../../ARCHITECTURE.md#verification). Offline framing proves nothing
about a provider: each changed mode must carry traffic through a live endpoint.

## Evidence and Gaps

HTTP/1.1, HTTP/3 and `download-settings` are not implemented. `reuse-settings`
(XMUX) is read and ignored without a warning: every stream has a connection of
its own. Every path gets a `/` at its end (`from_options`), in mihomo only one
that takes the session or the sequence number.

`packet-up` cannot tell the server that the client sends no more. mihomo closes the
stream then; here it lasts until the server ends it.

Tests look neither at the headers of a browser (`base_headers`) nor at placements
other than the defaults.
