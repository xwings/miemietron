---
eatmycode_version: "3.0.0"
---
# Miemietron Architecture

Generated with [eatmycode](https://github.com/xwings/eatmycode).

## Read First

Before planning code changes or reviewing code, read
[Agent Rules](ARCHITECTURE/AGENT_RULES.md). Follow the Task Index to the
owning module and read pages whose **Read when** trigger matches the task.
Load partner modules only for affected boundaries; never load the entire
ARCHITECTURE directory. Reuse unchanged pages already read in this session.
Check claims against source, configuration, and tests; they remain
authoritative. If a route is missing or a fact stale, inspect source and
repair the affected docs. For broad changes, work through owners in batches
and retain cross-owner constraints and verification evidence.

## Project Snapshot

| Fact | Value and evidence |
| --- | --- |
| Purpose | Rust replacement for mihomo Meta as OpenClash runs it: proxy traffic, YAML config, controller API. Full parity is the target, not a claim. |
| Language | Rust 2021, stable in CI, no pinned MSRV; Tokio, axum, rustls ([Cargo.toml](Cargo.toml)). |
| Targets | Linux and OpenWrt, static musl builds for x86_64 and aarch64 ([CI](.github/workflows/ci.yml)). Host tests do not prove router behavior. |
| Out of scope | QUIC-based proxy protocols, custom `listeners:`. Each module lists what else is missing. |

## System Design

`main.rs` makes a config into one generation of resolver, rules, proxies and
sniffer policy, held by `AppState`, and starts listeners, TUN, controller, health
checks and downloads. Inbound connections pass through `conn`: recover the host,
sniff, match rules in order, select a group member, dial, relay. Protocols share
the layers of `transport`; `common` holds leaf types.

- A connection keeps the generation it began with; nothing else may outlive one
  ([runtime](ARCHITECTURE/modules/runtime.md)).
- A fake IP never decides a rule and is never dialed.
- A node of an unsupported type, cipher or layer fails the load or refuses to
  dial. It never goes DIRECT, and no security layer is silently left out but for
  Known Gaps ([outbounds](ARCHITECTURE/modules/outbounds.md)), where owners list
  what does nothing.
- Untrusted input: clients and what they send, servers, subscriptions and lists.
  Login is enforced by inbounds and controller, certificates by `transport`.
- OpenClash is a consumer of log lines, `-t` output, exit codes and the API:
  they are interfaces.

## Code Conventions

**Required:** the Go source of mihomo Meta, branch Alpha, is the specification (the
checkout in `openwrt/mihomo` lags behind what is ported). Read it before planning
a change, match its errors, fallbacks and log lines, and read it again after
verifying. Mark deliberate quirks `// mihomo compat: <reason>`; do not invent
protocol behavior.

Observed: typed serde config, `anyhow::Result`, Tokio traits, `tracing`; see
`src/proxy/snell.rs`. Tests live beside the code in `#[cfg(test)]` modules, as
tables where cases share a shape. [rustfmt.toml](rustfmt.toml) sets 100 columns;
there is no clippy gate.

## Verification

Run at the repository root. Modules name further checks.

| Change/check | Command and working directory | Prerequisites / pass evidence |
| --- | --- | --- |
| Build | `cargo check`; CI: `cargo build --all-features` | Exit 0, no new warnings |
| Tests | `cargo test --all-features` | All pass; Linux only |
| Format | `cargo fmt --check` | No diff |
| Real config: connections, DNS, rules, TUN, sniffer | `cargo build`, then `timeout 30 target/debug/miemietron -d <dir> -f <file in dir>`; a missing file is created without proxies | `curl` domestic and foreign URLs through the mixed port; chains and rules in `/connections` are right. TUN needs CAP_NET_ADMIN. |

For static cross builds see [runtime](ARCHITECTURE/modules/runtime.md).

## Task Index

| Source paths / task trigger | Responsibility | Read next |
| --- | --- | --- |
| `src/main.rs`, `src/logging.rs`, `src/resource/`, `src/store.rs`, `src/ntp.rs`, manifests, CI, Makefile | Boot, reload, log, downloads, persistence, build | [Runtime](ARCHITECTURE/modules/runtime.md) |
| `src/config/`; YAML shape, defaults, validation | Configuration | [Config](ARCHITECTURE/modules/config.md) |
| `src/dns/`, `src/conn/`, `src/rules/`; resolve, match, relay | Routing | [Routing index](ARCHITECTURE/indexes/routing.md) |
| `src/proxy/`, `src/proxy_group/`; protocols, member choice | Outbounds and groups | [Outbound index](ARCHITECTURE/indexes/outbound.md) |
| `src/transport/`; sockets, TLS, Reality, wrappers | Stream transports | [Transport](ARCHITECTURE/modules/transport.md) |
| `src/inbound/`, `src/tun/`, `src/stack/`, `src/sniffer/`; listeners, packets, sniffing | Ingress | [Ingress index](ARCHITECTURE/indexes/ingress.md) |
| `src/api/`; controller, login, dashboards | REST controller | [API](ARCHITECTURE/modules/api.md) |
| `src/common/`; addresses, sets, sockets, history | Shared primitives | [Common](ARCHITECTURE/modules/common.md) |
