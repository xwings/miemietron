---
eatmycode_version: "3.0.0"
---
# Configuration

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/config/, YAML aliases/defaults/validation or protocol option shapes.

## Responsibility and Status

Owns reading mihomo YAML into typed config. Whether an option has an effect is
its owner's business. Status: `in progress` toward full parity.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/config/yaml.rs` / `parse`, `decode`, `Loose` | YAML with the conversions mihomo makes |
| `src/config/mod.rs` / `MiemieConfig`, `options_without_effect` | Root options, defaults, checks; what to warn about |
| `src/config/proxy.rs` / `ProxyConfig` | Options of outbounds, groups and providers |
| `src/config/{dns,tun,rules}.rs`, `SnifferConfig` | Shapes and defaults for their owners |

## Local Conventions

[Root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- Configs and lists of proxies go through `yaml::parse`: `serde_yaml` itself
  refuses what users have (a password of digits, a quoted `alterId`, a key
  without a value).
- Unknown keys are never an error; `extra` keeps them where the struct has one.
  A protocol option without a field is read with `ProxyConfig::option`, which
  converts likewise and names the option in its errors.
- OpenClash decides by `-t` whether to use a file. Refuse what mihomo refuses,
  if possible in its words, and take what it takes.
- A check that needs more than the shape belongs to the owner of the option and
  runs in `build_components` ([runtime](runtime.md)): names in
  [outbounds](outbounds.md), rules and lists in [rules](rules.md), servers in
  [DNS](dns.md), sniffing in [sniffer](sniffer.md).
- A root option that would do something in mihomo and does nothing here belongs in
  `options_without_effect`, so that the user is warned. Those of nodes, DNS and
  TUN are Known Gaps of their owners.
- `listeners:` that is not empty fails the load (`parse_str`): custom listeners
  are out of scope.
- A provider may have a negative `interval`, which means never; a group may not.

## Dependencies and Boundaries

But for `NtpConfig` and `logging::parse_level`, this module knows none of its
consumers. Read the one whose options change:
[DNS](dns.md), [outbounds](outbounds.md), [groups](proxy-groups.md),
[rules](rules.md), [inbound](inbound.md), [TUN](tun.md), [sniffer](sniffer.md).

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Conversions | `Loose`, upstream `common/structure` and yaml.v3 | `cargo test config::yaml` |
| Shape or default | `parse_str`, the struct | `cargo test config`; tests of the consumer |
| Protocol option | `ProxyConfig`, constructor of the outbound | [Outbounds](outbounds.md) and [transport](transport.md) if the wire changes |
| What is refused | Owner of the option | One small config per case through `-t` of both cores |

## Verification

`cargo test config` and the [root checks](../../ARCHITECTURE.md#verification).
The strongest evidence is the verdict of `mihomo -t` on many configs of one
option each. A parsed option proves nothing about its effect.

## Known Gaps

More is taken than by mihomo: quoted numbers and `1` or `yes` for booleans
anywhere, booleans as strings, an empty `mode` or `log-level`, unknown TUN
stacks, malformed `route-address`, vmess without `alterId` or `cipher`, ssr
without `obfs` or `protocol`. Refused is a list as `loopback-address` of the TUN.
Keys of nodes, groups and providers are not recognised in another case, nor those
of nodes with `_` for `-`. Ignored without a warning: `experimental`, global `tls`,
`inbound-tfo`, `inbound-mptcp`, `etag-support`, `tuic-server` and
`external-controller-routing-mark`.
