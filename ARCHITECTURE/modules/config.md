---
eatmycode_version: "2.0.0"
---
# Configuration

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/config/, YAML aliases/defaults/validation or protocol option shapes.

## Responsibility and Status

Owns reading mihomo YAML into typed config. Status: `in progress` toward full parity; implemented;
parsed fields do not automatically imply runtime support.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/config/yaml.rs` / `parse`, `decode`, `Loose` | YAML with the conversions mihomo makes |
| `src/config/mod.rs` / `MiemieConfig`, `parse_str` | Root options, their defaults and checks |
| `src/config/mod.rs` / `keep_listeners`, `options_without_effect` | What an unforced reload leaves alone; what to warn about |
| `src/config/proxy.rs` / `ProxyConfig`, `ProxyConfig::option` | Outbound/group/provider options, with and without a field |
| `src/config/{dns,tun,rules}.rs`, `SnifferConfig` | Shapes and defaults for their owners |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.

## Contracts and Invariants

`yaml::parse` resolves merge keys, drops fields without a value, so that they
keep their defaults, and empty items of plain lists, and converts scalars to the
type of the field: a password of digits is a string, a quoted port a number.
Every document goes through it, lists of providers included; `serde_yaml`
directly would refuse what users have. Unknown keys are kept in `extra` and
never an error. A protocol option without a field of its own is read with
`ProxyConfig::option`, which converts as well and names the option in errors.

Missing config files are created with `mixed-port: 7890` (`MiemieConfig::load`).
Unknown values of `mode`, `log-level`, `find-process-mode`, `enhanced-mode` and
`fake-ip-filter-mode` fail the load whatever their case, like in mihomo.
Nonempty `listeners:` is rejected: use top-level port fields and `tun:`.
Options that would make the core do something and do nothing here are named by
`options_without_effect`; `build_components` warns about each.

A config that mihomo refuses should be refused here, with the same words if
possible, and one it takes should load: OpenClash decides by `-t` whether to use
a file. Most checks need more than the shape and belong to the owner of the
option: names to [outbounds](outbounds.md), rules and lists to [rules](rules.md),
servers to [DNS](dns.md), sniffer policy to [sniffer](sniffer.md). They run in
`build_components`, for `-t`, boot and reload alike ([runtime](runtime.md)).

The interval of a provider may be negative, which is never; that of a group may
not. Ports outside 0-65535 are refused.

## Dependencies and Boundaries

Read only affected consumers: [DNS](dns.md), [outbounds](outbounds.md),
[groups](proxy-groups.md), [rules](rules.md), [inbound](inbound.md), [TUN](tun.md)
or [sniffer](sniffer.md). This module knows none of them.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Conversions | `Loose`, upstream `common/structure` and yaml.v3 | `cargo test config::yaml` |
| YAML/default change | `parse_str`, structs and nearby parser tests | `cargo test config` and affected consumer tests |
| Protocol option | `ProxyConfig`, outbound constructor | Outbounds/transport docs when wire behavior changes |
| What is refused | Owner of the option | One small config per case through `-t` of both cores |

## Verification

`cargo test config` at repository root covers full YAML, defaults, merge keys,
unknown fields, conversions and rejected values. The best check of a change is
the verdict of `mihomo -t` on many configs of one option each. Read
[root verification](../../ARCHITECTURE.md#verification) for aggregate checks.
A parsed fixture alone does not prove its options affect runtime.

## Known Gaps

More is taken than by mihomo: quoted numbers and `1` or `yes` for booleans
anywhere, booleans as strings, an empty `mode` or `log-level`, unknown TUN
stacks, malformed `route-address`, no `alterId`, `cipher`, `obfs` or `protocol`
where one is required. Keys of nodes are not recognised in another case or with
`_` for `-`. `experimental`, global `tls`, `inbound-tfo` and `inbound-mptcp` are
read and ignored without a warning.
