---
eatmycode_version: "3.0.0"
---
# Rule Engine

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/rules/, rule parsing/matching, rule providers, geo databases or resolve-on-demand.

## Responsibility and Status

Owns first-match routing, rule lists and geo databases. Status: `in progress`
toward full parity; all rule types of upstream but those under Known Gaps.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/rules/mod.rs` / `RuleEngine`, `prepare_rule` | Parsing and checks; the walk |
| `src/rules/mod.rs` / `match_rules_resolving`, `LazyIp` | A walk that stops to resolve |
| `src/rules/provider.rs`, `mrs.rs` / `RuleProvider` | Lists, their files and updates; the binary format |
| `src/rules/filter.rs` | Lists of names and networks in DNS and sniffer options |
| `src/rules/{geodata,geoip,geosite,dat}.rs` / `Lookups` | Databases: files, downloads, what is in use |
| `src/rules/process.rs` | Socket to user and process |

## Local Conventions

Sets of domains and networks are those of [common](common.md). Otherwise
[root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- The first match in config order wins. The walk goes on after a target that
  leads to PASS or cannot carry the client's UDP (`Outbounds::skips`), after
  PASS-RULE only among sub-rules.
- No match means DIRECT with empty rule details, which logs and `/connections`
  tell from a rule that says DIRECT.
- A destination-IP rule without `no-resolve` has the host resolved when it is
  evaluated, not before: rules in front of it saw no address, rules behind it see
  the answer, even with `no-resolve`. `match_rules_resolving` stops at the rule
  that asked and resumes there; `LazyIp` counts reads, which keeps logic rules
  exact. A failure is not repeated.
- `src` implies `no-resolve`: source rules never cause a resolution. On a
  RULE-SET it goes for the whole list.
- Payloads are parsed once (`Prepared`), rules within logic rules and lists by
  the same parser. The API shows mihomo's name of the type and the text of the
  config, in lower case for DOMAIN* and GEOIP but not DOMAIN-REGEX.
- What mihomo refuses fails the load as `rules[<i>] [<rule>] error: <why>`; in a
  list such a rule is left out with a warning.
- An unknown client has uid 0, which no rule matches, and an empty process name,
  which patterns may match.
- A list is replaced as a whole, and the engine and the DNS filters see the new
  one at once. One that cannot be read leaves the old in place and never fails
  the load (`RuleProvider::load`).
- Lists may be hostile: they must neither panic nor recurse without end.
- Of the databases only what is in `Lookups` is parsed. Whoever looks something
  up must add it there (`add_lookups`), or finds nothing. An MMDB hides the
  omission as long as anything else uses it, as it is loaded whole.
- A download is checked before it replaces a file (`geodata.rs`).

## Dependencies and Boundaries

Matching is synchronous and knows neither DNS nor outbounds: [conn](conn.md)
passes a resolver and `Outbounds`. Read [DNS](dns.md) and [sniffer](sniffer.md)
when filters change, [API](api.md) for snapshots, [config](config.md) for shapes
and [runtime](runtime.md) for updates and files.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Rule types, payloads | `RuleKind`, `Prepared`, `prepare_rule` | `cargo test rules`; `golden_matcher_corpus` may gain rows, not change them |
| Resolution | `match_rules_resolving`, `Probe::dst_ip` | `cargo test rules::tests`; [conn](conn.md) |
| List formats, updates | `RuleProvider::load`, `mrs::parse` | `cargo test rules::provider`; a real MRS file |
| Geo databases | `Database`, `Countries`, `Sites` | `cargo test geo`; answers and sizes against mihomo |

## Verification

`cargo test rules` and the real-config check of the
[root](../../ARCHITECTURE.md#verification) with domestic and foreign names.

## Known Gaps

Where mihomo refuses a config, this warns and goes on: unknown GEOSITE and GEOIP
lists, databases that cannot be had. The API and the log show address rules with
`src` under the type for destinations, and payloads of AND, OR, NOT, IP-CIDR,
NETWORK and IN-TYPE as they were written, which mihomo rewrites. REMATCH-NAME is
refused as unsupported. Sub-rules nested deeper than 16 match nothing. Lists
ignore `path-in-bundle`.
