---
eatmycode_version: "2.0.0"
---
# Rule Engine

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/rules/, rule parsing/matching, rule providers, geo databases or resolve-on-demand.

## Responsibility and Status

Owns sequential first-match routing, rule lists and geo databases. Status: `in progress` toward full parity; implemented for all rule types of upstream but the ones below.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/rules/mod.rs` / `RuleEngine::from_config`, `ParsedRule` | Prepared rules, lists, sub-rules |
| `src/rules/mod.rs` / `split_rule`, `prepare_rule`, `check_targets` | What a rule consists of and whether it makes sense |
| `src/rules/mod.rs` / `match_rules_resolving`, `Probe`, `LazyIp` | Rule walk that resolves the host when a rule asks |
| `src/rules/mod.rs` / `Outbounds` | Which rules the walk passes over because of their target |
| `src/rules/filter.rs` / `DomainFilter`, `AddressFilter` | Lists of names and networks among DNS and sniffer options |
| `src/rules/provider.rs` / `RuleProvider`, `RuleSet` | A list, its file and its updates; one matcher per behavior |
| `src/rules/mrs.rs` | Binary lists, domain and ipcidr |
| `src/rules/geodata.rs` / `GeoData`, `Lookups` | The databases: files, downloads, what of them is in use |
| `src/rules/{geoip,geosite,dat}.rs` | `Countries`, `Asns`, `Sites` in MMDB and V2Ray's `.dat` files |
| `src/rules/process.rs` / `lookup_process` | /proc socket→user and process |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation. Sets of
domains and networks are those of [common](common.md).

## Contracts and Invariants

Match rules in config order; return action, display rule type and payload.
No-match returns DIRECT with empty rule details for nil-rule logging. The walk
goes on after a match whose target leads to PASS, or cannot carry the client's
UDP (`Outbounds::skips`); after PASS-RULE only among sub-rules.

Parse `RuleKind` and `Prepared` payload once; keep display strings for the API.
Rules within logic rules and lists go through the same parser and matcher.
Comma-bearing payload rules take the last item as target; SUB-RULE uses a gate
and named group. What mihomo refuses fails the load as
`rules[<i>] [<rule>] error: <why>`: unknown types, malformed payloads, targets
and RULE-SETs that do not exist, sub-rules that refer to themselves; in a list
such a rule is left out with a warning. `src` changes IP rules to source
and implies no-resolve; on a RULE-SET it goes for the whole list. An unknown
process has an empty name and path, which patterns may match, and uid 0, which
no rule matches.

The host is resolved from inside the walk, as mihomo's `helper.ResolveIP`:
a destination-IP rule without `no-resolve` asks the first time one is
evaluated, and only then. Rules evaluated before that read no IP, `no-resolve`
ones included; rules after it read the answer, `no-resolve` ones included.
Matching is synchronous, so `match_rules_resolving` stops the walk at the rule
that asked, awaits the caller's resolver once, and takes the walk up again at
that rule with the answer visible from the read that asked (`LazyIp` counts
reads, which keeps logic rules exact). A failed resolution is not retried;
source-IP rules must not cause destination resolution.

A list starts with its copy on disk, `payload` standing in until there is one,
and is replaced as a whole on updates (`interval`, controller); the engine in
use and the DNS filters see the new one at once. What cannot be read leaves the
old list in place and never fails the load. Lists come from others: a broken
or hostile one must neither panic nor recurse without end (rules nested at most
100 parentheses deep, no list within itself, `DomainSet` without recursion).

Of the databases only what rules, lists, sub-rules, DNS and sniffer refer to is parsed
and kept (`Lookups`); one nobody refers to is not even read. A missing one is
downloaded, before the switch on a reload, after the start at boot, where
clients wait for the first attempt (`is_loading`), and is asked for again and
again, which does not keep the others from being updated. A download is checked
before it replaces a file. `geodata-mode` takes GeoIP.dat instead of the MMDB. File
names are found whatever their case. An unknown list matches nothing and warns.

## Dependencies and Boundaries

Read [conn](conn.md)/[DNS](dns.md) for lazy resolution or filter-checker
changes, [outbounds](outbounds.md) for actions/capability filtering,
[API](api.md) for rule/provider snapshots and [config](config.md) for input
shapes. [Runtime](runtime.md) owns `src/resource/` and runs the updates.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Parser/dispatch/prepared payload | `RuleKind`, `Prepared`, `prepare_rule` | Preserve `golden_matcher_corpus`; `cargo test rules` |
| Resolution/no-resolve | `match_rules_resolving`, `Probe::dst_ip` | `cargo test rules::tests` (host resolution cases) |
| List formats/updates | `RuleProvider::load`, `mrs::parse` | `cargo test rules::provider`; a real MRS file |
| Geo databases | `Database`, `Lists`, `Countries` | `cargo test geo`; answers and `/rules` sizes against mihomo |

## Verification

`cargo test rules` at root covers parser/matcher/providers/geodata readers.
`golden_matcher_corpus` pins action/type/payload across rule kinds; keep this
corpus intact when refactoring. Optional timing is
`cargo test --release --offline rule_match_timing -- --ignored --nocapture`;
it measures performance, not correctness. Root requires real-config domestic
and foreign routing checks for changes here.

## Known Gaps

Where mihomo refuses a config, this warns and goes on: unknown GEOSITE/GEOIP
lists, databases that cannot be had. `GEOIP` with `src` is shown as GeoIP with a
size instead of SrcGeoIP. REMATCH-NAME is refused as unsupported. Sub-rules
nested deeper than 16 match nothing.
