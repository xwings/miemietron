---
eatmycode_version: "3.0.0"
---
# Proxy Groups and Health

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/proxy_group/, selection, health probes, liveness or delay histories.

## Responsibility and Status

Owns the select, url-test, fallback and load-balance policies, liveness and the
delay probes of controller and background. Status: `in progress` toward full
parity.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/proxy_group/mod.rs` / `ProxyGroup`, `GroupBase`, `Flow` | Contract; what all kinds share; what a choice may depend on |
| `src/proxy_group/{selector,url_test,fallback,load_balance}.rs` | Policies |
| `src/proxy_group/health.rs` / `Probe`, `keep_checking` | A test and the note of its result; the schedule |
| `src/proxy_group/proxy_state.rs` | State and history per proxy and URL |
| `src/proxy_group/url_test.rs` / `measure_delay` | The probe itself |

## Local Conventions

Schedules are tested on a paused clock. Otherwise
[root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- A member is a name, followed by `ProxyManager` for each connection. That it
  ends is a check of the load ([outbounds](outbounds.md)).
- `pick(flow)` is mihomo's `Unwrap`. Without a flow it only looks, and must not
  use up a turn of round-robin.
- URL-test never keeps the first member of its list by `tolerance`, as mihomo
  does not look for it there: everything goes to that member until there are
  results, so a slow one would stay for good (`compute_fast`).
- URL-test keeps a dead pin for its recovery, fallback drops it.
- Every group on the path of a connection is touched and hears how the dial
  went. Of datagram sessions only url-test hears, and only failures. Built-ins
  and `Unsupported` do not count (`ResolvedPath::on_dial_failed`).
- Checks belong to one generation of groups: a reload or a new list ends them.
  One that is wanted while one runs is not repeated, and missed ones are not
  made up for (`keep_checking`).
- Every group but a select without `interval` is checked at the load, afterwards a
  lazy one only while in use.
- A member that is a group is tested through its choice; the result goes under
  its own name.
- An unexpected status leaves the proxy alive with its delay and marks only the
  state of that URL dead (`Probe`).
- Controller and background share `measure_delay`, and its timing follows
  `adapter.go`: with `unified-delay` only the second HEAD on the same tunnel
  counts, and the first if that fails.

## Dependencies and Boundaries

[Outbounds](outbounds.md) build the members and resolve groups, [conn](conn.md)
reports dials, [API](api.md) shows choices and delays, [runtime](runtime.md)
keeps choices in `cache.db`. A changed probe changes both controller and
background results.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Choice, pin | `pick`, `now`, `select` of the kind | `cargo test proxy_group`; `cargo test proxy::tests` for groups in groups |
| Probe, status, timing | `measure_delay`, `Probe` | `cargo test proxy_group`, `cargo test api`; the same node and URL in mihomo |
| Failures, schedule | `GroupBase`, `keep_checking` | `cargo test proxy_group` |

## Verification

The filters above and the [root checks](../../ARCHITECTURE.md#verification). Compare
delays live only with the same node, URL, timeout and `unified-delay`, and tell
the cost of a cold connection from that of a request.

## Known Gaps

Unlike mihomo, tests of `https` URLs accept any certificate
(`PROBE_TLS_CONFIG`), every TCP dial that succeeds resets the count of failures,
and a failed test through a member that is a group is no failed dial of that. A
small list of two-part suffixes stands in for the public suffix list. The schedule
is per group, never per provider. A negative `interval` is refused; mihomo takes it
with `-t` and stops at the start.
