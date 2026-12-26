---
eatmycode_version: "2.0.0"
---
# Proxy Groups and Health

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/proxy_group/, selection, health probes, liveness or delay histories.

## Responsibility and Status

Owns select/url-test/fallback/load-balance policies, shared health tracking and
background probes. Status: `in progress` toward full parity; implemented, including shared controller/background
URL probes; do not compare unlike probe definitions.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/proxy_group/mod.rs` / `ProxyGroup`, `Flow` | Selection contract; what a choice may depend on |
| `src/proxy_group/mod.rs` / `GroupBase` | What all kinds share: members, probe, count of failures, use |
| `src/proxy_group/{selector,url_test,fallback,load_balance}.rs` | Policy-specific current/forced member choice |
| `src/proxy_group/health.rs` / `Probe`, `keep_checking` | A test and the note of its result; when a group is checked |
| `src/proxy_group/proxy_state.rs` / `ProxyStateStore` | Shared per-proxy/per-URL state and histories |
| `src/proxy_group/url_test.rs` / `url_test`, `measure_delay` | HTTP(S) latency probe |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.

## Contracts and Invariants

A member is a name, of an outbound or of another group; `ProxyManager` follows
it for each connection. `pick(flow)` is mihomo's `Unwrap`: with a flow it is the
choice for that connection, without one only a look, which must not use up a
turn of round-robin. Loops, unknown members and bad filters fail the load, so
following names always ends.

A selector starts with its first member or `default-selected`. URL-test chooses
the fastest, or keeps its last choice while that is at most `tolerance` slower.
The first member of the list is never kept that way, as mihomo does not look for
it there: everything goes to it until there are results, so a slow or lossy one
would stay in use for good. A dead pin is retained for later recovery, an alive
one counts as the last choice. Fallback clears a dead pin and chooses the first
alive in config order.

Load balance hashes the site a connection goes to (registered domain, else
address), adds the client for sticky sessions, which last ten minutes, or hashes
the inbound user with `hash-key: in-user`; round-robin takes turns. All skip
dead members. An unknown `strategy` or `hash-key` fails the load.

Every group on the path of a connection is touched and hears the result of the
dial; of datagram sessions only url-test groups do, and only if they fail.
Connection-refused triggers an immediate check, so does the fifth failure
(`max-failed-times`) within the `timeout` of a test; 0 for either option is the
default. Success resets the count. Failures of DIRECT and of the rejecting
outbounds do not count, nor does what an outbound cannot do at all
(`Unsupported`).

A group is checked at the start and then every interval, a lazy one only if a
connection went through it within the last one; a selector without `interval`
never is. Checks that were due during a long one are not made up for, and one
that is wanted while one runs is not repeated. A group without `url` takes that
of its first provider with a `health-check.url`. At most 10 members are tested
at once (`AT_ONCE`), each with its own timeout. The checks belong to one
generation of groups: a reload or a changed provider ends them and starts
others. A member that is a group is tested through its active selection, and the
result noted under its own name.

Unexpected HTTP status preserves default alive+delay but marks only the tested
URL's extra state dead. The shared probe sends an HTTP/1 HEAD with Hyper over
the outbound; HTTPS additionally negotiates destination TLS.
Consume complete response headers and preserve URL query and Host port.
With `unified-delay: false`, time includes connection setup and the first HEAD.
With it enabled, a successful second HEAD reuses the tunnel and measures only
that request; if the second fails, retain the first status and original timer.
Successful measured delay is at least 1 ms. Startup and full config reload set
the shared flag (`set_unified_delay`); API and background probes must use this
same implementation. Keep semantics aligned with mihomo `adapter.go`.

## Dependencies and Boundaries

[Outbounds](outbounds.md) construct members, expand providers and filters and
resolve groups; [conn](conn.md) reports dial results/touches. [API](api.md)
exposes choices, histories and delay endpoints; shared probe changes affect both
controller and background checks. Choices are kept in `cache.db` by
[runtime](runtime.md). [Common](common.md) owns DelayQueue, SingleDo and ranges
of `expected-status`.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Choice/fixed pin | Per-type `now`/`select`/`pick` and tests | `cargo test proxy_group`; `cargo test proxy::tests` for groups in groups |
| Probe/status/timing | `measure_delay`, API delay callers | Group + API tests; same-node/same-URL live comparison |
| Failure/scheduling | `GroupBase`, `keep_checking` | `cargo test proxy_group`; schedules run on a paused clock |

## Verification

`cargo test proxy_group` at root covers policy, GroupBase failure reset, the
schedule of checks and concurrent state histories.
`the_first_member_of_the_list_is_not_favoured` pins what a bad start may leave
behind. `probes_reuse_the_tunnel_and_measure_the_configured_request`
uses a paused clock to distinguish setup from reused-request timing, verifies
complete fragmented headers/query/Host and the second-request failure fallback.
`cargo test api` covers endpoint shape/status.
For a live comparison use identical node, test URL, timeout and unified-delay
setting, separate cold connection cost from reused request cost, and account
for the existing gateway path. Latency values alone cannot locate overhead.

## Known Gaps

A small list of two-part suffixes stands in for the public suffix list. Checks
are per group, never per provider: of a provider's `health-check` only the URL
has an effect. A negative `interval` is refused; mihomo accepts it with `-t` and
then stops at start.
Unified timing relies on the destination accepting connection reuse; a closed
connection follows the measured first-request fallback described above.
