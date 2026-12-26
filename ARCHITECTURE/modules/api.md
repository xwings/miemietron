---
eatmycode_version: "2.0.0"
---
# Controller API

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/api/, controller authentication/CORS, JSON shapes, delay routes, config mutations or UI handling.

## Responsibility and Status

Owns mihomo-compatible external controller routes and the dashboards. Status: `in progress` toward full parity; implemented for the surface in
`router`; stubs and missing keys are listed at the end.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/api/mod.rs` / `router`, `ApiState` | Routes for the TCP and the Unix server, CORS, body decoding, error shapes |
| `src/api/auth.rs` / `auth_middleware` | Bearer/WebSocket-token authorization |
| `src/api/configs.rs` | Snapshot, reload, live changes, geo update |
| `src/api/proxies.rs` | Proxies, groups, providers, choices, delays |
| `src/api/{connections,rules_api,dns_api}.rs` | Connection/rule/provider/DNS views and mutations |
| `src/api/{logs,traffic,version}.rs` | Streams and snapshots |
| `src/api/ui.rs` | `/ui` and the download of a dashboard |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation and send
requests through the whole router (`test_support::ask`).

## Contracts and Invariants

Route declarations in `router` are authoritative; do not infer support
from upstream's whole API. TCP controller applies configured bearer secret.
Empty secret permits access. WebSocket upgrades may use percent-decoded `token`
query, authoritative when present; ordinary HTTP requires Authorization Bearer.
Unix server builds the app without a bearer secret. `/ui` needs no secret, its
files hold none. CORS is the outermost layer, so that a page sees errors as well.
Read full middleware before altering auth flow.

Bodies are JSON objects whatever the Content-Type says (`decode_body`); errors
are `{"message": …}`. A handler runs to its end even if the client hangs up
(`run_to_the_end`): OpenClash gives a reload five seconds, and one cancelled
half-way would leave the core in pieces.

`PUT /configs` rebuilds everything from `payload`, `path` or the file the core
was started with; 204 with an empty body is success to OpenClash. `path` must be
in the home directory or `SAFE_PATHS`. Listeners only change with `force=true`.
`PATCH /configs` is typed (`ConfigPatch`) and all or nothing: one invalid value
is a 400 and changes nothing. What it sets, listeners and TUN included, lasts
until the next reload and comes on top of one that is under way.

Delay routes validate timeout/expected status and return 400 for malformed
queries. Only then does group delay unpin URLTest/Fallback and persist that,
unless the query has `keep-fixed=true` (exact). It tests members concurrently
including nested active groups, recording under the requested member; omit failed
members and return 504 if all fail.
Expected-status mismatch preserves default alive+delay and only fails URL state.
Every test, the background checks included, is a `Probe` of the groups.
A dead member of a fallback group is tested, for 5 s at most, before it is
pinned: the group drops a pin that is dead.

Group JSON differs by type: URL-test/fallback fixed/expectedStatus/testUrl;
selector blanks default testUrl; load-balance omits now; history/extra and UDP
capability are dashboard contracts. Selection errors use upstream-style 400
messages. Deleting unknown connections is still 204.

`PUT` on a provider reads its list anew, 503 with the reason if that fails, and
the old list stays. Geo updates replace the databases in use without a reload.
`PATCH /rules/disable` takes rules out until the next reload.

`external-ui` and `external-ui-name` must stay in the home directory or
`SAFE_PATHS`, else the load fails. An archive with a path that leads out of its
directory is refused, links are left out, and the old dashboard only goes once
the new one is unpacked. As an update deletes everything else in the directory,
there is none if that is or contains the home directory or one of `SAFE_PATHS`.

## Dependencies and Boundaries

Read [runtime](runtime.md) for reload/persistence behavior, downloads and logs,
[groups](proxy-groups.md) for choices/history/probes, [conn](conn.md) for live
snapshots, [rules](rules.md) for provider view and geo databases and
[DNS](dns.md) for queries/cache flush.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Endpoint/status/JSON | Route, handler tests, upstream `hub/route` | `cargo test api`; the same requests to mihomo |
| Auth/CORS/UI extraction | Full middleware/download path | Negative auth and traversal tests; inspect trust boundary |
| Delay behavior | API caller + group probe | Group and API tests; identical live probe settings |

## Verification

`cargo test api` at root covers auth, CORS, request validation, response shapes,
live changes, dashboards and provider updates. A real-config check uses the
fixture's configured secret to read version, proxies and connections. Compare
keys with mihomo's answers for the same config; both dashboards must work.
Do not print or commit bearer tokens or provider subscription credentials.

## Known Gaps

A reload does not move the controller to another address or secret. Plain HTTP
`/traffic` and `/memory` return one sample rather than periodic streams.
`/restart` reloads the config, `/upgrade` does nothing. `/storage` is missing,
`/ui/` lists no directories. Keys of upstream that are missing: some options of
nodes (`xudp`, …) in `/proxies`, Compatible providers, `hitAt`, `missCount` and
`missAt` in `/rules`, most of `tun` in `/configs`. `/configs` shows the
configured port of a listener that failed to start.
