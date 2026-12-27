---
eatmycode_version: "3.0.0"
---
# Controller API

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing src/api/, controller authentication/CORS, JSON shapes, delay routes, config mutations or UI handling.

## Responsibility and Status

Owns the mihomo-compatible REST controller and the dashboards. Status:
`in progress` toward full parity; the routes there are, are those in `router`.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/api/mod.rs` / `router`, `decode_body` | Routes of the TCP and the Unix server, CORS, bodies, error shapes |
| `src/api/auth.rs` / `auth_middleware` | Bearer and WebSocket token |
| `src/api/configs.rs`, `proxies.rs` | Reload and live changes; proxies, groups, providers, delays |
| `src/api/{connections,rules_api,dns_api,logs,traffic,version}.rs` | Views, mutations and streams |
| `src/api/ui.rs` / `install` | `/ui` and the download of a dashboard |

## Local Conventions

New tests send requests through the whole router (`test_support::ask`). Otherwise
[root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- The TCP server asks for the bearer secret, for WebSockets also as `?token=`,
  which alone decides then (`auth_middleware`). The Unix server and `/ui` ask for
  nothing: as in mihomo, `external-ui: .` shows the config and its secret.
- CORS is the outermost layer, so that a page sees errors as well (`router`).
- A handler runs to its end even if the client hangs up (`run_to_the_end`):
  OpenClash gives a reload five seconds, and half of one breaks the core.
- Bodies are JSON whatever the Content-Type says (`decode_body`); errors are
  `{"message": …}` with upstream's texts and codes. A reload answers 204
  without a body, which is what OpenClash takes for success.
- `PATCH /configs` is all or nothing (`patch_configs`). Listeners, access lists and
  TUN wait for a reload that is under way, the other fields do not and are
  overwritten by it. A PATCH lasts until the next reload, for listeners and
  access lists until a forced one.
- A group's delay test unpins url-test and fallback groups, but only once the
  query is valid and unless `keep-fixed=true` (`get_group_delay`). Controller
  and background checks share `Probe` ([groups](proxy-groups.md)).
- The JSON of a group differs by type, and dashboards rely on it
  (`group_json`): compare with upstream before evening it out.
- `PUT` on a provider that fails answers 503 and keeps the old list.
- An archive of a dashboard must not write outside of its directory, and the old
  files go only once the new ones are unpacked. As an update deletes all else in
  the directory, there is none if that is or contains the home directory or one
  of `SAFE_PATHS` (`is_shared`, `extract`).

## Dependencies and Boundaries

Read [runtime](runtime.md) for reload, persistence, downloads and logs,
[groups](proxy-groups.md) for choices and probes, [conn](conn.md) for
`/connections`, [rules](rules.md) for providers and databases, [DNS](dns.md) for
queries and flushes. Of this module, conn and runtime use `RuntimeConfig` and
runtime `ui`; nothing else depends on it.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Endpoint, status, JSON | Handler, upstream `hub/route` | `cargo test api`; the same request to mihomo |
| Auth, CORS, dashboards | `auth.rs`, `cors`, `ui.rs` | Negative tests of login and of paths that lead out |
| Delays | `proxies.rs`, `Probe` | `cargo test api`, `cargo test proxy_group` |

## Verification

`cargo test api` and the [root checks](../../ARCHITECTURE.md#verification). With a
real config, compare the keys of `/proxies` and `/connections` with mihomo's; both
dashboards must work. Never print or commit secrets.

## Known Gaps

SIGHUP does not move the controller to another address or secret, as it does in
mihomo. Plain HTTP `/traffic` and `/memory` return one sample. `/restart` only
reloads, `/upgrade` does nothing, `/storage` is missing. Missing, among others:
some options of nodes in `/proxies`, Compatible providers and `subscriptionInfo`,
`hitAt`, `missCount` and `missAt` in `/rules`, most of `tun` in `/configs`.
`/configs` shows the configured port of a listener that failed to start.
