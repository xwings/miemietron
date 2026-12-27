---
eatmycode_version: "3.0.0"
---
# Runtime and Build

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing boot, reload, CLI, logging, downloads and provider files, persistence, NTP, manifests, build targets or CI.

## Responsibility and Status

Owns process setup, boot and reload, the log, downloaded files, kept selections,
the NTP clock and the build. Status: `in progress` toward full parity; unit tests
prove neither router behavior nor cross builds.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/main.rs` / `build_components`, `AppState`, `Engine` | A config made into a generation; the one in use; `-t`, start, end |
| `src/logging.rs` | Log lines as OpenClash reads them, and the stream of `/logs` |
| `src/resource/` / `Resource`, `HttpClient` | Provider files; downloads through the core's own tunnel |
| `src/store.rs`, `src/ntp.rs` | Selections in `cache.db`; the corrected clock |
| `Cargo.toml`, `.cargo/`, `Cross.toml`, `Makefile`, `.github/workflows/` | Dependencies, static targets, CI |

## Local Conventions

[Root conventions](../../ARCHITECTURE.md#code-conventions) suffice.

## Contracts and Invariants

- `main` takes GID 65534 before Tokio starts, which OpenClash's owner rules let
  pass. A default socket mark is no substitute.
- `build_components` serves `-t`, boot and reload: `-t` misses any later check,
  and OpenClash trusts it.
- OpenClash refuses a file only if `-t` prints "test failed" on standard output,
  and after a failed start only points to the log: the reason has to be there,
  with its causes (`logging::report`, `{e:#}`).
- A reload builds everything before it changes anything; a config that fails
  leaves the old generation running. FakeIP pools and ip→host (`patch_from`),
  delay histories, the sniffer's skip list, totals, listeners and TUN outlive it
  (`reload_from_config`).
- Nothing but a connection may hold a component beyond its generation: ask
  `AppState` each time, and put background work into a `JoinSet` that the next
  generation replaces (`start_background`). A task that replaces the set it runs
  in aborts itself.
- What replaces components or moves listeners or TUN takes turns
  (`AppState::reloading`). A reload moves the TUN always, listeners only with
  `force`, which `PUT /configs` has only if asked.
- The controller starts first. Missing databases are fetched after the start at
  boot, before the switch on a reload (`Engine::start`).
- `resource::write_file` replaces a file by a rename, after following links:
  OpenClash links files into memory. Paths of the config go through `safe_path`,
  but for that of the controller's Unix socket, as in mihomo.
- What puts a timestamp on the wire or judges one reads `ntp::now()`, never
  `SystemTime::now()`.
- Set no `target-cpu`: what it promises is no longer detected at run time, and the
  binary dies on a CPU without it. Set no `RUSTFLAGS` or
  `CARGO_ENCODED_RUSTFLAGS`: Cargo then ignores `.cargo/config.toml`, and
  RustCrypto on aarch64 falls back to software.
- Release builds abort on a panic and do not check overflows (`Cargo.toml`).

## Dependencies and Boundaries

Components know nothing of `main.rs` but `AppState` and `VERSION`. Read
[config](config.md) for options, [API](api.md) for reload entry points,
[transport](transport.md) for GID, marks and interfaces, and
[routing](../indexes/routing.md) for who uses the state.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Boot/reload | `build_components`, `AppState`, affected consumers | `cargo test reload`; a reload under traffic, memory after twenty |
| Downloads/provider files | `Resource`, `HttpClient` | `cargo test resource` |
| Log lines, `-t`, fatal errors | `logging.rs`, OpenClash's `log.sh` and `openclash.sh` | `cargo test logging` |
| NTP, CLI, persistence | `ntp.rs`, `normalize_go_flags`, `store.rs` | `cargo test ntp`, `cargo test store`; a run with `ntp.enable` |
| Toolchain/targets | Cargo profile, CI, Makefile | [Root checks](../../ARCHITECTURE.md#verification); static target builds |

## Verification

The filters above and the root checks. CI cross-builds both musl targets and
checks static linking; locally `make x86_64` needs musl-gcc, `make aarch64` the
GNU cross linker.

Not tested: that a choice is kept and restored (`persist_selection`,
`restore_selections`), and that the DNS server and the NTP service start
(`start_services`).

## Known Gaps

`cache.db` is JSON, so caches of mihomo are not read. Local provider files are
read again on request only.

Nothing enforces the aarch64 crypto cfgs, and CI tests x86_64 only. Tests built
for `aarch64-unknown-linux-gnu` run under `qemu-aarch64`, but for those that
need TPROXY socket options.
