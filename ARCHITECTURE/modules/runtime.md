---
eatmycode_version: "2.0.0"
---
# Runtime and Build

Owner: [Project architecture](../../ARCHITECTURE.md)

Read when: changing boot, reload, CLI, logging, downloads and provider files, persistence, NTP, manifests, build targets or CI.

## Responsibility and Status

Owns `src/main.rs`, the log, files the core downloads and keeps, selection
persistence, the NTP service and build tooling.
Status: `in progress` toward full parity; implemented, with the limitations below. Verification
must distinguish unit results from privileged router and cross-build evidence.

## Code Map

| Path / symbol | Role |
| --- | --- |
| `src/main.rs` / `build_components`, `Components` | A config made into resolver, rules, proxies, sniffer policy; all checks |
| `src/main.rs` / `AppState` | The generation in use; `boot`, `reload_from_config`, `start_services` |
| `src/main.rs` / `main`, `read_config`, `Engine`, `Core` | Process setup, CLI, `-t`; signals and shutdown |
| `src/logging.rs` | Log lines as OpenClash reads them, and the stream of `/logs` |
| `src/resource/mod.rs` / `Resource`, `safe_path`, `write_file` | Provider files: copy, age, updates, where they may be |
| `src/resource/http.rs` / `HttpClient` | Downloads through the core's own tunnel |
| `src/store.rs`, `src/ntp.rs` | JSON `cache.db` selections; NTP-corrected clock and its service |
| `Cargo.toml`, `.cargo/`, `Cross.toml`, `Makefile`, `.github/workflows/` | Dependencies, static release targets and CI |

## Local Conventions

Root conventions suffice; tests live beside their owning implementation.

## Contracts and Invariants

`main` attempts GID 65534 before constructing Tokio: OpenClash owner rules
use that group to bypass interception. A failed `setgid` warns and continues.
Do not add a default socket mark to replace this contract: marks are configured
explicitly in transport. The limit of open files is raised as Go does.

`build_components` serves `-t`, boot and reload, so the three agree. OpenClash
installs a file unless `-t` prints "test failed" on standard output, and shows
the last `level=error` or `level=fatal` line when a start fails: keep both
(`logging::report`), and causes in messages (`{e:#}`).

A reload builds everything before it changes anything; a config that fails
leaves the old one running. FakeIP pools and ip→host carry over (`patch_from`),
delay histories live in `AppState`. Then all components are exchanged,
`start_services` moves DNS server, NTP, listeners and TUN to the new ones and
starts health checks and downloads, which end those of the generation before
(`JoinSet`), the old components are dropped and the allocator returns its pages
(`release_memory`). Nothing may hold a component beyond its generation but
connections. Reloads, provider updates and PATCHes take turns (`reloading`).
SIGHUP and `/restart` move listeners (`force`), `PUT /configs` only if asked.

The controller starts first; whatever takes its time can be watched. At boot
lists and geo databases are taken from disk and missing ones downloaded
afterwards, proxies before rules; on a reload missing databases are fetched
before the switch. `Resource` retries with growing pauses, keeps what it has if
a download is broken and dates a copy by its file. Files are written next to
their place and renamed. Links are followed first, also to a file that is not
there yet: OpenClash keeps files in memory if there is little flash. Paths of
the config must be in the home directory or in `SAFE_PATHS` (`safe_path`).
Fake IPs (`store-fake-ip`) are written once a minute if there are new ones.

`ntp::now()` is mihomo's `ntp.Now()`: the system clock plus the last measured
offset, zero while the service is off. Everything that puts a timestamp on the
wire or judges one reads it (Reality session ID, VMess, Shadowsocks 2022, TLS
certificate validity); new protocol code must not call `SystemTime::now()` for
that. The service synchronises at once, then every `interval` minutes, and steps
the system clock when `write-to-system` is set. A stepped clock clears the
offset; mihomo leaves it, counting the correction twice.

CLI accepts Go single-dash long flags through `normalize_go_flags`, config via
file/stdin/base64 and the OpenClash version shape `Mihomo Meta <version>`.

Release profile is size-optimized (`opt-level="z"`, LTO, one codegen unit,
stripped, panic abort, overflow checks disabled). Builds set no `target-cpu`:
crypto selects AES-NI/CLMUL/AVX2 or AES/PMULL at runtime. aarch64 RustCrypto
needs the `--cfg` rustflags in `.cargo/config.toml` for that. Cargo ignores them
whenever `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` is set, so CI, `Cross.toml`
and the Makefile leave both unset.

## Dependencies and Boundaries

Read [config](config.md) for parser changes, [routing](../indexes/routing.md)
for state-consumer changes, [API](api.md) for reload entry points, and
[transport](transport.md) when changing GID, routing marks or interface defaults.

## Change Guide

| Change trigger | Inspect / extend | Required docs / checks |
| --- | --- | --- |
| Boot/reload | `build_components`, `AppState` and affected consumers | `cargo test reload` and the other tests of `main.rs`; reloads under traffic, memory after twenty |
| Downloads/provider files | `Resource`, `HttpClient` | `cargo test resource` |
| Log lines, `-t`, fatal errors | `logging.rs`, OpenClash's `log.sh` and `openclash.sh` | `cargo test logging` |
| NTP | `ntp.rs`, upstream `ntp/` and sing `common/ntp` | `cargo test ntp`; a run with `ntp.enable` logging the offset |
| CLI/persistence | `normalize_go_flags`, base64-config and store tests | `cargo test config_base64`; `cargo test store` |
| Toolchain/targets | Cargo profile, CI, Makefile | Root all-features checks; target build/static checks |

## Verification

Use [root checks](../../ARCHITECTURE.md#verification) and the filters above. CI
runs host all-features build/tests and `cross build --release --target <triple>`
for x86_64/aarch64 musl, then `file`/`readelf` checks for static linking. Local
`make x86_64` needs musl-gcc; `make aarch64` needs the GNU aarch64 cross linker
and installed Rust target. No claim of cross-build success follows from host
tests alone.

## Known Gaps

Reload does not restart the controller. `cache.db` is JSON, not mihomo bbolt, so
existing core caches are incompatible (`store.rs`). Local provider files are
read again on request only; mihomo watches them. Privileged OpenWrt/TUN behavior
needs separate integration evidence.

Nothing enforces the aarch64 crypto cfgs. A build with `RUSTFLAGS` set silently
falls back to software AES/GHASH/ChaCha20; a `compile_error!` on
`all(target_arch = "aarch64", not(aes_armv8))` would make it fail loudly. CI
tests run only on x86_64, so the aarch64 hardware backends are untested there.
Locally, tests built with `--target aarch64-unknown-linux-gnu` run under
`qemu-aarch64 -L /usr/aarch64-linux-gnu`; the two that need TPROXY socket
options fail, which the emulator does not have.
