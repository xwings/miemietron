# Build Guide

## Quick Start (native, dynamically linked)

```bash
cargo build --release
# Binary: target/release/miemietron (dynamically linked, won't work on OpenWrt)
```

## Static Binary for x86_64 (OpenWrt / deployment)

**This is what you need for OpenWrt and any musl-based system.**

```bash
# 1. Install musl target
rustup target add x86_64-unknown-linux-musl

# 2. Install musl toolchain (pick your distro)
# Arch Linux:
sudo pacman -S musl

# Ubuntu/Debian:
sudo apt install musl-tools

# 3. Build static binary (musl links statically by default). Don't set
#    RUSTFLAGS: Cargo would then ignore .cargo/config.toml.
cargo build --release --target x86_64-unknown-linux-musl

# 4. Verify it's static
file target/x86_64-unknown-linux-musl/release/miemietron
# Should say: "static-pie linked" or "statically linked"
# Must NOT say: "dynamically linked"

# 5. Binary is here:
ls -lh target/x86_64-unknown-linux-musl/release/miemietron
```

## Static Binary for ARM64 (aarch64 routers, RPi 3/4/5)

```bash
# Using cross (no local toolchain needed — builds in Docker)
cross build --release --target aarch64-unknown-linux-musl
```

## Static Binary for Android (aarch64)

```bash
# With an NDK from r27 to r29. What older ones link, as that of cross, does not start
# on phones with pages of 16 KiB; the libc of r30 clashes with Rust's own symbols.
rustup target add aarch64-linux-android
PATH="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH" \
  cargo build --release --target aarch64-linux-android
```

## Static Binary for Windows (x86_64)

```bash
# Needs nothing but the DLLs that are part of Windows
cross build --release --target x86_64-pc-windows-gnu
```

## Install cross (for ARM64 Linux and Windows)

```bash
# Pre-built binary (fast):
curl -sSfL https://github.com/cross-rs/cross/releases/latest/download/cross-x86_64-unknown-linux-musl.tar.gz \
  | sudo tar xz -C /usr/local/bin cross

# Or from source:
cargo install cross --git https://github.com/cross-rs/cross
```

## Deploy to OpenWrt / OpenClash

```bash
# Copy to router (replace with your target arch)
scp target/x86_64-unknown-linux-musl/release/miemietron \
  root@router:/etc/openclash/core/clash_meta

# Set permissions
ssh root@router 'chmod 4755 /etc/openclash/core/clash_meta'

# Verify
ssh root@router '/etc/openclash/core/clash_meta -v'
# Mihomo Meta v0.1.13 linux/x86_64 (miemietron)

# Restart OpenClash
ssh root@router '/etc/init.d/openclash restart'
```

## Release Process

A new tag, be it `v0.2.0` or `0.2.0`, pushed or made along with a release on GitHub,
triggers GitHub Actions which automatically:

1. Cross-compiles static binaries for Linux (x86_64, aarch64), Android (aarch64) and
   Windows (x86_64), and generates SHA256 checksums
2. Starts each of them and connects through it (`.github/smoke.sh`)
3. Creates a GitHub Release with the binaries attached, or attaches them to the one
   that is there

If one of them cannot be built or does not work, none is attached. The workflows are
those of the tagged commit.

```bash
# 1. Bump version in Cargo.toml
# 2. Commit and tag
git checkout main
git merge dev
git tag v0.2.0
git push origin main --tags
```


