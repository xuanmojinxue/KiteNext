#!/usr/bin/env bash
# build-android.sh - Cross-compile kite-next for Android (aarch64-unknown-linux-musl)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
TOOLCHAIN="${KITE_TOOLCHAIN:-}"
if [ -z "$TOOLCHAIN" ] && [ -x "$ROOT/toolchain/aarch64-linux-musl-gcc" ]; then
    TOOLCHAIN="$ROOT/toolchain"
fi

if [ -z "${IN_KITENEXT_NIX_SHELL:-}" ] && ! command -v zig >/dev/null 2>&1; then
    export IN_KITENEXT_NIX_SHELL=1
    exec nix shell nixpkgs#zig nixpkgs#llvmPackages.bintools --command bash "$0" "$@"
fi

export PATH="${TOOLCHAIN:+$TOOLCHAIN:}$HOME/.cargo/bin:$PATH"
if [ -n "$TOOLCHAIN" ] && [ -x "$TOOLCHAIN/aarch64-linux-musl-gcc" ]; then
    export CC_aarch64_unknown_linux_musl="$TOOLCHAIN/aarch64-linux-musl-gcc"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$TOOLCHAIN/zig-link"
else
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-rust-lld}"
    export RUSTFLAGS="-C link-self-contained=yes -C linker-flavor=ld.lld ${RUSTFLAGS:-}"
fi
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$ROOT=/src ${RUSTFLAGS:-}"

cd "$ROOT"
cargo build --release -p kite-daemon --target aarch64-unknown-linux-musl "$@"

OUT="$ROOT/target/aarch64-unknown-linux-musl/release/kite-next"
ls -lh "$OUT"
