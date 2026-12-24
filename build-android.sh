#!/usr/bin/env bash
# build-android.sh - 交叉编译 kite-next 到 Android (aarch64, musl 静态)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
KITE_CORE_TOOL="/home/xuanmojinxue/KiteCore/toolchain"

if [ -z "${IN_KITENEXT_NIX_SHELL:-}" ] && ! command -v zig >/dev/null 2>&1; then
    export IN_KITENEXT_NIX_SHELL=1
    exec nix shell nixpkgs#zig nixpkgs#llvmPackages.bintools --command bash "$0" "$@"
fi

export PATH="$KITE_CORE_TOOL:$HOME/.cargo/bin:$PATH"
export CC_aarch64_unknown_linux_musl="$KITE_CORE_TOOL/aarch64-linux-musl-gcc"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$KITE_CORE_TOOL/zig-link"
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$ROOT=/src"

cd "$ROOT"
cargo build --release -p kite-daemon --target aarch64-unknown-linux-musl "$@"

OUT="$ROOT/target/aarch64-unknown-linux-musl/release/kite-next"
ls -lh "$OUT"
