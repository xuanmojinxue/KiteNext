#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

EBPF_TOOLCHAIN="${EBPF_TOOLCHAIN:-nightly-2026-10-20-x86_64-unknown-linux-gnu}"
cargo "+${EBPF_TOOLCHAIN}" build \
    --release \
    --target bpfel-unknown-none \
    -Z build-std=core \
    "$@"

ls -lh target/bpfel-unknown-none/release/kite-ebpf
