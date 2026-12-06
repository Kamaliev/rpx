#!/bin/sh
# Cross-build for Keenetic KN-1011 (MT7621, mipsel soft-float, non-PIE). See docs/adr/0012-target-mipsel.md.
# Requires: rustup nightly + rust-src, ziglang (python3 -m pip install ziglang), cargo-zigbuild.
set -e
cd "$(dirname "$0")/.."
RUSTFLAGS="-C target-feature=+soft-float -C relocation-model=static -C target-cpu=mips32r2" \
  cargo +nightly zigbuild --release --target mipsel-unknown-linux-musl \
  -Z build-std=std,panic_abort "$@"
