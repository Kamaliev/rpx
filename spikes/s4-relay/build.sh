#!/bin/sh
# Requires: rustup nightly + rust-src, ziglang (python3 -m pip install ziglang), cargo-zigbuild
set -e
RUSTFLAGS="-C target-feature=+soft-float -C relocation-model=static -C target-cpu=mips32r2" \
  cargo +nightly zigbuild --release --target mipsel-unknown-linux-musl
