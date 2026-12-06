#!/bin/sh
# Build the signed Entware assets for the workspace version.
# Usage: build-release.sh OWNER/REPO PRIVATE_PKCS8 OUT_DIR
set -eu
repository=${1:?missing GitHub OWNER/REPO}
key=${2:?missing private PKCS8 key path}
output=${3:?missing output directory}
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$output"
output=$(cd "$output" && pwd)
case "$key" in /*) ;; *) key="$(pwd)/$key" ;; esac
cd "$root"
version=$(cargo metadata --locked --no-deps --format-version 1 | python3 -c \
    'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "rpc-daemon"))')
target=${CARGO_TARGET_DIR:-"$root/target"}
cargo build --locked -p rpc-ops --example sign
signer="$target/debug/examples/sign"
export RPX_RELEASE_REPOSITORY="$repository"
bootstrap=${RPX_BOOTSTRAP_VERSION:-}
unset RPX_BUILD_VERSION
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
RPX_RELEASE_PUBLIC_KEY=$("$signer" "$key" Cargo.toml "$tmp/key-check.sig")
export RPX_RELEASE_PUBLIC_KEY
npm --prefix crates/rpc-daemon/ui-src run build
scripts/build-mipsel.sh --locked -p rpc-daemon
cargo +nightly zigbuild --locked --release --target aarch64-unknown-linux-musl -Z build-std=std,panic_abort -p rpc-daemon
package() {
    asset=$(sh scripts/build-ipk.sh "$target/$1/release/rpx" "$2" "$version" "$output")
    "$signer" "$key" "$asset" "$asset.sig" >/dev/null
}
package mipsel-unknown-linux-musl mipsel-3.4_kn
package aarch64-unknown-linux-musl aarch64-3.10
printf '%s\n' "$RPX_RELEASE_PUBLIC_KEY" > "$output/release-public-key.txt"
(
    cd "$output"
    shasum -a 256 "rpx_${version}_mipsel-3.4_kn.ipk" "rpx_${version}_aarch64-3.10.ipk" > SHA256SUMS
)
"$signer" "$key" "$output/SHA256SUMS" "$output/SHA256SUMS.sig" >/dev/null
if [ -n "$bootstrap" ]; then
    RPX_BUILD_VERSION="$bootstrap" scripts/build-mipsel.sh --locked -p rpc-daemon
    mkdir -p "$output/bootstrap"
    sh scripts/build-ipk.sh "$target/mipsel-unknown-linux-musl/release/rpx" mipsel-3.4_kn "$bootstrap" "$output/bootstrap"
fi
