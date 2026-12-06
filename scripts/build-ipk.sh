#!/bin/sh
# Build an Entware .ipk: scripts/build-ipk.sh BINARY ARCH [VERSION] [OUT_DIR]
# The package ships the daemon, init script, rules, netfilter.d hook and a default config (kept on upgrade).
set -eu
# Keep macOS AppleDouble metadata out of opkg archives.
export COPYFILE_DISABLE=1
BIN=${1:?usage: build-ipk.sh BINARY ARCH [VERSION] [OUT_DIR]}
ARCH=${2:?missing ARCH (e.g. mipsel-3.4, aarch64-3.10)}
VERSION=${3:-0.0.1}
OUT=${4:-.}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

D="$WORK/data"
mkdir -p "$D/opt/sbin" "$D/opt/etc/init.d" "$D/opt/etc/rpx" "$D/opt/etc/ndm/netfilter.d" "$WORK/control"
install -m 755 "$BIN" "$D/opt/sbin/rpx"
install -m 755 "$ROOT/dist/S99rpx" "$D/opt/etc/init.d/S99rpx"
install -m 755 "$ROOT/dist/rpx-rules.sh" "$D/opt/etc/rpx/rpx-rules.sh"
install -m 755 "$ROOT/dist/50-rpx.sh" "$D/opt/etc/ndm/netfilter.d/50-rpx.sh"
install -m 755 "$ROOT/dist/ipk/first-run.sh" "$D/opt/etc/rpx/first-run.sh"
install -m 644 "$ROOT/dist/ipk/rpx.conf" "$D/opt/etc/rpx/rpx.conf"

SIZE=$(du -sk "$D" | cut -f1)
cat > "$WORK/control/control" <<CTL
Package: rpx
Version: $VERSION
Architecture: $ARCH
Maintainer: rpx
Section: net
Priority: optional
Depends: ipset, iptables, curl
Installed-Size: $SIZE
Description: Transparent router proxy daemon
CTL
echo /opt/etc/rpx/rpx.conf > "$WORK/control/conffiles"
install -m 755 "$ROOT/dist/ipk/postinst" "$WORK/control/postinst"
install -m 755 "$ROOT/dist/ipk/prerm" "$WORK/control/prerm"
install -m 755 "$ROOT/dist/ipk/postrm" "$WORK/control/postrm"

echo 2.0 > "$WORK/debian-binary"
tar --format=ustar --numeric-owner --owner=0 --group=0 -C "$WORK/control" -czf "$WORK/control.tar.gz" .
tar --format=ustar --numeric-owner --owner=0 --group=0 -C "$D" -czf "$WORK/data.tar.gz" .
# opkg accepts a gzipped tar of the three members as well as an ar archive.
IPK="$OUT/rpx_${VERSION}_${ARCH}.ipk"
tar --format=ustar --numeric-owner --owner=0 --group=0 -C "$WORK" -czf "$IPK" ./debian-binary ./data.tar.gz ./control.tar.gz
echo "$IPK"
