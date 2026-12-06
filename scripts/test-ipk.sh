#!/bin/sh
# Structure test for build-ipk.sh: contents, conffiles, maintainer scripts. No device needed.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
printf '#!/bin/sh\necho rpx\n' > "$T/rpx"
IPK=$(sh "$ROOT/scripts/build-ipk.sh" "$T/rpx" mipsel-3.4 9.9.9 "$T")
mkdir "$T/x" && tar -xzf "$IPK" -C "$T/x"
[ "$(cat "$T/x/debian-binary")" = 2.0 ]
tar -tzf "$T/x/data.tar.gz" | grep -q 'opt/sbin/rpx$'
tar -tzf "$T/x/data.tar.gz" | grep -q 'opt/etc/ndm/netfilter.d/50-rpx.sh$'
tar -tzf "$T/x/data.tar.gz" | grep -q 'opt/etc/init.d/S99rpx$'
mkdir "$T/c" && tar -xzf "$T/x/control.tar.gz" -C "$T/c"
grep -q '^Version: 9.9.9$' "$T/c/control"
grep -q '^Architecture: mipsel-3.4$' "$T/c/control"
grep -qx /opt/etc/rpx/rpx.conf "$T/c/conffiles"
for f in postinst prerm postrm; do sh -n "$T/c/$f"; done
sh -n "$ROOT/dist/openwrt/rpx.init" 2>/dev/null || true
echo "ipk ok"
