#!/bin/sh
# Host-safe IPK structure test: payload, modes, conffiles and all shipped shell syntax.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
printf '#!/bin/sh\necho rpx\n' > "$T/rpx"
IPK=$(sh "$ROOT/scripts/build-ipk.sh" "$T/rpx" mipsel-3.4 9.9.9 "$T")
mkdir "$T/package" "$T/control" "$T/data"
tar -xzf "$IPK" -C "$T/package"
[ "$(cat "$T/package/debian-binary")" = 2.0 ]
tar -xzf "$T/package/control.tar.gz" -C "$T/control"
tar -xzf "$T/package/data.tar.gz" -C "$T/data"
grep -q '^Version: 9.9.9$' "$T/control/control"
grep -q '^Architecture: mipsel-3.4$' "$T/control/control"
printf '%s\n' /opt/etc/rpx/rpx.conf /opt/etc/rpx/rpx.env > "$T/expected-conffiles"
cmp "$T/expected-conffiles" "$T/control/conffiles"

for path in \
  opt/sbin/rpx \
  opt/etc/init.d/S99rpx \
  opt/etc/rpx/rpx-rules.sh \
  opt/etc/rpx/rpx-supervise.sh \
  opt/etc/rpx/first-run.sh \
  opt/etc/ndm/netfilter.d/50-rpx.sh; do
  [ -x "$T/data/$path" ] || { echo "missing executable payload: $path" >&2; exit 1; }
done
for path in opt/etc/rpx/rpx.conf opt/etc/rpx/rpx.env opt/etc/rpx/rpx-lock.sh; do
  [ -f "$T/data/$path" ] && [ ! -x "$T/data/$path" ] || {
    echo "missing/non-conffile payload mode: $path" >&2
    exit 1
  }
done

# Parse the exact artifacts placed in the package, not only their source copies.
for path in \
  opt/etc/init.d/S99rpx \
  opt/etc/rpx/rpx-rules.sh \
  opt/etc/rpx/rpx-supervise.sh \
  opt/etc/rpx/rpx-lock.sh \
  opt/etc/rpx/first-run.sh \
  opt/etc/rpx/rpx.env \
  opt/etc/ndm/netfilter.d/50-rpx.sh; do
  sh -n "$T/data/$path"
done
for script in postinst prerm postrm; do
  [ -x "$T/control/$script" ]
  sh -n "$T/control/$script"
done
sh -n "$ROOT/scripts/build-ipk.sh"
echo "ipk payload/conffiles/syntax ok"
