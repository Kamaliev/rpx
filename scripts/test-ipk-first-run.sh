#!/bin/sh
# Usage: sh scripts/test-ipk-first-run.sh BINARY (native Linux arm64 binary for the Alpine container)
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pkg=$(sh "$root/scripts/build-ipk.sh" "$1" aarch64-3.10 0.0.1-test "$tmp")
container=$(docker create -i --network none python:3.14-alpine sh -eu)
trap 'docker rm -f "$container" >/dev/null; rm -rf "$tmp"' EXIT
docker cp "$pkg" "$container:/pkg"
docker start -ai "$container" <<'TEST'
mkdir /x
cd /x
tar -xzf /pkg
tar -xzf control.tar.gz
tar -C / -xzf data.tar.gz
export LAN_IF=lo RULES=/tmp/rules
printf '%s\n' 'touch /tmp/firewall-touched' 'exit 1' > "$RULES"
init=/opt/etc/init.d/S99rpx
if LAN_IF=missing sh postinst >/tmp/missing.log 2>&1; then exit 1; fi
[ ! -e /tmp/firewall-touched ]
[ ! -e /opt/etc/rpx/admin.token ]
sh postinst > install.log
[ ! -e /tmp/firewall-touched ]
grep -Fq 'http://127.0.0.1:9090/ui/#servers' install.log
token=/opt/etc/rpx/admin.token
[ "$(stat -c %a "$token")" = 600 ]
[ "$(wc -c < "$token")" -eq 65 ]
if grep -Fqf "$token" install.log; then exit 1; fi
"$init" status | grep -q 'backend=admin tcp_port=0 udp_port=0'
python - <<'PY'
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from pathlib import Path
import pty, os, subprocess
url = "http://127.0.0.1:9090"
assert urlopen(url + "/ui/").status == 200
try:
    urlopen(url + "/api/v1/status")
except HTTPError as e:
    assert e.code == 401
else:
    raise AssertionError("admin status accessible without token")
token = Path("/opt/etc/rpx/admin.token").read_text().strip()
assert urlopen(Request(url + "/api/v1/status", headers={"Authorization": "Bearer " + token})).status == 200
master, slave = pty.openpty()
subprocess.run(["/opt/etc/init.d/S99rpx", "access"], stdout=slave, check=True)
assert token.encode() in os.read(master, 2048)
os.close(master)
os.close(slave)
PY
cp "$token" /tmp/original
cp /opt/etc/rpx/rpx.conf /tmp/original.conf
cp /opt/etc/rpx/rpx.env /tmp/original.env
[ "$(stat -c %a /opt/var/lib/rpx/lifecycle.status)" = 600 ]
sh prerm upgrade
[ ! -e /tmp/firewall-touched ]
PKG_UPGRADE=1 sh postrm upgrade
PKG_UPGRADE=1 sh postinst
[ ! -e /tmp/firewall-touched ]
"$init" status | grep -q 'state=running reason=operator-start backend=admin'
"$init" status | grep -q 'backend=admin tcp_port=0 udp_port=0'
cmp "$token" /tmp/original
cmp /opt/etc/rpx/rpx.conf /tmp/original.conf
cmp /opt/etc/rpx/rpx.env /tmp/original.env
[ "$(stat -c %a /opt/var/lib/rpx/lifecycle.status)" = 600 ]
"$init" stop
[ ! -e /tmp/firewall-touched ]
sh prerm upgrade
PKG_UPGRADE=1 sh postrm upgrade
PKG_UPGRADE=1 sh postinst
[ ! -e /tmp/firewall-touched ]
if "$init" status; then exit 1; fi
"$init" status > /tmp/stopped-upgrade.status 2>&1 || true
grep -Fq 'state=stopped reason=operator-stop' /tmp/stopped-upgrade.status
cmp "$token" /tmp/original
cmp /opt/etc/rpx/rpx.conf /tmp/original.conf
cmp /opt/etc/rpx/rpx.env /tmp/original.env
[ "$(stat -c %a /opt/var/lib/rpx/lifecycle.status)" = 600 ]
[ ! -e /tmp/firewall-touched ]
echo 'first-run package lifecycle ok'
TEST
