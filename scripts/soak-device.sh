#!/bin/sh
# E8-2 soak on the device: rpx on loopback ports, light SOCKS5 load, RSS/fd sampling.
# Usage: sh soak-device.sh [RPX_BIN] [NEW_WORKDIR] [SECONDS]
# SOCKS_PORT and ADMIN_PORT can select separate loopback ports for a second run.
set -eu
BIN=${1:-/tmp/rpx-new}
DIR=${2:-/tmp/soak}
DURATION=${3:-86400}
SOCKS_PORT=${SOCKS_PORT:-11080}
ADMIN_PORT=${ADMIN_PORT:-19090}
case "$DURATION" in
    *[!0-9]*|0*|'') echo "duration must be a positive number of seconds" >&2; exit 2 ;;
esac
mkdir "$DIR"
cd "$DIR"
DIR=$(pwd)
echo $$ > soak.pid
echo starting > status
(umask 077; head -c 24 /dev/urandom | hexdump -v -e '/1 "%02x"' > tok)
printf 'socks 127.0.0.1:%s\nadmin-listen 127.0.0.1:%s\nadmin-token-file %s/tok\n' \
    "$SOCKS_PORT" "$ADMIN_PORT" "$DIR" > rpx.conf
"$BIN" serve --config rpx.conf > rpx.log 2>&1 &
RPX=$!
trap 'kill "$RPX" 2>/dev/null || :; wait "$RPX" 2>/dev/null || :' EXIT
trap 'echo interrupted > status; exit 1' INT TERM
echo "$RPX" > rpx.pid
sleep 2
start=$(date +%s)
end=$((start + DURATION))
next=$start
echo "$start" > started_at
echo "$end" > ends_at
echo "ts,rss_kb,hwm_kb,fds,ok,fail" > samples.csv
echo running > status
ok=0; fail=0
while kill -0 "$RPX" 2>/dev/null; do
    now=$(date +%s)
    if [ "$now" -ge "$next" ] || [ "$now" -ge "$end" ]; then
        set -- $(awk '/^VmRSS:/ {rss=$2} /^VmHWM:/ {hwm=$2} END {print rss, hwm}' "/proc/$RPX/status")
        if [ "$#" -ne 2 ]; then break; fi
        fds=$(ls "/proc/$RPX/fd" | wc -l)
        echo "$now,$1,$2,$fds,$ok,$fail" >> samples.csv
        next=$((now + 60))
    fi
    if [ "$now" -ge "$end" ]; then
        echo completed > status
        exit 0
    fi
    if curl -s -m 5 -o /dev/null -x "socks5h://127.0.0.1:$SOCKS_PORT" http://example.com/; then
        ok=$((ok + 1))
    else
        fail=$((fail + 1))
    fi
    sleep 1
done
echo rpx-exited > status
exit 1
