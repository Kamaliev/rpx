#!/bin/sh
# E1 TPROXY spike on a real router, isolated from other interception (xkeen etc.).
# Intercepts only CLIENT -> DST tcp/80 and udp/53, with its own fwmark and routing table,
# and removes everything on exit or after DURATION seconds.
# Usage (on the router): sh e1-tproxy-device.sh CLIENT_IP DST_IP [RPX_BIN] [DURATION]
CLIENT=${1:?client ip}
DST=${2:?destination ip}
BIN=${3:-/tmp/rpx-new}
DURATION=${4:-90}
MARK=0x7e57
TABLE=233
TCP_PORT=12390
UDP_PORT=12391
LOG=/tmp/e1.log
PID=

tp() { # add|del PROTO DPORT PORT
    iptables -t mangle "$([ "$1" = add ] && echo -I || echo -D)" PREROUTING \
        $([ "$1" = add ] && echo 1) -s "$CLIENT" -d "$DST" -p "$2" --dport "$3" \
        -j TPROXY --on-port "$4" --tproxy-mark "$MARK/0xffffffff"
}

cleanup() {
    trap - EXIT INT TERM
    tp del tcp 80 "$TCP_PORT" 2>/dev/null
    tp del udp 53 "$UDP_PORT" 2>/dev/null
    ip rule del fwmark "$MARK" lookup "$TABLE" 2>/dev/null
    ip route del local 0.0.0.0/0 dev lo table "$TABLE" 2>/dev/null
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    echo "cleaned up"
}
trap cleanup EXIT INT TERM

"$BIN" serve --mode splice --tproxy "0.0.0.0:$TCP_PORT" --tproxy-udp "0.0.0.0:$UDP_PORT" \
    --max-udp-sessions 64 --udp-idle-seconds 10 >"$LOG" 2>&1 &
PID=$!
sleep 1
kill -0 "$PID" || { echo "rpx failed:"; cat "$LOG"; exit 1; }

ip route add local 0.0.0.0/0 dev lo table "$TABLE" || exit 1
ip rule add fwmark "$MARK" lookup "$TABLE" pref 88 || exit 1
tp add tcp 80 "$TCP_PORT" || exit 1
tp add udp 53 "$UDP_PORT" || exit 1
echo "ready: $CLIENT -> $DST (tcp/80, udp/53) for ${DURATION}s"
sleep "$DURATION"
echo "--- rule counters"
iptables -t mangle -L PREROUTING -v -n --line-numbers | grep -E "TPROXY.*(12390|12391)"
echo "--- rpx log"
cat "$LOG"
