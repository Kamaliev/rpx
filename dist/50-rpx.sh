#!/bin/sh
# Keenetic netfilter hook. Restore rules using the active daemon's interception mode.
[ "${type:-}" = "iptables" ] || exit 0
case "${table:-}" in mangle|nat) ;; *) exit 0 ;; esac
PIDFILE=${PIDFILE:-/opt/var/run/rpx.pid}
INTERCEPTION_STATE=${INTERCEPTION_STATE:-/opt/var/run/rpx.interception}
RULES=${RULES:-/opt/etc/rpx/rpx-rules.sh}

[ -r "$INTERCEPTION_STATE" ] && [ -r "$PIDFILE" ] || exit 0
read -r pid backend tcp_port udp_port _ routing_mark < "$INTERCEPTION_STATE" || exit 0
[ "$pid" = "$(cat "$PIDFILE")" ] && kill -0 "$pid" 2>/dev/null || exit 0
[ "$backend" = admin ] && exit 0
exec sh "$RULES" restore "$backend" "$tcp_port" "$udp_port" "$routing_mark"
