#!/bin/sh
# Keenetic netfilter hook. Serialize with lifecycle transitions so a restore
# cannot land after a concurrent stop/crash cleanup has closed interception.
case ${type:-} in iptables|ip6tables) ;; *) exit 0 ;; esac
case ${table:-} in mangle|nat|filter) ;; *) exit 0 ;; esac
set -f
umask 077

PIDFILE=${PIDFILE:-/opt/var/run/rpx.pid}
DAEMON_IDENTITY=${DAEMON_IDENTITY:-/opt/var/run/rpx.daemon.identity}
INTERCEPTION_STATE=${INTERCEPTION_STATE:-/opt/var/run/rpx.interception}
RULES=${RULES:-/opt/etc/rpx/rpx-rules.sh}
BIN=${BIN:-/opt/sbin/rpx}
LOCK=${LOCK:-/opt/var/run/rpx.lifecycle.lock}
LOCK_ATTEMPTS=${LOCK_ATTEMPTS:-30}
case $LOCK_ATTEMPTS in ''|*[!0-9]*) LOCK_ATTEMPTS=30 ;; esac
# shellcheck source=dist/rpx-lock.sh
. "${LOCK_HELPER:-/opt/etc/rpx/rpx-lock.sh}"
acquire_lock false || exit 1

live=0
if [ -r "$INTERCEPTION_STATE" ] && [ -r "$PIDFILE" ]; then
  read -r pid backend tcp_port udp_port udp_status routing_mark extra < "$INTERCEPTION_STATE" || :
  if [ -z "${extra:-}" ] && [ "${pid:-}" = "$(cat "$PIDFILE" 2>/dev/null)" ]; then
    case $pid in ''|*[!0-9]*) ;; *) kill -0 "$pid" 2>/dev/null && live=1 ;; esac
    case ${udp_status:-} in active|unavailable|disabled) ;; *) live=0 ;; esac
  fi
  if [ "$live" = 1 ] && [ -r "$DAEMON_IDENTITY" ]; then
    read -r identity_pid identity_start identity_extra < "$DAEMON_IDENTITY" || live=0
    if [ "$live" = 1 ]; then
      if [ -n "${identity_extra:-}" ] || [ "$identity_pid" != "$pid" ]; then
        live=0
      elif [ "$identity_start" != - ]; then
        current_start=$(sed 's/^.*) //' "/proc/$pid/stat" 2>/dev/null | awk '{print $20}')
        [ -n "$current_start" ] && [ "$current_start" = "$identity_start" ] || live=0
      fi
    fi
  fi
fi

if [ "$live" = 1 ]; then
  if [ "$backend" = admin ]; then
    exit 0
  fi
  case $backend in
    tproxy|redirect)
      if sh "$RULES" restore "$backend" "$tcp_port" "$udp_port" "$routing_mark"; then
        exit 0
      fi
      # Finish closing partial interception after a failed restore.
      sh "$RULES" stop || :
      exit 1
      ;;
  esac
fi

# NDM can replay a snapshot taken before stop or crash cleanup. Keep the
# guard and remove any interception the snapshot restored for a dead daemon.
sh "$RULES" stop
exit $?
