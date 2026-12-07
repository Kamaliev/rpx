#!/bin/sh
# Internal rpx daemon parent. S99rpx is the only public lifecycle entrypoint.
# The supervisor owns/waits for the real daemon and never manufactures its state.
set -f
umask 077

GENERATION=${1:-}
CONF=${2:-}
SELECTED_BACKEND=${3:-auto}
POLICY_MODE=${4:-1}
case $GENERATION in ''|*[!0-9]*) exit 2 ;; esac
case $POLICY_MODE in 0|1) ;; *) exit 2 ;; esac

BIN=${BIN:-/opt/sbin/rpx}
RULES=${RULES:-/opt/etc/rpx/rpx-rules.sh}
PIDFILE=${PIDFILE:-/opt/var/run/rpx.pid}
SUPERVISOR_PIDFILE=${SUPERVISOR_PIDFILE:-/opt/var/run/rpx.supervisor.pid}
DAEMON_IDENTITY=${DAEMON_IDENTITY:-/opt/var/run/rpx.daemon.identity}
SUPERVISOR_IDENTITY=${SUPERVISOR_IDENTITY:-/opt/var/run/rpx.supervisor.identity}
GENERATION_FILE=${GENERATION_FILE:-/opt/var/run/rpx.generation}
INTENTIONAL_FILE=${INTENTIONAL_FILE:-/opt/var/run/rpx.intentional}
INTERCEPTION_STATE=${INTERCEPTION_STATE:-/opt/var/run/rpx.interception}
LOCK=${LOCK:-/opt/var/run/rpx.lifecycle.lock}
LOG=${LOG:-/opt/var/log/rpx.log}
STATUS=${LIFECYCLE_STATUS:-/opt/var/lib/rpx/lifecycle.status}
RECOVERY=${POLICY_RECOVERY_STATE:-/opt/var/lib/rpx/policy.recovery}
SNAPSHOT=${POLICY_SNAPSHOT:-/opt/var/lib/rpx/policy.last-good}
LOCK_ATTEMPTS=${LOCK_ATTEMPTS:-30}
case $LOCK_ATTEMPTS in ''|*[!0-9]*) LOCK_ATTEMPTS=30 ;; esac

# shellcheck source=dist/rpx-lock.sh
. "${LOCK_HELPER:-/opt/etc/rpx/rpx-lock.sh}"
TERMINATING=0
CHILD=

process_start() {
  if [ ! -r "/proc/$1/stat" ]; then
    printf '%s\n' -
    return 0
  fi
  sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | awk '{print $20}'
}

write_identity() {
  wi_path=$1
  wi_pid=$2
  wi_start=$(process_start "$wi_pid")
  [ -n "$wi_start" ] || wi_start=-
  wi_tmp="$wi_path.$$"
  if printf '%s %s\n' "$wi_pid" "$wi_start" > "$wi_tmp"; then
    chmod 600 "$wi_tmp" 2>/dev/null || :
    mv -f "$wi_tmp" "$wi_path"
  else
    rm -f "$wi_tmp"
    return 1
  fi
}

replace_value() {
  rv_path=$1
  rv_value=$2
  rv_tmp="$rv_path.$$"
  if printf '%s\n' "$rv_value" > "$rv_tmp"; then
    chmod 600 "$rv_tmp" 2>/dev/null || :
    mv -f "$rv_tmp" "$rv_path"
  else
    rm -f "$rv_tmp"
    return 1
  fi
}

current_generation() {
  [ -r "$GENERATION_FILE" ] || return 1
  [ "$(cat "$GENERATION_FILE" 2>/dev/null)" = "$GENERATION" ]
}

intentional() {
  [ -r "$INTENTIONAL_FILE" ] || return 1
  [ "$(cat "$INTENTIONAL_FILE" 2>/dev/null)" = "$GENERATION" ]
}

recovery_value() {
  if [ -f "$RECOVERY" ]; then printf '%s\n' recovered; else printf '%s\n' current; fi
}

write_status() {
  ws_state=$1
  ws_reason=$2
  ws_backend=$3
  ws_udp=$4
  ws_recovery=$5
  ws_pid=$6
  case $ws_state in starting|running|degraded|stopped|failed) ;; *) ws_state=failed ;; esac
  case $ws_reason in ''|*[!a-z0-9-]*) ws_reason=unspecified ;; esac
  case $ws_backend in admin|tproxy|redirect|none) ;; *) ws_backend=none ;; esac
  case $ws_udp in active|unavailable|disabled|none) ;; *) ws_udp=none ;; esac
  case $ws_recovery in current|recovered|none) ;; *) ws_recovery=none ;; esac
  case $ws_pid in ''|*[!0-9]*) ws_pid= ;; esac
  ws_epoch=$(date +%s 2>/dev/null || printf '%s\n' 0)
  case $ws_epoch in ''|*[!0-9]*) ws_epoch=0 ;; esac
  ws_tmp=$(mktemp "$STATUS.tmp.XXXXXX" 2>/dev/null) || return 1
  {
    printf 'schema=1\nstate=%s\nreason=%s\nbackend=%s\nudp=%s\nrecovery=%s\n' \
      "$ws_state" "$ws_reason" "$ws_backend" "$ws_udp" "$ws_recovery"
    [ -z "$ws_pid" ] || printf 'pid=%s\n' "$ws_pid"
    printf 'timestamp=%s\n' "$ws_epoch"
  } > "$ws_tmp" || { rm -f "$ws_tmp"; return 1; }
  chmod 600 "$ws_tmp" || { rm -f "$ws_tmp"; return 1; }
  mv -f "$ws_tmp" "$STATUS" || { rm -f "$ws_tmp"; return 1; }
}

# Invoked by signal traps.
# shellcheck disable=SC2329
forward_termination() {
  TERMINATING=1
  case $CHILD in ''|*[!0-9]*) return 0 ;; esac
  kill -TERM "$CHILD" 2>/dev/null || :
}
trap 'forward_termination' TERM INT QUIT

# An intentional stop can complete before this delayed process spawns anything.
if [ "$TERMINATING" = 1 ] || ! current_generation || intentional; then
  exit 0
fi
rm -f "$DAEMON_IDENTITY"
set -- serve --config "$CONF" --interception-state "$INTERCEPTION_STATE" \
  --policy-snapshot "$SNAPSHOT" --policy-recovery-state "$RECOVERY"
if [ "$SELECTED_BACKEND" = redirect ]; then
  set -- "$@" --interception redirect
fi
"$BIN" "$@" >> "$LOG" 2>&1 &
CHILD=$!
if [ "$TERMINATING" = 1 ]; then
  kill -TERM "$CHILD" 2>/dev/null || :
fi
replace_value "$PIDFILE" "$CHILD" || {
  kill -TERM "$CHILD" 2>/dev/null || :
  wait "$CHILD" 2>/dev/null || :
  exit 1
}
write_identity "$DAEMON_IDENTITY" "$CHILD" || :

# wait can be interrupted by a trapped TERM. Keep waiting until the real child
# has been reaped; a signal is never mistaken for a daemon exit by itself.
while :; do
  wait "$CHILD"
  CHILD_STATUS=$?
  if [ "$CHILD_STATUS" -gt 128 ] && kill -0 "$CHILD" 2>/dev/null; then
    continue
  fi
  break
done

# This check has no side effects and lets normal stop/restart finish promptly.
stop_is_intentional() { intentional && current_generation; }
if stop_is_intentional; then
  exit 0
fi
acquire_lock stop_is_intentional
LOCK_RESULT=$?
[ "$LOCK_RESULT" -eq 0 ] || exit 0
if ! current_generation || intentional; then
  exit 0
fi

PRIOR_STATE=$(sed -n 's/^state=\([a-z]*\)$/\1/p' "$STATUS" 2>/dev/null | head -n 1)
BACKEND=none
UDP=none
if [ -r "$INTERCEPTION_STATE" ]; then
  read -r STATE_PID BACKEND TCP_PORT UDP_PORT UDP ROUTING_MARK STATE_EXTRA < "$INTERCEPTION_STATE" || :
  [ "$STATE_PID" = "$CHILD" ] || BACKEND=none
  case $TCP_PORT in ''|*[!0-9]*) BACKEND=none ;; esac
  case $UDP_PORT in ''|*[!0-9]*) BACKEND=none ;; esac
  case $ROUTING_MARK in ''|*[!0-9A-Fa-fx]*) BACKEND=none ;; esac
  [ -z "$STATE_EXTRA" ] || BACKEND=none
fi
case $BACKEND in admin|tproxy|redirect) ;; *) BACKEND=none ;; esac
case $UDP in active|unavailable|disabled) ;; *) UDP=none ;; esac
rm -f "$INTERCEPTION_STATE"
EXIT_REASON=daemon-exited
if [ "$PRIOR_STATE" = starting ]; then
  EXIT_REASON=tproxy-unavailable
fi
if [ "$POLICY_MODE" = 1 ]; then
  if ! sh "$RULES" stop; then
    EXIT_REASON=rules-cleanup-failed
    sh "$RULES" guard || echo 'rpx-supervise: closed guard repair failed' >&2
  fi
fi
write_status failed "$EXIT_REASON" "$BACKEND" "$UDP" "$(recovery_value)" '' ||
  echo 'rpx-supervise: failed to persist daemon exit status' >&2
if [ "$(cat "$PIDFILE" 2>/dev/null)" = "$CHILD" ]; then
  rm -f "$PIDFILE" "$DAEMON_IDENTITY"
fi
if [ "$(cat "$SUPERVISOR_PIDFILE" 2>/dev/null)" = "$$" ]; then
  rm -f "$SUPERVISOR_PIDFILE" "$SUPERVISOR_IDENTITY"
fi
exit 0
