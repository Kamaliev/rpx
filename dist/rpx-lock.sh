# Shared by the Entware lifecycle scripts. FD 9 must be closed before starting
# a background process that can outlive the lifecycle operation.
# shellcheck shell=sh

acquire_lock() {
  mkdir -p "$(dirname "$LOCK")" || return 1
  exec 9>>"$LOCK"
  lock_attempt=0
  while :; do
    "$BIN" entware-try-lock
    lock_result=$?
    case $lock_result in
      0) return 0 ;;
      75) ;;
      *) return 1 ;;
    esac
    if "$1"; then
      return 2
    fi
    lock_attempt=$((lock_attempt + 1))
    if [ "$lock_attempt" -ge "$LOCK_ATTEMPTS" ]; then
      echo 'rpx: another lifecycle operation is still active' >&2
      return 1
    fi
    sleep 1
  done
}
