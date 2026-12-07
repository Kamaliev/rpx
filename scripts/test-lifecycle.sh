#!/bin/sh
# Usage: sh scripts/test-lifecycle.sh BINARY (native Linux arm64 binary).
# Real daemon + production lifecycle in a disposable network-less container.
# Only RULES is a fixture; kernel/data-plane proof belongs to T03/T05.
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
mkdir -p /opt/var/lib/rpx /opt/var/log
chmod 700 /opt/var/lib/rpx
init=/opt/etc/init.d/S99rpx
hook=/opt/etc/ndm/netfilter.d/50-rpx.sh
conf=/opt/etc/rpx/rpx.conf
route=/opt/etc/rpx/rules.txt
status=/opt/var/lib/rpx/lifecycle.status
snapshot=/opt/var/lib/rpx/policy.last-good
recovery=/opt/var/lib/rpx/policy.recovery
export RULES=/tmp/rules START_TIMEOUT=5 STOP_TIMEOUT=2 LOCK_ATTEMPTS=5

# Independent lifecycle shells must not both enter the critical section.
# Killing the lock holder releases the kernel lock without stale-owner cleanup.
test_lock=/tmp/rpx.lock-test
(
  exec 9>>"$test_lock"
  /opt/sbin/rpx entware-try-lock
  : > /tmp/lock-held
  exec sleep 15
) &
lock_holder=$!
for attempt in 1 2 3 4 5; do
  [ ! -e /tmp/lock-held ] || break
  sleep 1
done
[ -e /tmp/lock-held ]
if (exec 9>>"$test_lock"; /opt/sbin/rpx entware-try-lock); then
  echo 'a second process acquired the lifecycle lock' >&2
  exit 1
else
  [ "$?" -eq 75 ]
fi
kill -KILL "$lock_holder"
wait "$lock_holder" 2>/dev/null || :
(exec 9>>"$test_lock"; /opt/sbin/rpx entware-try-lock)

cat > "$RULES" <<'RULES'
#!/bin/sh
printf '%s\n' "$*" >> /tmp/rules.log
case ${1:-} in
  guard)
    # There must be no listener state before guard-first policy startup.
    [ ! -e /opt/var/run/rpx.interception ] || exit 90
    ;;
  probe)
    [ "${PROBE_RESULT:-0}" = 0 ] || exit 1
    printf '%s\n' "${PROBE_BACKEND:-tproxy}"
    ;;
  up)
    [ "${UP_RESULT:-0}" = 0 ] || exit 1
    ;;
  status)
    echo 'rules_status=observed'
    ;;
  stop|restore|uninstall) ;;
  *) exit 2 ;;
esac
RULES

write_valid() {
  cat > "$conf" <<'CONF'
tproxy 127.0.0.1:0
tproxy-udp 127.0.0.1:0
routing-mark 0x40000000
rules /opt/etc/rpx/rules.txt
CONF
  printf 'MATCH,DIRECT\n' > "$route"
}
status_has() {
  tr '\n' ' ' < "$status" | grep -F "$1" >/dev/null
}
write_valid

expect_down_reason() {
  expected=$1
  if "$init" status > /tmp/status.out 2>&1; then
    echo "expected nonzero status for $expected" >&2
    exit 1
  fi
  grep -F "state=failed reason=$expected" /tmp/status.out >/dev/null ||
    grep -F "state=stopped reason=$expected" /tmp/status.out >/dev/null
}
wait_failed() {
  n=0
  while ! status_has 'state=failed reason=daemon-exited'; do
    n=$((n + 1))
    [ "$n" -lt 10 ] || { echo 'crash was not recorded' >&2; exit 1; }
    sleep 1
  done
}

# Healthy start: real TPROXY and UDP listeners publish the daemon's own state.
"$init" start
[ "$(stat -c %a "$status")" = 600 ]
[ "$(wc -c < "$status")" -le 512 ]
[ "$(cat /opt/var/run/rpx.pid)" != "$(cat /opt/var/run/rpx.supervisor.pid)" ]
kill -0 "$(cat /opt/var/run/rpx.pid)"
kill -0 "$(cat /opt/var/run/rpx.supervisor.pid)"
if ! status_has 'state=running reason=operator-start backend=tproxy udp=active'; then
  cat "$status"
  cat /tmp/rules.log
  exit 1
fi
[ -s "$snapshot" ]
[ ! -e "$recovery" ]
[ "$(head -n 1 /tmp/rules.log)" = guard ]
grep -E '^up tproxy [1-9][0-9]* [1-9][0-9]* 0x40000000$' /tmp/rules.log >/dev/null
"$init" status >/tmp/status.out
grep -F 'running backend=tproxy' /tmp/status.out >/dev/null
grep -F 'rules_status=observed' /tmp/status.out >/dev/null

# SIGKILL is reaped by the parent supervisor, never by a mock state writer.
kill -KILL "$(cat /opt/var/run/rpx.pid)"
wait_failed
expect_down_reason daemon-exited
! grep -E '^(pid|supervisor_pid)=' "$status" >/dev/null
[ ! -e /opt/var/run/rpx.interception ]
grep -Fx stop /tmp/rules.log >/dev/null
! grep -Fx uninstall /tmp/rules.log >/dev/null

# Restart creates a new generation and must not later acquire a crash reason.
old_generation=$(cat /opt/var/run/rpx.generation)
"$init" restart
[ "$(cat /opt/var/run/rpx.generation)" -gt "$old_generation" ]
sleep 2
status_has 'state=running reason=operator-start'
"$init" stop
expect_down_reason operator-stop

# Malformed main configuration and invalid active route without LKG are distinct.
printf 'not-a-real-rpx-key value\n' > "$conf"
rm -f "$snapshot" "$recovery"
if "$init" start; then exit 1; fi
expect_down_reason config-invalid
[ ! -e /opt/var/run/rpx.pid ]
[ ! -e /opt/var/run/rpx.interception ]
write_valid
printf 'MATCH,UNLISTED-SECRET-ACTION\n' > "$route"
rm -f "$snapshot" "$recovery"
if "$init" start; then exit 1; fi
expect_down_reason policy-unrecovered
! grep -F 'UNLISTED-SECRET-ACTION' "$status" >/dev/null

# Create a good LKG, corrupt only the active route, and recover visibly.
printf 'MATCH,DIRECT\n' > "$route"
"$init" start
"$init" stop
printf 'MATCH,CORRUPT-SECRET-ACTION\n' > "$route"
"$init" start
status_has 'state=running reason=policy-recovered'
[ -f "$recovery" ]
"$init" status > /tmp/status.out
grep -F 'policy_recovery state=recovered reason=active-route-invalid' /tmp/status.out
! grep -F 'CORRUPT-SECRET-ACTION' /tmp/status.out >/dev/null
"$init" stop
rm -f "$snapshot" "$recovery"
if "$init" start; then exit 1; fi
expect_down_reason policy-unrecovered

# Probe/bind-path and rules publication failures terminate any real child.
printf 'MATCH,DIRECT\n' > "$route"
export PROBE_RESULT=1
if "$init" start; then exit 1; fi
expect_down_reason tproxy-unavailable
[ ! -e /opt/var/run/rpx.pid ]
unset PROBE_RESULT
export UP_RESULT=1
if "$init" start; then exit 1; fi
expect_down_reason rules-up-failed
[ ! -e /opt/var/run/rpx.pid ]
[ ! -e /opt/var/run/rpx.interception ]
unset UP_RESULT

# Explicit REDIRECT is running but visibly degraded, and still supervised.
export PROBE_BACKEND=redirect ALLOW_REDIRECT=1
"$init" start
status_has 'state=degraded reason=redirect-tcp-only backend=redirect udp=unavailable'
"$init" status >/tmp/status.out
grep -F 'running backend=redirect' /tmp/status.out >/dev/null
"$init" stop
unset PROBE_BACKEND ALLOW_REDIRECT

# Live filter/NAT events restore; stale/missing state removes interception and retains the guard.
"$init" start
: > /tmp/rules.log
type=iptables table=filter sh "$hook"
type=ip6tables table=nat sh "$hook"
[ "$(grep -c '^restore ' /tmp/rules.log)" -eq 2 ]
rm -f /opt/var/run/rpx.interception
: > /tmp/rules.log
type=ip6tables table=filter sh "$hook"
grep -Fx stop /tmp/rules.log >/dev/null
"$init" stop
: > /tmp/rules.log
type=iptables table=mangle sh "$hook"
grep -Fx stop /tmp/rules.log >/dev/null

# A stale generation exits before it can spawn or overwrite a newer service.
"$init" start
current_generation=$(cat /opt/var/run/rpx.generation)
old_generation=$((current_generation - 1))
sh /opt/etc/rpx/rpx-supervise.sh "$old_generation" "$conf" auto 1 >/tmp/old-supervisor.log 2>&1
status_has 'state=running reason=operator-start'
[ "$(cat /opt/var/run/rpx.generation)" = "$current_generation" ]

# Both running and stopped upgrades preserve config/LKG and never uninstall.
cp "$conf" /tmp/conf.good
cp "$snapshot" /tmp/snapshot.good
: > /tmp/rules.log
sh prerm upgrade
PKG_UPGRADE=1 sh postrm upgrade
PKG_UPGRADE=1 sh postinst
"$init" status >/tmp/status.out
cmp "$conf" /tmp/conf.good
cmp "$snapshot" /tmp/snapshot.good
! grep -Fx uninstall /tmp/rules.log >/dev/null
"$init" stop
sh prerm upgrade
PKG_UPGRADE=1 sh postrm upgrade
PKG_UPGRADE=1 sh postinst
expect_down_reason operator-stop
cmp "$conf" /tmp/conf.good
cmp "$snapshot" /tmp/snapshot.good
! grep -Fx uninstall /tmp/rules.log >/dev/null

# Actual removal is the sole path that invokes uninstall and clears state.
"$init" start
: > /tmp/rules.log
sh prerm remove
grep -Fx uninstall /tmp/rules.log >/dev/null
sleep 1
[ "$(tail -n 1 /tmp/rules.log)" = uninstall ]
PKG_UPGRADE=0 sh postrm remove
[ ! -e "$status" ]
[ ! -e "$snapshot" ]
[ ! -e "$recovery" ]
[ ! -e /opt/var/run/rpx.generation ]
[ ! -e /opt/var/run/rpx.pid ]
[ ! -e /opt/var/run/rpx.supervisor.pid ]
echo 'real-daemon lifecycle transitions ok'
TEST
