#!/bin/sh
# Run in a disposable privileged Linux container with iproute2, iptables and Python.
# Pass the mounted dist directory as the first argument and mount the Linux binary at /rpx.
set -eu

dist=$1
export BIN=/rpx CONF=/tmp/rpx.conf RULES="$dist/rpx-rules.sh"
export SUPERVISOR="$dist/rpx-supervise.sh"
export LOCK_HELPER="$dist/rpx-lock.sh"
export PIDFILE=/tmp/rpx.pid INTERCEPTION_STATE=/tmp/rpx.interception LOG=/tmp/rpx.log
export LAN_IF=lan FAKE_NET=192.0.2.1/32 DNS_REDIRECT=1
export POLICY_SRCS='192.0.2.2/32 2001:db8::2/128' ALLOW_REDIRECT=0
# Keep the original local-address destination fixtures reachable by REDIRECT;
# production local/LAN recovery exceptions are covered by test-failclosed-netns.sh.
export LOCAL_DESTS4=169.254.0.0/16 LOCAL_DESTS6=fe80::/10
trap 'sh "$dist/S99rpx" stop >/dev/null 2>&1 || true' EXIT

ip netns add client
ip link add lan type veth peer name eth0 netns client
ip addr add 192.0.2.1/24 dev lan
ip -6 addr add 2001:db8::1/64 dev lan nodad
ip link set lan up
ip -n client addr add 192.0.2.2/24 dev eth0
ip -n client -6 addr add 2001:db8::2/64 dev eth0 nodad
ip -n client link set eth0 up

cat > /tmp/redirect-rules <<'RULES'
IP-CIDR,192.0.2.1/32,DIRECT
IP-CIDR6,2001:db8::1/128,DIRECT
MATCH,REJECT
RULES
printf '%s\n' 'tproxy [::]:12399' 'tproxy-udp [::]:12346' 'rules redirect-rules' > "$CONF"

sh "$dist/S99rpx" start
sh "$dist/S99rpx" status | grep 'state=running reason=operator-start backend=tproxy'
sh "$dist/S99rpx" status | grep 'backend=tproxy tcp_port=12399 udp_port=12346 udp=active'
iptables -t filter -C FORWARD -i lan -j RPX_GUARD
ip6tables -t filter -C FORWARD -i lan -j RPX_GUARD
iptables -t mangle -F RPX
type=iptables table=mangle sh "$dist/50-rpx.sh"
iptables -t mangle -C RPX -p udp -j TPROXY --on-port 12346 --tproxy-mark 0x5a
ip6tables -t mangle -C RPX -p udp -j TPROXY --on-port 12346 --tproxy-mark 0x5a
sh "$dist/S99rpx" stop
iptables -t filter -C FORWARD -i lan -j RPX_GUARD
ip6tables -t filter -C FORWARD -i lan -j RPX_GUARD

# Simulate a kernel where installing the xt_TPROXY target fails. NAT rules and
# the iptables operations used by the supervisor still execute against the kernel.
IPTABLES_REAL=$(command -v iptables)
export IPTABLES_REAL
mkdir /tmp/no-tproxy
cat > /tmp/no-tproxy/iptables <<'WRAPPER'
#!/bin/sh
for arg in "$@"; do
    [ "$arg" != TPROXY ] || exit 1
done
exec "$IPTABLES_REAL" "$@"
WRAPPER
chmod +x /tmp/no-tproxy/iptables
export PATH="/tmp/no-tproxy:$PATH"

printf '%s\n' 'tproxy [::]:12398' 'tproxy-udp [::]:12345' 'rules redirect-rules' > "$CONF"
if sh "$dist/S99rpx" start; then
    echo 'REDIRECT started without explicit ALLOW_REDIRECT=1' >&2
    exit 1
fi
sh "$dist/S99rpx" status > /tmp/redirect-refused.status 2>&1 || true
grep 'state=failed reason=rules-up-failed' /tmp/redirect-refused.status
iptables -t filter -C FORWARD -i lan -j RPX_GUARD
if iptables -t nat -L RPX_REDIRECT >/dev/null 2>&1; then
    echo 'refused REDIRECT left interception installed' >&2
    exit 1
fi
export ALLOW_REDIRECT=1
sh "$dist/S99rpx" start
sh "$dist/S99rpx" status | grep 'state=degraded reason=redirect-tcp-only backend=redirect udp=unavailable'
sh "$dist/S99rpx" status | grep 'backend=redirect tcp_port=12398 udp_port=0 udp=unavailable'
grep 'warning: UDP interception is unavailable in REDIRECT mode' "$LOG"
if iptables -t mangle -C PREROUTING -i lan -j RPX 2>/dev/null; then
    echo "stale TPROXY hook" >&2
    exit 1
fi

iptables -t nat -F RPX_REDIRECT
iptables -t nat -F RPX_DNS
type=iptables table=nat sh "$dist/50-rpx.sh"
iptables -t nat -C RPX_REDIRECT -p tcp -d "$FAKE_NET" -j REDIRECT --to-ports 12398
iptables -t nat -C RPX_DNS -p udp --dport 53 -j REDIRECT --to-ports 5300

python - <<'PY' > /tmp/redirect-upstream.log 2>&1 &
import socket
import threading
from pathlib import Path

def echo(server, tag):
    with server:
        while True:
            c, _ = server.accept()
            with c:
                c.sendall(tag + c.recv(16))

for addr, port, tag, family in [
    ("192.0.2.1", 8004, b"4:", socket.AF_INET),
    ("2001:db8::1", 8006, b"6:", socket.AF_INET6),
]:
    listener = socket.create_server((addr, port), family=family)
    threading.Thread(target=echo, args=(listener, tag)).start()
Path("/tmp/redirect-upstreams-ready").touch()
PY

ip netns exec client python - <<'PY'
import socket
import time
from pathlib import Path

for _ in range(500):
    if Path("/tmp/redirect-upstreams-ready").exists():
        break
    time.sleep(0.01)
else:
    raise RuntimeError("upstreams did not start")

for addr, port, expected in [("192.0.2.1", 8004, b"4:ping"), ("2001:db8::1", 8006, b"6:ping")]:
    with socket.create_connection((addr, port), timeout=3) as client:
        client.sendall(b"ping")
        client.shutdown(socket.SHUT_WR)
        with client.makefile("rb") as stream:
            assert stream.read() == expected

expected = [" -> 192.0.2.1:8004 up=4 down=6", " -> [2001:db8::1]:8006 up=4 down=6"]
for _ in range(500):
    log = Path("/tmp/rpx.log").read_text()
    if all(line in log for line in expected):
        break
    time.sleep(0.01)
else:
    raise AssertionError(log)
print("REDIRECT auto-selection, IPv4/IPv6 original destinations and rules restoration passed")
PY
