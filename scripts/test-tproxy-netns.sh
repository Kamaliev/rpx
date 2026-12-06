#!/bin/sh
# Run inside a disposable privileged Linux container with iproute2, iptables and Python.
# Mount a Linux rpx binary at /rpx.
set -eu

ip netns add client
ip link add proxy-veth type veth peer name client-veth netns client
ip addr add 192.0.2.1/24 dev proxy-veth
ip -6 addr add 2001:db8::1/64 dev proxy-veth nodad
ip link set proxy-veth up
ip -n client addr add 192.0.2.2/24 dev client-veth
ip -n client -6 addr add 2001:db8::2/64 dev client-veth nodad
ip -n client link set client-veth up

ip rule add fwmark 1 lookup 100
ip route add local 0.0.0.0/0 dev lo table 100
iptables -t mangle -A PREROUTING -i proxy-veth -p tcp -d 192.0.2.1 --dport 8004 -j TPROXY --on-port 12399 --tproxy-mark 1
ip -6 rule add fwmark 1 lookup 100
ip -6 route add local ::/0 dev lo table 100
ip6tables -t mangle -A PREROUTING -i proxy-veth -p tcp -d 2001:db8::1 --dport 8006 -j TPROXY --on-port 12399 --tproxy-mark 1

python - <<'PY' &
import socket
import threading
from pathlib import Path

def listen(server, tag):
    with server:
        while True:
            conn, _ = server.accept()
            with conn:
                while conn.recv(1):
                    conn.sendall(tag)
for address, port, tag in [("192.0.2.1", 8004, b"4"), ("2001:db8::1", 8006, b"6")]:
    server = socket.create_server((address, port), family=socket.AF_INET if tag == b"4" else socket.AF_INET6)
    threading.Thread(target=listen, args=(server, tag)).start()
Path("/tmp/upstreams-ready").touch()
PY
cat > /tmp/rpx-rules <<'RULES'
IP-CIDR,192.0.2.1/32,DIRECT
IP-CIDR6,2001:db8::1/128,DIRECT
MATCH,REJECT
RULES
/rpx serve --rules /tmp/rpx-rules --tproxy '[::]:12399' --max-connections 2 > /tmp/rpx.log 2>&1 &
rpx_pid=$!
RPX_PID=$rpx_pid ip netns exec client python - <<'PY'
import os
import socket
import time
from pathlib import Path

targets = [("192.0.2.1", 8004, b"4"), ("2001:db8::1", 8006, b"6")]
fds = f"/proc/{os.environ['RPX_PID']}/fd"
def wait_for(predicate):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.001)
    raise RuntimeError(f"condition timed out; rpx log tail: {log.read_text().splitlines()[-8:]}")
log = Path("/tmp/rpx.log")
wait_for(lambda: "tproxy on" in log.read_text() and Path("/tmp/upstreams-ready").exists())
baseline = len(os.listdir(fds))
def idle():
    return len(os.listdir(fds)) == baseline

def open_connection(target, *, half_close=False):
    host, port, tag = target
    conn = socket.create_connection((host, port), timeout=3)
    conn.sendall(b"x")
    if half_close:
        conn.shutdown(socket.SHUT_WR)
    assert conn.recv(1) == tag
    return conn

with open_connection(targets[0]) as v4, open_connection(targets[1]) as v6:
    for host, port, _ in targets:
        try:
            with socket.create_connection((host, port), timeout=3) as extra:
                assert extra.recv(1) != b"", "got FIN instead of RST"
        except ConnectionResetError:
            pass
        else:
            raise AssertionError("excess connection was not reset")
    for conn in [v4, v6]:
        conn.shutdown(socket.SHUT_WR)
        assert conn.recv(1) == b""
wait_for(idle)
for i in range(10_000):
    with open_connection(targets[i % len(targets)], half_close=True) as conn:
        assert conn.recv(1) == b""
    # EOF can reach the client before the relay worker releases its connection slot.
    wait_for(idle)
assert "rejected=2 reset=Ok" in log.read_text()
print(f"IPv4, IPv6, two RSTs and 10000 connections passed; fd count {baseline} -> {len(os.listdir(fds))}")
PY
