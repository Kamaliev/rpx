#!/bin/sh
# Run in a disposable privileged Linux container with iproute2, iptables and Python.
# Pass the mounted dist directory as the first argument and mount the Linux binary at /rpx.
set -eu

dist=$1
export BIN=/rpx CONF=/tmp/rpx.conf RULES="$dist/rpx-rules.sh"
export SUPERVISOR="$dist/rpx-supervise.sh"
export LOCK_HELPER="$dist/rpx-lock.sh"
export PIDFILE=/tmp/rpx.pid INTERCEPTION_STATE=/tmp/rpx.interception LOG=/tmp/rpx.log
export LAN_IF=lan FAKE_NET=0.0.0.0/0
export POLICY_SRCS=192.0.2.2/32 ALLOW_REDIRECT=1 DNS_REDIRECT=0
export RPX_ROUTING_MARK=0x40000000
trap 'iptables -t nat -D OUTPUT ! -o lo -p tcp -j RPX_REDIRECT 2>/dev/null || true; sh "$dist/S99rpx" stop >/dev/null 2>&1 || true' EXIT

ip netns add client
ip netns add upstream
ip link add lan type veth peer name eth0 netns client
ip link add wan type veth peer name eth0 netns upstream
ip addr add 192.0.2.1/24 dev lan
ip addr add 198.51.100.1/24 dev wan
ip link set lan up
ip link set wan up
ip -n client addr add 192.0.2.2/24 dev eth0
ip -n client link set eth0 up
ip -n client route add default via 192.0.2.1
ip -n upstream addr add 198.51.100.2/24 dev eth0
ip -n upstream link set eth0 up

cat > /tmp/outbound-rules <<'RULES'
DOMAIN,only-proxy.test,edge
DOMAIN,unreachable.test,edge
DOMAIN,anonymous-proxy.test,anonymous
DOMAIN,www.test,DIRECT
IP-CIDR,198.51.100.2/32,DIRECT
MATCH,REJECT
RULES
cat > "$CONF" <<'CONFIG'
mode copy
tproxy 0.0.0.0:12399
interception redirect
socks 127.0.0.1:1080
dns 192.0.2.1:5300
dns-interface lan
dns-upstream 198.51.100.2:5353
rules outbound-rules
outbound edge socks5://test:%40secret@198.51.100.2:1081
outbound anonymous outbound-link
CONFIG
printf '%s\n' socks5h://198.51.100.2:1082 > /tmp/outbound-link

ip netns exec upstream python - <<'PY' > /tmp/outbound-upstream.log 2>&1 &
import socket
import socketserver
import threading
from pathlib import Path

class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request.makefile("rb") as reader:
            self.request.sendall(b"direct:" + reader.read(4))
            reader.read()

class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        authenticated = self.server.server_address[1] == 1081
        method = b"\x02" if authenticated else b"\x00"
        with self.request.makefile("rb") as reader:
            assert reader.read(3) == b"\x05\x01" + method
            self.request.sendall(b"\x05" + method)
            if authenticated:
                assert reader.read(14) == b"\x01\x04test\x07@secret"
                self.request.sendall(b"\x01\x00")
            assert reader.read(4) == b"\x05\x01\x00\x03"
            host = reader.read(reader.read(1)[0])
            assert reader.read(2) == b"\x23\x82"
            if host == b"unreachable.test":
                self.request.sendall(b"\x05\x05\x00\x01" + bytes(6))
                return
            assert host == (b"only-proxy.test" if authenticated else b"anonymous-proxy.test")
            self.request.sendall(b"\x05\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, "2001:db8::1") + b"\x04\x38")
            self.request.sendall(b"socks:" + reader.read(4))
            reader.read()

def dns(sock):
    with sock:
        packet, client = sock.recvfrom(4096)
        answer = bytes.fromhex("c00c000100010000003c0004cb007107")
        reply = packet[:2] + bytes.fromhex("81800001000100000000") + packet[12:] + answer
        sock.sendto(reply, client)

for port, handler in [(9090, Echo), (1081, Socks), (1082, Socks)]:
    server = socketserver.ThreadingTCPServer(("198.51.100.2", port), handler)
    threading.Thread(target=server.serve_forever).start()
dns_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns_socket.bind(("198.51.100.2", 5353))
threading.Thread(target=dns, args=(dns_socket,)).start()
Path("/tmp/outbound-ready").touch()
PY

sh "$dist/S99rpx" start
sh "$dist/S99rpx" status | grep 'state=degraded reason=redirect-tcp-only backend=redirect udp=unavailable'
sh "$dist/S99rpx" status | grep 'routing_mark=0x40000000'
# Capture every outgoing TCP flow routed off loopback. The production chain's first rule
# is the mark exemption, so an unmarked new socket from rpx would be redirected again.
iptables -t nat -A OUTPUT ! -o lo -p tcp -j RPX_REDIRECT
iptables -t mangle -A OUTPUT -o wan -p udp --dport 5353 -m mark ! --mark 0x40000000 -j DROP

python - <<'PY'
import contextlib
import socket
import subprocess
import time
from pathlib import Path

for _ in range(500):
    if Path("/tmp/outbound-ready").exists():
        break
    time.sleep(0.01)
else:
    raise RuntimeError("upstreams did not start")

def recv_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        assert chunk, data
        data += chunk
    return data

with contextlib.ExitStack() as stack:
    def connect(addr):
        return stack.enter_context(socket.create_connection(addr, timeout=3))

    def via_socks(host, result=0):
        s = connect(("127.0.0.1", 1080))
        s.sendall(b"\x05\x01\x00")
        assert recv_exact(s, 2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + b"\x23\x82")
        prefix = recv_exact(s, 4)
        assert prefix == bytes([5, result, 0, 1 if result else 4]), prefix
        if result:
            assert recv_exact(s, 6) == bytes(6)
        else:
            assert recv_exact(s, 18) == socket.inet_pton(socket.AF_INET6, "2001:db8::1") + b"\x04\x38"
        return s

    direct = connect(("198.51.100.2", 9090))
    direct.sendall(b"ping")
    assert recv_exact(direct, 11) == b"direct:ping"
    for host in (b"only-proxy.test", b"anonymous-proxy.test"):
        tunnel = via_socks(host)
        tunnel.sendall(b"ping")
        assert recv_exact(tunnel, 10) == b"socks:ping"
    via_socks(b"unreachable.test", 5)
    via_socks(b"blocked.test", 2)
    sockets = subprocess.check_output(["ss", "-tnep"], text=True).splitlines()
    for port in (9090, 1081, 1082):
        assert any(f"198.51.100.2:{port}" in line and '"rpx"' in line and "fwmark:0x40000000" in line
                   for line in sockets), sockets

query = bytes.fromhex("1234010000010000000000000377777704746573740000010001")
subprocess.run(["ip", "netns", "exec", "client", "python", "-c", f"""
import socket
with socket.create_connection(('198.51.100.2', 9090), timeout=3) as client:
    client.sendall(b'ping')
    with client.makefile('rb') as reply:
        assert reply.read(11) == b'direct:ping'
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
    dns.settimeout(3)
    dns.sendto({query!r}, ('192.0.2.1', 5300))
    reply, _ = dns.recvfrom(4096)
    assert reply[:2] == b'\\x12\\x34' and reply[-4:] == bytes([203, 0, 113, 7])
"""], check=True)

mark_rule = subprocess.check_output(["iptables", "-t", "nat", "-L", "RPX_REDIRECT", "-vxn"], text=True)
matched = [line for line in mark_rule.splitlines() if "RETURN" in line and "0x40000000" in line]
assert matched and int(matched[0].split()[0]) >= 5, mark_rule
logs = Path("/tmp/rpx.log").read_text()
assert "@secret" not in logs and "%40secret" not in logs
print("DIRECT, REJECT and SOCKS5 with remote DNS passed; ss shows marked sockets; catch-all interception did not loop")
PY
