#!/bin/sh
# Run in a disposable privileged Linux container with iproute2, iptables and Python.
# Mount a Linux rpx binary at /rpx.
set -eu

ip netns add client
ip link add lan type veth peer name eth0 netns client
ip addr add 192.0.2.1/24 dev lan
ip link set lan up
ip -n client addr add 192.0.2.2/24 dev eth0
ip -n client link set eth0 up
ip -n client route add default via 192.0.2.1
ip rule add fwmark 1 lookup 100
ip route add local 0.0.0.0/0 dev lo table 100
iptables -t mangle -A PREROUTING -i lan -p tcp -m multiport --dports 8004,8005 -j TPROXY --on-port 12399 --tproxy-mark 1

cat > /tmp/sniff-rules <<'RULES'
DOMAIN,blocked.test,REJECT
IP-CIDR,192.0.2.1/32,DIRECT
MATCH,DIRECT
RULES

python - <<'PY' &
import socketserver
import threading
from pathlib import Path

class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request.makefile("rb") as reader:
            self.request.sendall(reader.read())

class ServerFirst(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"ready")

for port, handler in [(8004, Echo), (8005, ServerFirst)]:
    server = socketserver.ThreadingTCPServer(("0.0.0.0", port), handler)
    threading.Thread(target=server.serve_forever).start()
Path("/tmp/sniff-ready").touch()
PY

/rpx serve --tproxy 0.0.0.0:12399 --rules /tmp/sniff-rules \
    --dns 192.0.2.1:5300 --dns-interface lan --dns-upstream 192.0.2.1:5353 --fake localhost \
    > /tmp/rpx-sniff.log 2>&1 &

ip netns exec client python - <<'PY'
import socket
import ssl
import time
from pathlib import Path

for _ in range(500):
    if Path("/tmp/sniff-ready").exists() and "tproxy on" in Path("/tmp/rpx-sniff.log").read_text():
        break
    time.sleep(0.01)
else:
    raise RuntimeError("listeners did not start")

def hello(version, host):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = context.maximum_version = version
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    connection = context.wrap_bio(incoming, outgoing, server_hostname=host)
    try:
        connection.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()

def roundtrip(data, expected, *, split=None, address="192.0.2.1"):
    with socket.create_connection((address, 8004), timeout=3) as client:
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if split:
            client.sendall(data[:split])
            time.sleep(0.04)
            client.sendall(data[split:])
        else:
            client.sendall(data)
        try:
            client.shutdown(socket.SHUT_WR)
            with client.makefile("rb") as response:
                actual = response.read()
        except ConnectionResetError:
            actual = b""
        assert actual == expected, (len(actual), len(expected))

for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
    accepted = hello(version, f"allowed-{version.name.lower().replace('_', '-')}.test")
    roundtrip(accepted, accepted, split=11)
    roundtrip(hello(version, "blocked.test"), b"", split=11)

# A ClientHello can also span several TLS records independently of TCP segmentation.
packet = hello(ssl.TLSVersion.TLSv1_3, "record-split.test")
assert int.from_bytes(packet[3:5], "big") == len(packet) - 5
chunks = (packet[5:7], packet[7:])
fragmented = b"".join(packet[:3] + len(chunk).to_bytes(2, "big") + chunk for chunk in chunks)
roundtrip(fragmented, fragmented, split=13)

allowed = b"GET / HTTP/1.1\r\nHost: Allowed-HTTP.test:1234\r\n\r\n"
blocked = b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n"
roundtrip(allowed, allowed, split=24)
roundtrip(blocked, b"")

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
    dns.settimeout(3)
    dns.sendto(bytes.fromhex("123401000001000000000000096c6f63616c686f73740000010001"), ("192.0.2.1", 5300))
    fake_ip = socket.inet_ntoa(dns.recvfrom(1024)[0][-4:])
    assert fake_ip.startswith("198.18.")
roundtrip(blocked, blocked, address=fake_ip)

durations = []
for fragments in [(), (b"GE", b"T", b" /")]:
    with socket.create_connection(("192.0.2.1", 8005), timeout=3) as server_first:
        start = time.monotonic()
        server_first.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for i, fragment in enumerate(fragments):
            time.sleep(max(0, start + i * 0.1 - time.monotonic()))
            server_first.sendall(fragment)
        with server_first.makefile("rb") as response:
            assert response.read(5) == b"ready"
        elapsed = time.monotonic() - start
        assert 0.26 <= elapsed <= 0.75, elapsed
        durations.append(elapsed)

log = Path("/tmp/rpx-sniff.log").read_text()
for entry in ("sni=allowed-tlsv1-2.test", "sni=allowed-tlsv1-3.test", "sni=record-split.test", "host=allowed-http.test"):
    assert entry in log, log
print(f"TLS 1.2/1.3, both forms of fragmentation, HTTP Host and Fake-IP passed; idle/partial timeouts {durations[0]:.3f}s, {durations[1]:.3f}s")
PY
