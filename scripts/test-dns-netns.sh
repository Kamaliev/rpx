#!/bin/sh
# Run in a disposable privileged Linux container with iproute2 and Python.
# Mount a Linux rpx binary at /rpx.
set -eu

link() {
    ip netns add "$2"
    ip link add "$1" type veth peer name eth0 netns "$2"
    ip addr add "$3.1/24" dev "$1"
    ip link set "$1" up
    ip -n "$2" addr add "$3.2/24" dev eth0
    ip -n "$2" link set eth0 up
}
link lan client 192.0.2
link wan outside 203.0.113
ip -n outside route add 192.0.2.1/32 via 203.0.113.1

python - <<'PY' &
import socket
import socketserver
import struct
import threading
import time
from pathlib import Path

def answer(query, tcp):
    name = query[13:13+query[12]].lower()
    end = query.index(0, 12) + 5
    opt = query[end:]
    with open("/tmp/upstream-requests", "a") as out:
        print(f"{name.decode()} {'tcp' if tcp else 'udp'}", file=out)
    flags = 0x8180
    answers = authority = b""
    if name in (b"retry", b"slowretry") and not tcp:
        flags |= 0x0200
    elif name in (b"nx", b"nodata"):
        flags |= 3 if name == b"nx" else 0
        soa = bytes.fromhex("c00cc00c") + struct.pack("!IIIII", 1, 2, 3, 4, 2)
        authority = bytes.fromhex("c00c") + struct.pack("!HHIH", 6, 1, 1000, len(soa)) + soa
    else:
        if name in (b"large", b"oversize"):
            kind = 16
            data = (bytes([250]) + b"a"*250) * (2 if name == b"large" else 5)
        else:
            kind, data = 1, bytes([203, 0, 113, 7])
        answers = bytes.fromhex("c00c") + struct.pack("!HHIH", kind, 1, 86400, len(data)) + data
        if name == b"oversize":
            flags |= 7
            opt = opt[:5] + b"\1" + opt[6:]
    return query[:2] + struct.pack("!HHHHH", flags, 1, bool(answers), bool(authority), bool(opt)) + query[12:end] + answers + authority + opt

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        reply = answer(query, False)
        if query[13:13+query[12]] == b"retry":
            sock.sendto(bytes([reply[0] ^ 1]) + reply[1:], self.client_address)
        if query[13:13+query[12]] == b"bad":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
                other.sendto(reply[:-1] + b"\x09", self.client_address)
            sock.sendto(reply[:-1], self.client_address)
            sock.sendto(reply[:13] + b"x" + reply[14:], self.client_address)
        if query[13:13+query[12]] == b"slowretry":
            time.sleep(1)
        sock.sendto(reply, self.client_address)

class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        query = self.rfile.read(int.from_bytes(self.rfile.read(2), "big"))
        reply = answer(query, True)
        if query[13:13+query[12]] == b"slowretry":
            self.wfile.write(len(reply).to_bytes(2, "big")[:1])
            time.sleep(3)
            return
        self.wfile.write(len(reply).to_bytes(2, "big") + reply)

for cls, handler in [(socketserver.ThreadingUDPServer, UDP), (socketserver.ThreadingTCPServer, TCP)]:
    s = cls(("127.0.0.1", 5353), handler)
    threading.Thread(target=s.serve_forever).start()
Path("/tmp/upstream-ready").touch()
PY

/rpx serve --dns 0.0.0.0:5300 --dns-interface lan --dns-upstream 127.0.0.1:5353 \
    --fake fake.test > /tmp/rpx-dns.log 2>&1 &

ip netns exec client python - <<'PY'
import socket
import struct
import time
from pathlib import Path

log = Path("/tmp/rpx-dns.log")
queries = Path("/tmp/upstream-requests")
for _ in range(500):
    if Path("/tmp/upstream-ready").exists() and "DNS" in log.read_text().upper():
        break
    time.sleep(0.01)
else:
    raise RuntimeError("DNS server did not start")

def packet(name, ident, type_=1):
    q = b"".join(bytes([len(label)]) + label for label in name.split(b"."))
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + q + b"\0" + struct.pack("!HH", type_, 1)

def udp(query, timeout=3):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(query, ("192.0.2.1", 5300))
        reply, source = s.recvfrom(65535)
        assert source == ("192.0.2.1", 5300)
        return reply

def tcp(stream, query):
    stream.sendall(len(query).to_bytes(2, "big") + query)
    with stream.makefile("rb") as reader:
        return reader.read(int.from_bytes(reader.read(2), "big"))

def ttl(reply, query):
    return int.from_bytes(reply[len(query)+6:len(query)+10], "big")

retry = packet(b"retry.test", 1)
reply = udp(retry)
assert reply[-4:] == bytes([203, 0, 113, 7]) and ttl(reply, retry) == 3600
assert queries.read_text().splitlines() == ["retry udp", "retry tcp"]
time.sleep(1.05)
repeat = packet(b"ReTrY.TeSt", 2)
reply = udp(repeat)
assert reply[:2] == b"\x00\x02" and reply[12:len(repeat)] == repeat[12:]
assert 3597 <= ttl(reply, repeat) <= 3599
assert len(queries.read_text().splitlines()) == 2

with socket.create_connection(("192.0.2.1", 5300), timeout=3) as frames:
    for name in (b"nx", b"nodata"):
        query = packet(name+b".test", 4)
        response = tcp(frames, query)
        assert response[3] & 15 == (3 if name == b"nx" else 0)
        assert ttl(response, query) == 2
        assert ttl(udp(query), query) == 2
        assert queries.read_text().splitlines().count(f"{name.decode()} tcp") == 1
    for name in (b"nx", b"nodata"):
        query = packet(name+b".test", 9, 28)
        response = udp(query)
        assert response[3] & 15 == (3 if name == b"nx" else 0)
        assert response[12:len(query)] == query[12:]
    assert "nx udp" not in queries.read_text()
    assert queries.read_text().splitlines().count("nodata udp") == 1
    large = packet(b"large.test", 5, 16)
    assert udp(large)[2] & 2
    assert len(tcp(frames, large)) > 512
    assert queries.read_text().splitlines().count("large udp") == 1
    assert "large tcp" not in queries.read_text()
    edns = large[:10] + b"\0\1" + large[12:] + bytes.fromhex("00002904d0000000000000")
    response = udp(edns)
    assert 512 < len(response) <= 1232 and response[2] & 2 == 0
    pipeline = [packet(b"fake.test", ident) for ident in (100, 101)]
    frames.sendall(b"".join(len(q).to_bytes(2, "big") + q for q in pipeline))
    with frames.makefile("rb") as reader:
        for q in pipeline:
            response = reader.read(int.from_bytes(reader.read(2), "big"))
            assert response[:2] == q[:2] and response[-4:-2] == bytes([198, 18])
    q = packet(b"fake.test", 102)
    encoded = len(q).to_bytes(2, "big") + q
    with frames.makefile("rb") as reader:
        for chunk in (encoded[:1], encoded[1:9], encoded[9:]):
            frames.sendall(chunk)
            time.sleep(0.02)
        response = reader.read(int.from_bytes(reader.read(2), "big"))
        assert response[:2] == q[:2] and response[-4:-2] == bytes([198, 18])

bad = packet(b"bad.test", 10)
assert udp(bad)[-4:] == bytes([203, 0, 113, 7])
options = packet(b"options.test", 11)
options = options[:10] + b"\0\1" + options[12:] + bytes.fromhex("00002904d0000000000004000c0000")
udp(options)
udp(options)
assert queries.read_text().splitlines().count("options udp") == 2
request = packet(b"fake.test", 12)
badvers = request[:10] + b"\0\1" + request[12:] + bytes.fromhex("00002904d0000100000000")
response = udp(badvers)
assert response[3] & 15 == 0 and response[len(request)+5] == 1
oversize = packet(b"oversize.test", 13, 16)
q = oversize[:10] + b"\0\1" + oversize[12:] + bytes.fromhex("0000291000000000000000")
response = udp(q)
assert response[2] & 2 and response[3] & 15 == 7
assert response[10:12] == b"\0\1" and response[len(oversize)+5] == 1

time.sleep(2.1)
assert ttl(udp(packet(b"nx.test", 6)), packet(b"nx.test", 6)) == 2
assert "nx udp" in queries.read_text()
assert udp(packet(b"fake.test", 7))[-4:-2] == bytes([198, 18])

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(0.25)
    for i in range(100):
        s.sendto(packet(b"fake.test", i), ("192.0.2.1", 5300))
    total = 0
    try:
        while True:
            s.recvfrom(4096)
            total += 1
    except TimeoutError:
        pass
    assert 1 <= total <= 40, total
print(f"DNS UDP/TCP, TC retry, shared TTL/negative cache, expiry and rate limiting ({total}/100 replies) passed")

for size in (0, 11):
    with socket.create_connection(("192.0.2.1", 5300), timeout=1) as stream:
        stream.sendall(size.to_bytes(2, "big"))
        assert stream.recv(1) == b""

with socket.create_connection(("192.0.2.1", 5300), timeout=4) as stream:
    q = packet(b"fake.test", 14)
    frame = len(q).to_bytes(2, "big") + q
    started = time.monotonic()
    stream.sendall(frame[:1])
    time.sleep(1)
    stream.sendall(frame[1:4])
    time.sleep(1)
    stream.sendall(frame[4:8])
    try:
        assert stream.recv(1) == b""
    except ConnectionResetError:
        pass
    assert 2.7 <= time.monotonic() - started <= 3.7

started = time.monotonic()
response = udp(packet(b"slowretry.test", 15), timeout=4)
assert response[3] & 15 == 2  # SERVFAIL at the original deadline, despite a partial TCP length.
assert 2.7 <= time.monotonic() - started <= 3.7
assert [entry for entry in queries.read_text().splitlines() if entry.startswith("slowretry ")] == [
    "slowretry udp", "slowretry tcp",
]
print("Split TCP frames, early short-frame rejection and shared DNS deadlines passed")
PY

ip netns exec outside python - <<'PY'
import socket
for host in ("203.0.113.1", "192.0.2.1"):
    addr = (host, 5300)
    try:
        with socket.create_connection(addr, timeout=0.5):
            raise AssertionError("WAN TCP accepted")
    except OSError:
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.5)
        s.sendto(bytes.fromhex("1234010000010000000000000466616b6504746573740000010001"), addr)
        try:
            s.recvfrom(1024)
        except TimeoutError:
            pass
        else:
            raise AssertionError("WAN UDP answered")
print("WAN TCP and UDP rejected")
PY
