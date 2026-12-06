#!/bin/sh
# Run in a disposable privileged Linux container with iproute2, iptables,
# Python + aioquic and OpenSSL. Mount a Linux rpx binary at /rpx.
set -eu

ip netns add client
ip netns add upstream
ip link add lan type veth peer name eth0 netns client
ip link add wan type veth peer name eth0 netns upstream
ip addr add 192.0.2.1/24 dev lan
ip -6 addr add 2001:db8:1::1/64 dev lan nodad
ip addr add 198.51.100.1/24 dev wan
ip -6 addr add 2001:db8:2::1/64 dev wan nodad
ip link set lan up
ip link set wan up
ip -n client addr add 192.0.2.2/24 dev eth0
ip -n client -6 addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n upstream addr add 198.51.100.2/24 dev eth0
ip -n upstream -6 addr add 2001:db8:2::2/64 dev eth0 nodad
ip -n client link set eth0 up
ip -n upstream link set eth0 up
ip -n client route add default via 192.0.2.1
ip -n client -6 route add default via 2001:db8:1::1

ip rule add fwmark 1 lookup 100
ip route add local 0.0.0.0/0 dev lo table 100
ip -6 rule add fwmark 1 lookup 100
ip -6 route add local ::/0 dev lo table 100
iptables -t mangle -A PREROUTING -i lan -p udp -d 198.51.100.2 -j TPROXY --on-port 12346 --tproxy-mark 1
iptables -t mangle -A PREROUTING -i lan -p udp -d 198.18.0.0/16 -j TPROXY --on-port 12346 --tproxy-mark 1
ip6tables -t mangle -A PREROUTING -i lan -p udp -d 2001:db8:2::2 -j TPROXY --on-port 12346 --tproxy-mark 1
# Require the outbound mark on both sides of the relay, including transparent replies.
for table in iptables ip6tables; do
    for iface in lan wan; do
        "$table" -t mangle -A OUTPUT -o "$iface" -p udp -m mark ! --mark 0x40000000 -j DROP
    done
done

printf '%s\n' '198.51.100.2 udp-target.test' >> /etc/hosts
cat > /tmp/udp-rules <<'RULES'
IP-CIDR,198.51.100.2/32,DIRECT
IP-CIDR6,2001:db8:2::2/128,DIRECT
MATCH,DIRECT
RULES

openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -subj /CN=quic.test -addext subjectAltName=DNS:quic.test \
    -keyout /tmp/udp.key -out /tmp/udp.crt -days 1 >/dev/null 2>&1
ip netns exec upstream python - <<'PY' &
import asyncio
from pathlib import Path
from aioquic.asyncio import serve
from aioquic.quic.configuration import QuicConfiguration

class Dns(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        # One A response with the request ID and question copied from the query.
        answer = bytes.fromhex("c00c000100010000003c0004cb007107")
        reply = data[:2] + bytes.fromhex("81800001000100000000") + data[12:] + answer
        self.transport.sendto(reply, addr)

async def main():
    loop = asyncio.get_running_loop()
    for host in ["198.51.100.2", "2001:db8:2::2"]:
        await loop.create_datagram_endpoint(Dns, local_addr=(host, 5353))
    config = QuicConfiguration(is_client=False, alpn_protocols=["netns-test"])
    config.load_cert_chain("/tmp/udp.crt", "/tmp/udp.key")
    quic = await serve("2001:db8:2::2", 8443, configuration=config)
    Path("/tmp/udp-ready").touch()
    try:
        await asyncio.Future()
    finally:
        quic.close()

asyncio.run(main())
PY

/rpx serve --tproxy-udp '[::]:12346' --max-udp-sessions 2 --udp-idle-seconds 1 \
    --rules /tmp/udp-rules --dns 192.0.2.1:5300 --dns-interface lan --dns-upstream 198.51.100.2:5353 \
    --fake udp-target.test --routing-mark 0x40000000 > /tmp/rpx-udp.log 2>&1 &
rpx_pid=$!
RPX_PID=$rpx_pid ip netns exec client python - <<'PY'
import asyncio
import os
import signal
import socket
import ssl
import time
from pathlib import Path
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration

def wait_for(predicate):
    for _ in range(500):
        if predicate():
            return
        time.sleep(0.01)
    raise RuntimeError("condition timed out")

def query(sock, host, port, name, ident):
    address = (host, port)
    header = ident + bytes.fromhex("01000001000000000000")
    labels = b"".join(bytes((len(label),)) + label for label in name.split(b"."))
    sock.sendto(header + labels + bytes.fromhex("0000010001"), address)
    packet, source = sock.recvfrom(65535)
    assert source[:2] == address, source
    assert packet[:2] == ident
    assert packet[6:8] == b"\x00\x01"
    return socket.inet_ntoa(packet[-4:])

async def ping():
    config = QuicConfiguration(is_client=True, alpn_protocols=["netns-test"])
    config.verify_mode = ssl.CERT_REQUIRED
    config.server_name = "quic.test"
    config.load_verify_locations("/tmp/udp.crt")
    async with connect("2001:db8:2::2", 8443, configuration=config) as protocol:
        await protocol.ping()

log = Path("/tmp/rpx-udp.log")
wait_for(lambda: Path("/tmp/udp-ready").exists() and "tproxy-udp on" in log.read_text())
fds = f"/proc/{os.environ['RPX_PID']}/fd"
baseline = len(os.listdir(fds))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as v4, socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as extra:
    for s in [v4, v6, extra]:
        s.settimeout(0.35)
    name = b"test.example"
    assert query(v4, "198.51.100.2", 5353, name, b"aa") == "203.0.113.7"
    assert query(v4, "198.51.100.2", 5353, name, b"ab") == "203.0.113.7"
    assert query(v6, "2001:db8:2::2", 5353, name, b"ac") == "203.0.113.7"
    assert len(os.listdir(fds)) == baseline + 4
    try:
        query(extra, "198.51.100.2", 5353, name, b"ad")
    except TimeoutError:
        pass
    else:
        raise AssertionError("excess UDP flow reached upstream")
    wait_for(lambda: len(os.listdir(fds)) == baseline)
    assert query(extra, "198.51.100.2", 5353, name, b"ae") == "203.0.113.7"
    assert query(v4, "198.51.100.2", 5353, name, b"af") == "203.0.113.7"
    wait_for(lambda: len(os.listdir(fds)) == baseline)
    fake = query(v4, "192.0.2.1", 5300, b"udp-target.test", b"ag")
    assert fake.startswith("198.18."), fake
    assert query(v4, fake, 5353, b"udp-target.test", b"ah") == "203.0.113.7"
    os.kill(int(os.environ["RPX_PID"]), signal.SIGUSR1)
    wait_for(lambda: "fake_ip entries=1 active_sessions=1" in log.read_text())
    wait_for(lambda: len(os.listdir(fds)) == baseline)
    os.kill(int(os.environ["RPX_PID"]), signal.SIGUSR1)
    wait_for(lambda: "fake_ip entries=1 active_sessions=0" in log.read_text())

asyncio.run(asyncio.wait_for(ping(), 5))
wait_for(lambda: len(os.listdir(fds)) == baseline)
print(f"DNS IPv4/IPv6, Fake-IP, source addresses, QUIC/TLS ping and UDP idle cleanup passed (fd {baseline} -> {len(os.listdir(fds))})")
PY
