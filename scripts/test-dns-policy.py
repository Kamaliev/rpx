"""Hybrid DNS integration with an upstream pcap. Usage: python3 script.py /path/to/rpx."""

import contextlib
import ipaddress
from pathlib import Path
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time


def wire_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def answer(query):
    return query[:2] + bytes.fromhex("81800001000100000000") + query[12:] + (
        bytes.fromhex("c00c000100010000003c0004") + socket.inet_aton("192.0.2.9")
    )


class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        sock.sendto(answer(query), self.client_address)


class Tcp(socketserver.StreamRequestHandler):
    def handle(self):
        packet = answer(self.rfile.read(int.from_bytes(self.rfile.read(2), "big")))
        self.wfile.write(len(packet).to_bytes(2, "big") + packet)


def wait_for(predicate):
    for _ in range(500):
        result = predicate()
        if result:
            return result
        time.sleep(0.01)
    raise RuntimeError("condition timed out")


def request(name, ident, qtype=1):
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + wire_name(name) + struct.pack("!HH", qtype, 1)


def ask(port, name, ident, *, qtype=1, tcp=False):
    query = request(name, ident, qtype)
    if tcp:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            sock.sendall(len(query).to_bytes(2, "big") + query)
            with sock.makefile("rb") as reader:
                packet = reader.read(int.from_bytes(reader.read(2), "big"))
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(query, ("127.0.0.1", port))
            packet = sock.recv(1232)
    assert packet[:2] == query[:2] and packet[12:len(query)] == query[12:], packet
    return packet


def is_fake(packet):
    return (packet[3] & 15 == 0 and packet[6:8] == b"\0\1"
            and ipaddress.IPv4Address(packet[-4:]) in ipaddress.IPv4Network("198.18.0.0/16"))


def run(binary):
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        path = Path(work)
        udp = stack.enter_context(socketserver.ThreadingUDPServer(("127.0.0.1", 0), Udp))
        tcp = stack.enter_context(socketserver.ThreadingTCPServer(udp.server_address, Tcp))
        for server in (udp, tcp):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)

        upstream = udp.server_address[1]
        capture = path / "dns.pcap"
        capture_log = path / "tcpdump.log"
        with capture_log.open("w") as log:
            sniffer = stack.enter_context(subprocess.Popen(
                ["tcpdump", "-i", "lo", "--immediate-mode", "-U", "-s", "0",
                 "-w", str(capture), "dst", "port", str(upstream)],
                stderr=log,
            ))

        def stop_capture():
            if sniffer.poll() is None:
                sniffer.send_signal(signal.SIGINT)
                sniffer.wait(timeout=5)

        stack.callback(stop_capture)
        wait_for(lambda: "listening on" in capture_log.read_text())

        initial = ("DOMAIN,direct.test,DIRECT\nDOMAIN,tcp-direct.test,DIRECT\nDOMAIN,control.test,DIRECT\n"
                   "DOMAIN-SUFFIX,proxy.test,edge\nDOMAIN,reject.test,REJECT\n"
                   "DOMAIN,switch.test,DIRECT\nMATCH,DIRECT\n")
        rules = path / "rules"
        rules.write_text(initial)
        dns_log = path / "rpx.log"
        with dns_log.open("w") as log:
            daemon = stack.enter_context(subprocess.Popen([
                binary, "serve", "--dns", "127.0.0.1:0", "--dns-upstream", f"127.0.0.1:{upstream}",
                "--rules", str(rules), "--outbound", "edge socks5://127.0.0.1:1081",
                "--fake", "direct.test,legacy.test",
            ], stdout=log, stderr=log))

        stack.callback(daemon.terminate)

        def listen_port():
            if daemon.poll() is not None:
                raise RuntimeError(dns_log.read_text())
            return next((int(line.split()[2].rsplit(":", 1)[1]) for line in dns_log.read_text().splitlines()
                         if line.startswith("dns on 127.0.0.1:")), None)

        port = wait_for(listen_port)
        real = ipaddress.IPv4Address("192.0.2.9").packed
        assert ask(port, "direct.test", 1)[-4:] == real
        assert ask(port, "tcp-direct.test", 2, tcp=True)[-4:] == real
        fake = ask(port, "proxy.test", 3)
        assert is_fake(fake)
        assert ask(port, "proxy.test", 4, tcp=True)[-4:] == fake[-4:]
        assert is_fake(ask(port, "sub.proxy.test", 5))
        for qtype in (28, 64, 65):
            reply = ask(port, "proxy.test", qtype, qtype=qtype)
            assert reply[3] & 15 == 0 and reply[6:8] == b"\0\0"
        assert ask(port, "reject.test", 6)[3] & 15 == 5
        assert is_fake(ask(port, "legacy.test", 7))
        assert ask(port, "switch.test", 8)[-4:] == real

        rules.write_text(initial.replace("switch.test,DIRECT", "switch.test,edge").replace("MATCH,DIRECT", "MATCH,edge"))
        daemon.send_signal(signal.SIGHUP)
        wait_for(lambda: "reload: " in dns_log.read_text())
        assert is_fake(ask(port, "switch.test", 9, tcp=True))  # Earlier real answer remains unexpired.
        assert is_fake(ask(port, "default.test", 10))
        assert ask(port, "control.test", 11)[-4:] == real
        # Wait for the final positive control to reach the pcap before stopping tcpdump.
        wait_for(lambda: request("control.test", 11) in capture.read_bytes())

        stop_capture()
        data = capture.read_bytes()
        for domain, ident in (("direct.test", 1), ("tcp-direct.test", 2), ("switch.test", 8)):
            assert request(domain, ident) in data, domain
        assert request("switch.test", 9) not in data
        for domain in ("proxy.test", "sub.proxy.test", "legacy.test", "reject.test", "default.test"):
            assert wire_name(domain) not in data, domain
    print("Hybrid DNS passed: UDP/TCP, Fake-IP, reload and no PROXY questions in DIRECT upstream pcap")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))
