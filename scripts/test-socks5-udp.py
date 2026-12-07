#!/usr/bin/env python3
"""Verify Linux SOCKS5 UDP ASSOCIATE, including a SOCKS5 outbound."""

from contextlib import contextmanager
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


@contextmanager
def proxy(binary, config, port):
    with subprocess.Popen(
        [binary, "serve", "--config", str(config)],
        stdout=subprocess.DEVNULL,
    ) as proc:
        try:
            deadline = time.monotonic() + 5
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except ConnectionRefusedError:
                    assert time.monotonic() < deadline and proc.poll() is None
                    time.sleep(0.05)
            yield
        finally:
            proc.kill()
            proc.wait(timeout=5)


def local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def echo(sock):
    for _ in range(2):
        data, peer = sock.recvfrom(1024)
        assert data in (b"direct", b"proxied"), data
        sock.sendto(b"echo:" + data, peer)


def test(binary):
    with (
        tempfile.TemporaryDirectory() as work,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as origin,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wrong_source,
    ):
        origin.bind(("127.0.0.1", 0))
        origin.settimeout(8)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(3)
        direct, proxied = local_port(), local_port()
        while proxied == direct:
            proxied = local_port()
        path = Path(work)
        direct_config = path / "direct.conf"
        direct_config.write_text(f"socks 127.0.0.1:{direct}\n")
        proxy_config = path / "proxy.conf"
        proxy_config.write_text(
            f"socks 127.0.0.1:{proxied}\n"
            f"outbound edge socks5://127.0.0.1:{direct}\n"
            "proxy-group transport select edge\n"
            "proxy-group media fallback transport\n"
            "proxy-group local select DIRECT\n"
            "rules rules.txt\n"
        )
        (path / "rules.txt").write_text(
            "AND,((DOMAIN,127.0.0.1),(NETWORK,udp)),media\nMATCH,local\n"
        )
        port = struct.pack("!H", origin.getsockname()[1])
        target = b"\x01\x7f\0\0\x01" + port
        domain = b"\x03\x09127.0.0.1" + port
        with proxy(binary, direct_config, direct), proxy(binary, proxy_config, proxied):
            with socket.create_connection(("127.0.0.1", proxied), timeout=3) as tcp:
                with tcp.makefile("rb") as control:
                    tcp.sendall(b"\x05\x01\x00")
                    assert control.read(2) == b"\x05\x00"
                    tcp.sendall(b"\x05\x03\x00\x01\0\0\0\0" + struct.pack("!H", udp.getsockname()[1]))
                    reply = control.read(10)
                    assert reply[:8] == b"\x05\x00\x00\x01\x7f\0\0\x01", reply
                    relay = ("127.0.0.1", int.from_bytes(reply[-2:], "big"))
                    wrong_source.sendto(b"\0\0\0" + target + b"bad", relay)
                    udp.sendto(b"\0\0\x01" + target + b"bad", relay)
                    responder = threading.Thread(target=echo, args=(origin,), daemon=True)
                    responder.start()
                    udp.sendto(b"\0\0\0" + target + b"direct", relay)
                    assert udp.recvfrom(1024)[0] == b"\0\0\0" + target + b"echo:direct"
                    udp.sendto(b"\0\0\0" + domain + b"proxied", relay)
                    assert udp.recvfrom(1024)[0] == b"\0\0\0" + domain + b"echo:proxied"
                    responder.join(timeout=3)
                    assert not responder.is_alive()
                    tcp.shutdown(socket.SHUT_WR)
                    assert control.read(1) == b""
            # A closed association must stop accepting datagrams.
            udp.settimeout(0.25)
            udp.sendto(b"\0\0\0" + target + b"closed", relay)
            try:
                udp.recvfrom(1024)
            except (TimeoutError, ConnectionRefusedError):
                pass
            else:
                raise AssertionError("closed association still relays UDP")
    print("SOCKS5 UDP nested outbound and DIRECT groups passed, including source binding and TCP lifetime")


if __name__ == "__main__":
    test(str(Path(sys.argv[1]).resolve()))
