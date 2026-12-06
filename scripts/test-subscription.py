#!/usr/bin/env python3
"""Exercise timed refresh, stale-cache fallback and connection continuity on loopback."""
import base64
import contextlib
import http.server
import json
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request


class Feed(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.server.body)

    def log_message(self, *_):
        pass


class Proxy(socketserver.StreamRequestHandler):
    def handle(self):
        if self.rfile.read(3) != b"\x05\x01\x00":
            return
        self.wfile.write(b"\x05\x00")
        header = self.rfile.read(4)
        if not header:
            return
        length = self.rfile.read(1)[0] if header[3] == 3 else 4
        self.rfile.read(length + 2)
        self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
        while self.rfile.read(1):
            self.wfile.write(self.server.label)


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait(probe):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if value := probe():
                return value
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError("timed out waiting for subscription state")


def run(binary, tmp, feed, first, second):
    api, socks = unused_port(), unused_port()
    while socks == api:
        socks = unused_port()
    token = secrets.token_hex(32)
    auth = tmp / "token"
    auth.touch(mode=0o600)
    auth.write_text(token)
    config = tmp / "rpx.conf"
    config.write_text(f"socks 127.0.0.1:{socks}\nadmin-listen 127.0.0.1:{api}\nadmin-token-file token\n"
                      f"subscription feed 1s http://127.0.0.1:{feed.server_port}/private-feed\nrules rules\n")
    (tmp / "rules").write_text("MATCH,feed\n")

    def members():
        req = urllib.request.Request(f"http://127.0.0.1:{api}/proxies", headers={"Authorization": "Bearer " + token})
        return json.load(urllib.request.urlopen(req, timeout=1))["proxies"]["feed"]["all"]

    def connect():
        conn = socket.create_connection(("127.0.0.1", socks),timeout=2)
        stream = conn.makefile("rb")
        conn.sendall(b"\x05\x01\x00")
        assert stream.read(2) == b"\x05\x00"
        conn.sendall(b"\x05\x01\x00\x03\x09localhost\x01\xbb")
        assert stream.read(10)[1] == 0
        stream.close()
        return conn

    @contextlib.contextmanager
    def daemon():
        with (tmp / "log").open("a") as log:
            proc = subprocess.Popen([binary,"serve","--config",str(config)],stdout=log,stderr=log)
            try:
                yield
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def link(server):
        return f"socks5://127.0.0.1:{server.server_address[1]}".encode()

    feed.body = link(first)
    with daemon():
        original = wait(members)
        with connect() as held:
            held.sendall(b"x")
            assert held.recv(1) == b"A"
            feed.body = base64.b64encode(link(second))
            wait(lambda: members() and members() != original)
            with connect() as new:
                new.sendall(b"x")
                assert new.recv(1) == b"B"
            held.sendall(b"x")
            assert held.recv(1) == b"A"
            current = members()
            cache, = tmp.glob("*.cache")
            assert cache.stat().st_mode & 0o777 == 0o600
            stored = cache.read_bytes()
            feed.body = b"invalid"
            requests = feed.requests
            wait(lambda: feed.requests >= requests + 2)
            assert members() == current and cache.read_bytes() == stored
    with daemon():
        assert wait(members) == current
    # A fresh dashboard can import without a subscription directive or data listener.
    config.write_text(f"admin-listen 127.0.0.1:{api}\nadmin-token-file token\n")
    endpoint = f"http://127.0.0.1:{api}/api/v1/subscription"
    def settings(payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(endpoint, data=data, method="PUT" if data else "GET",
                                     headers={"Authorization": "Bearer " + token, "Content-Type":"application/json"})
        return json.load(urllib.request.urlopen(req,timeout=5))

    feed.body = link(first)
    with daemon():
        assert wait(settings) == {"configured": False}
        url = f"http://127.0.0.1:{feed.server_port}/private-feed"
        result = settings({"group":"home", "url":url, "interval":"30m"})
        assert result["nodes"] == 1 and result["interval_seconds"] == 1800
        assert url not in json.dumps(settings())
        persisted = tmp / "token.subscription"
        assert persisted.stat().st_mode & 0o777 == 0o600
        feed.body = b"invalid"
        assert settings({"group":"home","interval":"6h"})["interval_seconds"] == 21600
        before = persisted.read_bytes()
        feed.body = b"invalid"
        try:
            settings({"group":"home","url":url + "2","interval":"1h"})
        except urllib.error.HTTPError as error:
            assert error.code == 422
        else:
            raise AssertionError("invalid feed was accepted")
        assert persisted.read_bytes() == before
    (tmp / "rules").write_text("MATCH,home\n")
    with config.open("a") as out:
        out.write("rules rules\n")
    subprocess.run([binary, "check", str(config)], check=True)
    with daemon():
        restored = wait(settings)
        assert restored["group"] == "home" and restored["nodes"] == 1
        assert restored["interval_seconds"] == 21600

    assert "private-feed" not in (tmp / "log").read_text()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work, \
         serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Feed)) as feed, \
         serve(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy)) as first, \
         serve(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy)) as second:
        feed.requests = 0
        first.label, second.label = b"A", b"B"
        run(sys.argv[1], Path(work), feed, first, second)
    print("subscription refresh, routing and restart ok")
