#!/usr/bin/env python3
"""Exercise timed refresh, stale-cache fallback and connection continuity on loopback."""
import base64
import contextlib
import hashlib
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


class UnavailableProxy(socketserver.BaseRequestHandler):
    def handle(self):
        pass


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
    (tmp / "rules").write_text("DOMAIN,localhost,feed\nMATCH,REJECT\n")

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
    (tmp / "rules").write_text("DOMAIN,localhost,home\nMATCH,REJECT\n")
    with config.open("a") as out:
        out.write("rules rules\n")
    subprocess.run([binary, "check", str(config)], check=True)
    with daemon():
        restored = wait(settings)
        assert restored["group"] == "home" and restored["nodes"] == 1
        assert restored["interval_seconds"] == 21600

    assert "private-feed" not in (tmp / "log").read_text()


def run_yaml_migration(binary, tmp, feed, first, second):
    api, socks = unused_port(), unused_port()
    while socks == api:
        socks = unused_port()
    token = secrets.token_hex(32)
    auth = tmp / "token"
    auth.touch(mode=0o600)
    auth.write_text(token)
    url = f"http://127.0.0.1:{feed.server_port}/private-yaml"
    cache = tmp / f".rpx-sub-{hashlib.sha1(url.encode()).hexdigest()}.cache"
    node = f"feed-main-{hashlib.sha1(b'main').hexdigest()[:12]}"
    config = tmp / "rpx.conf"
    config.write_text(
        f"socks 127.0.0.1:{socks}\n"
        f"admin-listen 127.0.0.1:{api}\nadmin-token-file token\n"
        f"outbound spare socks5://127.0.0.1:{second.server_address[1]}\n"
        f"proxy-group primary select {node},PASS\nproxy-group service fallback primary,spare\n"
        f"subscription feed 1s {url}\nrules rules\n"
        "rule-provider test classical text test.txt\n"
        "rule-provider targets domain text targets.txt\n"
    )
    (tmp / "rules").write_text(
        "AND,((RULE-SET,test),(NOT,((NETWORK,udp)))),service\nMATCH,REJECT\n"
    )
    (tmp / "test.txt").write_text("AND,((RULE-SET,targets),(DST-PORT,80/443/8000-8100))\n")
    (tmp / "targets.txt").write_text("localhost\n")

    def body(server, name="main"):
        return (
            f"proxies:\n  - name: {name}\n    type: socks5\n"
            f"    server: 127.0.0.1\n    port: {server.server_address[1]}\n"
            "rules: [MATCH,DIRECT]\n"
        ).encode()

    def api_request(path, payload=None, method=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{api}{path}", data=data, method=method,
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=1) as response:
            return json.load(response) if response.status != 204 else None

    def verify_route(expected, chain):
        with socket.create_connection(("127.0.0.1", socks),timeout=2) as conn, conn.makefile("rb") as stream:
            conn.sendall(b"\x05\x01\x00")
            assert stream.read(2) == b"\x05\x00"
            conn.sendall(b"\x05\x01\x00\x03\x09localhost\x01\xbb")
            assert stream.read(10)[1] == 0
            conn.sendall(b"x")
            assert stream.read(1) == expected
            entries = api_request("/connections")["connections"]
            assert any(entry["chains"] == chain for entry in entries)

    def updated(server):
        proxies = api_request("/api/v1/proxies")
        return cache.read_bytes() == body(server) and node in proxies["proxies"]

    feed.body = body(first)
    cache.touch(mode=0o600)
    cache.write_bytes(feed.body)
    subprocess.run([binary, "check", str(config)], check=True)
    with (tmp / "log").open("a") as log:
        proc = subprocess.Popen([binary, "serve", "--config", str(config)], stdout=log, stderr=log)
        try:
            wait(lambda: updated(first))
            trace = api_request("/api/v1/rules/explain", {"domain": "localhost", "network": "tcp", "port": 443})
            assert trace["chain"] == ["service", "primary", node]
            assert trace["steps"][0]["conditions"][1]["children"][0]["status"] == "missed"
            missing = api_request("/api/v1/rules/explain", {"domain": "localhost", "port": 443})
            assert missing["action"] == "REJECT"
            assert missing["steps"][0]["status"] == "missing_data"
            api_request("/api/v1/proxies/primary/selection", {"name": "PASS"}, method="PUT")
            skipped = api_request("/api/v1/rules/explain", {"domain": "localhost", "network": "tcp", "port": 443})
            assert skipped["action"] == "REJECT" and skipped["steps"][0]["bypassed"]
            api_request("/api/v1/proxies/primary/selection", {"name": node}, method="PUT")
            verify_route(b"A", [node, "primary", "service"])
            feed.body = body(second)
            wait(lambda: updated(second))
            verify_route(b"B", [node, "primary", "service"])
            feed.body = body(first, "different")
            def invalid_refresh():
                status = api_request("/api/v1/subscription")
                return status if status["error"] else None
            status = wait(invalid_refresh)
            assert "undefined outbound" in status["error"]
            assert status["last_success"] is not None
            assert cache.read_bytes() == body(second)
            verify_route(b"B", [node, "primary", "service"])
            with serve(socketserver.ThreadingTCPServer(("127.0.0.1", 0), UnavailableProxy)) as unavailable:
                feed.body = body(unavailable)
                wait(lambda: updated(unavailable))
                verify_route(b"B", ["spare", "service"])
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work, \
         serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Feed)) as feed, \
         serve(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy)) as first, \
         serve(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy)) as second:
        feed.requests = 0
        first.label, second.label = b"A", b"B"
        run(sys.argv[1], Path(work), feed, first, second)
        migration = Path(work) / "migration"
        migration.mkdir()
        run_yaml_migration(sys.argv[1], migration, feed, first, second)
    print("subscription refresh, nested routing and restart ok")
