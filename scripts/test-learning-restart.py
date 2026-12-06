#!/usr/bin/env python3
"""Verify passive scoring and SIGKILL recovery against a real rpx (about 5 minutes)."""

import contextlib
from http.client import HTTPConnection
import json
from pathlib import Path
import secrets
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time


class SocksUpstream(socketserver.StreamRequestHandler):
    def handle(self):
        assert self.rfile.read(3) == b"\x05\x01\x00"
        self.wfile.write(b"\x05\x00")
        assert self.rfile.read(4) == b"\x05\x01\x00\x03"
        assert self.rfile.read(self.rfile.read(1)[0]) == b"localhost"
        assert len(self.rfile.read(2)) == 2
        self.wfile.write(b"\x05\x00\x00\x01" + bytes(6) + b"test response")


def local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def connect_via_socks(port, destination, expected):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        with conn.makefile("rb") as stream:
            conn.sendall(b"\x05\x01\x00")
            assert stream.read(2) == b"\x05\x00"
            conn.sendall(b"\x05\x01\x00\x03\x09localhost" + struct.pack("!H", destination))
            reply = stream.read(10)
            assert len(reply) == 10 and (reply[1] == 0) == expected, reply
            if expected:
                conn.shutdown(socket.SHUT_WR)
                assert stream.read() == b"test response"


def test(binary):
    with (
        tempfile.TemporaryDirectory() as work,
        socketserver.TCPServer(("127.0.0.1", 0), SocksUpstream) as upstream,
    ):
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        socks_port, admin_port = local_port(), local_port()
        while socks_port == admin_port:
            admin_port = local_port()
        destination = local_port()
        while destination in {socks_port, admin_port}:
            destination = local_port()
        path = Path(work)
        token = secrets.token_hex(24)
        token_file = path / "token"
        token_file.touch(mode=0o600)
        token_file.write_text(token)
        config = path / "rpx.conf"
        config.write_text(
            f"socks 127.0.0.1:{socks_port}\n"
            f"admin-listen 127.0.0.1:{admin_port}\n"
            f"admin-token-file {token_file}\n"
            f"outbound via socks5://127.0.0.1:{upstream.server_address[1]}\n"
            "geosite-file geosite.dat\n"
            "rules rules.txt\n"
        )
        (path / "rules.txt").write_text("GEOSITE,video,DIRECT\nMATCH,DIRECT\n")
        (path / "geosite.dat").write_bytes(b"\x0a\x16\x0a\x05video\x12\x0d\x08\x03\x12\x09localhost")

        def request(method, route, body=None, status=200):
            with contextlib.closing(HTTPConnection("127.0.0.1", admin_port, timeout=5)) as http:
                http.request(method, "/api/v1" + route, json.dumps(body) if body is not None else None, {
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                })
                reply = http.getresponse()
                data = json.loads(reply.read())
                assert reply.status == status, (route, reply.status, data)
                return data

        @contextlib.contextmanager
        def daemon():
            with (path / "rpx.log").open("w+") as log:
                proc = subprocess.Popen([binary, "serve", "--config", str(config)], stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 5
                    while True:
                        try:
                            request("GET", "/status")
                            break
                        except ConnectionRefusedError:
                            if time.monotonic() >= deadline or proc.poll() is not None:
                                log.seek(0)
                                raise AssertionError(log.read())
                            time.sleep(0.05)
                    yield proc
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait(timeout=5)

        sessions = "/learning/sessions"
        other_device = "restart-test"

        def route(device):
            return request("POST", "/rules/explain", {"device": device, "domain": "localhost"})["action"]

        with daemon() as proc:
            study = request("POST", sessions, {"device": "127.0.0.1", "service": "video", "outbound": "via"})
            other = request("POST", sessions, {"device": other_device, "service": "video", "outbound": "via"})
            baseline_end = time.monotonic() + 300
            connect_via_socks(socks_port, destination, expected=False)
            assert route(other_device) == "DIRECT"
            print("Waiting for the 300-second baseline", flush=True)
            time.sleep(max(0, baseline_end - time.monotonic()))
            study_path = f"{sessions}/{study['id']}"
            other_path = f"{sessions}/{other['id']}"
            for session_path in (study_path, other_path):
                request("POST", session_path + "/arm")
                request("POST", session_path + "/activate")
            connect_via_socks(socks_port, destination, expected=True)
            connect_via_socks(socks_port, destination, expected=True)
            deadline = time.monotonic() + 5
            while True:
                observations = request("GET", study_path)["observations"]
                if observations and observations[0]["bytes"] >= 26:
                    break
                assert time.monotonic() < deadline, observations
                time.sleep(0.05)
            request("POST", study_path + "/finish")
            reasons = request("GET", study_path + "/recommendations")["recommendations"][0]["reasons"]
            values = {reason["feature"]: reason["value"] for reason in reasons}
            assert values["reachability"] == values["kb_prior"] == 1, reasons
            assert route(other_device) == "via"
            proc.kill()
            assert proc.wait(timeout=5) == -signal.SIGKILL

        with daemon():
            assert request("GET", sessions)["sessions"] == []
            assert route(other_device) == "DIRECT"
        upstream.shutdown()
        print("Passive reachability, GeoSite prior and SIGKILL recovery passed")


if __name__ == "__main__":
    test(str(Path(sys.argv[1]).resolve()))
