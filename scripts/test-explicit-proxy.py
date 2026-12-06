"""Loopback integration test. Usage: python3 scripts/test-explicit-proxy.py path/to/rpx."""

import base64
import contextlib
import http.server
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

USERPASS = "router-test:proxy-secret"
AUTH = base64.b64encode(USERPASS.encode())


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.respond(b"")

    def do_POST(self):
        self.respond(self.rfile.read(int(self.headers["Content-Length"])))

    def respond(self, payload):
        assert self.headers.get("Proxy-Authorization") is None
        assert self.headers.get("X-Private") is None
        body = self.path.encode() + b"|" + self.headers["Host"].encode() + b"|" + payload
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request.makefile("rb") as reader:
            self.request.sendall(reader.read(5))


def make_cert(directory):
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-out", str(cert), "-keyout", str(key)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return cert, key


def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def curl(*args):
    return subprocess.check_output(
        ["curl", "--silent", "--show-error", "--max-time", "8", "--noproxy", "", *args],
    )


def wait_for_proxy(daemon, log, socks_port, http_port):
    for _ in range(500):
        text = log.read_text()
        if daemon.poll() is not None:
            raise RuntimeError(text)
        if f"socks5 on 127.0.0.1:{socks_port}" in text and f"http proxy on 127.0.0.1:{http_port}" in text:
            return
        time.sleep(0.01)
    raise RuntimeError(log.read_text())


def test_early_connect(proxy_port, echo_port):
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as conn:
        conn.sendall(
            f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n".encode()
            + b"Proxy-Authorization: Basic " + AUTH + b"\r\n\r\nearly"
        )
        with conn.makefile("rb") as reader:
            assert reader.readline().startswith(b"HTTP/1.1 200 ")
            assert reader.readline() == b"\r\n"
            assert reader.read(5) == b"early"


def test_deadlines(socks_port, http_port):
    with contextlib.ExitStack() as stack:
        socks, http = [
            stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=3))
            for port in (socks_port, http_port)
        ]
        started = time.monotonic()
        socks.sendall(b"\x05")
        http.sendall(b"GE")
        time.sleep(2)
        socks.sendall(b"\x01")
        http.sendall(b"T ")
        time.sleep(2)
        socks.sendall(b"\x02")
        http.sendall(b"http://")
        with socks.makefile("rb") as reader:
            assert reader.read(2) == b"\x05\x02"
            assert reader.read(1) == b""
        assert http.recv(256).startswith(b"HTTP/1.1 408 ")
        assert time.monotonic() - started < 6.5


def test(binary):
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        directory = Path(work)
        cert, key = make_cert(directory)
        origin = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        https = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        echo = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        https.socket = tls.wrap_socket(https.socket, server_side=True)
        for server in (origin, https, echo):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)

        socks_port, http_port = available_port(), available_port()
        while socks_port == http_port:
            http_port = available_port()
        (directory / "auth").write_text(USERPASS + "\n")
        (directory / "rules").write_text("DOMAIN,blocked.test,REJECT\nMATCH,DIRECT\n")
        config = directory / "rpx.conf"
        config.write_text(
            f"socks 127.0.0.1:{socks_port}\nhttp 127.0.0.1:{http_port}\n"
            "proxy-auth-file auth\nrules rules\n"
        )
        subprocess.run([binary, "check", str(config)], check=True)
        log = directory / "rpx.log"
        with log.open("w") as output:
            daemon = stack.enter_context(subprocess.Popen(
                [binary, "serve", "--config", str(config)], stdout=output, stderr=output,
            ))
        stack.callback(daemon.terminate)
        wait_for_proxy(daemon, log, socks_port, http_port)

        forward = ("-x", f"http://127.0.0.1:{http_port}")
        socks = ("--socks5-hostname", f"127.0.0.1:{socks_port}")
        auth = ("--proxy-user", USERPASS)
        http_host = f"localhost:{origin.server_port}"
        https_host = f"localhost:{https.server_port}"
        url = f"http://{http_host}/test?q=1"
        assert curl(*socks, *auth, url) == f"/test?q=1|{http_host}|".encode()
        assert curl(*forward, *auth, "-H", "Host: misleading.test", "-H", "Connection: X-Private",
                    "-H", "X-Private: hidden", "-H", "Expect: 100-continue", "--data", "hello", url) == (
            f"/test?q=1|{http_host}|hello".encode()
        )
        assert curl(*forward, *auth, "--cacert", str(cert), f"https://{https_host}/tls") == (
            f"/tls|{https_host}|".encode()
        )
        test_early_connect(http_port, echo.server_address[1])

        for options in [(), ("--proxy-user", "router-test:bad")]:
            assert curl(*forward, *options, "-o", "/dev/null", "-w", "%{http_code}", url) == b"407"
            status = subprocess.run(
                ["curl", "-s", "--max-time", "5", "--noproxy", "", *socks, *options, url],
                capture_output=True,
            ).returncode
            assert status == 97, status
        assert curl(*forward, *auth, "-o", "/dev/null", "-w", "%{http_code}", "http://blocked.test/") == b"403"
        test_deadlines(socks_port, http_port)

    print("SOCKS5 auth, HTTP GET/POST/CONNECT, routing and both handshake deadlines passed")


if __name__ == "__main__":
    test(str(Path(sys.argv[1]).resolve()))
