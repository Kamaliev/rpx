#!/usr/bin/env python3
"""Exercise REALITY+Vision and XUDP in a disposable Linux container.

Mount the binaries at /rpx and /xray. Install OpenSSL, curl and strace in the
container, and allow ptrace. All listeners and targets are on loopback.
"""
import base64
import os
import re
import signal
import struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid

def call(*args, **kwargs):
    return subprocess.check_output(args, **kwargs)

def wait(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return
        except ConnectionRefusedError:
            time.sleep(.05)
    raise RuntimeError(f"listener {port} did not start")


def check_xudp(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as origin, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        origin.bind(("127.0.0.1", 9444))
        origin.settimeout(10)
        client.settimeout(10)
        def reply():
            packet, source = origin.recvfrom(1024)
            assert packet == b"udp-interop"
            origin.sendto(b"echo:" + packet, source)
        echo = threading.Thread(target=reply, daemon=True)
        echo.start()
        with socket.create_connection(("127.0.0.1", port), timeout=10) as control, control.makefile("rb") as reader:
            control.sendall(bytes.fromhex("050100"))
            assert reader.read(2) == bytes.fromhex("0500")
            control.sendall(bytes.fromhex("05030001000000000000"))
            header = reader.read(10)
            assert header[:8] == bytes.fromhex("050000017f000001"), header
            relay = ("127.0.0.1", int.from_bytes(header[-2:], "big"))
            udp_header = bytes.fromhex("000000017f000001") + struct.pack("!H", 9444)
            client.sendto(udp_header + b"udp-interop", relay)
            data, _ = client.recvfrom(1024)
            assert data == udp_header + b"echo:udp-interop", data
            echo.join(timeout=2)
        print("Xray XUDP echo passed", flush=True)


payload = b"rpx vision fixture\n" * 150_000
requests = []

class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        requests.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *_):
        pass

def quiet_run(args, file):
    return subprocess.Popen(args, stdout=file, stderr=file)

with tempfile.TemporaryDirectory() as work:
    where = Path(work)
    cert, key = where / "cert.pem", where / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=decoy.test", "-addext", "subjectAltName=DNS:decoy.test,IP:127.0.0.1",
                    "-out", cert, "-keyout", key],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with (
        ThreadingHTTPServer(("127.0.0.1", 9444), Origin) as origin,
        ThreadingHTTPServer(("127.0.0.1", 9446), Origin) as plain,
    ):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        origin.socket = context.wrap_socket(origin.socket, server_side=True)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        threading.Thread(target=plain.serve_forever, daemon=True).start()
        private_der = call("openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER")
        public_der = call("openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER", input=private_der)
        def encode(der):
            return base64.urlsafe_b64encode(der[-32:]).rstrip(b"=").decode()

        other_private = call("openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER")
        other_public = call("openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER", input=other_private)
        ident = str(uuid.uuid4())
        sid = "aabbccdd"
        xray_config = {
            "log": {"loglevel": "info"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": 8443, "protocol": "vless",
                "settings": {"decryption": "none", "clients": [{"id": ident, "flow": "xtls-rprx-vision"}]},
                "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                    "target": "127.0.0.1:9443", "serverNames": ["decoy.test"],
                    "privateKey": encode(private_der), "shortIds": [sid],
                }},
            }],
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip":["127.0.0.1/32"], "port": "9444-9446"}]}}],
        }
        cfg = where / "xray.json"
        cfg.write_text(json.dumps(xray_config))
        with (where / "xray.log").open("w+") as xlog, (where / "decoy.log").open("w+") as dlog:
            with quiet_run(["openssl", "s_server", "-accept", "127.0.0.1:9443", "-tls1_3",
                            "-cert", str(cert), "-key", str(key), "-alpn", "h2,http/1.1", "-www"], dlog) as decoy:
                try:
                    wait(9443)
                    with quiet_run(["/xray", "run", "-config", cfg], xlog) as xray:
                        try:
                            wait(8443)
                            for idx, (pk, short) in enumerate([(encode(public_der), sid), (encode(other_public), sid), (encode(public_der), "01020304")]):
                                cases = ("valid", "wrong key", "wrong id")
                                port = 1080 + idx
                                link = where / f"link{idx}"
                                link.write_text(f"vless://{ident}@127.0.0.1:8443?security=reality&sni=decoy.test&pbk={pk}&sid={short}&flow=xtls-rprx-vision&fp=chrome")
                                rpc_cfg = where / f"rpc{idx}.conf"
                                rules = where / "rules"
                                rules.write_text("MATCH,edge\n")
                                rpc_cfg.write_text(f"socks 127.0.0.1:{port}\noutbound edge {link}\nrules {rules}\n")
                                trace = where / f"trace{idx}"
                                log = where / f"rpc{idx}.log"
                                with log.open("w+") as rlog:
                                    args = ["/rpx", "serve", "--config", rpc_cfg]
                                    if idx == 0:
                                        args = ["strace", "-f", "-e", "trace=splice", "-o", trace, *args]
                                    rpx = subprocess.Popen(args, stdout=rlog, stderr=rlog, start_new_session=True)
                                    try:
                                        wait(port)
                                        curl = ["curl", "-sS", "--max-time", "20", "--cacert", str(cert),
                                                "--socks5-hostname", f"127.0.0.1:{port}"]
                                        result = subprocess.run(
                                            [*curl, "https://127.0.0.1:9444/" + cases[idx].replace(" ", "-")],
                                            capture_output=True,
                                        )
                                        if idx == 0:
                                            assert result.returncode == 0 and result.stdout == payload, (result.stderr, len(result.stdout))
                                            lines = trace.read_text().splitlines()
                                            assert any(re.search(r"splice\(.* = [1-9]", line) for line in lines), lines[-12:]
                                            print("Xray REALITY+Vision TLS 1.3 passed, with splice downlink", flush=True)
                                            assert call(*curl, "--tls-max", "1.2", "https://127.0.0.1:9444/tls12") == payload
                                            assert call(*curl, "http://127.0.0.1:9446/plain") == payload
                                            print("Xray REALITY+Vision TLS 1.2 and plain HTTP passed", flush=True)
                                            check_xudp(port)
                                        else:
                                            assert result.returncode != 0 and not result.stdout, "invalid REALITY credentials forwarded data"
                                            print(f"Xray REALITY rejected {cases[idx]}", flush=True)
                                    except BaseException:
                                        rlog.seek(0)
                                        print(rlog.read())
                                        raise
                                    finally:
                                        try:
                                            os.killpg(rpx.pid, signal.SIGKILL)
                                        except ProcessLookupError:
                                            pass
                                        rpx.wait()
                            assert requests == ["/valid", "/tls12", "/plain"], requests
                        except BaseException:
                            xlog.seek(0)
                            print(xlog.read())
                            raise
                        finally:
                            xray.kill()
                finally:
                    decoy.kill()
        plain.shutdown()
        origin.shutdown()
