"""Loopback integration for DoT and DoH; requires Python h2, OpenSSL and rpx."""

from collections import Counter
import contextlib
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, StreamEnded

stats = Counter()


def exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def answer(query, ip="192.0.2.9"):
    question = query[12:]
    has_answer = question[-4:-2] == b"\0\1"
    if not has_answer:
        return query[:2] + bytes.fromhex("81800001000000000000") + question
    return query[:2] + bytes.fromhex("81800001000100000000") + question + (
        bytes.fromhex("c00c000100010000003c0004") + socket.inet_aton(ip)
    )


class Bootstrap(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        host = query[12:-5]
        if host == b"\x05proxy\x04test":
            ip = "203.0.113.23"
        else:
            assert host in (b"\x03dns\x04test", b"\x05wrong\x04test"), host
            ip = "127.0.0.1"
        stats["bootstrap"] += 1
        if host == b"\x05proxy\x04test" and query[-4:-2] == b"\0\1":
            # Unrelated address first, then the actual endpoint's address, then its CNAME.
            unrelated = b"\x05other\x04test\0"
            target = b"\x08resolver\x04test\0"
            a = bytes.fromhex("000100010000003c0004")
            cname = bytes.fromhex("000500010000003c") + len(target).to_bytes(2, "big")
            reply = query[:2] + bytes.fromhex("81800001000300000000") + query[12:]
            reply += unrelated + a + socket.inet_aton("203.0.113.99")
            reply += target + a + socket.inet_aton(ip) + b"\xc0\x0c" + cname + target
        else:
            reply = answer(query, ip)
        sock.sendto(reply, self.client_address)


class Dot(socketserver.BaseRequestHandler):
    def handle(self):
        connected = False
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as tls:
                connected = True
                stats["dot"] += 1
                while True:
                    query = exact(tls, int.from_bytes(exact(tls, 2), "big"))
                    reply = answer(query)
                    tls.sendall(len(reply).to_bytes(2, "big") + reply)
                    if query[13:13+query[12]] == b"close":
                        return
        except (EOFError, ssl.SSLError, ConnectionError):
            pass
        finally:
            if connected:
                stats["dot_closed"] += 1


class Doh(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as tls:
                assert tls.selected_alpn_protocol() == "h2"
                stats["doh"] += 1
                h2 = H2Connection(H2Configuration(client_side=False, header_encoding="ascii"))
                h2.initiate_connection()
                tls.sendall(h2.data_to_send())
                queries = {}
                while data := tls.recv(65535):
                    for event in h2.receive_data(data):
                        if isinstance(event, RequestReceived):
                            headers = dict(event.headers)
                            assert headers[":method"] == "POST"
                            assert headers[":path"] == "/dns-query?test=yes"
                            assert headers["content-type"] == "application/dns-message"
                            queries[event.stream_id] = bytearray()
                        elif isinstance(event, DataReceived):
                            queries[event.stream_id].extend(event.data)
                            h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                        elif isinstance(event, StreamEnded):
                            query = queries.pop(event.stream_id)
                            assert query[:2] == b"\0\0"
                            h2.send_headers(event.stream_id, [
                                (":status", "200"), ("content-type", "application/dns-message"), ("age", "7"),
                            ])
                            h2.send_data(event.stream_id, answer(query), end_stream=True)
                    tls.sendall(h2.data_to_send())
        except (EOFError, ssl.SSLError, ConnectionError):
            pass


class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        assert exact(client, 3) == b"\x05\x01\x00"
        client.sendall(b"\x05\x00")
        assert exact(client, 4) == b"\x05\x01\x00\x01"
        assert socket.inet_ntoa(exact(client, 4)) == "203.0.113.23"
        port = int.from_bytes(exact(client, 2), "big")
        assert port == self.server.target_port
        with socket.create_connection(("127.0.0.1", port), timeout=3) as upstream:
            stats["proxy"] += 1
            client.sendall(bytes.fromhex("05000001000000000000"))
            from select import select
            while True:
                ready, _, _ = select([client, upstream], [], [], 5)
                for src in ready:
                    data = src.recv(65535)
                    if not data:
                        return
                    (upstream if src is client else client).sendall(data)
                if not ready:
                    return


def make_cert(path, *hosts):
    cert, key = path / "cert.pem", path / "key.pem"
    ca, ca_key = path / "ca.pem", path / "ca-key.pem"
    csr, extensions = path / "server.csr", path / "extensions"
    extensions.write_text("basicConstraints=CA:FALSE\nsubjectAltName=" + ",".join("DNS:" + host for host in hosts))
    for args in [
        ["req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1", "-subj", "/CN=Test DNS CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-out", ca, "-keyout", ca_key],
        ["req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=dns.test", "-out", csr, "-keyout", key],
        ["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "1",
         "-extfile", extensions, "-out", cert],
    ]:
        subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ca, ctx


def ask(port, ident, name):
    query = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    query += bytes([len(name)]) + name + b"\x04test\0\0\x01\0\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.sendto(query, ("127.0.0.1", port))
        reply = sock.recv(1232)
    assert reply[:2] == query[:2] and reply[12:len(query)] == query[12:]
    return reply


def daemon(binary, transport, bootstrap, ca=None, proxy=None):
    cmd = [binary, "serve", "--dns", "127.0.0.1:0", "--dns-upstream", transport,
           "--dns-bootstrap", f"127.0.0.1:{bootstrap}"]
    if ca:
        cmd.extend(["--dns-ca-file", str(ca)])
    if proxy:
        cmd.extend(["--outbound", f"edge socks5://127.0.0.1:{proxy}", "--dns-upstream-via", "edge"])
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


@contextlib.contextmanager
def running(binary, *args, **kwargs):
    with daemon(binary, *args, **kwargs) as proc:
        try:
            from select import select
            if not select([proc.stdout], [], [], 5)[0]:
                raise RuntimeError("DNS listener did not start")
            port = None
            while line := proc.stdout.readline():
                if line.startswith("dns on 127.0.0.1:"):
                    port = int(line.split()[2].rsplit(":", 1)[1])
                    break
            if port is None:
                raise RuntimeError("DNS listener failed to initialize")
            yield port
        finally:
            proc.terminate()


def run(binary):
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        path = Path(work)
        ca, dot_tls = make_cert(path, "dns.test", "proxy.test")
        doh_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        doh_tls.load_cert_chain(path / "cert.pem", path / "key.pem")
        doh_tls.set_alpn_protocols(["h2"])
        addr = ("127.0.0.1", 0)
        bootstrap = stack.enter_context(socketserver.ThreadingUDPServer(addr, Bootstrap))
        dot = stack.enter_context(socketserver.ThreadingTCPServer(addr, Dot))
        dot.tls = dot_tls
        doh = stack.enter_context(socketserver.ThreadingTCPServer(addr, Doh))
        doh.tls = doh_tls
        proxy = stack.enter_context(socketserver.ThreadingTCPServer(addr, Socks))
        proxy.target_port = doh.server_address[1]
        for server in [bootstrap, dot, doh, proxy]:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        b = bootstrap.server_address[1]
        expected = socket.inet_aton("192.0.2.9")

        with running(binary, f"tls://dns.test:{dot.server_address[1]}", b, ca=ca) as port:
            for i, name in enumerate([b"first", b"close", b"third"]):
                response = ask(port, 190 + i, name)
                assert response[-4:] == expected, (name, response.hex(), stats)
            assert stats["dot"] == 2, stats
            assert stats["bootstrap"] == 2, stats
            deadline = time.monotonic() + 33
            while stats["dot_closed"] < 2 and time.monotonic() < deadline:
                time.sleep(0.1)
            assert stats["dot_closed"] == 2, "idle DoT connection stayed open without new queries"
        with running(binary, f"https://proxy.test:{doh.server_address[1]}/dns-query?test=yes",
                     b, ca=ca, proxy=proxy.server_address[1]) as port:
            for i, name in enumerate([b"first", b"second", b"third"]):
                response = ask(port, 230 + i, name)
                assert response[-4:] == expected
                assert int.from_bytes(response[-10:-6], "big") == 53
            assert stats["doh"] == stats["proxy"] == 1, stats
        for hostname, trust in [("wrong.test", ca), ("dns.test", None)]:
            with running(binary, f"tls://{hostname}:{dot.server_address[1]}", b, ca=trust) as port:
                assert ask(port, 123, b"expected")[3] & 15 == 2
    print("DoT, HTTP/2 DoH via SOCKS5, bootstrap CNAME, connection reuse/retry, idle expiry and TLS verification passed")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))
