#!/usr/bin/env python3
"""Bounded TCP/UDP SOCKS admission/echo benchmark; loopback only, no firewall changes."""
import argparse
import concurrent.futures
import csv
import importlib.util
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time


def exact(stream, size):
    result = b""
    while len(result) < size:
        part = stream.recv(size - len(result))
        if not part:
            raise RuntimeError("unexpected EOF")
        result += part
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--connections", nargs="+", type=int, default=[1, 4, 8])
    parser.add_argument("--rounds", type=int, default=32)
    parser.add_argument("--label", default="current")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("UDP ASSOCIATE requires Linux; run inside the isolated VM or target router")
    if not 1 <= args.rounds <= 1000 or not args.connections or len(args.connections) > 16 or any(not 1 <= n <= 64 for n in args.connections):
        parser.error("rounds must be 1..1000; at most 16 connection counts, each 1..64")
    spec = importlib.util.spec_from_file_location("udp_fixture", Path(__file__).with_name("test-socks5-udp.py"))
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    stop = threading.Event()
    workers = []
    with tempfile.TemporaryDirectory(prefix="rpx-flow-bench-") as work, socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(64)
        tcp.settimeout(.2)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(.2)

        def tcp_peer(stream):
            with stream:
                stream.settimeout(3)
                while not stop.is_set():
                    data = stream.recv(4096)
                    if not data:
                        return
                    stream.sendall(data)

        def serve_tcp():
            while not stop.is_set():
                try:
                    stream, _ = tcp.accept()
                except socket.timeout:
                    continue
                worker = threading.Thread(target=tcp_peer, args=(stream,), daemon=True)
                workers.append(worker)
                worker.start()

        def serve_udp():
            while not stop.is_set():
                try:
                    data, peer = udp.recvfrom(4096)
                except socket.timeout:
                    continue
                udp.sendto(data, peer)

        listeners = [threading.Thread(target=serve_tcp), threading.Thread(target=serve_udp)]
        for listener in listeners:
            listener.start()
        proxy_port = fixture.local_port()
        config = Path(work) / "rpx.conf"
        config.write_text(f"socks 127.0.0.1:{proxy_port}\n")
        payload = b"x" * 1024

        def flow(mode, barrier):
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as control, socket.socket(type=socket.SOCK_DGRAM) as datagram:
                datagram.bind(("127.0.0.1", 0))
                datagram.settimeout(3)
                barrier.wait(timeout=10)
                started = time.perf_counter_ns()
                control.sendall(b"\x05\x01\x00")
                if exact(control, 2) != b"\x05\x00":
                    raise RuntimeError("SOCKS authentication failed")
                destination = tcp.getsockname() if mode == "tcp" else udp.getsockname()
                target = b"\x01" + socket.inet_aton(destination[0]) + struct.pack("!H", destination[1])
                request = target if mode == "tcp" else b"\x01\x7f\0\0\x01" + struct.pack("!H", datagram.getsockname()[1])
                control.sendall(b"\x05" + bytes([1 if mode == "tcp" else 3]) + b"\0" + request)
                reply = exact(control, 10)
                if reply[:4] != b"\x05\0\0\x01":
                    raise RuntimeError(f"SOCKS admission failed: {reply!r}")
                admission = time.perf_counter_ns() - started
                relay = (socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:], "big"))
                samples = []
                for _ in range(args.rounds):
                    started = time.perf_counter_ns()
                    if mode == "tcp":
                        control.sendall(payload)
                        response = exact(control, len(payload))
                    else:
                        datagram.sendto(b"\0\0\0" + target + payload, relay)
                        response, _ = datagram.recvfrom(4096)
                        if response[:10] != b"\0\0\0" + target:
                            raise RuntimeError("unexpected UDP response target")
                        response = response[10:]
                    if response != payload:
                        raise RuntimeError("echo data corruption")
                    samples.append(time.perf_counter_ns() - started)
                return admission, samples

        try:
            with fixture.proxy(str(args.binary.resolve()), config, proxy_port):
                writer = csv.writer(sys.stdout)
                writer.writerow(["label", "mode", "connections", "operations", "ops_per_second", "admission_p99_us", "echo_p50_us", "echo_p99_us"])
                for mode in ["tcp", "udp"]:
                    for count in args.connections:
                        barrier = threading.Barrier(count)
                        started = time.monotonic()
                        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
                            results = list(pool.map(lambda _: flow(mode, barrier), range(count)))
                        elapsed = time.monotonic() - started
                        admissions = sorted(item[0] for item in results)
                        samples = sorted(sample for _, values in results for sample in values)
                        writer.writerow([args.label, mode, count, len(samples), round(len(samples) / elapsed, 1),
                                         round(admissions[len(admissions) * 99 // 100] / 1000, 3),
                                         round(samples[len(samples) // 2] / 1000, 3),
                                         round(samples[len(samples) * 99 // 100] / 1000, 3)])
        finally:
            stop.set()
            for listener in listeners:
                listener.join(timeout=4)
            for worker in workers:
                worker.join(timeout=4)


if __name__ == "__main__":
    main()
