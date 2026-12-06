"""Loopback relay contract and metrics. Run with a Linux rpx binary."""

import contextlib
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

POOL_SIZE = 16384


def exact(stream, length):
    data = b""
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        assert chunk, data
        data += chunk
    return data


def wait_for(predicate):
    for _ in range(500):
        result = predicate()
        if result:
            return result
        time.sleep(0.01)
    raise RuntimeError("condition timed out")


def metrics(proc, log):
    prefix = "relay_copy_pool "
    def reports():
        return [line for line in log.read_text().splitlines() if line.startswith(prefix)]

    count = len(reports())
    proc.send_signal(signal.SIGUSR1)
    report = wait_for(lambda: lines[-1] if len(lines := reports()) > count else None)
    return {k: int(v) for k, v in (kv.split("=") for kv in report.removeprefix(prefix).split())}


def run(binary, mode):
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        log = Path(work) / "rpx.log"
        upstream = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
        upstream.settimeout(3)
        port = upstream.getsockname()[1]
        with socket.create_server(("127.0.0.1", 0)) as available:
            socks_addr = available.getsockname()
        with log.open("w") as out:
            proc = stack.enter_context(subprocess.Popen(
                [binary, "serve", "--socks", f"127.0.0.1:{socks_addr[1]}", "--mode", mode,
                 "--buffer-pool-bytes", str(POOL_SIZE)],
                stdout=out, stderr=out,
            ))
        stack.callback(proc.terminate)
        wait_for(lambda: "socks5 on" in log.read_text())

        def connect():
            client = socket.create_connection(socks_addr, timeout=3)
            client.sendall(b"\x05\x01\x00")
            assert exact(client, 2) == b"\x05\x00"
            client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
            assert exact(client, 10)[:2] == b"\x05\x00"
            server, _ = upstream.accept()
            server.settimeout(3)
            return client, server

        assert metrics(proc, log)["allocated"] == 0
        with contextlib.ExitStack() as connections:
            client, server = map(connections.enter_context, connect())
            for sender, receiver in [(client, server), (server, client), (client, server)]:
                sender.sendall(b"ping")
                assert exact(receiver, 4) == b"ping"
            idle = metrics(proc, log)
            assert idle["leased"] == 0 and idle["capacity_bytes"] == POOL_SIZE, idle
            if mode == "copy":
                assert idle["allocated"] == idle["available"] == 1, idle
                assert idle["returned"] >= 3 and idle["reused"] >= 2, idle
            else:
                assert idle["allocated"] == idle["returned"] == 0, idle

            client.shutdown(socket.SHUT_WR)
            assert server.recv(1) == b""
            server.sendall(b"ack")
            server.shutdown(socket.SHUT_WR)
            assert exact(client, 3) == b"ack"
            assert client.recv(1) == b""

        with contextlib.ExitStack() as connections:
            client, server = map(connections.enter_context, connect())
            server.shutdown(socket.SHUT_WR)
            assert client.recv(1) == b""
            client.sendall(b"after FIN")
            client.shutdown(socket.SHUT_WR)
            assert exact(server, 9) == b"after FIN"
            assert server.recv(1) == b""

        with contextlib.ExitStack() as connections:
            client, server = map(connections.enter_context, connect())
            server.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            server.close()
            try:
                assert client.recv(1) == b""
            except ConnectionResetError:
                pass
        wait_for(lambda: "error:" in log.read_text())
        final = metrics(proc, log)
        assert final["allocated"] == final["available"] and final["leased"] == 0, final
        print(f"{mode}: exchanges, both half-closes, reset and pool metrics passed {final}")


if __name__ == "__main__":
    executable = str(Path(sys.argv[1]).resolve())
    for selected_mode in ("copy", "splice"):
        run(executable, selected_mode)
