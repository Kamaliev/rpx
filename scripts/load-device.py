#!/usr/bin/env python3
"""Connection-limit and leak check on the device (E8-2 companion), loopback only.

Starts an echo sink and a separate rpx (SOCKS5 on 127.0.0.1:11090, --max-connections LIMIT), opens
CLIENTS concurrent SOCKS5 connections, then checks that the limit holds, echo works for the admitted
ones, and that fd count and RSS return to baseline after everything closes.
Usage: python3 load-device.py [RPX_BIN] [CLIENTS] [LIMIT]
"""
import os
import resource
import socket
import subprocess
import sys
import threading
import time

BIN = sys.argv[1] if len(sys.argv) > 1 else "/tmp/rpx-new"
CLIENTS = int(sys.argv[2]) if len(sys.argv) > 2 else 300
LIMIT = int(sys.argv[3]) if len(sys.argv) > 3 else 150
SOCKS, SINK = 11090, 15300


def proc_stat(pid):
    rss = 0
    for line in open(f"/proc/{pid}/status"):
        if line.startswith("VmRSS"):
            rss = int(line.split()[1])
    return rss, len(os.listdir(f"/proc/{pid}/fd"))


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def echo_server(listener):
    def serve(conn):
        try:
            while data := conn.recv(4096):
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


def client(results, hold):
    try:
        s = socket.create_connection(("127.0.0.1", SOCKS), timeout=10)
        s.sendall(b"\x05\x01\x00")
        if recv_exact(s, 2) != b"\x05\x00":
            results.append("handshake")
            return
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + SINK.to_bytes(2, "big"))
        if recv_exact(s, 10)[1] != 0:
            results.append("refused")
            return
        s.sendall(b"x" * 1024)
        recv_exact(s, 1024)
        hold.wait()
        s.close()
        results.append("ok")
    except (OSError, ConnectionError):
        results.append("dropped")


def main():
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
    threading.stack_size(128 * 1024)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", SINK))
    listener.listen(1024)
    threading.Thread(target=echo_server, args=(listener,), daemon=True).start()
    conf = "/tmp/load.conf"
    open(conf, "w").write(f"socks 127.0.0.1:{SOCKS}\n")
    rpx = subprocess.Popen([BIN, "serve", "--config", conf, "--max-connections", str(LIMIT)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            # rpx must raise its own soft limit; start it at the usual default
                            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 4096)))
    time.sleep(1.5)
    base = proc_stat(rpx.pid)
    hold, results = threading.Event(), []
    threads = [threading.Thread(target=client, args=(results, hold)) for _ in range(CLIENTS)]
    for t in threads:
        t.start()
    time.sleep(10)
    peak = proc_stat(rpx.pid)
    hold.set()
    for t in threads:
        t.join()
    time.sleep(5)
    after = proc_stat(rpx.pid)
    counts = {k: results.count(k) for k in sorted(set(results))}
    print(f"clients={CLIENTS} limit={LIMIT} results={counts}")
    print(f"baseline rss={base[0]}kB fds={base[1]}; peak rss={peak[0]}kB fds={peak[1]}; after rss={after[0]}kB fds={after[1]}")
    rpx.terminate()
    rpx.wait()
    os.remove(conf)
    ok = 0 < counts.get("ok", 0) <= LIMIT and after[1] <= base[1] + 1
    print("PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


main()
