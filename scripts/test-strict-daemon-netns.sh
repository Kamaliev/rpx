#!/bin/sh
# Full runtime transport tests; boot and target-router certification are separate.
set -eu
[ "${RPX_DISPOSABLE_LINUX:-0}" = 1 ] && [ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || {
  echo "Run only as root inside a disposable Linux VM with RPX_DISPOSABLE_LINUX=1" >&2
  exit 1
}
test_binary=$1
root="rpx-daemon-$$"
router="$root-router"
client="$root-client"
wan="$root-wan"
work=$(mktemp -d /tmp/rpx-daemon.XXXXXX)
cleanup() {
  ip netns del "$client" 2>/dev/null || true
  ip netns del "$wan" 2>/dev/null || true
  ip netns del "$router" 2>/dev/null || true
  rm -f "$work/policies.yaml" "$work/status" "$work/public-ip" "$work/dns-fail" \
    "$work/remove-node" "$work/reload" "$work/reload-result" "$work/runtime.pcap" "$work/runtime.log"
  rmdir "$work" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM
ip netns add "$router"
ip netns add "$client"
ip netns add "$wan"
ip -n "$router" link add lan type veth peer name eth0 netns "$client"
ip -n "$router" link add wan type veth peer name eth0 netns "$wan"
for ns in "$router" "$client" "$wan"; do ip -n "$ns" link set lo up; done
ip -n "$router" addr add 192.0.2.1/24 dev lan
ip -n "$router" addr add 198.51.100.1/24 dev wan
ip -n "$client" addr add 192.0.2.2/24 dev eth0
ip -n "$wan" addr add 198.51.100.2/24 dev eth0
ip -n "$router" link set lan up
ip -n "$router" link set wan up
ip -n "$client" link set eth0 up
ip -n "$wan" link set eth0 up
ip -n "$client" route add default via 192.0.2.1
ip -n "$wan" route add default via 198.51.100.1
ip netns exec "$router" sysctl -q -w net.ipv4.ip_forward=1
export STRICT_ROUTER="$router" STRICT_CLIENT="$client" STRICT_WAN="$wan"
export STRICT_TEST_BINARY="$test_binary" RPX_STRICT_FIXTURE="$work"
python3 - <<'PY'
import os
import pathlib
import signal
import subprocess
import time

root = pathlib.Path(os.environ["RPX_STRICT_FIXTURE"])
router, client, wan = [os.environ[f"STRICT_{name}"] for name in ["ROUTER", "CLIENT", "WAN"]]
binary = os.environ["STRICT_TEST_BINARY"]
processes = []
def run(ns, code, *args):
    return subprocess.run(["ip", "netns", "exec", ns, "python3", "-c", code, *map(str, args)],
                          check=True, capture_output=True, text=True, timeout=8)
def wait_for(predicate, message, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate(): return
        time.sleep(.05)
    raise AssertionError(message)
def status():
    return (root / "status").read_text() if (root / "status").exists() else ""
server = r'''
import pathlib, select, socket, struct, sys, threading, time
root = pathlib.Path(sys.argv[1])
def exact(s, n):
    result = b""
    while len(result) < n:
        part = s.recv(n - len(result))
        if not part: raise EOFError()
        result += part
    return result
def proxy(s):
    with s:
        version, count = exact(s, 2)
        assert version == 5 and 0 in exact(s, count)
        s.sendall(b"\x05\x00")
        version, command, _, kind = exact(s, 4)
        assert version == 5 and command == 1
        host = socket.inet_ntop(socket.AF_INET, exact(s, 4)) if kind == 1 else exact(s, exact(s, 1)[0]).decode()
        port = struct.unpack("!H", exact(s, 2))[0]
        if port == 53 and (root / "dns-fail").exists():
            s.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6); return
        with socket.create_connection((host, port), timeout=2) as remote:
            s.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            while True:
                ready, _, _ = select.select([s, remote], [], [], 5)
                if not ready: return
                for source in ready:
                    data = source.recv(65536)
                    if not data: return
                    (remote if source is s else s).sendall(data)
def endpoint(s, port):
    with s:
        if port == 8080:
            s.recv(4096)
            body = (root / "public-ip").read_text().encode()
            s.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        elif port == 53:
            while True:
                query = exact(s, struct.unpack("!H", exact(s, 2))[0])
                reply = query[:2] + b"\x81\x80" + query[4:6] + b"\x00\x01" + b"\x00"*4 + query[12:]
                reply += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04" + socket.inet_aton("198.51.100.2")
                s.sendall(struct.pack("!H", len(reply)) + reply)
        else:
            while data := s.recv(4096): s.sendall(data)
def handle(s, port):
    try:
        (proxy(s) if port == 1080 else endpoint(s, port))
    except (OSError, EOFError, AssertionError): s.close()
def listen(port):
    sock = socket.socket(); sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    sock.bind(("198.51.100.2",port)); sock.listen()
    def accept():
        while True:
            s, _ = sock.accept()
            threading.Thread(target=handle,args=(s,port),daemon=True).start()
    threading.Thread(target=accept,daemon=True).start()
for port in [1080, 8080, 53, 9090]: listen(port)
print("ready", flush=True)
while True: time.sleep(60)
'''
policy = """version: 2
default: {type: direct}
rules: []
egress_policies:
 - id: locked
   match: {src_ip_cidr: 192.0.2.2/32}
   node: fixed
   endpoint: 198.51.100.2:1080
   expected_public_ips: [203.0.113.1]
   verification_ttl_seconds: 5
   verification_url: http://198.51.100.2:8080/ip
   ipv6: block
"""
socks = r'''
import socket, struct, sys
s = socket.create_connection(("192.0.2.1",1081),timeout=2); s.settimeout(2)
s.sendall(b"\x05\x01\x00"); assert s.recv(2)==b"\x05\x00"
s.sendall(b"\x05\x01\x00\x03\x09echo.test"+struct.pack("!H",9090))
reply = s.recv(32)
if sys.argv[1] == "allow":
    assert len(reply)>=2 and reply[1]==0, reply
    s.sendall(b"allowed-through-locked-node"); assert s.recv(64)==b"allowed-through-locked-node"
else:
    assert not reply or reply[1]!=0, reply
'''
dns = r'''
import socket, struct, sys
q=b"\x52\x50\x01\x00\x00\x01"+b"\x00"*6+b"\x09protected\x04test\x00\x00\x01\x00\x01"
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(q,("192.0.2.1",5353)); reply=s.recv(4096)
assert reply[:2]==q[:2]
assert reply[3]&15 == int(sys.argv[1]), reply
'''
log = open(root / "runtime.log", "w")
capture = None
daemon = None
try:
    (root / "public-ip").write_text("203.0.113.1")
    (root / "policies.yaml").write_text(policy)
    proxy = subprocess.Popen(["ip","netns","exec",wan,"python3","-u","-c",server,str(root)],
                             stdout=subprocess.PIPE, stderr=log, text=True)
    processes.append(proxy)
    assert proxy.stdout.readline().strip()=="ready"
    capture = subprocess.Popen(["ip","netns","exec",router,"tcpdump","--immediate-mode","-U","-n","-i","wan","-Q","out","-w",str(root/"runtime.pcap"),"tcp or udp"],
                               stdout=subprocess.DEVNULL,stderr=log)
    processes.append(capture)
    time.sleep(.2); assert capture.poll() is None
    def start():
        process = subprocess.Popen(["ip","netns","exec",router,binary,"--ignored","--exact",
                                    "strict_runtime_tests::namespace_daemon","--nocapture","--test-threads=1"],
                                   stdout=log,stderr=log)
        processes.append(process)
        wait_for(lambda: process.poll() is not None or status()=="ACTIVE", "guard never became ACTIVE")
        assert process.poll() is None, (root/"runtime.log").read_text()
        return process
    daemon = start()
    run(client,socks,"allow"); run(client,dns,0)
    # Invalid reload must keep the protected snapshot and never publish DIRECT.
    (root/"policies.yaml").write_text("version: 2\nrules: [{broken: true}]")
    (root/"reload").touch()
    wait_for(lambda: (root/"reload-result").exists(), "reload did not finish")
    assert (root/"reload-result").read_text()=="rejected"
    run(client,socks,"allow")
    (root/"policies.yaml").write_text(policy)
    # The observer detects an unexpected public IP, revokes the kernel lease and blocks new flows.
    (root/"public-ip").write_text("203.0.113.99")
    wait_for(lambda: status()=="IP MISMATCH", "public IP change did not block")
    run(client,socks,"deny"); run(client,dns,2)
    (root/"public-ip").write_text("203.0.113.1")
    wait_for(lambda: status()=="ACTIVE", "guard did not recover")
    run(client,socks,"allow")
    (root/"dns-fail").touch()
    wait_for(lambda: status()=="DNS UNAVAILABLE", "DNS failure did not block")
    run(client,socks,"deny"); run(client,dns,2)
    (root/"dns-fail").unlink()
    wait_for(lambda: status()=="ACTIVE", "DNS recovery did not verify")
    (root/"remove-node").touch()
    wait_for(lambda: status()=="NODE OFFLINE", "removed node remained usable")
    run(client,socks,"deny")
    daemon.kill(); daemon.wait(timeout=5)
    # No RPX process remains to enforce the policy; forwarding must still fail closed.
    run(client, r'''
import socket
for kind in [socket.SOCK_STREAM,socket.SOCK_DGRAM]:
    with socket.socket(socket.AF_INET,kind) as s:
        s.settimeout(.3)
        if kind==socket.SOCK_STREAM:
            try: s.connect(("198.51.100.2",9090))
            except OSError: pass
            else: raise AssertionError("DIRECT escaped after daemon crash")
        else:
            for port in [53,443,27015]: s.sendto(b"forbidden-after-crash",("198.51.100.2",port))
''')
    # Restart retains the guard, starts unverified and re-verifies the same pinned node.
    for name in ["remove-node","reload","reload-result","status"]:
        (root/name).unlink(missing_ok=True)
    daemon = start()
    run(client,socks,"allow")
    time.sleep(.2)
finally:
    for process in reversed(processes):
        if process.poll() is None:
            process.send_signal(signal.SIGINT if process is capture else signal.SIGKILL)
        try: process.wait(timeout=5)
        except subprocess.TimeoutExpired: process.kill(); process.wait()
    log.close()
positive = subprocess.check_output(["tcpdump","-n","-r",str(root/"runtime.pcap"),
                                    "src host 198.51.100.1 and tcp dst port 1080"],stderr=subprocess.DEVNULL)
forbidden = subprocess.check_output(["tcpdump","-n","-r",str(root/"runtime.pcap"),
    "(src host 192.0.2.2 and (tcp or udp)) or (src host 198.51.100.1 and ((tcp and not dst port 1080) or udp))"],
    stderr=subprocess.DEVNULL)
assert positive, "capture missed allowed pinned-node traffic"
assert not forbidden, forbidden.decode()
print("PASS: daemon transports, protected DNS, invalid reload, IP mismatch, DNS failure, node removal, crash and restart; zero forbidden WAN packets")
PY
