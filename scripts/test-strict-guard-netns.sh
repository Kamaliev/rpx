#!/bin/sh
# Kernel primitive tests only; this does not certify full daemon strict routing.
set -eu
[ "${RPX_DISPOSABLE_LINUX:-0}" = 1 ] || {
  echo "Run only in a disposable Linux VM with RPX_DISPOSABLE_LINUX=1" >&2
  exit 1
}
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || exit 1
guard=$1
root="rpx-strict-$$"
router="$root-router"
client="$root-client"
wan="$root-wan"
work=$(mktemp -d /tmp/rpx-strict.XXXXXX)
capture=
server=
cleanup() {
  [ -z "$capture" ] || kill "$capture" 2>/dev/null || true
  [ -z "$server" ] || kill "$server" 2>/dev/null || true
  ip netns del "$client" 2>/dev/null || true
  ip netns del "$wan" 2>/dev/null || true
  ip netns del "$router" 2>/dev/null || true
  rm -f "$work/wan.pcap" "$work/established.pcap" "$work/expiry.pcap" "$work/capture.log" "$work/ready"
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
ip -n "$router" -6 addr add 2001:db8:1::1/64 dev lan nodad
ip -n "$router" -6 addr add 2001:db8:2::1/64 dev wan nodad
ip -n "$client" -6 addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n "$wan" -6 addr add 2001:db8:2::2/64 dev eth0 nodad
ip -n "$router" link set lan up
ip -n "$router" link set wan up
ip -n "$client" link set eth0 up
ip -n "$wan" link set eth0 up
ip -n "$client" route add default via 192.0.2.1
ip -n "$wan" route add default via 198.51.100.1
ip -n "$client" -6 route add default via 2001:db8:1::1
ip -n "$wan" -6 route add default via 2001:db8:2::1
ip netns exec "$router" sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

ip netns exec "$wan" python3 - "$work/ready" <<'PY' &
import pathlib
import socket
import sys
import threading
import time

def echo(listener):
    while True:
        connection, _ = listener.accept()
        def relay(connection):
            with connection:
                while data := connection.recv(4096):
                    connection.sendall(data)
        threading.Thread(target=relay, args=(connection,), daemon=True).start()

for address in [("198.51.100.2", 1080), ("198.51.100.2", 9090),
                ("2001:db8:2::2", 9090)]:
    listener = socket.socket(socket.AF_INET6 if ":" in address[0] else socket.AF_INET)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(address)
    listener.listen()
    threading.Thread(target=echo, args=(listener,), daemon=True).start()
pathlib.Path(sys.argv[1]).touch()
while True:
    time.sleep(60)
PY
server=$!
attempts=0
while [ ! -e "$work/ready" ]; do
  attempts=$((attempts + 1))
  [ "$attempts" -lt 100 ] || exit 1
  sleep 0.05
done

export STRICT_ROUTER="$router" STRICT_CLIENT="$client" STRICT_WAN="$wan"
export STRICT_GUARD="$guard" STRICT_WORK="$work"
python3 - <<'PY'
import os
import signal
import subprocess
import time

router, client = os.environ["STRICT_ROUTER"], os.environ["STRICT_CLIENT"]
guard = os.environ["STRICT_GUARD"]
args = [guard, "192.0.2.2/32", "2001:db8:1::2/128", "198.51.100.2:1080", "--install"]
def ns(name, command, **kwargs):
    return subprocess.run(["ip", "netns", "exec", name, *command], check=True, **kwargs)

# The live DIRECT TCP flow exists before protection is installed.
code = r'''
import socket, sys, time
s = socket.create_connection(("198.51.100.2", 9090), timeout=2)
s.sendall(b"baseline")
assert s.recv(8) == b"baseline"
print("ready", flush=True)
sys.stdin.readline()
s.settimeout(.5)
s.sendall(b"forbidden")
try:
    reply = s.recv(9)
except socket.timeout:
    reply = b""
assert not reply, reply
'''
flow = subprocess.Popen(["ip", "netns", "exec", client, "python3", "-c", code],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
assert flow.stdout.readline().strip() == "ready"
capture = None
pcap = os.path.join(os.environ["STRICT_WORK"], "established.pcap")
try:
    ns(router, args)
    # The installer has exited. Protection must persist independently.
    ns(router, ["nft", "list", "table", "inet", "rpx_strict_guard"], stdout=subprocess.DEVNULL)
    capture = subprocess.Popen(["ip", "netns", "exec", router, "tcpdump", "--immediate-mode", "-U", "-n",
                                "-i", "wan", "-Q", "out", "-w", pcap, "tcp or udp"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(.2)
    assert capture.poll() is None
    ns(router, ["python3", "-c", 'import socket; s=socket.create_connection(("198.51.100.2",1080),timeout=2); s.sendall(b"capture"); assert s.recv(7)==b"capture"; s.close()'])
    flow.stdin.write("\n")
    flow.stdin.flush()
    assert flow.wait(timeout=5) == 0
    time.sleep(.2)
finally:
    if flow.poll() is None:
        flow.kill()
        flow.wait()
    if capture is not None:
        capture.send_signal(signal.SIGINT)
        capture.wait(timeout=5)
forbidden = subprocess.check_output(["tcpdump", "-n", "-r", pcap,
                                     "src host 192.0.2.2 and tcp"], stderr=subprocess.DEVNULL)
allowed = subprocess.check_output(["tcpdump", "-n", "-r", pcap,
                                   "src host 198.51.100.1 and tcp dst port 1080"], stderr=subprocess.DEVNULL)
assert not forbidden and allowed, (forbidden, allowed)

# Unowned tables and offload must cause refusal, without deleting foreign rules.
ns(router, ["nft", "add", "table", "inet", "unrelated_user_table"])
ns(router, args)
ns(router, ["nft", "list", "table", "inet", "unrelated_user_table"], stdout=subprocess.DEVNULL)

# A rejected transaction must keep the old guard.
script = subprocess.check_output(args[:-1], text=True).replace("counter drop", "invalid_statement", 1)
failure = subprocess.run(["ip", "netns", "exec", router, "nft", "-f", "-"],
                         input=script, text=True, capture_output=True)
assert failure.returncode != 0
ns(router, ["nft", "list", "table", "inet", "rpx_strict_guard"], stdout=subprocess.DEVNULL)
print("pre-existing DIRECT flow blocked; installer exit and failed transaction retain protection")
PY

ip netns exec "$router" tcpdump --immediate-mode -U -n -i wan -Q out -w "$work/wan.pcap" \
  'tcp or udp' \
  > "$work/capture.log" 2>&1 &
capture=$!
sleep 0.3
kill -0 "$capture"
python3 - <<'PY'
import os
import subprocess
import threading

router, client = os.environ["STRICT_ROUTER"], os.environ["STRICT_CLIENT"]
args = [os.environ["STRICT_GUARD"], "192.0.2.2/32", "2001:db8:1::2/128",
        "198.51.100.2:1080", "--install"]
code = r'''
import socket
for family, host in [(socket.AF_INET, "198.51.100.2"),
                     (socket.AF_INET6, "2001:db8:2::2")]:
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(.2)
        try:
            sock.connect((host, 9090))
        except (TimeoutError, OSError):
            pass
        else:
            raise AssertionError("DIRECT TCP escaped")
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        for _ in range(100):
            for port in [53, 853, 443, 27015]:
                sock.sendto(b"forbidden-dns-quic-udp", (host, port))
'''
errors = []
def send():
    result = subprocess.run(["ip", "netns", "exec", client, "python3", "-c", code])
    if result.returncode:
        errors.append(result.returncode)
thread = threading.Thread(target=send)
thread.start()
for _ in range(20):
    subprocess.run(["ip", "netns", "exec", router, *args], check=True)
thread.join()
assert not errors

# A strict-mark socket reaches only its declared TCP proxy endpoint.
code = r'''
import socket
with socket.socket() as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x6000)
    sock.settimeout(2)
    sock.connect(("198.51.100.2", 1080))
    sock.sendall(b"proxy")
    assert sock.recv(5) == b"proxy"
with socket.socket() as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x6000)
    sock.settimeout(.2)
    try:
        sock.connect(("198.51.100.2", 9090))
    except (TimeoutError, OSError):
        pass
    else:
        raise AssertionError("strict-mark DIRECT escaped")
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x6000)
    try:
        sock.sendto(b"forbidden-dns", ("198.51.100.2", 53))
    except PermissionError:
        pass
'''
subprocess.run(["ip", "netns", "exec", router, "python3", "-c", code], check=True)
nat = 'table ip strict_test_nat {\n chain output {\n type nat hook output priority -100; policy accept;\n ip daddr 198.51.100.2 tcp dport 1080 dnat to 198.51.100.2:9090\n }\n}\n'
subprocess.run(["ip", "netns", "exec", router, "nft", "-f", "-"], input=nat, text=True, check=True)
code = r'''
import socket
with socket.socket() as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x6000)
    sock.settimeout(.2)
    try:
        sock.connect(("198.51.100.2", 1080))
    except (TimeoutError, OSError):
        pass
    else:
        raise AssertionError("DNAT changed the pinned endpoint")
'''
subprocess.run(["ip", "netns", "exec", router, "python3", "-c", code], check=True)
subprocess.run(["ip", "netns", "exec", router, "nft", "delete", "table", "ip", "strict_test_nat"], check=True)
PY
sleep 0.3
kill "$capture"
wait "$capture" || true
capture=
allowed=$(tcpdump -n -r "$work/wan.pcap" 'src host 198.51.100.1 and tcp dst port 1080' 2>/dev/null | wc -l)
[ "$allowed" -gt 0 ] || { echo "capture did not observe the permitted proxy connection" >&2; exit 1; }
packets=$(tcpdump -n -r "$work/wan.pcap" \
  '((src host 192.0.2.2 or src host 2001:db8:1::2) and (tcp or udp)) or (src host 198.51.100.1 and (tcp dst port 9090 or udp))' \
  2>/dev/null | wc -l)
[ "$packets" -eq 0 ] || { echo "$packets forbidden WAN packets" >&2; exit 1; }
python3 - <<'PY'
import os
import signal
import subprocess
import time

router = os.environ["STRICT_ROUTER"]
prefix = ["ip", "netns", "exec", router]
args = [os.environ["STRICT_GUARD"], "192.0.2.2/32", "2001:db8:1::2/128",
        "198.51.100.2:1080", "--lease"]
subprocess.run([*prefix, *args], check=True)
code = r'''
import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x6000)
s.bind(("198.51.100.1", 40000))
s.settimeout(.3)
s.connect(("198.51.100.2", 1080))
s.sendall(b"before-expiry")
assert s.recv(13) == b"before-expiry"
print("ready", flush=True)
sys.stdin.readline()
s.sendall(b"forbidden-after-expiry")
try:
    assert not s.recv(64)
except socket.timeout:
    pass
'''
flow = subprocess.Popen([*prefix, "python3", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
assert flow.stdout.readline().strip() == "ready"
time.sleep(.8)
pcap = os.path.join(os.environ["STRICT_WORK"], "expiry.pcap")
capture = subprocess.Popen([*prefix, "tcpdump", "--immediate-mode", "-U", "-n", "-i", "wan", "-Q", "out", "-w", pcap, "tcp"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(.2)
    assert capture.poll() is None
    subprocess.run([*prefix, "python3", "-c", 'import socket; s=socket.socket(); s.bind(("198.51.100.1",40001)); s.settimeout(2); s.connect(("198.51.100.2",1080)); s.sendall(b"control"); assert s.recv(7)==b"control"'], check=True)
    flow.stdin.write("\n"); flow.stdin.flush()
    assert flow.wait(timeout=5) == 0
    time.sleep(.2)
finally:
    if flow.poll() is None:
        flow.kill(); flow.wait()
    capture.send_signal(signal.SIGINT); capture.wait(timeout=5)
def packets(port):
    return subprocess.check_output(["tcpdump", "-n", "-r", pcap, f"src host 198.51.100.1 and src port {port}"],
                                   stderr=subprocess.DEVNULL)
assert packets(40001), "missing capture positive control"
assert not packets(40000), "expired verification leaked traffic"
print("kernel verification TTL blocks an established flow after the verifier has exited")
PY
python3 - <<'PY'
import os
import subprocess

router = os.environ["STRICT_ROUTER"]
args = [os.environ["STRICT_GUARD"], "192.0.2.2/32", "2001:db8:1::2/128",
        "198.51.100.2:1080", "--install"]
prefix = ["ip", "netns", "exec", router]
def nft(script):
    subprocess.run([*prefix, "nft", "-f", "-"], input=script, text=True, check=True)

nft('add table inet offload_test\nadd flowtable inet offload_test fast { hook ingress priority 0; devices = { wan }; }\n')
assert subprocess.run([*prefix, *args], capture_output=True).returncode != 0
subprocess.run([*prefix, "nft", "list", "table", "inet", "rpx_strict_guard"],
               check=True, stdout=subprocess.DEVNULL)
nft('delete table inet offload_test\n')

# Deliberately substitute a foreign table only after the leak capture is finished.
nft('delete table inet rpx_strict_guard\ntable inet rpx_strict_guard {\n comment "foreign owner"\n chain user_rule {\n counter\n }\n}\n')
assert subprocess.run([*prefix, *args], capture_output=True).returncode != 0
table = subprocess.check_output([*prefix, "nft", "list", "table", "inet", "rpx_strict_guard"], text=True)
assert "foreign owner" in table and "user_rule" in table
PY
echo "PASS: zero forbidden WAN packets for TCP, IPv6, DNS, UDP/QUIC and 20 atomic replacements"
