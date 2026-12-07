#!/bin/sh
# Full S01 data-plane/lifecycle proof. The data plane runs only as root in a
# disposable Linux container/network namespace with netfilter, ipset and Python.
# Usage: sh scripts/test-failclosed-netns.sh DIST. In a prepared Linux runner,
# mount the real Linux rpx at /rpx. On another host, Docker and a native Linux
# binary are used to create that runner without touching the host network.
set -eu

[ -n "${1:-}" ] && [ -d "$1" ] || { echo 'usage: test-failclosed-netns.sh DIST' >&2; exit 2; }
invocation_dir=$(pwd -P)
case $1 in
  /*) host_dist=$1 ;;
  *) host_dist=$invocation_dir/${1#./} ;;
esac

# The verification command is also invoked by host-side automation. Never run
# netfilter setup there: enter a fresh privileged container, install its tools,
# disconnect external networking, and only then execute the production matrix.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ] || [ ! -x /rpx ]; then
  command -v docker >/dev/null 2>&1 || {
    echo 'run as root in disposable Linux with /rpx, or provide Docker on the host' >&2
    exit 2
  }
  root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd -P)
  case $(uname -m) in
    arm64|aarch64) linux_binary=$root/target/aarch64-unknown-linux-musl/release/rpx ;;
    x86_64|amd64) linux_binary=$root/target/x86_64-unknown-linux-musl/release/rpx ;;
    *) echo "no default Linux daemon architecture for $(uname -m); set RPX_TEST_LINUX_BINARY" >&2; exit 2 ;;
  esac
  if [ -n "${RPX_TEST_LINUX_BINARY:-}" ]; then
    case $RPX_TEST_LINUX_BINARY in
      /*) linux_binary=$RPX_TEST_LINUX_BINARY ;;
      *) linux_binary=$invocation_dir/${RPX_TEST_LINUX_BINARY#./} ;;
    esac
  fi
  [ -f "$linux_binary" ] && [ -x "$linux_binary" ] || {
    echo "missing executable native Linux daemon: $linux_binary" >&2
    echo 'set RPX_TEST_LINUX_BINARY to a daemon matching the Docker host architecture' >&2
    exit 2
  }
  if command -v file >/dev/null 2>&1; then
    case $(file -b "$linux_binary" 2>/dev/null) in
      *ELF*) ;;
      *) echo "RPX_TEST_LINUX_BINARY is not a Linux ELF executable: $linux_binary" >&2; exit 2 ;;
    esac
  fi

  image=${RPX_TEST_DOCKER_IMAGE:-python:3.14-alpine}
  container=rpx-failclosed-$(date +%s)-$$
  # Invoked by trap 0 after the isolated run, including failed assertions.
  # shellcheck disable=SC2329
  cleanup_runner() {
    runner_rc=$?
    trap - EXIT
    docker rm -f "$container" >/dev/null 2>&1 || :
    exit "$runner_rc"
  }
  trap cleanup_runner EXIT
  docker create --name "$container" --privileged --network bridge \
    --mount "type=bind,src=$root,dst=/workspace,readonly" \
    --mount "type=bind,src=$host_dist,dst=/dist,readonly" \
    --mount "type=bind,src=$linux_binary,dst=/rpx,readonly" \
    "$image" sh -c 'while :; do sleep 3600; done' >/dev/null
  docker start "$container" >/dev/null
  docker exec "$container" apk add --no-cache iproute2 iptables ipset >/dev/null
  docker network disconnect bridge "$container"
  docker exec "$container" sh /workspace/scripts/test-failclosed-netns.sh /dist
  exit 0
fi

[ "$(id -u)" = 0 ] || { echo 'root is required in the disposable environment' >&2; exit 2; }
[ -x /rpx ] || { echo 'mount a real Linux rpx binary at /rpx' >&2; exit 2; }
dist=$host_dist
for tool in ip iptables ip6tables ipset python sysctl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing required tool: $tool" >&2; exit 2; }
done

WORK=/tmp/rpx-failclosed.$$
FIXTURE=$WORK/fixture.py
HITS=$WORK/upstream.hits
INIT=/opt/etc/init.d/S99rpx
RULES=/opt/etc/rpx/rpx-rules.sh
HOOK=/opt/etc/ndm/netfilter.d/50-rpx.sh
SUPERVISOR=/opt/etc/rpx/rpx-supervise.sh
CONF=/opt/etc/rpx/rpx.conf
ROUTE=/opt/etc/rpx/rules.txt
ENV_FILE=/opt/etc/rpx/rpx.env
STATUS=/opt/var/lib/rpx/lifecycle.status
SNAPSHOT=/opt/var/lib/rpx/policy.last-good
RECOVERY=/opt/var/lib/rpx/policy.recovery
LOG=/opt/var/log/rpx.log
UP4=198.51.100.2
UP4_ALT=198.51.100.3
UP4_MATCH=203.0.113.4
UP6=2001:db8:2::2
UP6_ALT=2001:db8:2::3
UP6_MATCH=2001:db8:2::4
POLICY4=192.0.2.10
POLICY6=2001:db8:1::10
NONPOLICY4=192.0.2.20
NONPOLICY6=2001:db8:1::20
ROUTER4=192.0.2.1
ROUTER6=2001:db8:1::1
WAN_ROUTER4=198.51.100.1
WAN_ROUTER6=2001:db8:2::1
PORT=18080
ADMIN_PORT=19090
UPSTREAM_PID=
ROOT_ADMIN_PID=
LAN_ADMIN_PID=
REMOVED=0

mkdir -p "$WORK" /opt/sbin /opt/etc/init.d /opt/etc/rpx \
  /opt/etc/ndm/netfilter.d /opt/var/run /opt/var/log /opt/var/lib/rpx
chmod 700 /opt/var/lib/rpx
cp /rpx /opt/sbin/rpx
cp "$dist/S99rpx" "$INIT"
cp "$dist/rpx-rules.sh" "$RULES"
cp "$dist/rpx-supervise.sh" "$SUPERVISOR"
cp "$dist/rpx-lock.sh" /opt/etc/rpx/rpx-lock.sh
cp "$dist/50-rpx.sh" "$HOOK"
cp "$dist/ipk/first-run.sh" /opt/etc/rpx/first-run.sh
cp "$dist/ipk/postinst" "$WORK/postinst"
cp "$dist/ipk/prerm" "$WORK/prerm"
cp "$dist/ipk/postrm" "$WORK/postrm"
chmod 755 /opt/sbin/rpx "$INIT" "$RULES" "$SUPERVISOR" "$HOOK" /opt/etc/rpx/first-run.sh

cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '\nFAILURE DIAGNOSTICS (status, daemon log, policy counters)\n' >&2
    [ ! -r "$STATUS" ] || cat "$STATUS" >&2
    [ ! -r "$LOG" ] || tail -n 80 "$LOG" >&2
    [ ! -r "$WORK/upstream.log" ] || cat "$WORK/upstream.log" >&2
    ip -6 addr show >&2 2>/dev/null || :
    ip -6 route show >&2 2>/dev/null || :
    for ns in policy nonpolicy upstream; do
      ip netns exec "$ns" ip -6 addr show >&2 2>/dev/null || :
      ip netns exec "$ns" ip -6 route show >&2 2>/dev/null || :
    done
    iptables -t mangle -L RPX -vxn >&2 2>/dev/null || :
    ip6tables -t mangle -L RPX -vxn >&2 2>/dev/null || :
    iptables -t filter -L RPX_GUARD -vxn >&2 2>/dev/null || :
    ip6tables -t filter -L RPX_GUARD -vxn >&2 2>/dev/null || :
  fi
  if [ "$REMOVED" != 1 ]; then
    "$INIT" stop >/dev/null 2>&1 || :
  fi
  for pid in "$UPSTREAM_PID" "$ROOT_ADMIN_PID" "$LAN_ADMIN_PID"; do
    case $pid in ''|*[!0-9]*) ;; *) kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || : ;; esac
  done
  ip netns del policy 2>/dev/null || :
  ip netns del nonpolicy 2>/dev/null || :
  ip netns del upstream 2>/dev/null || :
  ip link del br0 2>/dev/null || :
  ip link del wan 2>/dev/null || :
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

cat > "$FIXTURE" <<'PY'
import argparse
import socket
import socketserver
import struct
import sys
import threading
import time
from pathlib import Path

parser = argparse.ArgumentParser()
sub = parser.add_subparsers(dest="command", required=True)
serve = sub.add_parser("serve-upstream")
serve.add_argument("ready")
serve.add_argument("hits")
admin = sub.add_parser("serve-admin")
admin.add_argument("ready")
admin.add_argument("addresses", nargs="+")
probe = sub.add_parser("probe")
probe.add_argument("kind", choices=["tcp", "udp", "dns-udp", "dns-tcp"])
probe.add_argument("host")
probe.add_argument("port", type=int)
probe.add_argument("payload")
probe.add_argument("--expect", choices=["ok", "fail"], default="ok")
probe.add_argument("--local")
probe.add_argument("--peer")
probe.add_argument("--timeout", type=float, default=2.0)
args = parser.parse_args()


def endpoint(text):
    host, port = text.rsplit(":", 1)
    return host, int(port)


def record(path, lock, fields):
    line = "|".join(str(field) for field in fields)
    with lock, Path(path).open("a", encoding="utf-8") as stream:
        stream.write(line + "\n")


def dns_query(payload):
    ident = struct.pack("!H", sum(payload.encode()) & 0xffff)
    name = b"blocked.test" if payload.startswith("block") else b"allowed.test"
    question = b"".join(bytes([len(label)]) + label for label in name.split(b"."))
    return ident + bytes.fromhex("01000001000000000000") + question + b"\x00\x01\x00\x01"


def dns_reply(packet):
    answer = bytes.fromhex("c00c000100010000003c0004cb007107")
    return packet[:2] + bytes.fromhex("81800001000100000000") + packet[12:] + answer


def dns_check(packet, query):
    assert len(packet) > 12, packet
    assert packet[:2] == query[:2], (packet, query)
    assert packet[6:8] == b"\x00\x01", packet
    assert packet[-4:] == bytes([203, 0, 113, 7]), packet


def request(kind, host, port, payload, timeout):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    address = (host, port)
    if kind == "tcp":
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(address)
        except OSError as error:
            sock.close()
            raise OSError(f"TCP connect: {error}") from error
        with sock:
            try:
                sock.sendall(payload.encode())
                sock.shutdown(socket.SHUT_WR)
            except OSError as error:
                raise OSError(f"TCP send: {error}") from error
            chunks = []
            try:
                while True:
                    chunk = sock.recv(256)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except OSError as error:
                raise OSError(f"TCP receive: {error}") from error
            return b"".join(chunks)
    if kind == "udp":
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect(address)
            sock.send(payload.encode())
            return sock.recv(512)
    query = dns_query(payload)
    if kind == "dns-udp":
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect(address)
            sock.send(query)
            reply = sock.recv(512)
    else:
        with socket.create_connection(address, timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", len(query)) + query)
            header = sock.recv(2)
            if len(header) != 2:
                raise OSError("short DNS TCP header")
            length = struct.unpack("!H", header)[0]
            reply = b""
            while len(reply) < length:
                chunk = sock.recv(length - len(reply))
                if not chunk:
                    raise OSError("short DNS TCP response")
                reply += chunk
    dns_check(reply, query)
    return reply


def run_probe():
    try:
        reply = request(args.kind, args.host, args.port, args.payload, args.timeout)
    except (OSError, TimeoutError) as error:
        if args.expect == "fail":
            print(f"blocked {args.kind} {args.host}:{args.port}: {type(error).__name__}")
            return 0
        print(f"expected {args.kind} {args.host}:{args.port} to succeed: {error}", file=sys.stderr)
        return 1
    if args.expect == "fail":
        print(f"closed-path probe unexpectedly received {reply!r}", file=sys.stderr)
        return 1
    if args.kind.startswith("dns"):
        print(f"dns ok {args.host}:{args.port}")
        return 0
    try:
        tag, local, port, peer, payload = reply.decode().split("|", 4)
        expected_tag = args.kind.upper()
        assert tag == expected_tag, reply
        assert int(port) == args.port, reply
        assert payload == args.payload, reply
        if args.local is not None:
            assert local == args.local, (local, args.local)
        if args.peer is not None:
            assert peer == args.peer, (peer, args.peer)
    except (ValueError, AssertionError, UnicodeDecodeError) as error:
        print(f"bad direct/original-destination reply {reply!r}: {error}", file=sys.stderr)
        return 1
    print(f"{tag} ok original={local}:{port} peer={peer} payload={payload}")
    return 0


def make_tcp(host, port, callback):
    class Server(socketserver.ThreadingTCPServer):
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        allow_reuse_address = True
        daemon_threads = True

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            callback(self.request)

    return Server((host, port), Handler)


def serve_upstream():
    lock = threading.Lock()
    servers = []
    threads = []

    def tcp_handler(sock):
        data = sock.recv(256)
        if not data:
            return
        local_ip, local_port = sock.getsockname()[:2]
        peer_ip = sock.getpeername()[0]
        if local_port == 53:
            if len(data) < 2:
                return
            # TCP DNS carries a two-byte length prefix.
            query = data[2:] if data[:2] != b"\x01\x00" and len(data) > 2 else data
            reply = dns_reply(query)
            sock.sendall(struct.pack("!H", len(reply)) + reply)
            record(args.hits, lock, ["DNS-TCP", local_ip, local_port, peer_ip, query[:2].hex()])
        else:
            sock.sendall(f"TCP|{local_ip}|{local_port}|{peer_ip}|".encode() + data)
            record(args.hits, lock, ["TCP", local_ip, local_port, peer_ip, data.hex()])

    for host in [args_v4, args_v4_alt, args_v6, args_v6_alt, args_v4_match, args_v6_match]:
        server = make_tcp(host, PORT_NUMBER, tcp_handler)
        servers.append(server)
        threads.append(threading.Thread(target=server.serve_forever, daemon=True))
    # A separate real DNS upstream makes silent provider/external DNS visible.
    for host in [args_v4, args_v6]:
        server = make_tcp(host, 53, tcp_handler)
        servers.append(server)
        threads.append(threading.Thread(target=server.serve_forever, daemon=True))
    for thread in threads:
        thread.start()

    def udp_server(sock, dns=False):
        with sock:
            while True:
                data, peer = sock.recvfrom(512)
                local_ip, local_port = sock.getsockname()[:2]
                if dns:
                    sock.sendto(dns_reply(data), peer)
                    record(args.hits, lock, ["DNS-UDP", local_ip, local_port, peer[0], data[:2].hex()])
                else:
                    sock.sendto(f"UDP|{local_ip}|{local_port}|{peer[0]}|".encode() + data, peer)
                    record(args.hits, lock, ["UDP", local_ip, local_port, peer[0], data.hex()])

    # Bind synchronously so the readiness file cannot precede a UDP listener.
    udp_endpoints = [(host, PORT_NUMBER, False) for host in [args_v4, args_v4_alt, args_v6, args_v6_alt, args_v4_match, args_v6_match]]
    udp_endpoints += [(host, 53, True) for host in [args_v4, args_v6]]
    for host, port, is_dns in udp_endpoints:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind((host, port))
        thread = threading.Thread(target=udp_server, args=(sock, is_dns), daemon=True)
        threads.append(thread)
        thread.start()
    Path(args.ready).touch()
    while True:
        time.sleep(3600)


def serve_admin():
    servers = []
    for text in args.addresses:
        host, port = endpoint(text)

        def handler(sock):
            data = sock.recv(64)
            local_ip, local_port = sock.getsockname()[:2]
            peer_ip = sock.getpeername()[0]
            sock.sendall(f"TCP|{local_ip}|{local_port}|{peer_ip}|".encode() + data)

        server = make_tcp(host, port, handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    Path(args.ready).touch()
    while True:
        time.sleep(3600)


# Constants are injected only into this disposable fixture, not production code.
args_v4 = "198.51.100.2"
args_v4_alt = "198.51.100.3"
args_v4_match = "203.0.113.4"
args_v6 = "2001:db8:2::2"
args_v6_alt = "2001:db8:2::3"
args_v6_match = "2001:db8:2::4"
PORT_NUMBER = 18080
if args.command == "serve-upstream":
    serve_upstream()
elif args.command == "serve-admin":
    serve_admin()
else:
    raise SystemExit(run_probe())
PY

wait_file() {
  wf_path=$1
  wf_name=$2
  wf_n=0
  while [ ! -e "$wf_path" ]; do
    wf_n=$((wf_n + 1))
    [ "$wf_n" -lt 500 ] || { echo "timed out waiting for $wf_name" >&2; return 1; }
    sleep 0.01
  done
}

probe() {
  p_ns=$1
  shift
  ip netns exec "$p_ns" python "$FIXTURE" probe "$@"
}

warm_path() {
  wp_ns=$1
  wp_host=$2
  wp_peer=$3
  wp_n=0
  until probe "$wp_ns" tcp "$wp_host" "$PORT" warm --expect ok --local "$wp_host" --peer "$wp_peer" --timeout 0.5 > "$WORK/warm.log" 2>&1; do
    wp_n=$((wp_n + 1))
    [ "$wp_n" -lt 20 ] || { cat "$WORK/warm.log" >&2; echo "IPv6 path did not become ready in $wp_ns" >&2; return 1; }
    sleep 0.05
  done
  cat "$WORK/warm.log"
}

packet_total() {
  pt_tool=$1
  pt_table=$2
  pt_chain=$3
  pt_target=$4
  pt_proto=${5:-}
  "$pt_tool" -t "$pt_table" -L "$pt_chain" -vxn | awk -v target="$pt_target" -v proto="$pt_proto" '
    $3 == target && (proto == "" || $4 == proto) { total += $1 }
    END { print total + 0 }
  '
}

require_packets() {
  rp_tool=$1
  rp_table=$2
  rp_chain=$3
  rp_target=$4
  rp_proto=$5
  rp_min=$6
  rp_actual=$(packet_total "$rp_tool" "$rp_table" "$rp_chain" "$rp_target" "$rp_proto")
  [ "$rp_actual" -ge "$rp_min" ] || {
    echo "expected at least $rp_min $rp_proto $rp_target packets in $rp_tool/$rp_table/$rp_chain, got $rp_actual" >&2
    return 1
  }
}

hit_count() {
  if [ -f "$HITS" ]; then wc -l < "$HITS"; else printf '0\n'; fi
}

status_has() {
  grep -F "$1" "$STATUS" >/dev/null
}

expect_status() {
  es_state=$1
  es_reason=$2
  es_live=$3
  status_has "state=$es_state" || { echo "missing state=$es_state" >&2; return 1; }
  status_has "reason=$es_reason" || { echo "missing reason=$es_reason" >&2; return 1; }
  if "$INIT" status > "$WORK/status.out" 2>&1; then es_rc=0; else es_rc=$?; fi
  [ "$es_rc" -eq "$es_live" ] || {
    echo "unexpected status rc=$es_rc for $es_state/$es_reason (wanted $es_live)" >&2
    cat "$WORK/status.out" >&2
    return 1
  }
  grep -F "state=$es_state reason=$es_reason" "$WORK/status.out" >/dev/null
  [ "$(stat -c %a "$STATUS")" = 600 ]
  [ "$(wc -c < "$STATUS")" -le 512 ]
}

assert_foreign() {
  iptables -t filter -C FORWARD -s "$NONPOLICY4" -j FOREIGN_SENTINEL
  ip6tables -t filter -C FORWARD -s "$NONPOLICY6" -j FOREIGN_SENTINEL
  iptables -t filter -C FOREIGN_SENTINEL -j RETURN
  ip6tables -t filter -C FOREIGN_SENTINEL -j RETURN
  ipset list foreign_sentinel >/dev/null
  ip -4 rule show | grep -F 'fwmark 0x77' | grep -F 'lookup 77' >/dev/null
  ip -6 rule show | grep -F 'fwmark 0x77' | grep -F 'lookup 77' >/dev/null
  ip -4 route show table 77 | grep -F 'blackhole 203.0.113.0/24' >/dev/null
  ip -6 route show table 77 | grep -F 'blackhole 2001:db8:77::/64' >/dev/null
}

assert_guards() {
  for tool in iptables ip6tables; do
    "$tool" -t filter -C FORWARD -i br0 -j RPX_GUARD
    "$tool" -t filter -C INPUT -i br0 -j RPX_DNS_GUARD
  done
  ipset list rpx_policy4 >/dev/null
  ipset list rpx_policy6 >/dev/null
}

assert_no_interception() {
  for tool in iptables ip6tables; do
    if "$tool" -t mangle -L RPX >/dev/null 2>&1; then echo "$tool stale RPX mangle chain" >&2; return 1; fi
    if "$tool" -t nat -L RPX_POLICY_NAT >/dev/null 2>&1; then echo "$tool stale policy NAT chain" >&2; return 1; fi
  done
  if ip -4 rule show | grep -F 'fwmark 0x5a' | grep -F 'lookup 90' >/dev/null; then return 1; fi
  if ip -6 rule show | grep -F 'fwmark 0x5a' | grep -F 'lookup 90' >/dev/null; then return 1; fi
}

assert_recovery() {
  probe policy tcp "$ROUTER4" "$ADMIN_PORT" admin4 --expect ok --local "$ROUTER4" --peer "$POLICY4"
  probe policy tcp "$ROUTER6" "$ADMIN_PORT" admin6 --expect ok --local "$ROUTER6" --peer "$POLICY6"
  probe policy tcp "$NONPOLICY4" "$ADMIN_PORT" lan4 --expect ok --local "$NONPOLICY4" --peer "$POLICY4"
}

assert_nonpolicy() {
  probe nonpolicy tcp "$UP4" "$PORT" np4t --expect ok --local "$UP4" --peer "$NONPOLICY4"
  probe nonpolicy udp "$UP4" "$PORT" np4u --expect ok --local "$UP4" --peer "$NONPOLICY4"
  probe nonpolicy tcp "$UP6" "$PORT" np6t --expect ok --local "$UP6" --peer "$NONPOLICY6"
  probe nonpolicy udp "$UP6" "$PORT" np6u --expect ok --local "$UP6" --peer "$NONPOLICY6"
  probe nonpolicy dns-udp "$UP4" 53 allow4 --expect ok
  probe nonpolicy dns-udp "$UP6" 53 allow6 --expect ok
  assert_foreign
}

assert_closed() {
  ac_label=$1
  ac_state=$2
  ac_reason=$3
  printf '\n[%s] proving policy closure, recovery and non-policy survival\n' "$ac_label"
  expect_status "$ac_state" "$ac_reason" 1
  assert_guards
  assert_no_interception
  ac_before=$(hit_count)
  probe policy tcp "$UP4" "$PORT" block4t --expect fail
  probe policy udp "$UP4" "$PORT" block4u --expect fail
  probe policy tcp "$UP6" "$PORT" block6t --expect fail
  probe policy udp "$UP6" "$PORT" block6u --expect fail
  probe policy dns-udp "$UP4" 53 block4d --expect fail
  probe policy dns-udp "$UP6" 53 block6d --expect fail
  probe policy dns-tcp "$UP4" 53 block4D --expect fail
  probe policy dns-udp "$ROUTER4" 53 block4r --expect fail
  probe policy dns-udp "$ROUTER6" 53 block6r --expect fail
  ac_after=$(hit_count)
  [ "$ac_before" = "$ac_after" ] || { echo "$ac_label: blocked policy traffic reached an upstream" >&2; return 1; }
  require_packets iptables filter RPX_GUARD REJECT '' 1
  require_packets ip6tables filter RPX_GUARD REJECT '' 1
  require_packets iptables filter RPX_DNS_GUARD REJECT '' 1
  require_packets ip6tables filter RPX_DNS_GUARD REJECT '' 1
  grep -F 'guard=installed' "$WORK/status.out" >/dev/null
  grep -F 'Chain RPX_GUARD' "$WORK/status.out" >/dev/null
  assert_recovery
  assert_nonpolicy
}

assert_direct() {
  ad_ns=$1
  ad_peer4=$2
  ad_peer6=$3
  ad_tag=$4
  probe "$ad_ns" tcp "$UP4" "$PORT" "${ad_tag}4t" --expect ok --local "$UP4" --peer "$ad_peer4"
  probe "$ad_ns" udp "$UP4" "$PORT" "${ad_tag}4u" --expect ok --local "$UP4" --peer "$ad_peer4"
  probe "$ad_ns" tcp "$UP6" "$PORT" "${ad_tag}6t" --expect ok --local "$UP6" --peer "$ad_peer6"
  probe "$ad_ns" udp "$UP6" "$PORT" "${ad_tag}6u" --expect ok --local "$UP6" --peer "$ad_peer6"
}

write_env() {
  we_allow=$1
  cat > "$ENV_FILE" <<EOF
POLICY_SRCS="$POLICY4/32 $POLICY6/128"
LAN_IF=br0
TPROXY_PORT=12399
TPROXY_UDP_PORT=12346
FAKE_NET=198.18.0.0/16
MARK=0x5a
TABLE=90
RULE_PRIORITY=90
ALLOW_REDIRECT=$we_allow
DNS_REDIRECT=0
DNS_PORT=5300
LOCAL_DESTS4="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 192.0.2.0/24 169.254.0.0/16 224.0.0.0/4"
LOCAL_DESTS6="fc00::/7 fe80::/10 ff00::/8 2001:db8:1::/64"
EOF
}

write_valid_config() {
  cat > "$CONF" <<'CONF'
mode copy
tproxy [::]:0
tproxy-udp [::]:0
routing-mark 0x40000000
rules /opt/etc/rpx/rules.txt
CONF
}

write_initial_route() {
  cat > "$ROUTE" <<'ROUTE'
IP-CIDR,198.51.100.3/32,REJECT
IP-CIDR,198.51.100.0/24,DIRECT
IP-CIDR6,2001:db8:2::/64,DIRECT
MATCH,REJECT
ROUTE
}

write_reordered_route() {
  cat > "$ROUTE" <<'ROUTE'
IP-CIDR,198.51.100.0/24,DIRECT
IP-CIDR,198.51.100.3/32,REJECT
IP-CIDR6,2001:db8:2::/64,DIRECT
MATCH,REJECT
ROUTE
}

wait_log() {
  wl_text=$1
  wl_n=0
  while ! grep -F "$wl_text" "$LOG" >/dev/null 2>&1; do
    wl_n=$((wl_n + 1))
    [ "$wl_n" -lt 100 ] || { echo "log did not contain: $wl_text" >&2; return 1; }
    sleep 0.1
  done
}

wait_crash() {
  wc_n=0
  while ! status_has 'state=failed' || ! status_has 'reason=daemon-exited'; do
    wc_n=$((wc_n + 1))
    [ "$wc_n" -lt 100 ] || { echo 'supervisor did not persist daemon-exited' >&2; return 1; }
    sleep 0.1
  done
}

# Disposable router topology: two LAN clients, one controlled dual-stack WAN.
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
ip link add br0 type bridge
ip addr add "$ROUTER4/24" dev br0
ip -6 addr add "$ROUTER6/64" dev br0 nodad
ip netns add policy
ip netns add nonpolicy
ip netns add upstream
ip link add wan type veth peer name eth0 netns upstream
ip link add policy0 type veth peer name eth0 netns policy
ip link add nonpolicy0 type veth peer name eth0 netns nonpolicy
ip link set policy0 master br0 up
ip link set nonpolicy0 master br0 up
ip link set br0 up
ip addr add "$WAN_ROUTER4/24" dev wan
ip -6 addr add "$WAN_ROUTER6/64" dev wan nodad
ip link set wan up
ip route add 203.0.113.0/24 dev wan
ip -n upstream addr add "$UP4/24" dev eth0
ip -n upstream addr add "$UP4_ALT/24" dev eth0
ip -n upstream addr add "$UP4_MATCH/24" dev eth0
ip -n upstream -6 addr add "$UP6/64" dev eth0 nodad
ip -n upstream -6 addr add "$UP6_ALT/64" dev eth0 nodad
ip -n upstream -6 addr add "$UP6_MATCH/64" dev eth0 nodad
ip -n upstream link set lo up
ip -n upstream link set eth0 up
ip -n upstream route add default via "$WAN_ROUTER4"
ip -n upstream -6 route add default via "$WAN_ROUTER6"
ip -n policy addr add "$POLICY4/24" dev eth0
ip -n policy -6 addr add "$POLICY6/64" dev eth0 nodad
ip -n policy link set lo up
ip -n policy link set eth0 up
ip -n policy route add default via "$ROUTER4"
ip -n policy -6 route add default via "$ROUTER6"
ip -n nonpolicy addr add "$NONPOLICY4/24" dev eth0
ip -n nonpolicy -6 addr add "$NONPOLICY6/64" dev eth0 nodad
ip -n nonpolicy link set lo up
ip -n nonpolicy link set eth0 up
ip -n nonpolicy route add default via "$ROUTER4"
ip -n nonpolicy -6 route add default via "$ROUTER6"
iptables -P FORWARD ACCEPT
ip6tables -P FORWARD ACCEPT

# Foreign objects are never valid cleanup targets and survive every transition.
for tool in iptables ip6tables; do
  "$tool" -N FOREIGN_SENTINEL
  "$tool" -A FOREIGN_SENTINEL -j RETURN
done
iptables -I FORWARD 1 -s "$NONPOLICY4" -j FOREIGN_SENTINEL
ip6tables -I FORWARD 1 -s "$NONPOLICY6" -j FOREIGN_SENTINEL
ipset create foreign_sentinel hash:ip
ip -4 rule add fwmark 0x77 lookup 77 priority 77
ip -6 rule add fwmark 0x77 lookup 77 priority 77
ip -4 route add blackhole 203.0.113.0/24 table 77
ip -6 route add blackhole 2001:db8:77::/64 table 77

ip netns exec upstream python "$FIXTURE" serve-upstream "$WORK/upstream.ready" "$HITS" > "$WORK/upstream.log" 2>&1 &
UPSTREAM_PID=$!
python "$FIXTURE" serve-admin "$WORK/admin.ready" "$ROUTER4:$ADMIN_PORT" "$ROUTER6:$ADMIN_PORT" > "$WORK/admin.log" 2>&1 &
ROOT_ADMIN_PID=$!
ip netns exec nonpolicy python "$FIXTURE" serve-admin "$WORK/lan-admin.ready" "$NONPOLICY4:$ADMIN_PORT" "$NONPOLICY6:$ADMIN_PORT" > "$WORK/lan-admin.log" 2>&1 &
LAN_ADMIN_PID=$!
wait_file "$WORK/upstream.ready" upstreams
wait_file "$WORK/admin.ready" router-admin
wait_file "$WORK/lan-admin.ready" LAN-admin

export START_TIMEOUT=6 STOP_TIMEOUT=2 LOCK_ATTEMPTS=5
write_env 0
write_valid_config
write_initial_route
printf '%s\n' 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef > /opt/etc/rpx/admin.token
chmod 600 /opt/etc/rpx/admin.token

# Baseline proves that later closed-path failures are caused by rpx protection.
printf '\n[baseline] direct external paths are usable before protection\n'
# Warm both first-contact IPv6 forwarding paths; neighbor discovery can otherwise
# consume a short initial TCP timeout even though routes/listeners are ready.
warm_path policy "$UP6" "$POLICY6"
warm_path nonpolicy "$UP6" "$NONPOLICY6"
assert_direct policy "$POLICY4" "$POLICY6" base
assert_nonpolicy
assert_recovery

# Malformed config cannot create a listener; the production guard is already closed.
printf 'not-a-real-rpx-key value\n' > "$CONF"
rm -f "$SNAPSHOT" "$RECOVERY" "$STATUS"
if "$INIT" start; then echo 'invalid config unexpectedly started' >&2; exit 1; fi
assert_closed invalid-config failed config-invalid
[ ! -e /opt/var/run/rpx.pid ]
[ ! -e /opt/var/run/rpx.interception ]

# Valid production start and positive full TPROXY proof.
write_valid_config
write_initial_route
"$INIT" start
expect_status running operator-start 0
status_has 'backend=tproxy'
status_has 'udp=active'
[ -s "$SNAPSHOT" ]
[ ! -e "$RECOVERY" ]
assert_direct policy "$WAN_ROUTER4" "$WAN_ROUTER6" tproxy
require_packets iptables mangle RPX TPROXY tcp 1
require_packets iptables mangle RPX TPROXY udp 1
require_packets ip6tables mangle RPX TPROXY tcp 1
require_packets ip6tables mangle RPX TPROXY udp 1
assert_nonpolicy
assert_recovery

# The first production mangle rule excludes marked daemon egress. DIRECT replies
# below must still succeed; test-outbound-netns.sh additionally inspects fwmark
# with ss and catches unmarked OUTPUT reinjection through RPX_REDIRECT.
iptables -t mangle -C RPX -m mark --mark 0x40000000 -j RETURN
ip6tables -t mangle -C RPX -m mark --mark 0x40000000 -j RETURN
assert_direct policy "$WAN_ROUTER4" "$WAN_ROUTER6" mark

# Ordered overlap: specific REJECT initially precedes broad DIRECT, so .3 is
# rejected while .2 is DIRECT. Reordering broad DIRECT first makes .3 DIRECT too.
# MATCH,REJECT independently closes otherwise unmatched .4.
reject_before=$(hit_count)
reject_packets=$(packet_total iptables mangle RPX TPROXY tcp)
probe policy tcp "$UP4_ALT" "$PORT" initial3 --expect fail
probe policy udp "$UP4_ALT" "$PORT" initial3u --expect fail
[ "$(hit_count)" = "$reject_before" ]
[ "$(packet_total iptables mangle RPX TPROXY tcp)" -gt "$reject_packets" ]
match_before=$(hit_count)
match_packets=$(packet_total iptables mangle RPX TPROXY tcp)
probe policy tcp "$UP4_MATCH" "$PORT" match4 --expect fail
probe policy udp "$UP4_MATCH" "$PORT" match4u --expect fail
[ "$(hit_count)" = "$match_before" ]
[ "$(packet_total iptables mangle RPX TPROXY tcp)" -gt "$match_packets" ]
write_reordered_route
kill -HUP "$(cat /opt/var/run/rpx.pid)"
wait_log 'reload: 4 rules'
probe policy tcp "$UP4" "$PORT" reorder2 --expect ok --local "$UP4" --peer "$WAN_ROUTER4"
probe policy udp "$UP4" "$PORT" reorder2u --expect ok --local "$UP4" --peer "$WAN_ROUTER4"
probe policy tcp "$UP4_ALT" "$PORT" reorder3 --expect ok --local "$UP4_ALT" --peer "$WAN_ROUTER4"
probe policy udp "$UP4_ALT" "$PORT" reorder3u --expect ok --local "$UP4_ALT" --peer "$WAN_ROUTER4"

# Direct SIGHUP deliberately retains the active router and LKG on invalid input.
cp "$SNAPSHOT" "$WORK/snapshot.before-invalid"
printf 'MATCH,RELOAD-SECRET-ACTION\n' > "$ROUTE"
kill -HUP "$(cat /opt/var/run/rpx.pid)"
wait_log 'reload failed, keeping previous rules:'
cmp "$SNAPSHOT" "$WORK/snapshot.before-invalid"
probe policy tcp "$UP4" "$PORT" invalid2 --expect ok --local "$UP4" --peer "$WAN_ROUTER4"
probe policy tcp "$UP4_ALT" "$PORT" invalid3 --expect ok --local "$UP4_ALT" --peer "$WAN_ROUTER4"
if grep -F 'RELOAD-SECRET-ACTION' "$LOG" "$STATUS" >/dev/null; then echo 'invalid route content leaked' >&2; exit 1; fi
write_reordered_route

# Live mangle/filter/netfilter.d rebuilds restore actual interception and guards.
iptables -t mangle -F RPX
ip6tables -t mangle -F RPX
type=iptables table=mangle sh "$HOOK"
type=ip6tables table=mangle sh "$HOOK"
iptables -t filter -F RPX_GUARD
ip6tables -t filter -F RPX_GUARD
type=iptables table=filter sh "$HOOK"
type=ip6tables table=filter sh "$HOOK"
type=iptables table=nat sh "$HOOK"
type=ip6tables table=nat sh "$HOOK"
assert_direct policy "$WAN_ROUTER4" "$WAN_ROUTER6" restored
assert_guards

# Operator stop and stopped netfilter events retain concrete closed guards.
"$INIT" stop
assert_closed requested-stop stopped operator-stop
cp "$STATUS" "$WORK/status.stopped"
iptables -t filter -F RPX_GUARD
ip6tables -t filter -F RPX_GUARD
# Simulate an NDM table snapshot saved before stop and replayed afterward.
iptables -t mangle -N RPX_POLICY_HOOK
iptables -t mangle -N RPX
iptables -t mangle -A RPX_POLICY_HOOK -j RPX
iptables -t mangle -I PREROUTING 1 -i br0 -j RPX_POLICY_HOOK
type=iptables table=filter sh "$HOOK"
type=ip6tables table=mangle sh "$HOOK"
type=iptables table=nat sh "$HOOK"
cmp "$STATUS" "$WORK/status.stopped"
assert_closed stopped-netfilter stopped operator-stop

# SIGKILL is detected by the real supervisor, then restart gets a new generation.
"$INIT" start
old_generation=$(cat /opt/var/run/rpx.generation)
old_supervisor=$(cat /opt/var/run/rpx.supervisor.pid)
kill -KILL "$(cat /opt/var/run/rpx.pid)"
wait_crash
assert_closed daemon-crash failed daemon-exited
[ ! -e /opt/var/run/rpx.pid ]
"$INIT" restart
expect_status running operator-start 0
new_generation=$(cat /opt/var/run/rpx.generation)
[ "$new_generation" -gt "$old_generation" ]
current_daemon=$(cat /opt/var/run/rpx.pid)
sh "$SUPERVISOR" "$old_generation" "$CONF" auto 1 > "$WORK/stale-supervisor.log" 2>&1
[ "$(cat /opt/var/run/rpx.pid)" = "$current_daemon" ]
[ "$(cat /opt/var/run/rpx.generation)" = "$new_generation" ]
kill -0 "$current_daemon"
[ "$old_supervisor" != "$(cat /opt/var/run/rpx.supervisor.pid)" ]
assert_direct policy "$WAN_ROUTER4" "$WAN_ROUTER6" restart
"$INIT" stop
expect_status stopped operator-stop 1

# A good LKG recovers after active-route corruption with a sanitized marker.
printf 'MATCH,CORRUPT-SECRET-ACTION\n' > "$ROUTE"
"$INIT" start
expect_status running policy-recovered 0
status_has 'recovery=recovered'
grep -F '"state":"recovered"' "$RECOVERY" >/dev/null
grep -F '"reason":"active-route-invalid"' "$RECOVERY" >/dev/null
probe policy tcp "$UP4_ALT" "$PORT" recovered3 --expect ok --local "$UP4_ALT" --peer "$WAN_ROUTER4"
probe policy tcp "$UP4" "$PORT" recovered2 --expect ok --local "$UP4" --peer "$WAN_ROUTER4"
if grep -F 'CORRUPT-SECRET-ACTION' "$LOG" "$STATUS" "$RECOVERY" >/dev/null; then echo 'recovery route content leaked' >&2; exit 1; fi
"$INIT" stop

# With neither active nor LKG route there is no listener and no external path.
rm -f "$ROUTE" "$SNAPSHOT" "$RECOVERY"
if "$INIT" start; then echo 'missing active+LKG unexpectedly started' >&2; exit 1; fi
assert_closed no-lkg failed policy-unrecovered
[ ! -e /opt/var/run/rpx.pid ]
write_reordered_route
"$INIT" start
expect_status running operator-start 0
[ -s "$SNAPSHOT" ]
[ ! -e "$RECOVERY" ]

# Running and stopped maintainer-script upgrades preserve config/token/LKG and
# stopped intent. Neither path removes protection or the durable status record.
cp "$CONF" "$WORK/conf.before-upgrade"
cp /opt/etc/rpx/admin.token "$WORK/token.before-upgrade"
cp "$SNAPSHOT" "$WORK/snapshot.before-upgrade"
sh "$WORK/prerm" upgrade
assert_guards
PKG_UPGRADE=1 sh "$WORK/postrm" upgrade
PKG_UPGRADE=1 sh "$WORK/postinst"
expect_status running operator-start 0
cmp "$CONF" "$WORK/conf.before-upgrade"
cmp /opt/etc/rpx/admin.token "$WORK/token.before-upgrade"
cmp "$SNAPSHOT" "$WORK/snapshot.before-upgrade"
assert_guards
assert_direct policy "$WAN_ROUTER4" "$WAN_ROUTER6" upgraded
"$INIT" stop
sh "$WORK/prerm" upgrade
PKG_UPGRADE=1 sh "$WORK/postrm" upgrade
PKG_UPGRADE=1 sh "$WORK/postinst"
assert_closed stopped-upgrade stopped operator-stop
cmp "$CONF" "$WORK/conf.before-upgrade"
cmp /opt/etc/rpx/admin.token "$WORK/token.before-upgrade"
cmp "$SNAPSHOT" "$WORK/snapshot.before-upgrade"

# Simulate loss of IPv4 TPROXY support without changing any production rule.
# The dual-stack probe selects REDIRECT; default policy refuses it fail-closed.
REAL_IPTABLES=$(command -v iptables)
export REAL_IPTABLES
mkdir "$WORK/no-tproxy"
cat > "$WORK/no-tproxy/iptables" <<'WRAPPER'
#!/bin/sh
for arg in "$@"; do
  [ "$arg" != TPROXY ] || exit 1
done
exec "$REAL_IPTABLES" "$@"
WRAPPER
chmod 755 "$WORK/no-tproxy/iptables"
OLD_PATH=$PATH
PATH="$WORK/no-tproxy:$PATH"
export PATH
write_env 0
if "$INIT" start; then echo 'non-opted-in REDIRECT unexpectedly started' >&2; exit 1; fi
assert_closed redirect-refused failed rules-up-failed

# Explicit REDIRECT is visibly degraded: TCP works in both families, UDP and
# unapproved DNS reject, and live NAT/filter events restore those exact semantics.
write_env 1
"$INIT" start
expect_status degraded redirect-tcp-only 0
status_has 'backend=redirect'
status_has 'udp=unavailable'
probe policy tcp "$UP4_ALT" "$PORT" redir4 --expect ok --local "$UP4_ALT" --peer "$WAN_ROUTER4"
probe policy tcp "$UP6" "$PORT" redir6 --expect ok --local "$UP6" --peer "$WAN_ROUTER6"
redir_before=$(hit_count)
probe policy udp "$UP4_ALT" "$PORT" redir4u --expect fail
probe policy udp "$UP6" "$PORT" redir6u --expect fail
probe policy dns-udp "$UP4" 53 redir4d --expect fail
[ "$(hit_count)" = "$redir_before" ]
require_packets iptables nat RPX_REDIRECT REDIRECT tcp 1
require_packets ip6tables nat RPX_REDIRECT REDIRECT tcp 1
require_packets iptables filter RPX_GUARD REJECT '' 1
require_packets ip6tables filter RPX_GUARD REJECT '' 1
assert_recovery
assert_nonpolicy
iptables -t nat -F RPX_REDIRECT
ip6tables -t nat -F RPX_REDIRECT
iptables -t nat -F RPX_POLICY_NAT
ip6tables -t nat -F RPX_POLICY_NAT
type=iptables table=nat sh "$HOOK"
type=ip6tables table=nat sh "$HOOK"
iptables -t filter -F RPX_GUARD
ip6tables -t filter -F RPX_GUARD
type=iptables table=filter sh "$HOOK"
type=ip6tables table=filter sh "$HOOK"
probe policy tcp "$UP4_ALT" "$PORT" redirrest4 --expect ok --local "$UP4_ALT" --peer "$WAN_ROUTER4"
probe policy tcp "$UP6" "$PORT" redirrest6 --expect ok --local "$UP6" --peer "$WAN_ROUTER6"
probe policy udp "$UP4_ALT" "$PORT" redirrest4u --expect fail
probe policy udp "$UP6" "$PORT" redirrest6u --expect fail
"$INIT" stop
assert_closed redirect-stop stopped operator-stop
PATH=$OLD_PATH
export PATH

# Only deliberate maintainer-script removal invokes uninstall. It restores the
# ordinary external path, clears lifecycle/recovery records and keeps sentinels.
sh "$WORK/prerm" remove
REMOVED=1
sleep 1
for tool in iptables ip6tables; do
  for spec in 'filter RPX_GUARD' 'filter RPX_DNS_GUARD' 'mangle RPX' 'nat RPX_POLICY_NAT'; do
    table=${spec%% *}
    chain=${spec#* }
    if "$tool" -t "$table" -L "$chain" >/dev/null 2>&1; then echo "$tool $table/$chain survived uninstall" >&2; exit 1; fi
  done
done
for set_name in rpx_policy4 rpx_policy6 rpc_proxy4 rpc_proxy6; do
  if ipset list "$set_name" >/dev/null 2>&1; then echo "$set_name survived uninstall" >&2; exit 1; fi
done
assert_no_interception
assert_direct policy "$POLICY4" "$POLICY6" removed
probe policy dns-udp "$UP4" 53 removed4d --expect ok
probe policy dns-udp "$UP6" 53 removed6d --expect ok
assert_nonpolicy
assert_recovery
PKG_UPGRADE=0 sh "$WORK/postrm" remove
for path in "$STATUS" "$SNAPSHOT" "$RECOVERY" /opt/var/run/rpx.generation /opt/var/run/rpx.pid /opt/var/run/rpx.supervisor.pid; do
  [ ! -e "$path" ] || { echo "removal left lifecycle artifact $path" >&2; exit 1; }
done
cmp "$CONF" "$WORK/conf.before-upgrade"
cmp /opt/etc/rpx/admin.token "$WORK/token.before-upgrade"
assert_foreign
printf '\nfail-closed production package/data-plane matrix passed\n'
