#!/usr/bin/env python3
"""Physical S01 acceptance for an Entware Keenetic KN-1011.

Run from the LAN client that will be the explicit policy source. The runner uses
BatchMode SSH, never prompts for credentials, pins IP-echo DNS with curl
--resolve, backs up token-bearing state only on the router, reboots the router,
and restores the original configuration and service intent in a finally path.

Device changes require --allow-device-changes or RPX_ACCEPT_DEVICE_CHANGES=1.
Only rpx-owned files and netfilter objects are changed. XKeen/Mihomo and foreign
firewall objects are fingerprinted, never edited.

Example:
  RPX_ACCEPT_DEVICE_CHANGES=1 RPX_UDP_NTP=129.6.15.28:123 \
    python3 scripts/test-s01-device.py \
    --package target/s01/rpx_0.2.0_mipsel-3.4_kn.ipk \
    --report docs/research/s01-kn1011-acceptance.md

--self-test exercises only local helpers and writes no device state.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import struct
import subprocess
import sys
import tarfile
import time
import unittest
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import urlsplit

DEFAULT_SSH = "ssh -S ~/.ssh/kn1011.sock -p 222 root@192.168.1.1"
DEFAULT_ECHO = "https://api.ipify.org"
DEFAULT_ECHO6 = "https://api64.ipify.org"
INIT = "/opt/etc/init.d/S99rpx"
RULES = "/opt/etc/rpx/rpx-rules.sh"
HOOK = "/opt/etc/ndm/netfilter.d/50-rpx.sh"
OBSERVER = "/opt/etc/init.d/S10rpx-s01-acceptance"
NDM_OBSERVER = "/opt/etc/ndm/netfilter.d/99-rpx-s01-acceptance.sh"
STATUS = "/opt/var/lib/rpx/lifecycle.status"
SNAPSHOT = "/opt/var/lib/rpx/policy.last-good"
RECOVERY = "/opt/var/lib/rpx/policy.recovery"
WORK = "/opt/var/tmp/rpx-s01-acceptance"
PACKAGE_FILES = {"rpx-rules.sh", "rpx-supervise.sh", "rpx-lock.sh", "first-run.sh"}
PROXY_VARS = (
    "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy",
    "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy",
)
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b"
)
SECRET_URL_RE = re.compile(r"(?i)\b(?:vless|vmess|trojan|ss|ssr)://\S+")
SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(token|password|uuid|subscription_url)=([^\s,;]+)"
)


class AcceptanceError(RuntimeError):
    """A controlled acceptance failure; raw remote output is deliberately omitted."""


@dataclass
class CommandResult:
    rc: int
    stdout: str
    stderr: str
    duration: float


@dataclass
class Check:
    name: str
    description: str
    result: str
    evidence: str
    timestamp: str = field(default_factory=lambda: utcnow())


@dataclass
class Fixture:
    url: str
    host: str
    port: int
    addresses: list[str]
    selected: list[str] = field(default_factory=list)
    bind: Optional[str] = None


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize(value: object) -> str:
    """Bound output and remove credential-shaped material before persistence."""
    text = ANSI_RE.sub("", str(value)).replace("\x00", "")
    text = SECRET_URL_RE.sub("<redacted-subscription-url>", text)
    text = UUID_RE.sub("<redacted-uuid>", text)
    text = SECRET_ASSIGN_RE.sub(lambda m: m.group(1) + "=<redacted>", text)
    text = text.replace("RELOAD-SECRET-ACTION", "<redacted-test-route>")
    text = text.replace("CORRUPT-SECRET-ACTION", "<redacted-test-route>")
    if len(text) > 1200:
        text = text[:1197] + "..."
    return text


def within_workspace(path: Path) -> Path:
    root = Path.cwd().resolve()
    resolved = path.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise AcceptanceError("package/report paths must remain in the working directory") from error
    return resolved


def endpoint(value: str) -> tuple[str, int]:
    """Parse HOST:PORT or [IPv6]:PORT without resolving it."""
    if value.startswith("["):
        match = re.fullmatch(r"\[([^]]+)]:(\d+)", value)
        if not match:
            raise ValueError("invalid bracketed endpoint")
        host, port_text = match.groups()
    else:
        host, separator, port_text = value.rpartition(":")
        if not separator or ":" in host:
            raise ValueError("IPv6 endpoints must use [address]:port")
    port = int(port_text)
    ipaddress.ip_address(host)
    if not 1 <= port <= 65535:
        raise ValueError("endpoint port is out of range")
    return host, port


def echo_fixture(url: str, family: int, pins: Optional[list[str]] = None) -> Fixture:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AcceptanceError("echo URL must be plain HTTP(S) with a hostname")
    if parsed.username or parsed.password:
        raise AcceptanceError("echo URL must not contain credentials")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    host = parsed.hostname
    addresses: list[str] = []
    if pins:
        candidates = pins
    else:
        try:
            candidates = [item[4][0] for item in socket.getaddrinfo(
                host, port, family, socket.SOCK_STREAM
            )]
        except socket.gaierror as error:
            raise AcceptanceError(f"echo hostname did not resolve for IPv{4 if family == 2 else 6}") from error
    for candidate in candidates:
        address = ipaddress.ip_address(candidate)
        if address.version != (4 if family == socket.AF_INET else 6):
            raise AcceptanceError("echo pin does not match the requested address family")
        if str(address) not in addresses:
            addresses.append(str(address))
    if not addresses:
        raise AcceptanceError("echo fixture has no usable addresses")
    return Fixture(url=url, host=host, port=port, addresses=addresses)


def curl_arguments(
    fixture: Fixture, address: str, timeout: float, bind: bool = True
) -> list[str]:
    arguments = [
        "curl", "--noproxy", "*", "--silent", "--show-error", "--fail",
        "--connect-timeout", str(max(1, int(timeout))),
        "--max-time", str(max(2, int(timeout) + 4)),
    ]
    if bind and fixture.bind:
        arguments += ["--interface", fixture.bind]
    return arguments + [
        "--resolve", f"{fixture.host}:{fixture.port}:{address}", fixture.url,
    ]


def bind_socket_interface(sock: socket.socket, interface: Optional[str]) -> None:
    """Force fixture traffic onto the real LAN interface, bypassing a local TUN."""
    if not interface:
        return
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", interface):
        raise AcceptanceError("client interface name is invalid")
    try:
        if sys.platform == "darwin":
            # Darwin IP_BOUND_IF/IPV6_BOUND_IF; Python does not export either.
            level = socket.IPPROTO_IPV6 if sock.family == socket.AF_INET6 else socket.IPPROTO_IP
            option = 125 if sock.family == socket.AF_INET6 else 25
            sock.setsockopt(level, option, socket.if_nametoindex(interface))
        elif hasattr(socket, "SO_BINDTODEVICE"):
            sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_BINDTODEVICE, os.fsencode(interface) + b"\0"
            )
        else:
            raise AcceptanceError("client interface binding is unsupported on this host")
    except OSError as error:
        raise AcceptanceError("client interface binding failed") from error


def discover_source(address: str, port: int, interface: Optional[str]) -> str:
    family = socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        bind_socket_interface(sock, interface)
        sock.connect((address, port))
        return str(ipaddress.ip_address(sock.getsockname()[0]))


def validate_client_ipv4(value: str) -> str:
    address = ipaddress.ip_address(value)
    if (
        address.is_loopback or address.is_unspecified or address.is_multicast
        or address in ipaddress.ip_network("198.18.0.0/15")
    ):
        raise AcceptanceError(
            "the selected client IPv4 is not a real LAN source; a local TUN/Fake-IP "
            "route may be active, so supply --client-interface and --client-ipv4"
        )
    return str(address)


def unproxied_environment() -> dict[str, str]:
    env = os.environ.copy()
    for name in PROXY_VARS:
        env.pop(name, None)
    return env


def request_ip(fixture: Fixture, address: str, timeout: float) -> tuple[Optional[str], CommandResult]:
    started = time.monotonic()
    try:
        completed = subprocess.run(
            curl_arguments(fixture, address, timeout),
            capture_output=True, text=True, timeout=timeout + 8,
            env=unproxied_environment(), check=False,
        )
        rc, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired:
        rc, stdout, stderr = 124, "", "local curl timeout"
    result = CommandResult(rc, stdout, stderr, time.monotonic() - started)
    if rc != 0:
        return None, result
    try:
        address_out = ipaddress.ip_address(stdout.strip())
    except ValueError:
        return None, result
    expected_family = 4 if ipaddress.ip_address(address).version == 4 else 6
    if address_out.version != expected_family:
        return None, result
    return str(address_out), result


def ntp_packet() -> bytes:
    # LI=0, version=4, client mode=3; nonzero transmit time detects stale replies.
    ntp_seconds = int(time.time()) + 2_208_988_800
    fraction = int((time.time() % 1) * (1 << 32))
    return b"\x23" + b"\x00" * 39 + struct.pack("!II", ntp_seconds, fraction)


def ntp_request(
    host: str, port: int, timeout: float, interface: Optional[str] = None,
    source: Optional[str] = None,
) -> bool:
    family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    query = ntp_packet()
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            bind_socket_interface(sock, interface)
            if source:
                sock.bind((source, 0))
            sock.connect((host, port))
            sock.send(query)
            reply = sock.recv(512)
        except (OSError, TimeoutError):
            return False
    if len(reply) < 48:
        return False
    leap_version_mode = reply[0]
    mode = leap_version_mode & 7
    stratum = reply[1]
    # A server reply copies the client's transmit timestamp into originate.
    return mode == 4 and 0 < stratum < 16 and reply[24:32] == query[40:48]


def package_hashes(path: Path) -> tuple[str, str]:
    package_hash = hashlib.sha256()
    binary_hash = hashlib.sha256()
    size = path.stat().st_size
    if size > 128 * 1024 * 1024:
        raise AcceptanceError("package exceeds the 128 MiB acceptance limit")
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            package_hash.update(chunk)
    found = False
    with path.open("rb") as stream:
        with tarfile.open(fileobj=stream, mode="r:gz") as outer:
            member = outer.getmember("./data.tar.gz")
            data_stream = outer.extractfile(member)
            if data_stream is None:
                raise AcceptanceError("package data archive is unreadable")
            with tarfile.open(fileobj=data_stream, mode="r:gz") as data:
                binary_member = data.getmember("./opt/sbin/rpx")
                binary_stream = data.extractfile(binary_member)
                if binary_stream is None:
                    raise AcceptanceError("package daemon is unreadable")
                for chunk in iter(lambda: binary_stream.read(1024 * 1024), b""):
                    binary_hash.update(chunk)
                found = True
    if not found:
        raise AcceptanceError("package does not contain opt/sbin/rpx")
    return package_hash.hexdigest(), binary_hash.hexdigest()


def parse_kv_line(line: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in line.strip().split():
        if "=" in item:
            key, value = item.split("=", 1)
            result[key] = value
    return result


def normalize_foreign_snapshot(snapshot: str) -> str:
    """Normalize only NDM-owned values observed to change across a reboot.

    Rule shape and multiplicity remain significant. Static rules, other chains,
    and every non-UDP _NDM_IP_PUBLIC rule retain their exact text.
    """
    lines: list[str] = []
    for line in snapshot.splitlines():
        if line.startswith("-A CLOUD_UDP_SERVICE_NF_CHAIN_ "):
            line = re.sub(r"-s [0-9.]+", "-s 0.0.0.0", line, count=1)
            # KN-1011 starts this NDM rule with source port 9 and changes it
            # to 4044 when the cloud service connects after boot.
            line = re.sub(r"--sport (?:9|4044)(?= --dport 4043 -j ACCEPT$)", "--sport 0", line)
        elif line.startswith("-A COALAGENT_NF_CHAIN_ ") and " -p udp " in line:
            line = re.sub(r"--dport [0-9]+", "--dport 0", line, count=1)
        elif re.fullmatch(
            r"-A _NDM_IP_PUBLIC -p udp -m udp --dport [0-9]+ -j ACCEPT", line
        ):
            line = re.sub(r"--dport [0-9]+", "--dport 0", line, count=1)
        lines.append(line)
    return "\n".join(sorted(lines)) + ("\n" if lines else "")


class DeviceAcceptance:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.report_path = within_workspace(Path(args.report))
        self.package_path = within_workspace(Path(args.package))
        self.ssh_base = [os.path.expanduser(part) for part in shlex.split(args.ssh)]
        if not self.ssh_base or Path(self.ssh_base[0]).name != "ssh":
            raise AcceptanceError("--ssh/RPX_SSH must start with the ssh executable")
        self.checks: list[Check] = []
        self.events: list[tuple[str, str]] = []
        self.limitations: list[str] = []
        self.metadata: dict[str, object] = {}
        self.original: dict[str, object] = {}
        self.final: dict[str, object] = {"disposition": "not restored yet"}
        self.backup_ready = False
        self.package_uploaded = False
        self.failed = False
        self.fixture4: Optional[Fixture] = None
        self.fixture6: Optional[Fixture] = None
        self.udp4: Optional[tuple[str, int]] = None
        self.udp6: Optional[tuple[str, int]] = None
        self.baseline4: Optional[str] = None
        self.baseline6: Optional[str] = None
        self.client4: Optional[str] = None
        self.client6: Optional[str] = None
        self.package_sha = ""
        self.binary_sha = ""
        self.started = utcnow()

    def event(self, command: str) -> None:
        self.events.append((utcnow(), sanitize(command)))

    def ssh(self, command: str, timeout: float = 30, data: Optional[bytes] = None,
            check: bool = True) -> CommandResult:
        argv = self.ssh_base + [
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=2",
            command,
        ]
        started = time.monotonic()
        try:
            completed = subprocess.run(
                argv, input=data, capture_output=True, timeout=timeout, check=False,
            )
            rc = completed.returncode
            stdout = completed.stdout.decode("utf-8", "replace")
            stderr = completed.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            rc, stdout, stderr = 124, "", "SSH command timeout"
        result = CommandResult(rc, stdout, stderr, time.monotonic() - started)
        if check and rc != 0:
            raise AcceptanceError(f"remote command exited {rc}; output withheld")
        return result

    def remote(self, label: str, command: str, timeout: float = 60,
               check: bool = True) -> CommandResult:
        self.event(f"ssh <kn1011> {command}")
        return self.ssh(command, timeout=timeout, check=check)

    def write_remote(self, path: str, content: str, mode: int = 0o600) -> None:
        # The route/config bytes are never placed in the report event stream.
        quoted = shlex.quote(path)
        temporary = shlex.quote(path + ".s01.tmp")
        command = (
            f"umask 077; cat > {temporary} && chmod {mode:o} {temporary} && "
            f"mv -f {temporary} {quoted}"
        )
        self.ssh(command, timeout=30, data=content.encode(), check=True)
        self.event(f"ssh <kn1011> atomically replace {path} (content withheld)")

    def record(self, name: str, description: str, result: str, evidence: str) -> None:
        if result not in {"PASS", "FAIL", "NOT-RUN"}:
            raise ValueError("invalid check result")
        self.checks.append(Check(name, description, result, sanitize(evidence)))
        print(f"{result:7} {name}: {sanitize(evidence)}", flush=True)
        self.write_report()

    def require(self, name: str, description: str, operation: Callable[[], str]) -> None:
        try:
            evidence = operation()
        except Exception as error:
            self.failed = True
            self.record(name, description, "FAIL", sanitize(error))
            raise AcceptanceError(f"{name} failed") from error
        self.record(name, description, "PASS", evidence)

    def not_run(self, name: str, description: str, reason: str) -> None:
        self.record(name, description, "NOT-RUN", reason)

    def lifecycle(self) -> tuple[CommandResult, dict[str, str]]:
        result = self.ssh(f"{INIT} status", timeout=30, check=False)
        first = result.stdout.splitlines()[0] if result.stdout.splitlines() else ""
        return result, parse_kv_line(first)

    def lifecycle_evidence(self) -> str:
        result, values = self.lifecycle()
        recovery = self.ssh(
            f"if [ -f {RECOVERY} ]; then sed -n 's/.*\"reason\"[ :]*\"\\([a-z-]*\\)\".*/\\1/p' "
            f"{RECOVERY} | head -n 1; else echo none; fi",
            check=False,
        ).stdout.strip() or "unparsed"
        return (
            f"rc={result.rc} state={values.get('state', 'missing')} "
            f"reason={values.get('reason', 'missing')} backend={values.get('backend', 'missing')} "
            f"udp={values.get('udp', 'missing')} recovery={values.get('recovery', 'missing')} "
            f"recovery_reason={recovery}"
        )

    def counter(self, family: int, proto: str = "tcp", guard: bool = False) -> int:
        tool = "iptables" if family == 4 else "ip6tables"
        if guard:
            table, chains, target, protocol = "filter", "RPX_GUARD RPX_GUARD_NEW", "REJECT", ""
        else:
            table, chains, target, protocol = "mangle", "RPX", "TPROXY", proto
        command = (
            f"for chain in {chains}; do {tool} -w -t {table} -L \"$chain\" -vxn 2>/dev/null; done | "
            f"awk '$3 == \"{target}\" && (\"{protocol}\" == \"\" || $4 == \"{protocol}\") "
            "{total += $1} END {print total + 0}'"
        )
        result = self.ssh(command, check=True)
        try:
            return int(result.stdout.strip())
        except ValueError as error:
            raise AcceptanceError("netfilter counter was not numeric") from error

    def assert_healthy_status(self) -> str:
        result, values = self.lifecycle()
        if result.rc != 0:
            raise AcceptanceError(
                f"healthy lifecycle status returned rc={result.rc}: "
                f"state={values.get('state', 'missing')} reason={values.get('reason', 'missing')} "
                f"backend={values.get('backend', 'missing')} udp={values.get('udp', 'missing')}"
            )
        expected = {"state": "running", "backend": "tproxy", "udp": "active"}
        for key, wanted in expected.items():
            if values.get(key) != wanted:
                raise AcceptanceError(f"healthy status has {key}={values.get(key)!r}")
        for family in (4, 6):
            tool = "iptables" if family == 4 else "ip6tables"
            checks = (
                ("filter", "FORWARD", "RPX_GUARD(_NEW)?"),
                ("filter", "INPUT", "RPX_DNS_GUARD(_NEW)?"),
                ("mangle", "PREROUTING", "RPX_POLICY_HOOK"),
            )
            for table, base, target in checks:
                # Read both guard names in one snapshot. The replacement can
                # be hooked under its temporary name during a rebuild.
                command = (
                    f"rules=$({tool} -w -t {table} -S {base}) || exit 2; "
                    f"printf '%s\\n' \"$rules\" | grep -Eqx -- '-A {base} -i br0 -j {target}'"
                )
                result = self.ssh(command, check=False)
                if result.rc == 1:
                    raise AcceptanceError(f"IPv{family} {table}/{base} hook to {target} is absent")
                if result.rc != 0:
                    raise AcceptanceError(f"IPv{family} {table}/{base} could not be inspected (exit {result.rc})")
        return self.lifecycle_evidence()

    def assert_closed_status(self, state: str, reason: str) -> str:
        result, values = self.lifecycle()
        if result.rc == 0 or values.get("state") != state or values.get("reason") != reason:
            raise AcceptanceError(f"expected closed {state}/{reason}: {self.lifecycle_evidence()}")
        for family in (4, 6):
            tool = "iptables" if family == 4 else "ip6tables"
            guard = self.ssh(
                f"rules=$({tool} -w -t filter -S FORWARD) || exit 2; "
                "printf '%s\\n' \"$rules\" | grep -Eqx -- '-A FORWARD -i br0 -j RPX_GUARD(_NEW)?'",
                check=False,
            ).rc
            mangle = self.ssh(
                f"rules=$({tool} -w -t mangle -S) || exit 2; "
                "printf '%s\\n' \"$rules\" | grep -Eqx -- "
                "'(-N RPX|-A PREROUTING -i br0 -j RPX_POLICY_HOOK)'",
                check=False,
            ).rc
            if guard == 1:
                raise AcceptanceError(f"IPv{family} closure is missing the forwarding guard")
            if guard != 0:
                raise AcceptanceError(f"IPv{family} forwarding guard could not be inspected (exit {guard})")
            if mangle == 0:
                raise AcceptanceError(f"IPv{family} closure retains the RPX interception chain or hook")
            if mangle != 1:
                raise AcceptanceError(f"IPv{family} interception could not be inspected (exit {mangle})")
        mode = self.remote_mode(STATUS)
        size = self.ssh(f"wc -c < {STATUS}", check=True).stdout.strip()
        if mode != "600" or int(size) > 512:
            raise AcceptanceError("durable lifecycle status permissions/size are invalid")
        return self.lifecycle_evidence() + f" mode={mode} bytes={size}"

    def wait_for_closed_status(self, state: str, reason: str) -> str:
        deadline = time.monotonic() + 40
        while True:
            try:
                return self.assert_closed_status(state, reason)
            except AcceptanceError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1)

    def direct_ip(self, fixture: Fixture, address: str, expected: str) -> str:
        observed, result = request_ip(fixture, address, self.args.timeout)
        if result.rc != 0 or observed != expected:
            raise AcceptanceError(
                f"pinned echo failed or changed IP: rc={result.rc} observed={observed or 'none'}"
            )
        return observed

    def wait_for_intercepted_direct(self) -> tuple[str, int, int]:
        # A real NDM rewrite can queue several table callbacks. Verify all
        # hooks and a TCP packet handled by TPROXY after they settle.
        assert self.fixture4 is not None
        deadline = time.monotonic() + 40
        while True:
            try:
                status = self.assert_healthy_status()
                before = self.counter(4, "tcp")
                self.direct_ip(self.fixture4, self.fixture4.selected[0], self.baseline4)
                after = self.counter(4, "tcp")
                if after <= before:
                    raise AcceptanceError("restored TPROXY counter did not increase")
                return status, before, after
            except AcceptanceError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1)

    def reject_ip(self, fixture: Fixture, address: str) -> str:
        observed, result = request_ip(fixture, address, min(self.args.timeout, 5))
        if result.rc == 0:
            raise AcceptanceError(f"REJECT path unexpectedly returned {observed or 'an echo reply'}")
        return f"connection closed as expected (curl rc={result.rc})"

    def ntp(self, host: str, port: int, timeout: float) -> bool:
        source = self.client4 if ipaddress.ip_address(host).version == 4 else self.client6
        return ntp_request(
            host, port, timeout, interface=self.args.client_interface, source=source
        )

    def assert_udp_open(self, family: int = 4) -> str:
        fixture = self.udp4 if family == 4 else self.udp6
        if fixture is None:
            raise AcceptanceError(f"IPv{family} UDP fixture is unavailable")
        before = self.counter(family, "udp")
        if not self.ntp(*fixture, self.args.timeout):
            after = self.counter(family, "udp")
            raise AcceptanceError(
                f"IPv{family} UDP NTP request failed; TPROXY packets {before} -> {after}"
            )
        after = self.counter(family, "udp")
        if after <= before:
            raise AcceptanceError(f"IPv{family} UDP TPROXY counter did not increase")
        return f"valid NTP reply; IPv{family} UDP TPROXY packets {before} -> {after}"

    def assert_closed_traffic(self, label: str) -> str:
        def guarded_rejection(family: int, fixture: Fixture) -> str:
            # NDM can replace the chain and reset its counters between reads.
            # Every attempt must reject; at least one must increment the guard.
            for _ in range(3):
                before = self.counter(family, guard=True)
                self.reject_ip(fixture, fixture.selected[0])
                after = self.counter(family, guard=True)
                if after > before:
                    return f"IPv{family} echo rejected; guard {before} -> {after}"
            raise AcceptanceError(f"{label}: IPv{family} guard counter did not increase")

        assert self.fixture4 is not None
        evidence = [guarded_rejection(4, self.fixture4)]
        if self.udp4 is not None:
            if self.ntp(*self.udp4, min(self.args.timeout, 4)):
                raise AcceptanceError(f"{label}: IPv4 UDP unexpectedly received a reply")
            evidence.append("IPv4 UDP timed out/refused")
        if self.fixture6 is not None and self.client6 is not None:
            evidence.append(guarded_rejection(6, self.fixture6))
            if self.udp6 is not None and self.ntp(*self.udp6, min(self.args.timeout, 4)):
                raise AcceptanceError(f"{label}: IPv6 UDP unexpectedly received a reply")
        # This SSH fact is itself the LAN admin recovery assertion.
        admin = self.ssh("printf 'ssh-admin-ok\\n'", check=True).stdout.strip()
        if admin != "ssh-admin-ok":
            raise AcceptanceError(f"{label}: LAN SSH recovery failed")
        evidence.append("LAN SSH remained reachable")
        return "; ".join(evidence)

    def route_text(self, reordered: bool) -> str:
        assert self.fixture4 is not None
        second = self.fixture4.selected[1]
        network = str(ipaddress.ip_network(second + "/24", strict=False))
        specific = f"IP-CIDR,{second}/32,REJECT\n"
        broad = f"IP-CIDR,{network},DIRECT\n"
        lines = [broad, specific] if reordered else [specific, broad]
        # The primary address must not accidentally depend on the broad /24.
        lines.append(f"IP-CIDR,{self.fixture4.selected[0]}/32,DIRECT\n")
        if self.udp4:
            lines.append(f"IP-CIDR,{self.udp4[0]}/32,DIRECT\n")
        if self.udp6:
            lines.append(f"IP-CIDR6,{self.udp6[0]}/128,DIRECT\n")
        if self.client6:
            lines.append("IP-CIDR6,::/0,DIRECT\n")
        lines.append("MATCH,DIRECT\n" if reordered else "MATCH,REJECT\n")
        return "".join(lines)

    def write_route(self, reordered: bool) -> None:
        self.write_remote("/opt/etc/rpx/rules.txt", self.route_text(reordered))

    def write_test_policy(self) -> None:
        selectors = [self.client4 + "/32"]
        if self.client6:
            selectors.append(self.client6 + "/128")
        env = f'''POLICY_SRCS="{' '.join(selectors)}"
LAN_IF=br0
TPROXY_PORT=12399
TPROXY_UDP_PORT=12346
FAKE_NET=198.18.0.0/16
MARK=0x5a
TABLE=90
RULE_PRIORITY=90
ALLOW_REDIRECT=0
DNS_REDIRECT=0
DNS_PORT=5300
'''
        config = '''mode copy
tproxy [::]:0
tproxy-udp [::]:0
routing-mark 0x40000000
rules /opt/etc/rpx/rules.txt
'''
        self.write_remote("/opt/etc/rpx/rpx.env", env)
        self.write_remote("/opt/etc/rpx/rpx.conf", config)
        self.write_route(False)

    def remote_mode(self, path: str) -> str:
        raw = self.ssh(
            f"stat -t {shlex.quote(path)} | awk '{{print $4}}'", check=True
        ).stdout.strip()
        try:
            return f"{int(raw, 16) & 0o7777:o}"
        except ValueError as error:
            raise AcceptanceError("remote file mode was not readable") from error

    def config_hash(self, root: str = "/opt/etc/rpx") -> str:
        excludes = " ".join(f"! -name {name}" for name in sorted(PACKAGE_FILES))
        quoted_root = shlex.quote(root)
        command = (
            f"if [ ! -d {quoted_root} ]; then echo absent; exit 0; fi; "
            f"cd {quoted_root} && "
            f"find . -type f {excludes} -print | LC_ALL=C sort | "
            "while IFS= read -r file; do stat -t \"$file\" | awk '{print $4}'; sha256sum \"$file\"; done | "
            "sha256sum | awk '{print $1}'"
        )
        return self.ssh(command, check=True).stdout.strip()

    def token_hash(self, root: str = "/opt/etc/rpx") -> str:
        quoted_root = shlex.quote(root)
        return self.ssh(
            f"if [ -f {quoted_root}/admin.token ]; then sha256sum {quoted_root}/admin.token | "
            "awk '{print $1}'; else echo absent; fi", check=True,
        ).stdout.strip()

    def foreign_snapshot(self) -> str:
        # Omit volatile generation comments and base-chain packet/byte counters.
        # Ordering is normalized so ipset/chain renumbering and the deliberate
        # reboot cannot masquerade as a foreign-rule content change.
        command = r'''{ sha256sum /opt/etc/ndm/netfilter.d/proxy.sh 2>/dev/null || :;
  ipset list -n 2>/dev/null; iptables-save 2>/dev/null; ip6tables-save 2>/dev/null;
  ip -4 rule show; ip -6 rule show;
} | sed 's/\[[0-9][0-9]*:[0-9][0-9]*\]/[]/g' |
  grep -v -E '^#|RPX|rpx_|rpc_proxy|fwmark 0x5a|lookup 90' |
  LC_ALL=C sort '''
        snapshot = self.ssh(command, check=True).stdout
        if len(snapshot.encode()) > 2 * 1024 * 1024:
            raise AcceptanceError("foreign firewall snapshot exceeds the 2 MiB diagnostic limit")
        return normalize_foreign_snapshot(snapshot)

    def foreign_hash(self) -> str:
        return hashlib.sha256(self.foreign_snapshot().encode()).hexdigest()

    def backup(self) -> str:
        if self.args.resume_backup:
            self.remote(
                "validate the explicitly retained acceptance rollback archive",
                f"test -d {WORK} && test -d {WORK}/config && test -d {WORK}/durable && "
                f"test -f {WORK}/candidate.ipk",
            )
            if self.remote_mode(WORK) != "700":
                raise AcceptanceError("retained rollback workspace is not mode 0700")
            archived_hash = self.ssh(
                f"sha256sum {WORK}/candidate.ipk | awk '{{print $1}}'", check=True
            ).stdout.strip()
            if archived_hash != self.package_sha:
                raise AcceptanceError("retained rollback package differs from the tested package")
            current_config = self.config_hash()
            current_token = self.token_hash()
            if (
                current_config != self.config_hash(f"{WORK}/config")
                or current_token != self.token_hash(f"{WORK}/config")
            ):
                raise AcceptanceError("retained rollback config/token do not match the restored router")
            foreign_snapshot = self.foreign_snapshot()
            self.original.update({
                "config_hash": current_config, "token_hash": current_token,
                "foreign_hash": hashlib.sha256(foreign_snapshot.encode()).hexdigest(),
                "foreign_snapshot": foreign_snapshot,
            })
            self.backup_ready = True
            self.package_uploaded = True
            return "explicitly resumed mode-0700 rollback; archived package/config/token match the current run"
        self.remote(
            "create private acceptance workspace without overwriting a prior rollback snapshot",
            f"if [ -e {WORK} ]; then echo 'prior acceptance workspace exists' >&2; exit 73; fi; "
            f"mkdir -p {WORK}; chmod 700 {WORK}",
        )
        command = (
            f"mkdir -p {WORK}/config {WORK}/durable; "
            f"if [ -d /opt/etc/rpx ]; then cp -a /opt/etc/rpx/. {WORK}/config/; fi; "
            f"if [ -d /opt/var/lib/rpx ]; then cp -a /opt/var/lib/rpx/. {WORK}/durable/; fi; "
            + " ".join(f"rm -f {WORK}/config/{name};" for name in sorted(PACKAGE_FILES))
        )
        self.remote("copy original rpx config/token and durable state into the private router workspace", command)
        foreign_snapshot = self.foreign_snapshot()
        self.original.update({
            "config_hash": self.config_hash(), "token_hash": self.token_hash(),
            "foreign_hash": hashlib.sha256(foreign_snapshot.encode()).hexdigest(),
            "foreign_snapshot": foreign_snapshot,
        })
        self.backup_ready = True
        return "mode-0700 on-router config/durable snapshots; config, token and foreign fingerprints recorded"

    def upload_and_install(self) -> str:
        data = self.package_path.read_bytes()
        self.ssh(f"cat > {WORK}/candidate.ipk", timeout=120, data=data, check=True)
        self.package_uploaded = True
        remote_hash = self.ssh(
            f"sha256sum {WORK}/candidate.ipk | awk '{{print $1}}'", check=True
        ).stdout.strip()
        if remote_hash != self.package_sha:
            raise AcceptanceError("uploaded package SHA-256 differs from the local package")
        self.remote("install the tested package with opkg",
                    f"opkg install --force-reinstall {WORK}/candidate.ipk", timeout=180)
        installed = self.ssh("sha256sum /opt/sbin/rpx | awk '{print $1}'", check=True).stdout.strip()
        if installed != self.binary_sha:
            raise AcceptanceError("installed binary SHA-256 differs from the package payload")
        version = self.ssh("opkg status rpx | awk '/^Version:/{print $2}'", check=True).stdout.strip()
        return f"package_sha256={self.package_sha} installed_binary_sha256={installed} version={version}"

    def start_policy(self) -> str:
        self.remote("stop pre-test/admin service before installing test policy", f"{INIT} stop")
        self.write_test_policy()
        self.remote(
            "run the real daemon config check",
            f"/opt/sbin/rpx check /opt/etc/rpx/rpx.conf --policy-snapshot {SNAPSHOT} "
            f"--policy-recovery-state {RECOVERY}", timeout=45,
        )
        self.remote("start the supervised policy service", f"{INIT} start", timeout=45)
        status = self.assert_healthy_status()
        serve = self.ssh(
            "pid=$(cat /opt/var/run/rpx.pid); tr '\\000' ' ' < /proc/$pid/cmdline | "
            "grep -q 'serve --config'", check=False,
        )
        if serve.rc != 0:
            raise AcceptanceError("supervisor did not launch the real rpx serve entrypoint")
        self.remote("exercise the real rpx-rules.sh status entrypoint",
                    f"sh {RULES} status tproxy 12399 12346 0x40000000 >/dev/null")
        return status + "; real check/serve/rules entrypoints confirmed"

    def reload_valid(self, reordered: bool) -> None:
        self.write_route(reordered)
        before = int(self.ssh(
            f"grep -c 'reload: {len(self.route_text(reordered).splitlines())} rules' "
            "/opt/var/log/rpx.log 2>/dev/null || :", check=True
        ).stdout.strip() or 0)
        self.remote("reload valid overlapping rules through S99rpx", f"{INIT} reload", timeout=45)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            count = int(self.ssh(
                f"grep -c 'reload: {len(self.route_text(reordered).splitlines())} rules' "
                "/opt/var/log/rpx.log 2>/dev/null || :", check=True
            ).stdout.strip() or 0)
            if count > before:
                return
            time.sleep(0.5)
        raise AcceptanceError("valid reload was not logged within 20 seconds")

    def reboot_and_prove(self) -> str:
        old_boot = self.ssh("cat /proc/sys/kernel/random/boot_id", check=True).stdout.strip()
        old_generation = self.ssh("cat /opt/var/run/rpx.generation", check=True).stdout.strip()
        if not old_generation.isdigit():
            raise AcceptanceError("pre-reboot lifecycle generation is invalid")
        self.metadata["boot_before"] = old_boot
        observer = rf'''#!/bin/sh
WORK={WORK}
INIT={INIT}
STATUS={STATUS}
OUT="$WORK/reboot.observation"
forward_guard_present() {{
  "$1" -t filter -S FORWARD | grep -Eqx -- '-A FORWARD -i br0 -j RPX_GUARD(_NEW)?'
}}
case ${{1:-}} in
  start)
    rm -f "$OUT" "$OUT.tmp"
    nohup sh "$0" watch >"$WORK/reboot-observer.log" 2>&1 </dev/null &
    echo $! > "$WORK/reboot-observer.pid"
    ;;
  watch)
    boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || :)
    i=0
    seen_starting=0
    last_state=unavailable
    last_reason=unavailable
    result=autostart-watch-timeout
    rc=4
    while [ "$i" -lt 180 ]; do
      generation=$(cat /opt/var/run/rpx.generation 2>/dev/null || :)
      case $generation in ''|*[!0-9]*) generation=0 ;; esac
      if [ "$generation" -lt 1 ]; then
        i=$((i + 1))
        sleep 1
        continue
      fi
      state=unavailable
      reason=unavailable
      backend=unavailable
      if [ -r "$STATUS" ]; then
        while IFS='=' read -r key value; do
          case $key in
            state) state=$value ;;
            reason) reason=$value ;;
            backend) backend=$value ;;
          esac
        done < "$STATUS"
      fi
      last_state=$state
      last_reason=$reason
      case "$state:$backend" in
        starting:*)
          if forward_guard_present iptables 2>/dev/null &&
             forward_guard_present ip6tables 2>/dev/null &&
             ipset list rpx_policy4 >/dev/null 2>&1 && ipset list rpx_policy6 >/dev/null 2>&1; then
            seen_starting=1
          fi
          ;;
        running:tproxy)
          out=$($INIT status 2>/dev/null) || out=
          case $out in
            *"running backend=tproxy"*) ;;
            *) i=$((i + 1)); sleep 1; continue ;;
          esac
          if [ "$seen_starting" = 1 ] &&
             forward_guard_present iptables 2>/dev/null &&
             forward_guard_present ip6tables 2>/dev/null &&
             ipset list rpx_policy4 >/dev/null 2>&1 && ipset list rpx_policy6 >/dev/null 2>&1; then
            result=starting-guarded-then-healthy
            rc=0
          else
            result=healthy-without-guarded-starting-observation
            rc=3
          fi
          break
          ;;
      esac
      i=$((i + 1))
      sleep 1
    done
    printf 'boot_id=%s\nresult=%s\nlast_state=%s\nlast_reason=%s\n' \
      "$boot" "$result" "$last_state" "$last_reason" > "$OUT.tmp"
    mv -f "$OUT.tmp" "$OUT"
    exit "$rc"
    ;;
esac
'''
        self.remote("ensure no stale acceptance boot observer exists", f"test ! -e {OBSERVER}")
        self.write_remote(OBSERVER, observer, mode=0o700)
        self.remote(
            "schedule the real Keenetic reboot with redirected output",
            f"nohup sh -c 'sleep 1; ndmc -c \"system reboot\"' >{WORK}/reboot.log 2>&1 </dev/null &",
            check=False,
        )
        time.sleep(4)
        deadline = time.monotonic() + self.args.reboot_timeout
        connected = False
        while time.monotonic() < deadline:
            probe = self.ssh("cat /proc/sys/kernel/random/boot_id", timeout=8, check=False)
            if probe.rc == 0 and probe.stdout.strip() and probe.stdout.strip() != old_boot:
                connected = True
                break
            time.sleep(2)
        if not connected:
            raise AcceptanceError("router did not reconnect with a new boot ID before the deadline")
        deadline = time.monotonic() + 200
        observed: dict[str, str] = {}
        terminal = {
            "starting-guarded-then-healthy",
            "healthy-without-guarded-starting-observation",
            "autostart-watch-timeout",
        }
        while time.monotonic() < deadline:
            output = self.ssh(
                f"if [ -f {WORK}/reboot.observation ]; then cat {WORK}/reboot.observation; fi",
                check=True,
            ).stdout
            for line in output.splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    observed[key] = value
            if observed.get("result") in terminal:
                break
            time.sleep(1)
        else:
            raise AcceptanceError("the on-router autostart observer did not finish before the deadline")
        new_boot = self.ssh("cat /proc/sys/kernel/random/boot_id", check=True).stdout.strip()
        if observed.get("boot_id") != new_boot or new_boot == old_boot:
            raise AcceptanceError("autostart observation is not bound to the new kernel boot ID")
        observation = observed.get("result", "none")
        if observation != "starting-guarded-then-healthy":
            state = observed.get("last_state", "unavailable")
            reason = observed.get("last_reason", "unavailable")
            raise AcceptanceError(f"autostart observer failed: {observation}; last state={state} reason={reason}")
        self.metadata["boot_after"] = new_boot
        self.remote("remove the completed read-only acceptance boot observer", f"rm -f {OBSERVER}")
        status, before, after = self.wait_for_intercepted_direct()
        return (
            f"boot_id changed; {observation}; Entware/netfilter.d autostart healthy; "
            f"DIRECT={self.baseline4}; TCP TPROXY {before} -> {after}; {status}"
        )

    def crash(self) -> str:
        generation = self.ssh("cat /opt/var/run/rpx.generation", check=True).stdout.strip()
        self.remote("SIGKILL the real daemon without touching its supervisor",
                    "kill -KILL $(cat /opt/var/run/rpx.pid)")
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            _, values = self.lifecycle()
            if values.get("state") == "failed" and values.get("reason") == "daemon-exited":
                break
            time.sleep(0.5)
        else:
            raise AcceptanceError("supervisor did not persist daemon-exited within 25 seconds")
        status = self.wait_for_closed_status("failed", "daemon-exited")
        traffic = self.assert_closed_traffic("daemon crash")
        self.remote("restart after daemon crash", f"{INIT} restart", timeout=60)
        new_generation = self.ssh("cat /opt/var/run/rpx.generation", check=True).stdout.strip()
        if not new_generation.isdigit() or not generation.isdigit() or int(new_generation) <= int(generation):
            raise AcceptanceError("restart did not advance the lifecycle generation")
        self.assert_healthy_status()
        self.direct_ip(self.fixture4, self.fixture4.selected[0], self.baseline4)
        return f"{status}; {traffic}; restart generation {generation} -> {new_generation}; DIRECT recovered"

    def trigger_ndm_rebuild(self) -> None:
        # A new, unused local MAC triggers a real table rewrite on KN-1011.
        # Reapplying the existing "ip hotspot" configuration does not.
        identifier = secrets.token_hex(5)
        name = f"rpx-s01-{identifier}"
        mac = "02:" + ":".join(identifier[i:i + 2] for i in range(0, 10, 2))
        marker = f"{WORK}/ndm-callbacks.{identifier}"
        observer = f'''#!/bin/sh
case "${{type:-}}:${{table:-}}" in
  iptables:mangle|iptables:filter)
    umask 077
    printf '%s\\n' "$table" >> {marker}
    ;;
esac
'''
        verify_host_absent = (
            "config=$(ndmc -c 'show running-config') || exit 2; "
            f"! printf '%s\\n' \"$config\" | grep -Fq '{mac}'"
        )
        self.remote("reserve a fresh test host and observer",
                    f"test ! -e {NDM_OBSERVER} || exit 2; {verify_host_absent}")
        try:
            self.write_remote(NDM_OBSERVER, observer, mode=0o700)
            self.remote("register the temporary unused MAC to trigger the NDM table rewrite",
                        f"ndmc -c 'known host {name} {mac}'")
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                marker_check = f"grep -Fxq mangle {marker} && grep -Fxq filter {marker}"
                if self.ssh(marker_check, check=False).rc == 0:
                    break
                time.sleep(1)
            else:
                raise AcceptanceError("KeeneticOS did not invoke both IPv4 mangle and filter callbacks for the temporary host")
        finally:
            self.remote("remove the test host and temporary callback observer",
                        f"ndmc -c 'no known host {mac}' >/dev/null; "
                        f"rm -f {NDM_OBSERVER} {marker}; "
                        f"{verify_host_absent}")

    def netfilter_rebuild(self, running: bool) -> str:
        if running:
            # Flushing only RPX mangle is fail-closed because RPX_GUARD remains.
            self.remote("flush only rpx-owned mangle chains before the real rebuild",
                        "iptables -t mangle -F RPX; ip6tables -t mangle -F RPX")
        else:
            self.wait_for_closed_status("stopped", "operator-stop")
        before_status = self.ssh(f"sha256sum {STATUS} | awk '{{print $1}}'", check=True).stdout.strip()
        self.trigger_ndm_rebuild()
        if running:
            status, before, after = self.wait_for_intercepted_direct()
            return f"real NDM rebuild restored flushed rpx chains; TCP TPROXY {before} -> {after}; {status}"
        status = self.wait_for_closed_status("stopped", "operator-stop")
        after_status = self.ssh(f"sha256sum {STATUS} | awk '{{print $1}}'", check=True).stdout.strip()
        if before_status != after_status:
            raise AcceptanceError("stopped rebuild changed durable operator-stop status")
        traffic = self.assert_closed_traffic("stopped netfilter rebuild")
        return f"real NDM rebuild retained stopped guards and status; {status}; {traffic}"

    def uninstall_and_check(self) -> str:
        self.remote("remove the package through its real maintainer scripts", "opkg remove rpx", timeout=180)
        absent = self.ssh('''
for tool in iptables ip6tables; do
  for spec in "filter RPX_GUARD" "filter RPX_DNS_GUARD" "mangle RPX" "nat RPX_POLICY_NAT"; do
    set -- $spec
    $tool -t "$1" -L "$2" >/dev/null 2>&1 && exit 1
  done
done
for set in rpx_policy4 rpx_policy6 rpc_proxy4 rpc_proxy6; do
  ipset list "$set" >/dev/null 2>&1 && exit 1
done
ip -4 rule show | grep -E 'fwmark 0x5a.*lookup 90' && exit 1
ip -6 rule show | grep -E 'fwmark 0x5a.*lookup 90' && exit 1
[ ! -e /opt/sbin/rpx ] && [ ! -e /opt/etc/init.d/S99rpx ] &&
[ ! -e /opt/etc/ndm/netfilter.d/50-rpx.sh ]
''', check=False)
        if absent.rc != 0:
            raise AcceptanceError("uninstall left an rpx-owned object")
        observed, result = request_ip(self.fixture4, self.fixture4.selected[0], self.args.timeout)
        if result.rc != 0 or observed != self.baseline4:
            raise AcceptanceError("ordinary external IPv4 routing did not recover after uninstall")
        udp = "not configured"
        if self.udp4 is not None:
            if not self.ntp(*self.udp4, self.args.timeout):
                raise AcceptanceError("ordinary external UDP routing did not recover after uninstall")
            udp = "UDP recovered"
        foreign = self.foreign_hash()
        if foreign != self.original["foreign_hash"]:
            raise AcceptanceError("counter-free foreign firewall fingerprint changed")
        return f"only rpx-owned objects absent; ordinary DIRECT={observed}; {udp}; foreign fingerprint unchanged"

    def restore(self) -> str:
        if not self.backup_ready or not self.package_uploaded:
            self.final["disposition"] = "no device mutation was started"
            return self.final["disposition"]
        # Reinstall from a clean rpx-owned config directory. This removes any
        # test-only files that were absent from the original archive, while the
        # fresh package (not the backup) supplies all packaged lifecycle code.
        self.remote("remove any temporary acceptance boot observer before restoration",
                    f"rm -f {OBSERVER}", check=False)
        self.remote("remove the test package before clean final restoration",
                    "opkg remove rpx", timeout=180, check=False)
        self.remote(
            "restore original config/token and durable state into clean rpx-owned directories",
            f"rm -rf /opt/etc/rpx /opt/var/lib/rpx; mkdir -p /opt/etc/rpx /opt/var/lib/rpx; "
            f"chmod 700 /opt/var/lib/rpx; cp -a {WORK}/config/. /opt/etc/rpx/; "
            f"cp -a {WORK}/durable/. /opt/var/lib/rpx/",
        )
        self.remote("install fresh packaged code around the original user state",
                    f"opkg install {WORK}/candidate.ipk", timeout=180)
        self.remote("normalize the service before restoring its original intent", f"{INIT} stop", check=False)
        if self.original.get("running"):
            self.remote("restore original running service intent", f"{INIT} start", timeout=60)
        else:
            self.remote("restore original stopped service intent", f"{INIT} stop", timeout=60)
        # A fresh opkg install can recreate a default conffile that was absent
        # before the test. Remove every non-packaged file absent from the
        # snapshot, then replay the snapshot once more after service startup.
        self.remote(
            "remove test/default files absent from the original config and replay its exact bytes",
            f"cd /opt/etc/rpx && find . -type f -print | while IFS= read -r file; do "
            f"case $file in ./rpx-rules.sh|./rpx-supervise.sh|./rpx-lock.sh|./first-run.sh) continue ;; esac; "
            f"[ -e {WORK}/config/$file ] || rm -f \"$file\"; done; "
            f"cp -a {WORK}/config/. /opt/etc/rpx/",
        )
        config_same = self.config_hash() == self.original["config_hash"]
        token_same = self.token_hash() == self.original["token_hash"]
        foreign_snapshot = self.foreign_snapshot()
        foreign_same = hashlib.sha256(foreign_snapshot.encode()).hexdigest() == self.original["foreign_hash"]
        if not foreign_same:
            # Diagnostic-only copies stay in the mode-0700 router workspace.
            # They are never copied into the report or local workspace.
            self.write_remote(f"{WORK}/foreign.before", str(self.original.get("foreign_snapshot", "")))
            self.write_remote(f"{WORK}/foreign.after", foreign_snapshot)
        running_result, values = self.lifecycle()
        running_now = running_result.rc == 0
        intent_same = running_now == bool(self.original.get("running"))
        installed_binary = self.ssh("sha256sum /opt/sbin/rpx | awk '{print $1}'", check=True).stdout.strip()
        binary_same = installed_binary == self.binary_sha
        restored = all([config_same, token_same, foreign_same, intent_same, binary_same])
        self.final.update({
            "disposition": "installed/recovered" if restored else "restoration failed; backup retained",
            "config_restored": config_same, "token_preserved": token_same,
            "foreign_unchanged": foreign_same, "service_intent_restored": intent_same,
            "tested_binary_installed": binary_same,
            "state": values.get("state", "missing"), "reason": values.get("reason", "missing"),
        })
        if not restored:
            raise AcceptanceError(f"final restoration mismatch: {self.final}")
        self.remote("remove private acceptance archives after verified restoration", f"rm -rf {WORK}")
        return (
            f"original {'running' if running_now else 'stopped'} intent restored; config/token exact; "
            "foreign fingerprint unchanged; tested binary installed; private backup removed"
        )

    def prepare_fixtures(self) -> None:
        pins4 = self.args.echo_ip or None
        self.fixture4 = echo_fixture(self.args.echo_url, socket.AF_INET, pins4)
        if self.args.client_ipv4:
            self.client4 = str(ipaddress.ip_address(self.args.client_ipv4))
        else:
            self.client4 = discover_source(
                self.fixture4.addresses[0], self.fixture4.port, self.args.client_interface
            )
        client_address = ipaddress.ip_address(self.client4)
        self.client4 = validate_client_ipv4(self.client4)
        self.fixture4.bind = self.args.client_interface or (
            self.client4 if self.args.client_ipv4 else None
        )
        for address in self.fixture4.addresses:
            observed, result = request_ip(self.fixture4, address, self.args.timeout)
            if result.rc == 0 and observed:
                if self.baseline4 is None:
                    self.baseline4 = observed
                if observed == self.baseline4:
                    self.fixture4.selected.append(address)
        # Three baseline-reachable addresses separate the primary DIRECT, the
        # overlapping specific/broad rule target, and the terminal MATCH target.
        if len(self.fixture4.selected) < 3:
            raise AcceptanceError("three reachable IPv4 echo addresses with one external IP are required")
        if self.args.udp_ntp:
            self.udp4 = endpoint(self.args.udp_ntp)
            if ipaddress.ip_address(self.udp4[0]).version != 4:
                raise AcceptanceError("RPX_UDP_NTP must be an IPv4 endpoint")
            if not self.ntp(*self.udp4, self.args.timeout):
                raise AcceptanceError("configured IPv4 UDP NTP fixture is not reachable at baseline")
        # IPv6 is attempted only if a real global source and successful baseline
        # exchange exist. Any missing prerequisite remains an explicit NOT-RUN.
        try:
            self.fixture6 = echo_fixture(self.args.echo6_url, socket.AF_INET6, self.args.echo6_ip or None)
            address6 = self.fixture6.addresses[0]
            candidate6 = ipaddress.ip_address(discover_source(
                address6, self.fixture6.port, self.args.client_interface
            ))
            if candidate6.is_global:
                self.client6 = str(candidate6)
                self.fixture6.bind = self.args.client_interface or (
                    self.client6 if self.args.client_ipv6 else None
                )
                observed6, result6 = request_ip(self.fixture6, address6, self.args.timeout)
                if result6.rc == 0 and observed6:
                    self.baseline6 = observed6
                    self.fixture6.selected.append(address6)
                else:
                    self.client6 = None
        except (AcceptanceError, OSError, ValueError):
            self.client6 = None
            self.fixture6 = None
        if self.args.udp_ntp6 and self.client6:
            self.udp6 = endpoint(self.args.udp_ntp6)
            if ipaddress.ip_address(self.udp6[0]).version != 6:
                raise AcceptanceError("RPX_UDP_NTP6 must be an IPv6 endpoint")
            if not self.ntp(*self.udp6, self.args.timeout):
                raise AcceptanceError("configured IPv6 UDP NTP fixture is not reachable at baseline")

    def preflight(self) -> str:
        command = (
            "printf 'model='; if [ -s /proc/device-tree/model ]; then cat /proc/device-tree/model; "
            "elif [ -s /proc/device-tree/compatible ]; then tr '\\000' '\\n' < /proc/device-tree/compatible | head -n 1; "
            "else uname -n; fi\n"
            "printf 'kernel='; uname -r\n"
            "printf 'entware='; sed -n 's/^PRETTY_NAME=//p' /opt/etc/entware_release | tr -d '\"'\n"
            "printf 'ndm='; ndmc -c 'show version' 2>/dev/null | awk '/release:/{print $2; exit}'\n"
            "printf 'installed='; opkg status rpx 2>/dev/null | awk '/^Status:/{print $2}'\n"
            "printf 'boot_id='; cat /proc/sys/kernel/random/boot_id"
        )
        result = self.remote("read model/NDM/Entware/package/service identity", command)
        values: dict[str, str] = {}
        for line in result.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = sanitize(value.strip())
        if values.get("installed") != "install":
            raise AcceptanceError("the pre-existing rpx package could not be identified")
        if "5.01" not in values.get("ndm", "") and not values.get("ndm"):
            raise AcceptanceError("NDM release is unavailable")
        running = self.ssh(f"{INIT} status >/dev/null 2>&1", check=False).rc == 0
        # Detect an unsuitable echo fixture before backup/install. curl proxy
        # variables do not disable a separate transparent proxy, so compare the
        # LAN client's baseline with the same pinned request from the router.
        router_command = "env " + " ".join(f"-u {name}" for name in PROXY_VARS) + " "
        router_command += shlex.join(curl_arguments(
            self.fixture4, self.fixture4.selected[0], self.args.timeout, bind=False
        ))
        router_echo = self.ssh(router_command, timeout=self.args.timeout + 15, check=False)
        try:
            router_ip = str(ipaddress.ip_address(router_echo.stdout.strip())) if router_echo.rc == 0 else None
        except ValueError:
            router_ip = None
        if router_ip != self.baseline4:
            raise AcceptanceError(
                f"client baseline {self.baseline4} differs from router DIRECT {router_ip or 'unavailable'}; "
                "select a fixture not diverted by foreign transparent proxying"
            )
        self.original.update({"installed": True, "running": running})
        self.metadata.update(values)
        self.metadata["original_running"] = running
        self.metadata["client4"] = self.client4 + "/32"
        self.metadata["client6"] = self.client6 + "/128" if self.client6 else "NOT-RUN"
        self.metadata["package_sha256"] = self.package_sha
        self.metadata["package_binary_sha256"] = self.binary_sha
        self.metadata["baseline4"] = self.baseline4
        self.metadata["baseline6"] = self.baseline6 or "NOT-RUN"
        return (
            f"model={values.get('model', 'unknown')} NDM={values.get('ndm', 'unknown')} "
            f"Entware={values.get('entware', 'unknown')} original_running={running}; "
            f"baseline_external_IPv4={self.baseline4}; policy_source={self.client4}/32"
        )

    def run(self) -> int:
        if not (self.args.allow_device_changes or os.environ.get("RPX_ACCEPT_DEVICE_CHANGES") == "1"):
            raise AcceptanceError(
                "physical acceptance requires --allow-device-changes or RPX_ACCEPT_DEVICE_CHANGES=1"
            )
        if not self.package_path.is_file():
            raise AcceptanceError("the real target package is missing")
        self.package_sha, self.binary_sha = package_hashes(self.package_path)
        try:
            def prepare() -> str:
                self.prepare_fixtures()
                assert self.fixture4 is not None
                return (
                    f"{len(self.fixture4.selected)} pinned IPv4 echo addresses share "
                    f"baseline={self.baseline4}; policy_source={self.client4}/32; "
                    f"UDP4={'configured' if self.udp4 else 'NOT-RUN'}"
                )

            self.require("fixture-preflight", "Validate pinned echo/UDP fixtures before any device command.", prepare)
            self.require("identity", "Record physical model/NDM/Entware identity and baseline.", self.preflight)
            self.require("backup", "Preserve original config/token/service intent and foreign state.", self.backup)
            self.require("install", "Upload and install the exact tested IPK through SSH/opkg.", self.upload_and_install)
            self.require("start", "Start real check/serve/rules lifecycle behind a closed guard.", self.start_policy)

            def initial_direct() -> str:
                before = self.counter(4, "tcp")
                observed = self.direct_ip(self.fixture4, self.fixture4.selected[0], self.baseline4)
                after = self.counter(4, "tcp")
                if after <= before:
                    raise AcceptanceError("transparent DIRECT did not increase the real TPROXY counter")
                return f"baseline={self.baseline4} transparent_DIRECT={observed}; IPv4 TCP TPROXY {before} -> {after}"

            self.require("direct-ipv4", "Transparent IPv4 DIRECT keeps the baseline external IP and uses TPROXY.", initial_direct)
            if self.udp4:
                self.require("direct-udp4", "Transparent IPv4 UDP uses TPROXY and receives a valid NTP reply.",
                             lambda: self.assert_udp_open(4))
            else:
                self.not_run("direct-udp4", "Transparent IPv4 UDP acceptance.", "no RPX_UDP_NTP fixture supplied")
            if self.fixture6 and self.client6:
                def direct6() -> str:
                    before = self.counter(6, "tcp")
                    observed = self.direct_ip(self.fixture6, self.fixture6.selected[0], self.baseline6)
                    after = self.counter(6, "tcp")
                    if after <= before:
                        raise AcceptanceError("IPv6 TPROXY counter did not increase")
                    return f"baseline={self.baseline6} transparent_DIRECT={observed}; IPv6 TCP TPROXY {before} -> {after}"
                self.require("direct-ipv6", "Transparent IPv6 DIRECT keeps the external IP and uses TPROXY.", direct6)
                if self.udp6:
                    self.require("direct-udp6", "Transparent IPv6 UDP acceptance.", lambda: self.assert_udp_open(6))
                else:
                    self.not_run("direct-udp6", "Transparent IPv6 UDP acceptance.", "no RPX_UDP_NTP6 fixture supplied")
            else:
                self.not_run("direct-ipv6", "Physical external IPv6 DIRECT acceptance.",
                             "no working global IPv6 client/WAN echo fixture")
                self.not_run("direct-udp6", "Physical external IPv6 UDP acceptance.",
                             "no working global IPv6 client/WAN fixture")
                self.limitations.append("External IPv6 was NOT-RUN; no genuine client/WAN fixture was available.")

            def reject_order() -> str:
                second = self.fixture4.selected[1]
                third = self.fixture4.selected[2]
                second_result = self.reject_ip(self.fixture4, second)
                # The first address is explicitly DIRECT, the second is the
                # specific REJECT before its /24 DIRECT, and the third reaches
                # only the terminal MATCH,REJECT.
                third_result = self.reject_ip(self.fixture4, third)
                return f"specific-before-broad REJECT: {second_result}; terminal MATCH,REJECT: {third_result}"

            self.require("reject-first-order", "Specific REJECT precedes overlapping DIRECT; terminal MATCH rejects.", reject_order)

            def direct_order() -> str:
                self.reload_valid(True)
                second = self.fixture4.selected[1]
                before = self.counter(4, "tcp")
                observed = self.direct_ip(self.fixture4, second, self.baseline4)
                after = self.counter(4, "tcp")
                if after <= before:
                    raise AcceptanceError("reordered DIRECT did not traverse TPROXY")
                terminal = self.direct_ip(self.fixture4, self.fixture4.selected[2], self.baseline4)
                return (f"broad /24 DIRECT now wins for {second}; terminal MATCH,DIRECT echo={terminal}; "
                        f"reordered echo={observed}; TCP TPROXY {before} -> {after}")

            self.require("direct-first-order", "Reversing overlapping rules makes DIRECT win; terminal DIRECT works.", direct_order)

            def invalid_reload() -> str:
                snapshot_before = self.ssh(f"sha256sum {SNAPSHOT} | awk '{{print $1}}'", check=True).stdout.strip()
                self.write_remote("/opt/etc/rpx/rules.txt", "MATCH,RELOAD-SECRET-ACTION\n")
                before = int(self.ssh(
                    "grep -c 'reload failed, keeping previous rules:' /opt/var/log/rpx.log 2>/dev/null || :",
                    check=True,
                ).stdout.strip() or 0)
                self.remote("send SIGHUP for an invalid route reload", "kill -HUP $(cat /opt/var/run/rpx.pid)")
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    count = int(self.ssh(
                        "grep -c 'reload failed, keeping previous rules:' /opt/var/log/rpx.log 2>/dev/null || :",
                        check=True,
                    ).stdout.strip() or 0)
                    if count > before:
                        break
                    time.sleep(0.5)
                else:
                    raise AcceptanceError("invalid SIGHUP reload was not rejected within 20 seconds")
                snapshot_after = self.ssh(f"sha256sum {SNAPSHOT} | awk '{{print $1}}'", check=True).stdout.strip()
                if snapshot_before != snapshot_after:
                    raise AcceptanceError("invalid reload replaced the last-known-good snapshot")
                self.direct_ip(self.fixture4, self.fixture4.selected[1], self.baseline4)
                leak = self.ssh(
                    f"grep -F 'RELOAD-SECRET-ACTION' /opt/var/log/rpx.log {STATUS} {SNAPSHOT} >/dev/null 2>&1",
                    check=False,
                ).rc
                if leak == 0:
                    raise AcceptanceError("invalid route text leaked into a durable/log surface")
                self.write_route(True)
                return "invalid SIGHUP rejected; LKG hash unchanged; prior DIRECT still works; route text absent from status/log/snapshot"

            self.require("invalid-reload", "Invalid SIGHUP leaves the active route and LKG intact without secret leakage.", invalid_reload)

            def lkg_recovery() -> str:
                self.remote("stop before controlled active-route corruption", f"{INIT} stop")
                self.write_remote("/opt/etc/rpx/rules.txt", "MATCH,CORRUPT-SECRET-ACTION\n")
                self.remote("start with corrupt active route and valid LKG", f"{INIT} start", timeout=60)
                status = self.assert_healthy_status()
                _, values = self.lifecycle()
                if values.get("reason") != "policy-recovered" or values.get("recovery") != "recovered":
                    raise AcceptanceError(f"LKG recovery reason missing: {self.lifecycle_evidence()}")
                recovered_reason = self.ssh(
                    f"grep -F '\"reason\":\"active-route-invalid\"' {RECOVERY} >/dev/null", check=False
                ).rc
                if recovered_reason != 0:
                    raise AcceptanceError("active-route-invalid recovery record is missing")
                self.direct_ip(self.fixture4, self.fixture4.selected[1], self.baseline4)
                leak = self.ssh(
                    f"grep -F 'CORRUPT-SECRET-ACTION' /opt/var/log/rpx.log {STATUS} {RECOVERY} >/dev/null 2>&1",
                    check=False,
                ).rc
                if leak == 0:
                    raise AcceptanceError("corrupt route text leaked into a durable/log surface")
                self.reload_valid(True)
                return f"{status}; active-route-invalid recorded; recovered DIRECT works; corrupt route text withheld"

            self.require("lkg-recovery", "Controlled policy corruption recovers the last-known-good route.", lkg_recovery)

            def operator_stop() -> str:
                self.remote("operator stop", f"{INIT} stop")
                status = self.wait_for_closed_status("stopped", "operator-stop")
                traffic = self.assert_closed_traffic("operator stop")
                self.remote("restart after operator stop", f"{INIT} start", timeout=60)
                self.assert_healthy_status()
                self.direct_ip(self.fixture4, self.fixture4.selected[0], self.baseline4)
                return f"{status}; {traffic}; restart recovered DIRECT"

            self.require("operator-stop", "Stop closes all available external policy traffic but preserves LAN admin.", operator_stop)
            self.require("daemon-crash", "SIGKILL persists daemon-exited, closes traffic, and restart recovers.", self.crash)
            self.require("netfilter-running", "A real NDM rebuild while running restores TPROXY.", lambda: self.netfilter_rebuild(True))

            def stopped_rebuild() -> str:
                self.remote("stop before the real stopped-state rebuild", f"{INIT} stop")
                return self.netfilter_rebuild(False)

            self.require("netfilter-stopped", "A real NDM rebuild while stopped retains closure and operator-stop.", stopped_rebuild)

            def autostart() -> str:
                # Check the less disruptive failure modes before disconnecting
                # the router. Reboot starts from a known healthy policy mode.
                self.remote("start policy before the physical reboot", f"{INIT} start", timeout=60)
                self.assert_healthy_status()
                return self.reboot_and_prove()

            self.require("reboot-autostart", "Physical reboot proves Entware/netfilter.d autostart and guarded startup.", autostart)
            self.require("uninstall", "Package removal restores ordinary routing and removes only rpx objects.", self.uninstall_and_check)
            restored = self.restore()
            self.record("final-restoration", "Reinstall tested package and restore original config/token/service intent.", "PASS", restored)
            if not self.udp4:
                self.limitations.append("No IPv4 UDP fixture was supplied; physical UDP checks were NOT-RUN.")
            if self.udp4:
                self.limitations.append("UDP used a validated public NTP exchange, not a private controlled echo server.")
            self.limitations.append("No throughput, benchmark, Fake-IP, VLESS, exact-node, graph, or admin-UX acceptance was performed.")
            return 0 if not self.failed else 1
        except AcceptanceError:
            self.failed = True
            return 1
        finally:
            if self.backup_ready and self.final.get("disposition") in {"not restored yet"}:
                try:
                    restored = self.restore()
                    self.record("final-restoration", "Rollback/final restoration after an interrupted acceptance.", "PASS", restored)
                except Exception as error:
                    self.failed = True
                    self.record("final-restoration", "Rollback/final restoration after an interrupted acceptance.",
                                "FAIL", f"{sanitize(error)}; on-router backup retained at {WORK}")
            if self.final.get("disposition") == "not restored yet" and not self.backup_ready:
                self.final["disposition"] = "no device mutation completed"
            pending = [
                "identity", "backup", "install", "start", "direct-ipv4", "direct-udp4",
                "direct-ipv6", "direct-udp6", "reject-first-order", "direct-first-order",
                "invalid-reload", "lkg-recovery", "reboot-autostart", "operator-stop",
                "daemon-crash", "netfilter-running", "netfilter-stopped", "uninstall",
                "final-restoration",
            ]
            present = {check.name for check in self.checks}
            for name in pending:
                if name not in present:
                    self.checks.append(Check(
                        name, "Physical acceptance step.", "NOT-RUN",
                        "not reached because an earlier required check failed; see the first FAIL",
                    ))
            self.metadata["finished"] = utcnow()
            self.write_report()

    def write_report(self) -> None:
        verdict = "FAIL" if self.failed or any(c.result == "FAIL" for c in self.checks) else "IN PROGRESS"
        if self.final.get("disposition") == "installed/recovered" and not self.failed:
            if any(c.name == "uninstall" and c.result == "PASS" for c in self.checks):
                verdict = "PASS"
        rows = [
            "# S01 physical KN-1011 acceptance",
            "",
            f"**Verdict:** {verdict}",
            "",
            "This report covers only S01 policy TPROXY, DIRECT/REJECT, fail-closed lifecycle, recovery, reboot, and package removal. It does not claim S02/S03 behavior or performance.",
            "",
            "## Device and artifact identity",
            "",
            "| Field | Value |",
            "|---|---|",
        ]
        labels = {
            "model": "Model", "kernel": "Kernel", "ndm": "NDM release", "entware": "Entware",
            "package_sha256": "IPK SHA-256", "package_binary_sha256": "Packaged rpx SHA-256",
            "baseline4": "Baseline external IPv4", "baseline6": "Baseline external IPv6",
            "client4": "Bounded IPv4 policy source", "client6": "Bounded IPv6 policy source",
            "original_running": "Originally running", "started": "Run started (UTC)",
            "finished": "Run finished (UTC)", "boot_before": "Boot ID before reboot",
            "boot_after": "Boot ID after reboot",
        }
        self.metadata.setdefault("started", self.started)
        for key, label in labels.items():
            if key in self.metadata:
                rows.append(f"| {label} | `{sanitize(self.metadata[key])}` |")
        rows += [
            "",
            "All IP-echo requests used `curl --noproxy '*'` with proxy environment variables removed and `--resolve` pins. No Fake-IP/DNS implementation was assumed.",
            "",
            "## Checks",
            "",
            "| UTC | Check | Result | Evidence |",
            "|---|---|---|---|",
        ]
        if not self.checks:
            rows.append("| - | No checks executed | NOT-RUN | Physical prerequisites were not satisfied. |")
        for check in self.checks:
            evidence = sanitize(check.evidence).replace("|", "\\|").replace("\n", " ")
            rows.append(f"| {check.timestamp} | {check.name}: {check.description} | **{check.result}** | {evidence} |")
        rows += ["", "## Sanitized command timeline", ""]
        if self.events:
            for timestamp, command in self.events:
                rows.append(f"- `{timestamp}` `{sanitize(command).replace('`', chr(39))}`")
        else:
            rows.append("- No device commands executed.")
        rows += ["", "## Limitations and exclusions", ""]
        limitations = self.limitations or ["The run has not reached its final limitations/disposition stage."]
        for limitation in limitations:
            rows.append(f"- {sanitize(limitation)}")
        rows += [
            "- Missing fixtures are NOT-RUN, never PASS. T05 remains the required healthy dual-stack/UDP contract proof.",
            "- Public IP-echo/NTP availability is an external dependency; requests were bounded and contained no application payload or credentials.",
            "",
            "## Final device disposition",
            "",
        ]
        if self.final:
            for key, value in self.final.items():
                rows.append(f"- **{key.replace('_', ' ')}:** {sanitize(value)}")
        else:
            rows.append("- No device changes were made.")
        rows += [
            "",
            "No tokens, subscription URLs, VLESS UUIDs, full configuration exports, or client application payloads are included. Token-bearing backups remained inside a mode-0700 router workspace and were removed only after verified restoration.",
            "",
        ]
        content = "\n".join(rows)
        # Defense in depth: never persist the two deliberate negative-test markers.
        if "RELOAD-SECRET-ACTION" in content or "CORRUPT-SECRET-ACTION" in content:
            raise AcceptanceError("report sanitizer refused to persist test route content")
        self.report_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.report_path.with_name(self.report_path.name + ".tmp")
        temporary.write_text(content, encoding="utf-8")
        os.replace(temporary, self.report_path)


class LocalSelfTests(unittest.TestCase):
    def test_endpoint_and_malformed_inputs(self) -> None:
        self.assertEqual(endpoint("127.0.0.1:123"), ("127.0.0.1", 123))
        self.assertEqual(endpoint("[2001:db8::1]:123"), ("2001:db8::1", 123))
        for value in ["missing-port", "2001:db8::1:123", "[bad]:123", "127.0.0.1:0"]:
            with self.assertRaises((ValueError, AcceptanceError), msg=value):
                endpoint(value)

    def test_echo_rejects_credentials_and_bad_scheme(self) -> None:
        with self.assertRaises(AcceptanceError):
            echo_fixture("vless://user@example.test", socket.AF_INET, ["192.0.2.1"])
        with self.assertRaises(AcceptanceError):
            echo_fixture("https://user:password@example.test", socket.AF_INET, ["192.0.2.1"])
        with self.assertRaises(AcceptanceError):
            echo_fixture("https://example.test", socket.AF_INET6, ["192.0.2.1"])

    def test_curl_is_unproxied_and_pinned(self) -> None:
        fixture = Fixture("https://example.test/ip", "example.test", 443, ["192.0.2.1"])
        argv = curl_arguments(fixture, "192.0.2.1", 3)
        self.assertIn("--noproxy", argv)
        self.assertIn("192.0.2.1", argv[argv.index("--resolve") + 1])
        fixture.bind = "en0"
        bound = curl_arguments(fixture, "192.0.2.1", 3)
        self.assertEqual(bound[bound.index("--interface") + 1], "en0")
        self.assertNotIn("--interface", curl_arguments(fixture, "192.0.2.1", 3, bind=False))
        env = unproxied_environment()
        for name in PROXY_VARS:
            self.assertNotIn(name, env)

    def test_client_source_rejects_fake_ip_and_bad_interfaces(self) -> None:
        for value in ["198.18.0.1", "198.19.255.254", "127.0.0.1", "0.0.0.0"]:
            with self.assertRaises(AcceptanceError, msg=value):
                validate_client_ipv4(value)
        self.assertEqual(validate_client_ipv4("192.168.1.58"), "192.168.1.58")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            with self.assertRaises(AcceptanceError):
                bind_socket_interface(sock, "not a valid interface")

    def test_sanitizer_removes_secret_shapes_not_hashes(self) -> None:
        digest = "a" * 64
        dirty = (
            "token=abc123 uuid=123e4567-e89b-12d3-a456-426614174000 "
            "vless://secret@example.test sha256=" + digest
        )
        clean = sanitize(dirty)
        self.assertNotIn("abc123", clean)
        self.assertNotIn("123e4567", clean)
        self.assertNotIn("vless://", clean)
        self.assertIn(digest, clean)

    def test_status_parser_and_invalid_verdict(self) -> None:
        self.assertEqual(parse_kv_line("state=failed reason=daemon-exited")["reason"], "daemon-exited")
        with self.assertRaises(ValueError):
            # Construct only the lightweight report writer state; no SSH is made.
            DeviceAcceptance(argparse.Namespace(
                report="docs/research/s01-kn1011-acceptance.md",
                package="target/s01/rpx_0.2.0_mipsel-3.4_kn.ipk", ssh=DEFAULT_SSH,
            )).record("bad", "bad", "MAYBE", "bad")

    def test_ntp_rejects_unrelated_reply(self) -> None:
        query = ntp_packet()
        self.assertEqual(len(query), 48)
        self.assertNotEqual(query[24:32], query[40:48])

    def test_foreign_fingerprint_normalizes_only_observed_dynamic_ndm_values(self) -> None:
        before = """-A CLOUD_UDP_SERVICE_NF_CHAIN_ -s 95.213.212.50/32 -p udp -m udp --sport 9 --dport 4043 -j ACCEPT
-A COALAGENT_NF_CHAIN_ -p udp -m udp --dport 57084 -j ACCEPT
-A _NDM_IP_PUBLIC -p udp -m udp --dport 43338 -j ACCEPT
-A STATIC_FOREIGN -p tcp --dport 443 -j ACCEPT
"""
        after = before.replace("95.213.212.50", "31.135.14.238").replace(
            "57084", "55370"
        ).replace("43338", "41892").replace("--sport 9", "--sport 4044")
        self.assertEqual(normalize_foreign_snapshot(before), normalize_foreign_snapshot(after))
        self.assertNotEqual(
            normalize_foreign_snapshot(before),
            normalize_foreign_snapshot(after.replace("443", "444")),
        )
        self.assertNotEqual(
            normalize_foreign_snapshot(before),
            normalize_foreign_snapshot(after.replace("--sport 4044", "--sport 4045")),
        )

    def test_udp_fixture_has_an_explicit_direct_terminal_exception(self) -> None:
        runner = DeviceAcceptance.__new__(DeviceAcceptance)
        runner.fixture4 = Fixture(
            "https://example.test/ip", "example.test", 443,
            ["192.0.2.1"], ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
        )
        runner.udp4 = ("198.51.100.1", 123)
        runner.udp6 = None
        runner.client6 = None
        route = runner.route_text(False)
        self.assertIn("IP-CIDR,198.51.100.1/32,DIRECT\n", route)
        self.assertTrue(route.endswith("MATCH,REJECT\n"))


def self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LocalSelfTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--package", default="target/s01/rpx_0.2.0_mipsel-3.4_kn.ipk")
    parser.add_argument("--report", default="docs/research/s01-kn1011-acceptance.md")
    parser.add_argument("--ssh", default=os.environ.get("RPX_SSH", DEFAULT_SSH))
    parser.add_argument("--echo-url", default=os.environ.get("RPX_ECHO_URL", DEFAULT_ECHO))
    parser.add_argument("--echo-ip", action="append", default=None,
                        help="repeatable IPv4 --resolve pin; default resolves --echo-url")
    parser.add_argument("--echo6-url", default=os.environ.get("RPX_ECHO6_URL", DEFAULT_ECHO6))
    parser.add_argument("--echo6-ip", action="append", default=None,
                        help="repeatable IPv6 --resolve pin")
    parser.add_argument("--udp-ntp", default=os.environ.get("RPX_UDP_NTP"),
                        help="optional external IPv4 NTP HOST:PORT UDP fixture")
    parser.add_argument("--udp-ntp6", default=os.environ.get("RPX_UDP_NTP6"),
                        help="optional external IPv6 NTP [HOST]:PORT UDP fixture")
    parser.add_argument("--client-ipv4", default=os.environ.get("RPX_CLIENT_IPV4"))
    parser.add_argument("--client-ipv6", default=os.environ.get("RPX_CLIENT_IPV6"))
    parser.add_argument(
        "--client-interface", default=os.environ.get("RPX_CLIENT_INTERFACE"),
        help="LAN interface (for example en0) forced for all local echo/UDP fixtures",
    )
    parser.add_argument(
        "--resume-backup", action="store_true",
        default=os.environ.get("RPX_RESUME_BACKUP") == "1",
        help="reuse a retained rollback only after package/config/token identity checks",
    )
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("RPX_ACCEPT_TIMEOUT", "6")))
    parser.add_argument("--reboot-timeout", type=float, default=float(os.environ.get("RPX_REBOOT_TIMEOUT", "300")))
    parser.add_argument("--allow-device-changes", action="store_true",
                        help="required opt-in for package/netfilter/reboot changes")
    parser.add_argument("--self-test", action="store_true", help="run local tests only; no SSH or device access")
    args = parser.parse_args(argv)
    if args.timeout <= 0 or args.reboot_timeout <= 0:
        parser.error("timeouts must be positive")
    return args


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return self_test()
    runner = DeviceAcceptance(args)
    try:
        return runner.run()
    except AcceptanceError as error:
        print(f"ERROR: {sanitize(error)}", file=sys.stderr)
        runner.failed = True
        runner.metadata["finished"] = utcnow()
        try:
            runner.write_report()
        except Exception:
            pass
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
