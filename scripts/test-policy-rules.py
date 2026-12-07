#!/usr/bin/env python3
"""Host-safe stateful tests for dist/rpx-rules.sh; no host firewall is touched."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "dist" / "rpx-rules.sh"
ENV_FILE = ROOT / "dist" / "ipk" / "rpx.env"

FAKE_XT = r'''#!/usr/bin/env python3
import json, os, pathlib, sys

tool = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
log = pathlib.Path(os.environ["FAKE_LOG"])
with log.open("a") as stream:
    stream.write(json.dumps([tool, *args]) + "\n")
state_path = pathlib.Path(os.environ["FAKE_STATE"])
if state_path.exists():
    state = json.loads(state_path.read_text())
else:
    state = {"chains": {}, "hooks": {}, "sets": {}, "rules": {}, "routes": {}}
raw = " ".join([tool, *args])
fail = os.environ.get("FAIL_CONTAINS")
if fail and fail in raw:
    raise SystemExit(1)

table = "filter"
while args:
    if args[0] == "-t":
        table = args[1]
        args = args[2:]
    else:
        break
if not args:
    raise SystemExit(2)
op = args[0]
chains, hooks = state["chains"], state["hooks"]
def ckey(chain): return f"{tool}:{table}:{chain}"
def hkey(base): return f"{tool}:{table}:{base}"
def target(items):
    return items[items.index("-j") + 1] if "-j" in items else None

result = 0
if op == "-N":
    key = ckey(args[1])
    if key in chains: result = 1
    else: chains[key] = []
elif op == "-F":
    key = ckey(args[1])
    if key not in chains or args[1] in {"INPUT", "FORWARD", "PREROUTING"}: result = 1
    else: chains[key] = []
elif op == "-X":
    key, chain = ckey(args[1]), args[1]
    referenced = any(chain in targets for name, targets in hooks.items()
                     if name.startswith(f"{tool}:{table}:"))
    if key not in chains or chains[key] or referenced: result = 1
    else: del chains[key]
elif op == "-E":
    old, new = args[1], args[2]
    old_key, new_key = ckey(old), ckey(new)
    if old_key not in chains or new_key in chains: result = 1
    else:
        chains[new_key] = chains.pop(old_key)
        for key, targets in hooks.items():
            if key.startswith(f"{tool}:{table}:"):
                hooks[key] = [new if item == old else item for item in targets]
        for key, rules in chains.items():
            if key.startswith(f"{tool}:{table}:"):
                chains[key] = [rule.replace(f"-j {old}", f"-j {new}") for rule in rules]
elif op in {"-I", "-D", "-C"}:
    base = args[1]
    wanted = target(args)
    targets = hooks.setdefault(hkey(base), [])
    if op == "-C":
        result = 0 if wanted in targets else 1
    elif op == "-I":
        if not any(key.endswith(f":{wanted}") for key in chains):
            result = 1
        else:
            targets.insert(0, wanted)
    elif wanted not in targets:
        result = 1
    else:
        targets.remove(wanted)
elif op == "-A":
    key = ckey(args[1])
    if key not in chains: result = 1
    elif os.environ.get("NO_TPROXY") == "1" and "TPROXY" in args: result = 1
    else: chains[key].append(" ".join(args[2:]))
elif op == "-L":
    key = ckey(args[1])
    if key not in chains: result = 1
    else:
        print(f"Chain {args[1]}")
        for rule in chains[key]: print(f"1 100 {rule}")
else:
    result = 2
state_path.write_text(json.dumps(state))
raise SystemExit(result)
'''

FAKE_IPSET = r'''#!/usr/bin/env python3
import ipaddress, json, os, pathlib, sys

args = sys.argv[1:]
with pathlib.Path(os.environ["FAKE_LOG"]).open("a") as stream:
    stream.write(json.dumps(["ipset", *args]) + "\n")
path = pathlib.Path(os.environ["FAKE_STATE"])
state = json.loads(path.read_text()) if path.exists() else {"chains": {}, "hooks": {}, "sets": {}, "rules": {}, "routes": {}}
sets = state["sets"]
raw = " ".join(["ipset", *args])
fail = os.environ.get("FAIL_CONTAINS")
if fail and fail in raw: raise SystemExit(1)
if not args: raise SystemExit(2)
op = args[0]
result = 0
if op == "create":
    name, kind = args[1], args[2]
    family = args[args.index("family") + 1]
    if name in sets:
        result = 0 if "-exist" in args else 1
    else:
        sets[name] = {"kind": kind, "family": family, "entries": []}
elif op == "destroy":
    name = args[1]
    referenced = any(f"--match-set {name} " in f" {rule} "
                     for rules in state["chains"].values() for rule in rules)
    if name not in sets or referenced: result = 1
    else: del sets[name]
elif op == "add":
    name, value = args[1], args[2]
    try:
        network = ipaddress.ip_network(value, strict=False)
        expected = 4 if sets[name]["family"] == "inet" else 6
        if network.version != expected: raise ValueError()
        entries = sets[name]["entries"]
        if str(network) not in entries and len(entries) >= 256: raise ValueError()
        if str(network) not in entries: entries.append(str(network))
    except (KeyError, ValueError):
        result = 1
elif op == "swap":
    left, right = args[1], args[2]
    if left not in sets or right not in sets:
        result = 1
    else:
        sets[left]["entries"], sets[right]["entries"] = sets[right]["entries"], sets[left]["entries"]
elif op == "list":
    if "-n" in args:
        for name in sets: print(name)
    elif args[-1] in sets:
        for entry in sets[args[-1]]["entries"]: print(entry)
    else: result = 1
else:
    result = 2
path.write_text(json.dumps(state))
raise SystemExit(result)
'''

FAKE_IP = r'''#!/usr/bin/env python3
import json, os, pathlib, sys

args = sys.argv[1:]
with pathlib.Path(os.environ["FAKE_LOG"]).open("a") as stream:
    stream.write(json.dumps(["ip", *args]) + "\n")
path = pathlib.Path(os.environ["FAKE_STATE"])
state = json.loads(path.read_text()) if path.exists() else {"chains": {}, "hooks": {}, "sets": {}, "rules": {}, "routes": {}}
family = args.pop(0)[1:]
kind, op = args[0], args[1]
value = " ".join(args[2:])
items = state["rules" if kind == "rule" else "routes"].setdefault(family, [])
if op in {"add", "replace"}:
    if op == "add" and value in items: raise SystemExit(1)
    if op == "replace":
        prefix = value.split()[0]
        items[:] = [item for item in items if not item.startswith(prefix)]
    items.append(value)
elif op == "del":
    if value not in items: raise SystemExit(1)
    items.remove(value)
elif op == "show":
    for item in items:
        print(f"90: from all {item}" if kind == "rule" else item)
else:
    raise SystemExit(2)
path.write_text(json.dumps(state))
'''


class Harness:
    def __init__(self, test: unittest.TestCase):
        self.test = test
        self.temp = Path(tempfile.mkdtemp(prefix="rpx-policy-test."))
        self.bin = self.temp / "bin"
        self.bin.mkdir()
        for name, content in {
            "iptables": FAKE_XT,
            "ip6tables": FAKE_XT,
            "ipset": FAKE_IPSET,
            "ip": FAKE_IP,
        }.items():
            path = self.bin / name
            path.write_text(content)
            path.chmod(0o755)
        self.state_path = self.temp / "state.json"
        self.log_path = self.temp / "commands.jsonl"
        self.env = os.environ.copy()
        self.env.update({
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "FAKE_STATE": str(self.state_path),
            "FAKE_LOG": str(self.log_path),
            "RPX_ENV": str(ENV_FILE),
            "POLICY_SRCS": "192.0.2.10/32 2001:db8:1::10/128",
            "LAN_IF": "lan",
            "LOCAL_DESTS4": "192.168.0.0/16",
            "LOCAL_DESTS6": "fc00::/7",
            "DNS_REDIRECT": "1",
            "DNS_PORT": "5300",
        })
        self.env.pop("FAIL_CONTAINS", None)
        self.env.pop("NO_TPROXY", None)

    def close(self):
        shutil.rmtree(self.temp)

    def run(self, *args, expect=0, **overrides):
        env = self.env.copy()
        env.update({key: str(value) for key, value in overrides.items()})
        result = subprocess.run(
            ["sh", str(RULES), *map(str, args)], cwd=ROOT, env=env,
            text=True, capture_output=True, timeout=20,
        )
        if expect is not None:
            self.test.assertEqual(
                expect, result.returncode,
                f"rpx-rules {' '.join(map(str, args))}\nstdout={result.stdout}\nstderr={result.stderr}\nlog={self.log_path.read_text() if self.log_path.exists() else ''}",
            )
        return result

    def state(self):
        if not self.state_path.exists():
            return {"chains": {}, "hooks": {}, "sets": {}, "rules": {}, "routes": {}}
        return json.loads(self.state_path.read_text())

    def hooks(self, tool, table, base):
        return self.state()["hooks"].get(f"{tool}:{table}:{base}", [])

    def rules(self, tool, table, chain):
        return self.state()["chains"].get(f"{tool}:{table}:{chain}", [])

    def assert_closed_guard(self, tool):
        self.test.assertEqual(["RPX_GUARD"], self.hooks(tool, "filter", "FORWARD"))
        self.test.assertEqual(["RPX_DNS_GUARD"], self.hooks(tool, "filter", "INPUT"))
        family = 4 if tool == "iptables" else 6
        guard = self.rules(tool, "filter", "RPX_GUARD")
        self.test.assertIn(f"-m set --match-set rpx_policy{family} src -j REJECT", guard)


class PolicyRulesTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness(self)

    def tearDown(self):
        self.h.close()

    def test_empty_oversized_and_invalid_selectors_never_create_catchall(self):
        result = self.h.run("guard", expect=None, POLICY_SRCS="")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("refusing an implicit catch-all", result.stderr)
        self.assertFalse(self.h.log_path.exists())

        selectors = " ".join(f"10.{index // 256}.{index % 256}.1/32" for index in range(257))
        result = self.h.run("guard", expect=None, POLICY_SRCS=selectors)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("256-entry limit", result.stderr)

        result = self.h.run("guard", expect=None, POLICY_SRCS="999.1.1.1/32")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("invalid policy prefix", result.stderr)
        self.assertEqual([], self.h.hooks("iptables", "filter", "FORWARD"))

    def test_dual_stack_tproxy_dns_idempotency_and_stop_retention(self):
        self.h.run("up", "tproxy", 12399, 12346, "0x40000000")
        for tool, family in (("iptables", 4), ("ip6tables", 6)):
            self.h.assert_closed_guard(tool)
            self.assertEqual(["RPX_POLICY_HOOK"], self.h.hooks(tool, "mangle", "PREROUTING"))
            self.assertEqual(["RPX_NAT_HOOK"], self.h.hooks(tool, "nat", "PREROUTING"))
            rules = self.h.rules(tool, "mangle", "RPX")
            self.assertTrue(any("-p tcp -j TPROXY --on-port 12399 --tproxy-mark 0x5a" in rule for rule in rules))
            self.assertTrue(any("-p udp -j TPROXY --on-port 12346 --tproxy-mark 0x5a" in rule for rule in rules))
            self.assertEqual("-m mark --mark 0x40000000 -j RETURN", rules[0])
            hook = self.h.rules(tool, "mangle", "RPX_POLICY_HOOK")
            self.assertIn(f"-m set --match-set rpx_policy{family} src -j RPX", hook)
            for proto in ("udp", "tcp"):
                for port in (53, 853):
                    self.assertTrue(any(f"-p {proto} --dport {port} -j RETURN" in rule for rule in hook))
            input_rules = self.h.rules(tool, "filter", "RPX_DNS_GUARD")
            for proto in ("udp", "tcp"):
                self.assertTrue(any(f"-p {proto} --dport 5300 -j ACCEPT" in rule for rule in input_rules))
                self.assertTrue(any(f"-p {proto} --dport 53 -j REJECT" in rule for rule in input_rules))
                self.assertTrue(any(f"-p {proto} --dport 853 -j REJECT" in rule for rule in input_rules))
                self.assertTrue(any(f"-p {proto} -m conntrack --ctorigdstport 53 -j REJECT" in rule for rule in input_rules))
            policy = self.h.rules(tool, "nat", "RPX_POLICY_NAT")
            self.assertLess(policy.index("-p udp --dport 53 -j RPX_DNS"), policy.index("-d 192.168.0.0/16 -j RETURN") if family == 4 else policy.index("-d fc00::/7 -j RETURN"))
            self.assertTrue(any("REDIRECT --to-ports 5300" in rule for rule in self.h.rules(tool, "nat", "RPX_DNS")))
            self.assertTrue(self.h.state()["rules"][str(family)])
            self.assertTrue(self.h.state()["routes"][str(family)])

        # A netfilter rebuild can lose one family's interception. restore is the
        # production repair verb and must converge without duplicating hooks.
        state = self.h.state()
        state["hooks"]["ip6tables:mangle:PREROUTING"] = []
        state["chains"]["ip6tables:mangle:RPX"] = []
        self.h.state_path.write_text(json.dumps(state))
        self.h.run("restore", "tproxy", 12399, 12346, "0x40000000")
        for tool in ("iptables", "ip6tables"):
            self.assertEqual(1, self.h.hooks(tool, "filter", "FORWARD").count("RPX_GUARD"))
            self.assertEqual(1, self.h.hooks(tool, "mangle", "PREROUTING").count("RPX_POLICY_HOOK"))
            self.assertTrue(self.h.rules(tool, "mangle", "RPX"))

        self.h.run("stop")
        for tool in ("iptables", "ip6tables"):
            self.h.assert_closed_guard(tool)
            self.assertNotIn("RPX_POLICY_HOOK", self.h.hooks(tool, "mangle", "PREROUTING"))
            self.assertNotIn("RPX_NAT_HOOK", self.h.hooks(tool, "nat", "PREROUTING"))
            self.assertFalse(self.h.rules(tool, "mangle", "RPX"))
        for family in (4, 6):
            self.assertFalse(self.h.state()["rules"][str(family)])
            self.assertFalse(self.h.state()["routes"][str(family)])
            self.assertIn(f"rpx_policy{family}", self.h.state()["sets"])
            self.assertIn(f"rpc_proxy{family}", self.h.state()["sets"])

        self.h.run("guard")
        self.h.run("guard")
        self.assertEqual(1, self.h.hooks("iptables", "filter", "FORWARD").count("RPX_GUARD"))

    def test_missing_listener_and_recursive_mark_refuse_partial_service(self):
        result = self.h.run("up", "tproxy", 12399, 0, "0x40000000", expect=None)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("requires active TCP and UDP TPROXY listeners", result.stderr)
        self.h.assert_closed_guard("iptables")
        self.h.assert_closed_guard("ip6tables")
        self.assertFalse(self.h.rules("iptables", "mangle", "RPX"))
        self.assertFalse(self.h.state()["rules"].get("4", []))

        result = self.h.run("up", "tproxy", 12399, 12346, "0x5a", expect=None)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("differ from the daemon routing mark", result.stderr)
        self.assertFalse(self.h.rules("ip6tables", "mangle", "RPX"))
        self.assertFalse(self.h.state()["routes"].get("6", []))

    def test_redirect_requires_opt_in_and_reports_tcp_only_degradation(self):
        result = self.h.run("up", "redirect", 12398, 0, "0x40000000", expect=None, DNS_REDIRECT=0)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("REDIRECT refused", result.stderr)
        self.h.assert_closed_guard("iptables")
        self.assertFalse(self.h.rules("iptables", "nat", "RPX_REDIRECT"))

        self.h.run("up", "redirect", 12398, 0, "0x40000000", DNS_REDIRECT=0, ALLOW_REDIRECT=1)
        for tool in ("iptables", "ip6tables"):
            self.h.assert_closed_guard(tool)
            self.assertNotIn("RPX_POLICY_HOOK", self.h.hooks(tool, "mangle", "PREROUTING"))
            redirect = self.h.rules(tool, "nat", "RPX_REDIRECT")
            self.assertTrue(any("-p tcp -j REDIRECT --to-ports 12398" in rule for rule in redirect))
            self.assertFalse(any("TPROXY" in rule for rule in redirect))
            self.assertTrue(any("--dport 53 -j REJECT" in rule for rule in self.h.rules(tool, "filter", "RPX_DNS_GUARD")))
        result = self.h.run("status", "redirect", 12398, 0, "0x40000000", DNS_REDIRECT=0, ALLOW_REDIRECT=1)
        self.assertIn("health=degraded reason=redirect-tcp-only", result.stdout)
        self.assertIn("family=ipv4", result.stdout)
        self.assertIn("family=ipv6", result.stdout)
        self.assertIn("1 100", result.stdout)

    def test_partial_ipv6_failure_cleans_interception_and_keeps_guards(self):
        failure = "ip6tables -t mangle -A RPX -p udp -j TPROXY"
        result = self.h.run("up", "tproxy", 12399, 12346, "0x40000000", expect=None, FAIL_CONTAINS=failure)
        self.assertNotEqual(0, result.returncode)
        result = self.h.run("status", expect=0)
        self.assertIn("backend=none", result.stdout)
        for tool in ("iptables", "ip6tables"):
            self.h.assert_closed_guard(tool)
            self.assertNotIn("RPX_POLICY_HOOK", self.h.hooks(tool, "mangle", "PREROUTING"))
            self.assertNotIn("RPX_NAT_HOOK", self.h.hooks(tool, "nat", "PREROUTING"))
        self.assertFalse(self.h.state()["rules"]["4"])
        self.assertFalse(self.h.state()["rules"]["6"])
        self.assertFalse(self.h.state()["routes"]["4"])
        self.assertFalse(self.h.state()["routes"]["6"])

    def test_failed_guard_replacement_retains_active_guard(self):
        self.h.run("guard")
        before = self.h.rules("iptables", "filter", "RPX_GUARD")
        result = self.h.run("guard", expect=None, FAIL_CONTAINS="iptables -t filter -A RPX_GUARD_NEW")
        self.assertNotEqual(0, result.returncode)
        self.assertEqual(["RPX_GUARD"], self.h.hooks("iptables", "filter", "FORWARD"))
        self.assertEqual(before, self.h.rules("iptables", "filter", "RPX_GUARD"))

    def test_uninstall_ignores_bad_policy_config_and_preserves_foreign_objects(self):
        self.h.run("up", "tproxy", 12399, 12346, "0x40000000")
        state = self.h.state()
        state["chains"]["iptables:filter:FOREIGN"] = ["-j ACCEPT"]
        state["hooks"]["iptables:filter:FORWARD"].append("FOREIGN")
        state["sets"]["foreign_sentinel"] = {"kind": "hash:net", "family": "inet", "entries": []}
        state["rules"]["4"].append("foreign-rule-sentinel")
        state["routes"]["4"].append("foreign-route-sentinel")
        self.h.state_path.write_text(json.dumps(state))

        self.h.run("uninstall", POLICY_SRCS="", DNS_PORT="invalid")
        state = self.h.state()
        self.assertIn("FOREIGN", self.h.hooks("iptables", "filter", "FORWARD"))
        self.assertIn("iptables:filter:FOREIGN", state["chains"])
        self.assertIn("foreign_sentinel", state["sets"])
        self.assertIn("foreign-rule-sentinel", state["rules"]["4"])
        self.assertIn("foreign-route-sentinel", state["routes"]["4"])
        for key in state["chains"]:
            self.assertFalse(key.split(":")[-1].startswith("RPX"), key)
        for name in ("rpx_policy4", "rpx_policy6", "rpc_proxy4", "rpc_proxy6"):
            self.assertNotIn(name, state["sets"])
        self.assertFalse(state["rules"]["6"])
        self.assertFalse(state["routes"]["6"])

    def test_probe_requires_both_families_and_cleans_temporary_chains(self):
        result = self.h.run("probe")
        self.assertEqual("tproxy", result.stdout.strip())
        result = self.h.run("probe", NO_TPROXY=1)
        self.assertEqual("redirect", result.stdout.strip())
        for key in self.h.state()["chains"]:
            self.assertNotIn("RPX_PROBE", key)


if __name__ == "__main__":
    unittest.main(verbosity=2)
