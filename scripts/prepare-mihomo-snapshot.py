#!/usr/bin/env python3
"""Build a private, loopback-only rpx config from a prepared Mihomo snapshot."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import tempfile


BUILTINS = {"DIRECT", "REJECT", "PASS"}


def verified_files(snapshot):
    verified = {}
    for line in (snapshot / "SHA256SUMS").read_text().splitlines():
        digest, raw_name = line.split(maxsplit=1)
        name = raw_name.removeprefix("*").removeprefix("./")
        path = (snapshot / name).resolve(strict=True)
        if not path.is_relative_to(snapshot) or name in verified:
            raise ValueError("invalid checksum manifest path")
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("snapshot checksum mismatch")
        verified[name] = path
    return verified


def aliases(names):
    used = BUILTINS.copy()
    result = {}
    for index, name in enumerate(names, 1):
        alias = re.sub(r"[\s,#()]+", "_", name).strip("_")
        if not alias or alias.upper() in BUILTINS or alias in used:
            alias = f"imported-{index:02}"
        if alias in used:
            raise ValueError("duplicate local alias")
        used.add(alias)
        result[name] = alias
    return result


def private_copy(source, destination):
    shutil.copyfile(source, destination)
    destination.chmod(0o600)


def isolated_ports():
    with socket.socket() as socks, socket.socket() as admin:
        socks.bind(("127.0.0.1", 0))
        admin.bind(("127.0.0.1", 0))
        return socks.getsockname()[1], admin.getsockname()[1]


def prepare(snapshot, destination):
    verified = verified_files(snapshot)
    manifest = json.loads(verified["manifest.json"].read_text())
    routing = json.loads(verified["routing-snapshot.json"].read_text())
    groups = {group["name"]: group for group in routing["groups"]}
    nodes = manifest["nodes"]
    if len(groups) != len(routing["groups"]) or groups.keys() & nodes.keys():
        raise ValueError("duplicate group or node name")
    mapping = aliases([*nodes, *groups])
    mapping.update({name: name for name in BUILTINS})

    if destination.exists() or destination.is_symlink():
        raise ValueError("destination already exists")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix=".rpx-migration-", dir=destination.parent) as work:
        staging = Path(work) / "candidate"
        render(staging, verified, manifest, routing, groups, nodes, mapping)
        if destination.exists() or destination.is_symlink():
            raise ValueError("destination already exists")
        staging.rename(destination)
    print(f"Prepared {len(nodes)} servers, {len(manifest['providers'])} providers, "
          f"{len(routing['rules'])} rules and {len(groups)} groups")


def render(destination, verified, manifest, routing, groups, nodes, mapping):
    destination.mkdir(mode=0o700, exist_ok=False)
    (destination / "nodes").mkdir()
    (destination / "providers").mkdir()
    (destination / "admin.token").write_text(secrets.token_hex(32) + "\n")
    socks, admin = isolated_ports()
    config = [
        f"socks 127.0.0.1:{socks}",
        f"admin-listen 127.0.0.1:{admin}",
        "admin-token-file admin.token",
    ]
    for name, file_id in nodes.items():
        name_in_snapshot = f"nodes/{file_id}.txt"
        private_copy(verified[name_in_snapshot], destination / name_in_snapshot)
        config.append(f"outbound {mapping[name]} {name_in_snapshot}")
    for name, provider in manifest["providers"].items():
        if re.search(r"[\s,#()]", name):
            raise ValueError("rule-set name requires an explicit alias")
        path = provider["file"]
        if not re.fullmatch(r"providers/provider-[0-9]+\.txt", path):
            raise ValueError("unexpected provider path")
        private_copy(verified[path], destination / path)
        config.append(f"rule-provider {name} {provider['behavior']} text {path}")

    health = {(group["url"], group["interval"]) for group in groups.values() if "url" in group}
    if len(health) > 1:
        raise ValueError("snapshot contains multiple health check configurations")
    if health:
        url, interval = health.pop()
        if re.search(r"[\s#]", url):
            raise ValueError("health check URL requires escaping")
        config.extend([f"proxy-health-url {url}", f"proxy-health-interval {interval}"])

    for name, group in groups.items():
        selection = routing["selections"][name]
        kind = group["type"]
        members = ",".join(mapping[member] for member in selection["all"])
        config.append(f"proxy-group {mapping[name]} {kind} {members}")
        if kind == "select":
            config.append(f"proxy-select {mapping[name]} {mapping[selection['now']]}")

    rules = []
    for line in routing["rules"]:
        before, _, target = line.rpartition(",")
        flag = ""
        if target.strip() == "no-resolve":
            before, _, target = before.rpartition(",")
            flag = ",no-resolve"
        rules.append(f"{before},{mapping[target.strip()]}{flag}")
    (destination / "rules.txt").write_text("\n".join(rules) + "\n")
    (destination / "rpx.conf").write_text("\n".join([*config, "rules rules.txt"]) + "\n")
    (destination / "providers-check.txt").write_text(
        "".join(f"RULE-SET,{name},DIRECT\n" for name in manifest["providers"])
    )
    (destination / "providers-check.conf").write_text(
        "\n".join([*config, "rules providers-check.txt"]) + "\n"
    )
    (destination / "migration-map.json").write_text(json.dumps({
        "nodes": {name: mapping[name] for name in nodes},
        "groups": {name: mapping[name] for name in groups},
        "ports": {"socks": socks, "admin": admin},
    }, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        prepare(args.snapshot.resolve(strict=True), args.destination.absolute())
    except (OSError, KeyError, TypeError, ValueError):
        parser.exit(1, "Cannot prepare snapshot. Check its manifest, checksums and group members.\n")
