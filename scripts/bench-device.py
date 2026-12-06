#!/usr/bin/env python3
"""Throughput and router CPU per proxy, measured from a LAN client (A-3).

Each run downloads URL through a SOCKS5 proxy on the router with curl and reads the
proxy's utime+stime from /proc/PID/stat over SSH before and after.

Example (zsh):
  scripts/bench-device.py --ssh "ssh -S ~/.ssh/kn1011.sock -p 222 root@192.168.1.1" \\
    --proxy rpx=socks5h://192.168.1.1:11090=/tmp/bench/rpx.pid \\
    --proxy mihomo=socks5h://192.168.1.1:17890=/tmp/bench/mh.pid \\
    --url http://BENCH_HOST:18080/100m.bin --url https://BENCH_HOST:18443/100m.bin \\
    --runs 3 --csv bench.csv
"""

import argparse
import csv
import shlex
import statistics
import subprocess
import sys

CLK_TCK = 100  # USER_HZ on Linux routers


def ssh(base, command):
    out = subprocess.run(shlex.split(base) + ["-o", "BatchMode=yes", command],
                         check=True, capture_output=True, text=True)
    return out.stdout.strip()


def cpu_ticks(base, pid_file):
    return int(ssh(base, f"awk '{{print $14+$15}}' /proc/$(cat {pid_file})/stat"))


def download(proxy, url, timeout):
    out = subprocess.run(
        ["curl", "-sk", "-o", "/dev/null", "-m", str(timeout), "-w", "%{http_code} %{speed_download}",
         "-x", proxy, url], capture_output=True, text=True)
    code, speed = out.stdout.split()
    return code == "200", float(speed)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ssh", required=True, help="ssh command reaching the router")
    ap.add_argument("--proxy", action="append", required=True, help="NAME=SOCKS_URL=PID_FILE on the router")
    ap.add_argument("--url", action="append", required=True)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--csv")
    args = ap.parse_args()

    proxies = [p.split("=", 2) for p in args.proxy]
    rows = []
    for url in args.url:
        for run in range(1, args.runs + 1):
            for name, proxy, pid_file in proxies:
                before = cpu_ticks(args.ssh, pid_file)
                ok, speed = download(proxy, url, args.timeout)
                cpu = (cpu_ticks(args.ssh, pid_file) - before) / CLK_TCK
                row = {"url": url, "proxy": name, "run": run, "ok": ok,
                       "mbps": round(speed * 8 / 1e6, 1), "cpu_s": round(cpu, 2)}
                rows.append(row)
                print(row, file=sys.stderr, flush=True)

    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=rows[0].keys())
            w.writeheader()
            w.writerows(rows)

    print("| URL | proxy | Mbit/s median (min–max) | CPU s median | failed |")
    print("|---|---|---|---|---|")
    for url in args.url:
        for name, _, _ in proxies:
            sel = [r for r in rows if r["url"] == url and r["proxy"] == name]
            good = [r for r in sel if r["ok"]] or sel
            mbps = [r["mbps"] for r in good]
            cpu = [r["cpu_s"] for r in good]
            print(f"| {url} | {name} | {statistics.median(mbps)} ({min(mbps)}–{max(mbps)}) "
                  f"| {statistics.median(cpu)} | {len(sel) - sum(r['ok'] for r in sel)} |")


if __name__ == "__main__":
    main()
