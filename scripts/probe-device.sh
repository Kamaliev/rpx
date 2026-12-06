#!/bin/sh
# Phase 0: target device capability probe (KeeneticOS/Entware, OpenWrt, generic Linux).
# Read-only. Does not load modules, does not change firewall/routing state.
# Usage: sh probe-device.sh > probe-$(hostname)-$(date +%Y%m%d).txt 2>&1

section() { printf '\n===== %s =====\n' "$1"; }
run() { printf '$ %s\n' "$*"; sh -c "$*" 2>&1 | head -n "${LIMIT:-200}"; }
have() { command -v "$1" >/dev/null 2>&1; }

section "identity"
run "uname -a"
run "cat /proc/version"
run "cat /etc/os-release /etc/openwrt_release 2>/dev/null"
run "ndmc -c 'show version' 2>/dev/null"
run "cat /opt/etc/entware_release 2>/dev/null; opkg print-architecture 2>/dev/null"

section "cpu"
run "cat /proc/cpuinfo"
run "grep -m1 -i features /proc/cpuinfo | tr ' ' '\n' | grep -E '^(aes|pmull|sha1|sha2|sha3|sha512|crc32|asimd|atomics|neon|vfpv4)$' | sort -u"
run "ls /sys/devices/system/cpu/ | grep -E '^cpu[0-9]+$' | wc -l"
run "cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_cur_freq /sys/devices/system/cpu/cpu*/cpufreq/cpuinfo_max_freq 2>/dev/null"
run "getconf LONG_BIT; getconf PAGESIZE"
run "cat /proc/device-tree/compatible 2>/dev/null | tr '\0' '\n'"

section "memory/storage"
run "cat /proc/meminfo"
run "df -h"
run "cat /proc/mtd 2>/dev/null"
run "mount"
run "cat /proc/sys/vm/overcommit_memory /proc/sys/vm/min_free_kbytes"

section "libc"
run "ls -l /lib/ld-* /lib/libc* /opt/lib/ld-* /opt/lib/libc* 2>/dev/null"
run "/opt/lib/libc.so.6 2>/dev/null | head -n1"

section "kernel config"
for f in /proc/config.gz /boot/config-$(uname -r); do [ -e "$f" ] && echo "found $f"; done
if [ -e /proc/config.gz ]; then
  run "zcat /proc/config.gz | grep -E 'TPROXY|NF_SOCKET|XT_MATCH_SOCKET|NETFILTER_XT_TARGET_(TPROXY|MARK|CONNMARK)|NF_TABLES|NFT_(TPROXY|SOCKET)|IP_SET|IP_ADVANCED_ROUTER|IP_MULTIPLE_TABLES|IPV6_MULTIPLE_TABLES|CONFIG_TUN|NF_FLOW_TABLE|BPF|TCP_FASTOPEN|SPLICE|IO_URING|TLS='"
fi

section "netfilter modules"
run "lsmod 2>/dev/null | grep -iE 'tproxy|socket|ipset|ip_set|nf_|xt_|nft|tun|hwnat|fastnat|ppe|flow' "
run "ls /lib/modules/$(uname -r)/ 2>/dev/null | grep -iE 'tproxy|socket|set|tun|nft|conntrack' "
run "find /lib/modules -name '*.ko' 2>/dev/null | grep -iE 'tproxy|xt_socket|nf_socket|ip_set|tun|nft_' | head -50"
run "cat /proc/net/ip_tables_targets /proc/net/ip_tables_matches /proc/net/ip_tables_names 2>/dev/null"
run "cat /proc/net/ip6_tables_targets /proc/net/ip6_tables_matches 2>/dev/null"
run "ls /proc/net/nf_conntrack* /proc/sys/net/netfilter/ 2>/dev/null"
run "cat /proc/sys/net/netfilter/nf_conntrack_max /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null"

section "tools"
for t in iptables ip6tables iptables-legacy iptables-nft nft ipset ip tc conntrack dnsmasq ndmc opkg perf strace; do
  if have "$t"; then printf '%-14s %s\n' "$t" "$(command -v $t)"; else printf '%-14s MISSING\n' "$t"; fi
done
run "iptables -V; ip -V"
run "ls -l /dev/net/tun"

section "routing"
run "ip -4 rule show; ip -6 rule show"
run "ip -4 route show table all | head -60"
run "ip -6 route show | head -40"
run "ip -br link; ip -br addr"

section "firewall (read-only listing)"
LIMIT=400 run "iptables-save 2>/dev/null"
LIMIT=200 run "ip6tables-save 2>/dev/null"
LIMIT=200 run "nft list ruleset 2>/dev/null"
run "ipset list -n 2>/dev/null"

section "hardware offload"
run "ls /proc/ | grep -iE 'hwnat|ppe|fastnat|ndm'"
run "ndmc -c 'show ppe' 2>/dev/null; ndmc -c 'show running-config' 2>/dev/null | grep -iE 'ppe|hwnat|swnat|fastnat|ipv6|component'"
run "ls /sys/kernel/debug 2>/dev/null | head"
run "ethtool -k eth0 2>/dev/null | grep -E 'offload|segmentation|scatter'"

section "network sysctl"
for k in net.core.rmem_max net.core.wmem_max net.core.rmem_default net.core.wmem_default \
         net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.ipv4.tcp_congestion_control \
         net.ipv4.tcp_available_congestion_control net.ipv4.tcp_fastopen \
         net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.ip_nonlocal_bind \
         net.core.somaxconn fs.file-max fs.nr_open; do
  printf '%s = %s\n' "$k" "$(sysctl -n $k 2>/dev/null)"
done
run "ulimit -n"

section "syscalls smoke (requires python3 or busybox, optional)"
run "grep -E 'splice|recvmmsg|sendmmsg|io_uring' /proc/kallsyms 2>/dev/null | grep -E ' T (sys|__arm64_sys)_' | head"

section "load"
run "cat /proc/loadavg; uptime"
run "top -bn1 2>/dev/null | head -25"

section "done"
