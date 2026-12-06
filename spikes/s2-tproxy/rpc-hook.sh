#!/bin/sh
# RPC S2 persistence test hook: logs each netfilter event and re-applies our rules if missing.
# KeeneticOS passes $table (e.g. mangle/nat/filter) and $type (iptables/ip6tables).
[ -f /tmp/rpc_hook_enabled ] || exit 0
echo "$(date +%T) table=$table type=$type" >> /tmp/rpc-hook.log
[ "$type" = "iptables" ] || exit 0
[ "$table" = "mangle" ] || exit 0
if ! iptables -t mangle -S PREROUTING | grep -q RPC_S2; then
  echo "$(date +%T)   chain missing -> reapply" >> /tmp/rpc-hook.log
  sh /tmp/s2-rules.sh up >> /tmp/rpc-hook.log 2>&1
fi
