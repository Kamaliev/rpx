#!/bin/sh
# S2: TPROXY smoke test on the router. Affects ONLY tcp+udp to $TEST_IP from br0.
# Usage: sh s2-rules.sh up | down | status
TEST_IP=203.0.113.50
PORT=12345
MARK=0x5a
TABLE=90
CHAIN=RPC_S2

case "$1" in
up)
  iptables -t mangle -N $CHAIN 2>/dev/null
  iptables -t mangle -F $CHAIN
  iptables -t mangle -A $CHAIN -p tcp -d $TEST_IP -j TPROXY --on-port $PORT --tproxy-mark $MARK
  iptables -t mangle -A $CHAIN -p udp -d $TEST_IP -j TPROXY --on-port 12346 --tproxy-mark $MARK
  iptables -t mangle -C PREROUTING -i br0 -j $CHAIN 2>/dev/null || iptables -t mangle -I PREROUTING -i br0 -j $CHAIN
  ip rule add fwmark $MARK lookup $TABLE priority 90 2>&1
  ip route add local 0.0.0.0/0 dev lo table $TABLE 2>&1
  echo "rules up"; ;;
down)
  iptables -t mangle -D PREROUTING -i br0 -j $CHAIN 2>/dev/null
  iptables -t mangle -F $CHAIN 2>/dev/null
  iptables -t mangle -X $CHAIN 2>/dev/null
  ip rule del fwmark $MARK lookup $TABLE priority 90 2>/dev/null
  ip route del local 0.0.0.0/0 dev lo table $TABLE 2>/dev/null
  echo "rules down"; ;;
status)
  iptables -t mangle -S | grep -E "$CHAIN|PREROUTING"; ip rule; ip route show table $TABLE ;;
*) echo "usage: $0 up|down|status"; exit 1 ;;
esac
