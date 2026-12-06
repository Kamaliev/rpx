#!/bin/sh
# Run ON the router: usage sh router-mss.sh show|up|down
case "$1" in
show)
  ip link show eth3
  iptables -t mangle -S OUTPUT | grep TCPMSS
  ;;
up)
  iptables -t mangle -C OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -A OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  echo mss clamp on
  ;;
down)
  iptables -t mangle -D OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
  echo mss clamp off
  ;;
esac
