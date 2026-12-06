#!/bin/sh
# IPv4 netfilter rules. up/restore accept backend, TCP port, UDP port and the outbound mark.
[ -f /opt/etc/rpx/rpx.env ] && . /opt/etc/rpx/rpx.env
LAN_IF=${LAN_IF:-br0}
FAKE_NET=${FAKE_NET:-198.18.0.0/16}
TPROXY_UDP_NET=${TPROXY_UDP_NET:-}
DNS_PORT=${DNS_PORT:-5300}
DNS_REDIRECT=${DNS_REDIRECT:-0}
MARK=0x5a
TABLE=90
CHAIN=RPX
REDIR=RPX_REDIRECT
DNS=RPX_DNS

backend=${2:-tproxy}
tcp_port=${3:-${TPROXY_PORT:-12399}}
udp_port=${4:-${TPROXY_UDP_PORT:-12346}}
routing_mark=${5:-0x0}
PROXY_SET4=rpc_proxy4
PROXY_SET6=rpc_proxy6

probe_target() (
  table=$1
  shift
  probe=RPX_PROBE_$$
  iptables -t "$table" -N "$probe" || exit 1
  trap 'iptables -t "$table" -F "$probe"; iptables -t "$table" -X "$probe"' EXIT
  iptables -t "$table" -A "$probe" "$@"
)

probe() {
  if probe_target mangle -p tcp -j TPROXY --on-port 1 --tproxy-mark "$MARK" 2>/dev/null; then
    echo tproxy
  elif probe_target nat -p tcp -j REDIRECT --to-ports 1 2>/dev/null; then
    echo redirect
  else
    echo "neither TPROXY nor REDIRECT is available" >&2
    return 1
  fi
}

remove_chain() {
  iptables -t "$1" -D PREROUTING -i "$LAN_IF" -j "$2" 2>/dev/null
  iptables -t "$1" -F "$2" 2>/dev/null
  iptables -t "$1" -X "$2" 2>/dev/null
  return 0
}

remove_policy() {
  ip rule del fwmark "$MARK" lookup "$TABLE" priority 90 2>/dev/null
  ip route del local 0.0.0.0/0 dev lo table "$TABLE" 2>/dev/null
  return 0
}

reset_chain() {
  iptables -t "$1" -N "$2" 2>/dev/null || iptables -t "$1" -F "$2" || return 1
  if [ "$routing_mark" != 0x0 ]; then
    iptables -t "$1" -A "$2" -m mark --mark "$routing_mark" -j RETURN
  fi
}

check_mark() {
  [ "$routing_mark" = 0x0 ] ||
    iptables -t "$1" -C "$2" -m mark --mark "$routing_mark" -j RETURN 2>/dev/null
}

ensure_sets() {
  ipset create "$PROXY_SET4" hash:ip family inet timeout 3600 -exist &&
    ipset create "$PROXY_SET6" hash:ip family inet6 timeout 3600 -exist
}

check_sets() {
  ipset list -n | grep -Fx "$PROXY_SET4" >/dev/null &&
    ipset list -n | grep -Fx "$PROXY_SET6" >/dev/null
}

hook_chain() {
  iptables -t "$1" -C PREROUTING -i "$LAN_IF" -j "$2" 2>/dev/null ||
    iptables -t "$1" -I PREROUTING -i "$LAN_IF" -j "$2"
}

uses_udp_tproxy() {
  [ "$udp_port" != 0 ] && [ -n "$TPROXY_UDP_NET" ]
}

uses_tproxy() {
  [ "$backend" = tproxy ] && { [ "$tcp_port" != 0 ] || uses_udp_tproxy; }
}

uses_redirect() {
  [ "$backend" = redirect ] && [ "$tcp_port" != 0 ]
}

up() {
  case "$backend" in tproxy|redirect|none) ;; *) return 1 ;; esac
  ensure_sets || return 1
  if uses_tproxy; then
    if [ "$routing_mark" = "$MARK" ]; then
      echo "routing_mark $routing_mark conflicts with the TPROXY input mark" >&2
      return 1
    fi
    reset_chain mangle "$CHAIN" || return 1
    if [ "$tcp_port" != 0 ]; then
      iptables -t mangle -A "$CHAIN" -p tcp -d "$FAKE_NET" -j TPROXY --on-port "$tcp_port" --tproxy-mark "$MARK" || return 1
      iptables -t mangle -A "$CHAIN" -m set --match-set "$PROXY_SET4" dst -p tcp -j TPROXY --on-port "$tcp_port" --tproxy-mark "$MARK" || return 1
    fi
    if uses_udp_tproxy; then
      iptables -t mangle -A "$CHAIN" -p udp -d "$TPROXY_UDP_NET" -j TPROXY --on-port "$udp_port" --tproxy-mark "$MARK" || return 1
      iptables -t mangle -A "$CHAIN" -m set --match-set "$PROXY_SET4" dst -p udp -j TPROXY --on-port "$udp_port" --tproxy-mark "$MARK" || return 1
    fi
    ip route replace local 0.0.0.0/0 dev lo table "$TABLE" || return 1
    if ! ip rule show | grep -q "fwmark $MARK .*lookup $TABLE"; then
      ip rule add fwmark "$MARK" lookup "$TABLE" priority 90 || return 1
    fi
    hook_chain mangle "$CHAIN" || return 1
  else
    remove_chain mangle "$CHAIN"
    remove_policy
  fi
  if uses_redirect; then
    reset_chain nat "$REDIR" || return 1
    iptables -t nat -A "$REDIR" -p tcp -d "$FAKE_NET" -j REDIRECT --to-ports "$tcp_port" || return 1
    iptables -t nat -A "$REDIR" -m set --match-set "$PROXY_SET4" dst -p tcp -j REDIRECT --to-ports "$tcp_port" || return 1
    hook_chain nat "$REDIR" || return 1
  else
    remove_chain nat "$REDIR"
  fi
  if [ "$DNS_REDIRECT" = 1 ]; then
    reset_chain nat "$DNS" || return 1
    iptables -t nat -A "$DNS" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT" || return 1
    iptables -t nat -A "$DNS" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT" || return 1
    hook_chain nat "$DNS" || return 1
  else
    remove_chain nat "$DNS"
  fi
}

restore() {
  check_sets || { up; return; }
  if uses_tproxy; then
    check_mark mangle "$CHAIN" || { up; return; }
    iptables -t mangle -C PREROUTING -i "$LAN_IF" -j "$CHAIN" 2>/dev/null || { up; return; }
    if [ "$tcp_port" != 0 ]; then
      iptables -t mangle -C "$CHAIN" -p tcp -d "$FAKE_NET" -j TPROXY --on-port "$tcp_port" --tproxy-mark "$MARK" 2>/dev/null || { up; return; }
      iptables -t mangle -C "$CHAIN" -m set --match-set "$PROXY_SET4" dst -p tcp -j TPROXY --on-port "$tcp_port" --tproxy-mark "$MARK" 2>/dev/null || { up; return; }
    fi
    if uses_udp_tproxy; then
      iptables -t mangle -C "$CHAIN" -p udp -d "$TPROXY_UDP_NET" -j TPROXY --on-port "$udp_port" --tproxy-mark "$MARK" 2>/dev/null || { up; return; }
      iptables -t mangle -C "$CHAIN" -m set --match-set "$PROXY_SET4" dst -p udp -j TPROXY --on-port "$udp_port" --tproxy-mark "$MARK" 2>/dev/null || { up; return; }
    fi
  fi
  if uses_redirect; then
    check_mark nat "$REDIR" &&
      iptables -t nat -C PREROUTING -i "$LAN_IF" -j "$REDIR" 2>/dev/null &&
      iptables -t nat -C "$REDIR" -p tcp -d "$FAKE_NET" -j REDIRECT --to-ports "$tcp_port" 2>/dev/null || { up; return; }
      iptables -t nat -C "$REDIR" -m set --match-set "$PROXY_SET4" dst -p tcp -j REDIRECT --to-ports "$tcp_port" 2>/dev/null || { up; return; }
  fi
  if [ "$DNS_REDIRECT" = 1 ]; then
    check_mark nat "$DNS" &&
      iptables -t nat -C PREROUTING -i "$LAN_IF" -j "$DNS" 2>/dev/null &&
      iptables -t nat -C "$DNS" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT" 2>/dev/null &&
      iptables -t nat -C "$DNS" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT" 2>/dev/null || { up; return; }
  fi
}

case "$1" in
probe) probe ;;
up) up ;;
restore) restore ;;
down)
  remove_chain mangle "$CHAIN"
  remove_chain nat "$REDIR"
  remove_chain nat "$DNS"
  remove_policy
  ipset destroy "$PROXY_SET4" 2>/dev/null
  ipset destroy "$PROXY_SET6" 2>/dev/null ;;
status)
  iptables -t mangle -S | grep -F "$CHAIN"
  iptables -t nat -S | grep -F "$CHAIN"
  ipset list "$PROXY_SET4" 2>/dev/null
  ipset list "$PROXY_SET6" 2>/dev/null
  ip rule | grep "$MARK"
  ip route show table "$TABLE" 2>/dev/null ;;
*) echo "usage: $0 probe|up|restore|down|status" >&2; exit 1 ;;
esac
