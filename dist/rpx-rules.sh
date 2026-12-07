#!/bin/sh
# rpx-owned dual-stack policy interception. The filter guard is deliberately
# independent of the daemon: stop/down removes interception, not protection.
# up/restore accept backend, TCP port, UDP port and the daemon's outbound mark.
set -f

RPX_ENV=${RPX_ENV:-/opt/etc/rpx/rpx.env}
# shellcheck source=/dev/null
[ -f "$RPX_ENV" ] && . "$RPX_ENV"

LAN_IF=${LAN_IF:-br0}
POLICY_SRCS=${POLICY_SRCS:-}
FAKE_NET=${FAKE_NET:-198.18.0.0/16}
DNS_PORT=${DNS_PORT:-5300}
DNS_REDIRECT=${DNS_REDIRECT:-0}
ALLOW_REDIRECT=${ALLOW_REDIRECT:-0}
MARK=${MARK:-0x5a}
TABLE=${TABLE:-90}
RULE_PRIORITY=${RULE_PRIORITY:-90}
LOCAL_DESTS4=${LOCAL_DESTS4:-10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4}
LOCAL_DESTS6=${LOCAL_DESTS6:-fc00::/7 fe80::/10 ff00::/8}

CHAIN=RPX
MANGLE_HOOK=RPX_POLICY_HOOK
NAT_HOOK=RPX_NAT_HOOK
NAT_POLICY=RPX_POLICY_NAT
REDIR=RPX_REDIRECT
DNS=RPX_DNS
GUARD=RPX_GUARD
DNS_GUARD=RPX_DNS_GUARD
PROXY_SET4=rpc_proxy4
PROXY_SET6=rpc_proxy6
POLICY_SET4=rpx_policy4
POLICY_SET6=rpx_policy6

verb=${1:-}
backend=${2:-tproxy}
tcp_port=${3:-${TPROXY_PORT:-12399}}
udp_port=${4:-${TPROXY_UDP_PORT:-12346}}
routing_mark=${5:-0x0}

xt() {
  # Old Entware xtables only accepts an unbounded -w. Retry its resource
  # failure code briefly while NDM or another firewall process has the lock.
  case $1 in 4) xt_tool=iptables ;; *) xt_tool=ip6tables ;; esac
  shift
  xt_attempt=0
  while :; do
    "$xt_tool" "$@"
    xt_code=$?
    [ "$xt_code" -eq 4 ] || return "$xt_code"
    xt_attempt=$((xt_attempt + 1))
    [ "$xt_attempt" -lt 3 ] || return "$xt_code"
    sleep 1
  done
}

valid_port() {
  case $1 in ''|*[!0-9]*) return 1 ;; esac
  [ "$1" -le 65535 ]
}

valid_mark() {
  vm_value=$1
  case $vm_value in
    0[xX]*)
      vm_digits=${vm_value#??}
      [ -n "$vm_digits" ] && [ "${#vm_digits}" -le 8 ] || return 1
      case $vm_digits in *[!0-9A-Fa-f]*) return 1 ;; esac
      ;;
    *[!0-9]*|'') return 1 ;;
    0[0-9]*) return 1 ;;
    *) [ "${#vm_value}" -le 10 ] && [ "$vm_value" -le 4294967295 ] || return 1 ;;
  esac
  return 0
}

mark_is_zero() {
  # valid_mark has already excluded arithmetic-parser metacharacters.
  [ "$(($1))" -eq 0 ]
}

validate_policy() {
  POLICY4=
  POLICY6=
  policy_count=0

  case $LAN_IF in
    ''|-*|*[!A-Za-z0-9_.-]*)
      echo "rpx-rules: invalid LAN_IF" >&2
      return 1
      ;;
  esac
  case $DNS_REDIRECT in 0|1) ;; *) echo "rpx-rules: DNS_REDIRECT must be 0 or 1" >&2; return 1 ;; esac
  case $ALLOW_REDIRECT in 0|1) ;; *) echo "rpx-rules: ALLOW_REDIRECT must be 0 or 1" >&2; return 1 ;; esac
  valid_port "$DNS_PORT" && [ "$DNS_PORT" != 0 ] || {
    echo "rpx-rules: invalid DNS_PORT" >&2
    return 1
  }
  valid_mark "$MARK" || { echo "rpx-rules: invalid MARK" >&2; return 1; }
  valid_mark "$routing_mark" || { echo "rpx-rules: invalid routing mark" >&2; return 1; }
  case $TABLE in ''|*[!0-9]*) echo "rpx-rules: invalid TABLE" >&2; return 1 ;; esac
  case $RULE_PRIORITY in ''|*[!0-9]*) echo "rpx-rules: invalid RULE_PRIORITY" >&2; return 1 ;; esac

  for policy_src in $POLICY_SRCS; do
    policy_count=$((policy_count + 1))
    [ "$policy_count" -le 256 ] || {
      echo "rpx-rules: POLICY_SRCS exceeds the 256-entry limit" >&2
      return 1
    }
    case $policy_src in
      *:*)
        case $policy_src in -*|*[!0-9A-Fa-f:./]*)
          echo "rpx-rules: invalid IPv6 policy selector" >&2
          return 1
          ;;
        esac
        POLICY6="$POLICY6 $policy_src"
        ;;
      *)
        case $policy_src in -*|*[!0-9./]*)
          echo "rpx-rules: invalid IPv4 policy selector" >&2
          return 1
          ;;
        esac
        POLICY4="$POLICY4 $policy_src"
        ;;
    esac
  done
  if [ "$policy_count" -eq 0 ]; then
    echo "rpx-rules: POLICY_SRCS is empty; refusing an implicit catch-all" >&2
    return 1
  fi
  return 0
}

remove_hook() {
  rh_family=$1
  rh_table=$2
  rh_base=$3
  rh_chain=$4
  while xt "$rh_family" -t "$rh_table" -D "$rh_base" -i "$LAN_IF" -j "$rh_chain" 2>/dev/null; do
    :
  done
  return 0
}

drop_chain() {
  dc_family=$1
  dc_table=$2
  dc_chain=$3
  xt "$dc_family" -t "$dc_table" -F "$dc_chain" 2>/dev/null || :
  xt "$dc_family" -t "$dc_table" -X "$dc_chain" 2>/dev/null || :
  return 0
}

append_local_returns() {
  lr_family=$1
  lr_table=$2
  lr_chain=$3
  if [ "$lr_family" = 4 ]; then lr_dests=$LOCAL_DESTS4; else lr_dests=$LOCAL_DESTS6; fi
  for lr_dst in $lr_dests; do
    xt "$lr_family" -t "$lr_table" -A "$lr_chain" -d "$lr_dst" -j RETURN || return 1
  done
  return 0
}

build_forward_guard() {
  fg_family=$1
  fg_chain=$2
  if [ "$fg_family" = 4 ]; then fg_set=$POLICY_SET4; else fg_set=$POLICY_SET6; fi
  # Same-LAN forwarding and explicitly documented local destinations remain
  # reachable for recovery. External non-TCP/UDP traffic is rejected too.
  xt "$fg_family" -t filter -A "$fg_chain" -o "$LAN_IF" -j RETURN || return 1
  append_local_returns "$fg_family" filter "$fg_chain" || return 1
  xt "$fg_family" -t filter -A "$fg_chain" -m set --match-set "$fg_set" src -j REJECT || return 1
}

build_input_guard() {
  ig_family=$1
  ig_chain=$2
  if [ "$ig_family" = 4 ]; then ig_set=$POLICY_SET4; else ig_set=$POLICY_SET6; fi
  if [ "$DNS_REDIRECT" = 1 ]; then
    # NAT has already changed the destination port before INPUT. Only the
    # configured rpx DNS listener is accepted; the original port stays visible
    # through conntrack and cannot be hidden by a foreign DNS redirect.
    for ig_proto in udp tcp; do
      xt "$ig_family" -t filter -A "$ig_chain" -m set --match-set "$ig_set" src \
        -p "$ig_proto" --dport "$DNS_PORT" -j ACCEPT || return 1
    done
  fi
  for ig_proto in udp tcp; do
    for ig_port in 53 853; do
      xt "$ig_family" -t filter -A "$ig_chain" -m set --match-set "$ig_set" src \
        -p "$ig_proto" --dport "$ig_port" -j REJECT || return 1
      xt "$ig_family" -t filter -A "$ig_chain" -m set --match-set "$ig_set" src \
        -p "$ig_proto" -m conntrack --ctorigdstport "$ig_port" -j REJECT || return 1
    done
  done
  return 0
}

# Build an unreferenced replacement, hook it before removing the old guard,
# then give it the stable name. A failure can leave both chains hooked, never
# an empty active guard. The next invocation converges either naming state.
replace_hooked_chain() {
  sc_family=$1
  sc_table=$2
  sc_base=$3
  sc_chain=$4
  sc_builder=$5
  sc_tmp=${sc_chain}_NEW

  if xt "$sc_family" -t "$sc_table" -C "$sc_base" -i "$LAN_IF" -j "$sc_chain" 2>/dev/null; then
    sc_old=$sc_chain
    sc_new=$sc_tmp
  elif xt "$sc_family" -t "$sc_table" -C "$sc_base" -i "$LAN_IF" -j "$sc_tmp" 2>/dev/null; then
    sc_old=$sc_tmp
    sc_new=$sc_chain
  else
    sc_old=
    sc_new=$sc_tmp
  fi

  remove_hook "$sc_family" "$sc_table" "$sc_base" "$sc_new"
  drop_chain "$sc_family" "$sc_table" "$sc_new"
  if [ -z "$sc_old" ]; then
    remove_hook "$sc_family" "$sc_table" "$sc_base" "$sc_chain"
    drop_chain "$sc_family" "$sc_table" "$sc_chain"
  fi
  xt "$sc_family" -t "$sc_table" -N "$sc_new" || return 1
  "$sc_builder" "$sc_family" "$sc_new" || {
    drop_chain "$sc_family" "$sc_table" "$sc_new"
    return 1
  }
  xt "$sc_family" -t "$sc_table" -I "$sc_base" 1 -i "$LAN_IF" -j "$sc_new" || {
    drop_chain "$sc_family" "$sc_table" "$sc_new"
    return 1
  }
  if [ -n "$sc_old" ]; then
    remove_hook "$sc_family" "$sc_table" "$sc_base" "$sc_old"
    drop_chain "$sc_family" "$sc_table" "$sc_old"
  fi
  if [ "$sc_new" = "$sc_tmp" ]; then
    xt "$sc_family" -t "$sc_table" -E "$sc_tmp" "$sc_chain" || {
      echo "rpx-rules: $sc_chain replacement is active under its temporary name" >&2
      return 1
    }
  fi
  return 0
}

prepare_policy_set() {
  ps_family=$1
  if [ "$ps_family" = 4 ]; then
    ps_set=$POLICY_SET4
    ps_inet=inet
    ps_srcs=$POLICY4
  else
    ps_set=$POLICY_SET6
    ps_inet=inet6
    ps_srcs=$POLICY6
  fi
  ps_tmp=${ps_set}_tmp

  ipset create "$ps_set" hash:net family "$ps_inet" maxelem 256 -exist || return 1
  ipset destroy "$ps_tmp" 2>/dev/null || :
  ipset create "$ps_tmp" hash:net family "$ps_inet" maxelem 256 || return 1
  for ps_src in $ps_srcs; do
    if ! ipset add "$ps_tmp" "$ps_src" -exist; then
      ipset destroy "$ps_tmp" 2>/dev/null || :
      echo "rpx-rules: rejected an invalid policy prefix" >&2
      return 1
    fi
  done
  if ! ipset swap "$ps_tmp" "$ps_set"; then
    ipset destroy "$ps_tmp" 2>/dev/null || :
    return 1
  fi
  ipset destroy "$ps_tmp" 2>/dev/null || :
  return 0
}

ensure_proxy_sets() {
  ipset create "$PROXY_SET4" hash:ip family inet timeout 3600 -exist &&
    ipset create "$PROXY_SET6" hash:ip family inet6 timeout 3600 -exist
}

install_guard() {
  prepare_policy_set 4 || return 1
  prepare_policy_set 6 || return 1
  replace_hooked_chain 4 filter FORWARD "$GUARD" build_forward_guard || return 1
  replace_hooked_chain 4 filter INPUT "$DNS_GUARD" build_input_guard || return 1
  replace_hooked_chain 6 filter FORWARD "$GUARD" build_forward_guard || return 1
  replace_hooked_chain 6 filter INPUT "$DNS_GUARD" build_input_guard || return 1
  return 0
}

guard() {
  validate_policy || return 1
  install_guard
}

remove_policy() {
  ip -4 rule del fwmark "$MARK" lookup "$TABLE" priority "$RULE_PRIORITY" 2>/dev/null || :
  ip -4 route del local 0.0.0.0/0 dev lo table "$TABLE" 2>/dev/null || :
  ip -6 rule del fwmark "$MARK" lookup "$TABLE" priority "$RULE_PRIORITY" 2>/dev/null || :
  ip -6 route del local ::/0 dev lo table "$TABLE" 2>/dev/null || :
  return 0
}

install_policy() {
  ip -4 route replace local 0.0.0.0/0 dev lo table "$TABLE" || return 1
  ip -4 rule del fwmark "$MARK" lookup "$TABLE" priority "$RULE_PRIORITY" 2>/dev/null || :
  ip -4 rule add fwmark "$MARK" lookup "$TABLE" priority "$RULE_PRIORITY" || return 1
  ip -6 route replace local ::/0 dev lo table "$TABLE" || return 1
  ip -6 rule del fwmark "$MARK" lookup "$TABLE" priority "$RULE_PRIORITY" 2>/dev/null || :
  ip -6 rule add fwmark "$MARK" lookup "$TABLE" priority "$RULE_PRIORITY" || return 1
  return 0
}

build_mangle() {
  bm_family=$1
  if [ "$bm_family" = 4 ]; then bm_set=$POLICY_SET4; else bm_set=$POLICY_SET6; fi
  xt "$bm_family" -t mangle -N "$MANGLE_HOOK" || return 1
  xt "$bm_family" -t mangle -N "$CHAIN" || return 1
  if ! mark_is_zero "$routing_mark"; then
    xt "$bm_family" -t mangle -A "$CHAIN" -m mark --mark "$routing_mark" -j RETURN || return 1
  fi
  if [ "$bm_family" = 4 ]; then
    for bm_proto in tcp udp; do
      if [ "$bm_proto" = tcp ]; then bm_on_port=$tcp_port; else bm_on_port=$udp_port; fi
      xt "$bm_family" -t mangle -A "$CHAIN" -p "$bm_proto" -d "$FAKE_NET" \
        -j TPROXY --on-port "$bm_on_port" --tproxy-mark "$MARK" || return 1
    done
  fi
  if [ "$bm_family" = 4 ]; then bm_proxy_set=$PROXY_SET4; else bm_proxy_set=$PROXY_SET6; fi
  for bm_proto in tcp udp; do
    if [ "$bm_proto" = tcp ]; then bm_on_port=$tcp_port; else bm_on_port=$udp_port; fi
    xt "$bm_family" -t mangle -A "$CHAIN" -m set --match-set "$bm_proxy_set" dst -p "$bm_proto" \
      -j TPROXY --on-port "$bm_on_port" --tproxy-mark "$MARK" || return 1
    xt "$bm_family" -t mangle -A "$CHAIN" -p "$bm_proto" \
      -j TPROXY --on-port "$bm_on_port" --tproxy-mark "$MARK" || return 1
  done
  append_local_returns "$bm_family" mangle "$MANGLE_HOOK" || return 1
  for bm_proto in udp tcp; do
    for bm_dns_port in 53 853; do
      xt "$bm_family" -t mangle -A "$MANGLE_HOOK" -m set --match-set "$bm_set" src \
        -p "$bm_proto" --dport "$bm_dns_port" -j RETURN || return 1
    done
  done
  xt "$bm_family" -t mangle -A "$MANGLE_HOOK" -m set --match-set "$bm_set" src -j "$CHAIN" || return 1
  xt "$bm_family" -t mangle -I PREROUTING 1 -i "$LAN_IF" -j "$MANGLE_HOOK" || return 1
  return 0
}

build_nat() {
  bn_family=$1
  if [ "$bn_family" = 4 ]; then bn_set=$POLICY_SET4; else bn_set=$POLICY_SET6; fi
  xt "$bn_family" -t nat -N "$NAT_HOOK" || return 1
  xt "$bn_family" -t nat -N "$NAT_POLICY" || return 1
  xt "$bn_family" -t nat -A "$NAT_HOOK" -m set --match-set "$bn_set" src -j "$NAT_POLICY" || return 1

  if [ "$DNS_REDIRECT" = 1 ]; then
    xt "$bn_family" -t nat -N "$DNS" || return 1
    if ! mark_is_zero "$routing_mark"; then
      xt "$bn_family" -t nat -A "$DNS" -m mark --mark "$routing_mark" -j RETURN || return 1
    fi
    for bn_proto in udp tcp; do
      xt "$bn_family" -t nat -A "$DNS" -p "$bn_proto" --dport 53 \
        -j REDIRECT --to-ports "$DNS_PORT" || return 1
      xt "$bn_family" -t nat -A "$NAT_POLICY" -p "$bn_proto" --dport 53 -j "$DNS" || return 1
    done
  fi
  # DNS to the router itself must be redirected too, so recovery destinations
  # are exempted only after the owned port-53 dispatch above.
  append_local_returns "$bn_family" nat "$NAT_POLICY" || return 1
  # DoT and DNS without the owned listener never enter generic TCP REDIRECT.
  # The filter guards reject them, including after a foreign NAT rewrite.
  for bn_proto in udp tcp; do
    for bn_port in 53 853; do
      xt "$bn_family" -t nat -A "$NAT_POLICY" -p "$bn_proto" --dport "$bn_port" -j RETURN || return 1
    done
  done

  if [ "$backend" = redirect ]; then
    xt "$bn_family" -t nat -N "$REDIR" || return 1
    if ! mark_is_zero "$routing_mark"; then
      xt "$bn_family" -t nat -A "$REDIR" -m mark --mark "$routing_mark" -j RETURN || return 1
    fi
    if [ "$bn_family" = 4 ]; then
      xt "$bn_family" -t nat -A "$REDIR" -p tcp -d "$FAKE_NET" -j REDIRECT --to-ports "$tcp_port" || return 1
    fi
    if [ "$bn_family" = 4 ]; then bn_proxy_set=$PROXY_SET4; else bn_proxy_set=$PROXY_SET6; fi
    xt "$bn_family" -t nat -A "$REDIR" -m set --match-set "$bn_proxy_set" dst -p tcp \
      -j REDIRECT --to-ports "$tcp_port" || return 1
    xt "$bn_family" -t nat -A "$REDIR" -p tcp -j REDIRECT --to-ports "$tcp_port" || return 1
    xt "$bn_family" -t nat -A "$NAT_POLICY" -p tcp -j "$REDIR" || return 1
  fi
  xt "$bn_family" -t nat -I PREROUTING 1 -i "$LAN_IF" -j "$NAT_HOOK" || return 1
  return 0
}

remove_interception_once() {
  for ri_family in 4 6; do
    remove_hook "$ri_family" mangle PREROUTING "$MANGLE_HOOK"
    remove_hook "$ri_family" mangle PREROUTING "$CHAIN"
    drop_chain "$ri_family" mangle "$MANGLE_HOOK"
    drop_chain "$ri_family" mangle "$CHAIN"

    remove_hook "$ri_family" nat PREROUTING "$NAT_HOOK"
    remove_hook "$ri_family" nat PREROUTING "$REDIR"
    remove_hook "$ri_family" nat PREROUTING "$DNS"
    drop_chain "$ri_family" nat "$NAT_HOOK"
    drop_chain "$ri_family" nat "$NAT_POLICY"
    drop_chain "$ri_family" nat "$REDIR"
    drop_chain "$ri_family" nat "$DNS"
  done
  remove_policy
  return 0
}

remove_interception() {
  for ri_attempt in 1 2 3; do
    remove_interception_once
    ri_remaining=0
    for ri_check_family in 4 6; do
      ri_mangle=$(xt "$ri_check_family" -t mangle -S) || { ri_remaining=1; continue; }
      if printf '%s\n' "$ri_mangle" | grep -Eq '^(-N RPX|-N RPX_POLICY_HOOK|-A PREROUTING .* -j RPX(_POLICY_HOOK)?)$'; then
        ri_remaining=1
      fi
    done
    [ "$ri_remaining" -ne 0 ] || return 0
    [ "$ri_attempt" -lt 3 ] || break
    sleep 1
  done
  echo 'rpx-rules: stale policy interception could not be removed' >&2
  return 1
}

stop() {
  stop_rc=0
  if ! validate_policy || ! install_guard; then
    stop_rc=1
  fi
  # Even a guard repair failure must not leave stale transparent interception.
  remove_interception || stop_rc=1
  return "$stop_rc"
}

up() {
  if ! validate_policy || ! install_guard; then
    remove_interception
    return 1
  fi
  # From here onward every failure has both families' closed guards installed.
  remove_interception || return 1
  case $backend in
    tproxy)
      valid_port "$tcp_port" && [ "$tcp_port" != 0 ] &&
        valid_port "$udp_port" && [ "$udp_port" != 0 ] || {
        echo "rpx-rules: full policy mode requires active TCP and UDP TPROXY listeners" >&2
        return 1
      }
      if mark_is_zero "$MARK" || [ "$((MARK))" -eq "$((routing_mark))" ]; then
        echo "rpx-rules: MARK must be nonzero and differ from the daemon routing mark" >&2
        return 1
      fi
      ;;
    redirect)
      if [ "$ALLOW_REDIRECT" != 1 ]; then
        echo "rpx-rules: REDIRECT refused; set ALLOW_REDIRECT=1 for degraded TCP-only mode" >&2
        return 1
      fi
      valid_port "$tcp_port" && [ "$tcp_port" != 0 ] || {
        echo "rpx-rules: REDIRECT requires an active TCP listener" >&2
        return 1
      }
      ;;
    *)
      echo "rpx-rules: no usable interception backend; policy remains closed" >&2
      return 1
      ;;
  esac
  ensure_proxy_sets || return 1

  if [ "$backend" = tproxy ]; then
    install_policy || { remove_interception; return 1; }
    build_mangle 4 || { remove_interception; return 1; }
    build_mangle 6 || { remove_interception; return 1; }
  fi
  if [ "$backend" = redirect ] || [ "$DNS_REDIRECT" = 1 ]; then
    build_nat 4 || { remove_interception; return 1; }
    build_nat 6 || { remove_interception; return 1; }
  fi
  if [ "$backend" = redirect ]; then
    echo "rpx-rules: degraded REDIRECT is TCP-only; UDP and other external policy traffic stay rejected" >&2
  fi
  return 0
}

remove_guard() {
  for rg_family in 4 6; do
    for rg_chain in "$GUARD" "${GUARD}_NEW"; do
      remove_hook "$rg_family" filter FORWARD "$rg_chain"
      drop_chain "$rg_family" filter "$rg_chain"
    done
    for rg_chain in "$DNS_GUARD" "${DNS_GUARD}_NEW"; do
      remove_hook "$rg_family" filter INPUT "$rg_chain"
      drop_chain "$rg_family" filter "$rg_chain"
    done
  done
  return 0
}

uninstall() {
  remove_interception || return 1
  remove_guard
  ipset destroy "$PROXY_SET4" 2>/dev/null || :
  ipset destroy "$PROXY_SET6" 2>/dev/null || :
  ipset destroy "$POLICY_SET4" 2>/dev/null || :
  ipset destroy "$POLICY_SET6" 2>/dev/null || :
  ipset destroy "${POLICY_SET4}_tmp" 2>/dev/null || :
  ipset destroy "${POLICY_SET6}_tmp" 2>/dev/null || :
  return 0
}

probe_target() (
  pt_family=$1
  pt_table=$2
  shift 2
  pt_chain=RPX_PROBE_${pt_family}_$$
  xt "$pt_family" -t "$pt_table" -N "$pt_chain" || exit 1
  trap 'xt "$pt_family" -t "$pt_table" -F "$pt_chain" 2>/dev/null; xt "$pt_family" -t "$pt_table" -X "$pt_chain" 2>/dev/null' 0
  xt "$pt_family" -t "$pt_table" -A "$pt_chain" "$@"
)

probe() {
  if probe_target 4 mangle -p tcp -j TPROXY --on-port 1 --tproxy-mark "$MARK" 2>/dev/null &&
    probe_target 6 mangle -p tcp -j TPROXY --on-port 1 --tproxy-mark "$MARK" 2>/dev/null; then
    echo tproxy
  elif probe_target 4 nat -p tcp -j REDIRECT --to-ports 1 2>/dev/null &&
    probe_target 6 nat -p tcp -j REDIRECT --to-ports 1 2>/dev/null; then
    echo redirect
  else
    echo "neither dual-stack TPROXY nor REDIRECT is available" >&2
    return 1
  fi
}

hook_present() {
  hp_family=$1
  hp_table=$2
  hp_base=$3
  hp_chain=$4
  xt "$hp_family" -t "$hp_table" -C "$hp_base" -i "$LAN_IF" -j "$hp_chain" 2>/dev/null ||
    xt "$hp_family" -t "$hp_table" -C "$hp_base" -i "$LAN_IF" -j "${hp_chain}_NEW" 2>/dev/null
}

route_present() {
  rp_family=$1
  ip "-$rp_family" rule show 2>/dev/null | grep -F "fwmark $MARK" | grep -F "lookup $TABLE" >/dev/null 2>&1 &&
    ip "-$rp_family" route show table "$TABLE" 2>/dev/null | grep -F local >/dev/null 2>&1
}

print_counters() {
  pc_family=$1
  pc_table=$2
  pc_chain=$3
  if xt "$pc_family" -t "$pc_table" -L "$pc_chain" -vxn 2>/dev/null; then
    :
  fi
  return 0
}

family_status() {
  fs_family=$1
  if [ "$fs_family" = 4 ]; then fs_set=$POLICY_SET4; else fs_set=$POLICY_SET6; fi
  hook_present "$fs_family" filter FORWARD "$GUARD"; fs_guard=$?
  hook_present "$fs_family" filter INPUT "$DNS_GUARD"; fs_dns_guard=$?
  hook_present "$fs_family" mangle PREROUTING "$MANGLE_HOOK"; fs_mangle=$?
  hook_present "$fs_family" nat PREROUTING "$NAT_HOOK"; fs_nat=$?
  route_present "$fs_family"; fs_route=$?
  echo "family=ipv$fs_family policy_set=$fs_set guard=$([ "$fs_guard" -eq 0 ] && echo installed || echo absent) dns_guard=$([ "$fs_dns_guard" -eq 0 ] && echo installed || echo absent) mangle=$([ "$fs_mangle" -eq 0 ] && echo installed || echo absent) nat=$([ "$fs_nat" -eq 0 ] && echo installed || echo absent) policy_route=$([ "$fs_route" -eq 0 ] && echo installed || echo absent)"
  for fs_chain in "$GUARD" "${GUARD}_NEW"; do print_counters "$fs_family" filter "$fs_chain"; done
  for fs_chain in "$DNS_GUARD" "${DNS_GUARD}_NEW"; do print_counters "$fs_family" filter "$fs_chain"; done
  for fs_chain in "$MANGLE_HOOK" "$CHAIN"; do print_counters "$fs_family" mangle "$fs_chain"; done
  for fs_chain in "$NAT_HOOK" "$NAT_POLICY" "$REDIR" "$DNS"; do print_counters "$fs_family" nat "$fs_chain"; done
  return 0
}

status() {
  status_count=0
  for _ in $POLICY_SRCS; do status_count=$((status_count + 1)); done
  if [ "$#" -lt 2 ]; then backend=none; fi
  echo "policy_sources=$status_count policy_limit=256 backend=$backend tcp_port=$tcp_port udp_port=$udp_port routing_mark=$routing_mark"
  case $backend in
    tproxy)
      if [ "$tcp_port" != 0 ] && [ "$udp_port" != 0 ]; then
        echo "listener_tcp=active listener_udp=active health=full"
      else
        echo "listener_tcp=$([ "$tcp_port" = 0 ] && echo missing || echo active) listener_udp=$([ "$udp_port" = 0 ] && echo missing || echo active) health=closed"
      fi
      ;;
    redirect)
      echo "listener_tcp=active listener_udp=unavailable health=degraded reason=redirect-tcp-only"
      ;;
    *)
      echo "listener_tcp=inactive listener_udp=inactive health=closed"
      ;;
  esac
  echo "dns_redirect=$DNS_REDIRECT dns_port=$DNS_PORT"
  family_status 4
  family_status 6
  return 0
}

case $verb in
  guard) guard ;;
  up|restore) up ;;
  stop|down) stop ;;
  uninstall) uninstall ;;
  status) status "$@" ;;
  probe) probe ;;
  *) echo "usage: $0 guard|up|restore|stop|uninstall|status|probe" >&2; exit 1 ;;
esac
