#!/bin/sh
# S99rpx calls this only for the package's first-run configuration.
set -eu
action=$1
config_dir=$2
runtime=$3
interface=${LAN_IF:-br0}
token=$config_dir/admin.token
port_file=$config_dir/admin.port
umask 077

case "$action" in
prepare)
  port=9090
  if [ -f "$port_file" ]; then read -r port < "$port_file"; fi
  case "$port" in
    ''|*[!0-9]*) echo "Invalid port in $port_file" >&2; exit 1 ;;
  esac
  if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    echo "Invalid port in $port_file" >&2
    exit 1
  fi
  # BusyBox ip also supports the multiline addr output.
  address=$(ip -4 addr show dev "$interface" | awk '$1 == "inet" {split($2,a,"/"); print a[1]; exit}')
  if [ -z "$address" ]; then
    echo "No IPv4 address on $interface. Retry S99rpx start after the LAN is up." >&2
    exit 1
  fi
  tmp=$(mktemp "$config_dir/.admin-token.XXXXXX")
  cfg=$(mktemp "$runtime.XXXXXX") || { rm -f "$tmp"; exit 1; }
  trap 'rm -f "$tmp" "$cfg"' EXIT
  if [ ! -e "$token" ]; then
    secret=$(tr -dc '0123456789abcdef' < /dev/urandom | head -c 64)
    [ "${#secret}" = 64 ] || exit 1
    printf '%s\n' "$secret" > "$tmp"
    ln "$tmp" "$token" || [ -f "$token" ]
  fi
  {
    echo "admin-listen $address:$port"
    echo "admin-interface $interface"
    echo "admin-token-file $token"
    echo "routing_mark 0"
  } > "$cfg"
  mv -f "$cfg" "$runtime"
  ;;
access)
  address=$(awk '$1 == "admin-listen" {print $2; exit}' "$runtime")
  [ -n "$address" ] && [ -r "$token" ] || exit 1
  echo "Router dashboard: http://$address/ui/#servers"
  if [ -t 1 ]; then
    printf 'Admin token: '
    cat "$token"
  else
    echo "Admin token is stored in $token (owner access only)."
  fi
  ;;
*) exit 2 ;;
esac
