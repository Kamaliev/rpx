#!/bin/zsh
# Reachability check through the router SOCKS5 port: ./reach.sh [port]
PORT=${1:-1080}
for u in https://example.com/ https://www.cloudflare.com/ https://proof.ovh.net/files/1Mb.dat
do
  curl --socks5-hostname 192.168.1.1:$PORT -s -o /dev/null -w "$u code=%{http_code}\n" --connect-timeout 10 -m 20 $u
done
