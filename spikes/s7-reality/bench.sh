#!/bin/zsh
# usage: ./bench.sh <socks_port> <router process match: "mihomo -d /tmp/mh" | "s7 11080">
PORT=${1:?port}; MATCH=${2:?match}
U=${U:-https://proof.ovh.net/files/100Mb.dat}
N=${N:-8}
SOCK=/tmp/router-ssh.sock
if ! ssh -S $SOCK -O check root@192.168.1.1 -p 222 2>/dev/null; then
  ssh -p 222 -M -S $SOCK -fN root@192.168.1.1
fi
R() { ssh -p 222 -S $SOCK root@192.168.1.1 "$@"; }

t=$(date +%s)
for i in $(seq $N); do
  curl -s --socks5-hostname 192.168.1.1:$PORT -m 120 -o /dev/null -w '%{size_download}\n' $U >> /tmp/bench.out &
done
: > /tmp/bench.out
sleep 6
R "p=\$(pgrep -f '$MATCH' | head -1); echo pid=\$p; grep -E 'VmRSS|Threads' /proc/\$p/status; top -b -n1 | head -9"
wait
sec=$(( $(date +%s) - t ))
bytes=$(awk '{s+=$1} END{print s}' /tmp/bench.out)
echo "bytes=$bytes sec=$sec Mbit/s=$(( bytes * 8 / sec / 1000000 ))"
