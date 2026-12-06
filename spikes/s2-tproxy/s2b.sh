#!/bin/zsh
# S2b: does TPROXY rule presence change CPU cost of unrelated forwarded traffic?
# usage: ./s2b.sh   (needs s2-rules.sh already in /tmp on the router)
U=${U:-https://proof.ovh.net/files/100Mb.dat}
SOCK=/tmp/router-ssh.sock
if ! ssh -S $SOCK -O check root@192.168.1.1 -p 222 2>/dev/null; then
  ssh -p 222 -M -S $SOCK -fN root@192.168.1.1
fi
R() { ssh -p 222 -S $SOCK root@192.168.1.1 "$@"; }

run() {
  echo "=== $1 ==="
  (sleep 4; R 'top -b -n2 -d 2 | grep -E "^CPU" | tail -1') &
  curl -s -o /dev/null -w "speed: %{speed_download} B/s\n" $U
  wait
}

for i in 1 2; do
  R 'sh /tmp/s2-rules.sh down' >/dev/null
  run "без правил #$i"
  R 'sh /tmp/s2-rules.sh up' >/dev/null
  run "с правилами #$i"
done
R 'sh /tmp/s2-rules.sh down'
