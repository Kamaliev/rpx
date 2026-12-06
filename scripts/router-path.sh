#!/bin/sh
# Run ON the router: path to the OVH test server.
sh /tmp/s2-rules.sh down
ip route get 141.95.207.211
ip rule
echo | nc -w4 141.95.207.211 443 && echo tcp443-ok
ping -c2 -W2 141.95.207.211
