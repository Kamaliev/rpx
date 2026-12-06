# OpenWrt

Install: copy `rpx` to `/usr/sbin/`, `rpx.init` to `/etc/init.d/rpx` (`chmod +x`), `rpx.conf` to `/etc/rpx/`,
and `rpx.nft` to `/etc/nftables.d/rpx.nft`. Then `service rpx enable && service rpx start && fw4 reload`.
Requires `kmod-nft-tproxy` and `ip-full`. The service installs IPv4 and IPv6 local routes and policy rules for mark `0x5a` in table 90. Reserve that mark, table and priority 90 for rpx.

The include expects `tproxy [::]:12399`, `tproxy-udp [::]:12346` and `routing-mark 0x40000000`. Set `dns-proxy-mode fakeip` for DNS-managed interception. The nftables sets `rpx_proxy4` and `rpx_proxy6` can also be populated separately for TCP interception. Adjust `br-lan` and the ports in `rpx.nft` when using a different LAN interface or listeners.
Remove: `service rpx stop`, delete `/etc/nftables.d/rpx.nft`, `fw4 reload`.
