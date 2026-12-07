# S01 physical KN-1011 acceptance

**Verdict:** FAIL

This report covers only S01 policy TPROXY, DIRECT/REJECT, fail-closed lifecycle, recovery, reboot, and package removal. It does not claim S02/S03 behavior or performance.

## Device and artifact identity

| Field | Value |
|---|---|
| Model | `Keenetic-1279` |
| Kernel | `4.9-ndm-5` |
| NDM release | `5.01.C.10.0-0` |
| Entware | `Entware 2025.05` |
| IPK SHA-256 | `612e43b135ff73fdd8a6faf1279218f439600c1dd0176fd49c06815f5937030a` |
| Packaged rpx SHA-256 | `bd5f14e8d28b3450adc51e4c66b1ee35a40e7cd41d5fe735a473d09575cf9d2e` |
| Baseline external IPv4 | `194.1.168.10` |
| Baseline external IPv6 | `NOT-RUN` |
| Bounded IPv4 policy source | `192.168.1.58/32` |
| Bounded IPv6 policy source | `NOT-RUN` |
| Originally running | `True` |
| Run started (UTC) | `2026-12-07T18:08:14Z` |
| Run finished (UTC) | `2026-12-07T18:14:54Z` |
| Boot ID before reboot | `<redacted-uuid>` |

All IP-echo requests used `curl --noproxy '*'` with proxy environment variables removed and `--resolve` pins. No Fake-IP/DNS implementation was assumed.

## Checks

| UTC | Check | Result | Evidence |
|---|---|---|---|
| 2026-12-07T18:08:15Z | fixture-preflight: Validate pinned echo/UDP fixtures before any device command. | **PASS** | 3 pinned IPv4 echo addresses share baseline=194.1.168.10; policy_source=192.168.1.58/32; UDP4=configured |
| 2026-12-07T18:08:17Z | identity: Record physical model/NDM/Entware identity and baseline. | **PASS** | model=Keenetic-1279 NDM=5.01.C.10.0-0 Entware=Entware 2025.05 original_running=True; baseline_external_IPv4=194.1.168.10; policy_source=192.168.1.58/32 |
| 2026-12-07T18:08:26Z | backup: Preserve original config/token/service intent and foreign state. | **PASS** | mode-0700 on-router config/durable snapshots; config, token and foreign fingerprints recorded |
| 2026-12-07T18:08:36Z | install: Upload and install the exact tested IPK through SSH/opkg. | **PASS** | package_sha256=612e43b135ff73fdd8a6faf1279218f439600c1dd0176fd49c06815f5937030a installed_binary_sha256=bd5f14e8d28b3450adc51e4c66b1ee35a40e7cd41d5fe735a473d09575cf9d2e version=0.2.0 |
| 2026-12-07T18:08:46Z | start: Start real check/serve/rules lifecycle behind a closed guard. | **PASS** | rc=0 state=running reason=operator-start backend=tproxy udp=active recovery=current recovery_reason=none; real check/serve/rules entrypoints confirmed |
| 2026-12-07T18:08:47Z | direct-ipv4: Transparent IPv4 DIRECT keeps the baseline external IP and uses TPROXY. | **PASS** | baseline=194.1.168.10 transparent_DIRECT=194.1.168.10; IPv4 TCP TPROXY 2 -> 18 |
| 2026-12-07T18:08:47Z | direct-udp4: Transparent IPv4 UDP uses TPROXY and receives a valid NTP reply. | **PASS** | valid NTP reply; IPv4 UDP TPROXY packets 0 -> 1 |
| 2026-12-07T18:08:47Z | direct-ipv6: Physical external IPv6 DIRECT acceptance. | **NOT-RUN** | no working global IPv6 client/WAN echo fixture |
| 2026-12-07T18:08:47Z | direct-udp6: Physical external IPv6 UDP acceptance. | **NOT-RUN** | no working global IPv6 client/WAN fixture |
| 2026-12-07T18:08:47Z | reject-first-order: Specific REJECT precedes overlapping DIRECT; terminal MATCH rejects. | **PASS** | specific-before-broad REJECT: connection closed as expected (curl rc=35); terminal MATCH,REJECT: connection closed as expected (curl rc=35) |
| 2026-12-07T18:08:51Z | direct-first-order: Reversing overlapping rules makes DIRECT win; terminal DIRECT works. | **PASS** | broad /24 DIRECT now wins for 104.26.13.205; terminal MATCH,DIRECT echo=194.1.168.10; reordered echo=194.1.168.10; TCP TPROXY 28 -> 43 |
| 2026-12-07T18:08:54Z | invalid-reload: Invalid SIGHUP leaves the active route and LKG intact without secret leakage. | **PASS** | invalid SIGHUP rejected; LKG hash unchanged; prior DIRECT still works; route text absent from status/log/snapshot |
| 2026-12-07T18:09:10Z | lkg-recovery: Controlled policy corruption recovers the last-known-good route. | **PASS** | rc=0 state=running reason=policy-recovered backend=tproxy udp=active recovery=recovered recovery_reason=active-route-invalid; active-route-invalid recorded; recovered DIRECT works; corrupt route text withheld |
| 2026-12-07T18:14:07Z | reboot-autostart: Physical reboot proves Entware/netfilter.d autostart and guarded startup. | **FAIL** | the on-router autostart observer did not finish before the deadline |
| 2026-12-07T18:14:54Z | final-restoration: Rollback/final restoration after an interrupted acceptance. | **FAIL** | final restoration mismatch: {'disposition': 'restoration failed; backup retained', 'config_restored': True, 'token_preserved': True, 'foreign_unchanged': False, 'service_intent_restored': True, 'tested_binary_installed': True, 'state': 'running', 'reason': 'operator-start'}; on-router backup retained at /opt/var/tmp/rpx-s01-acceptance |
| 2026-12-07T18:14:54Z | operator-stop: Physical acceptance step. | **NOT-RUN** | not reached because an earlier required check failed; see the first FAIL |
| 2026-12-07T18:14:54Z | daemon-crash: Physical acceptance step. | **NOT-RUN** | not reached because an earlier required check failed; see the first FAIL |
| 2026-12-07T18:14:54Z | netfilter-running: Physical acceptance step. | **NOT-RUN** | not reached because an earlier required check failed; see the first FAIL |
| 2026-12-07T18:14:54Z | netfilter-stopped: Physical acceptance step. | **NOT-RUN** | not reached because an earlier required check failed; see the first FAIL |
| 2026-12-07T18:14:54Z | uninstall: Physical acceptance step. | **NOT-RUN** | not reached because an earlier required check failed; see the first FAIL |

## Sanitized command timeline

- `2026-12-07T18:08:15Z` `ssh <kn1011> printf 'model='; if [ -s /proc/device-tree/model ]; then cat /proc/device-tree/model; elif [ -s /proc/device-tree/compatible ]; then tr '\000' '\n' < /proc/device-tree/compatible | head -n 1; else uname -n; fi
printf 'kernel='; uname -r
printf 'entware='; sed -n 's/^PRETTY_NAME=//p' /opt/etc/entware_release | tr -d '"'
printf 'ndm='; ndmc -c 'show version' 2>/dev/null | awk '/release:/{print $2; exit}'
printf 'installed='; opkg status rpx 2>/dev/null | awk '/^Status:/{print $2}'
printf 'boot_id='; cat /proc/sys/kernel/random/boot_id`
- `2026-12-07T18:08:17Z` `ssh <kn1011> if [ -e /opt/var/tmp/rpx-s01-acceptance ]; then echo 'prior acceptance workspace exists' >&2; exit 73; fi; mkdir -p /opt/var/tmp/rpx-s01-acceptance; chmod 700 /opt/var/tmp/rpx-s01-acceptance`
- `2026-12-07T18:08:17Z` `ssh <kn1011> mkdir -p /opt/var/tmp/rpx-s01-acceptance/config /opt/var/tmp/rpx-s01-acceptance/durable; if [ -d /opt/etc/rpx ]; then cp -a /opt/etc/rpx/. /opt/var/tmp/rpx-s01-acceptance/config/; fi; if [ -d /opt/var/lib/rpx ]; then cp -a /opt/var/lib/rpx/. /opt/var/tmp/rpx-s01-acceptance/durable/; fi; rm -f /opt/var/tmp/rpx-s01-acceptance/config/first-run.sh; rm -f /opt/var/tmp/rpx-s01-acceptance/config/rpx-rules.sh; rm -f /opt/var/tmp/rpx-s01-acceptance/config/rpx-supervise.sh;`
- `2026-12-07T18:08:27Z` `ssh <kn1011> opkg install --force-reinstall /opt/var/tmp/rpx-s01-acceptance/candidate.ipk`
- `2026-12-07T18:08:36Z` `ssh <kn1011> /opt/etc/init.d/S99rpx stop`
- `2026-12-07T18:08:37Z` `ssh <kn1011> atomically replace /opt/etc/rpx/rpx.env (content withheld)`
- `2026-12-07T18:08:37Z` `ssh <kn1011> atomically replace /opt/etc/rpx/rpx.conf (content withheld)`
- `2026-12-07T18:08:38Z` `ssh <kn1011> atomically replace /opt/etc/rpx/rules.txt (content withheld)`
- `2026-12-07T18:08:38Z` `ssh <kn1011> /opt/sbin/rpx check /opt/etc/rpx/rpx.conf --policy-snapshot /opt/var/lib/rpx/policy.last-good --policy-recovery-state /opt/var/lib/rpx/policy.recovery`
- `2026-12-07T18:08:38Z` `ssh <kn1011> /opt/etc/init.d/S99rpx start`
- `2026-12-07T18:08:45Z` `ssh <kn1011> sh /opt/etc/rpx/rpx-rules.sh status tproxy 12399 12346 0x40000000 >/dev/null`
- `2026-12-07T18:08:48Z` `ssh <kn1011> atomically replace /opt/etc/rpx/rules.txt (content withheld)`
- `2026-12-07T18:08:48Z` `ssh <kn1011> /opt/etc/init.d/S99rpx reload`
- `2026-12-07T18:08:51Z` `ssh <kn1011> atomically replace /opt/etc/rpx/rules.txt (content withheld)`
- `2026-12-07T18:08:52Z` `ssh <kn1011> kill -HUP $(cat /opt/var/run/rpx.pid)`
- `2026-12-07T18:08:54Z` `ssh <kn1011> atomically replace /opt/etc/rpx/rules.txt (content withheld)`
- `2026-12-07T18:08:54Z` `ssh <kn1011> /opt/etc/init.d/S99rpx stop`
- `2026-12-07T18:08:56Z` `ssh <kn1011> atomically replace /opt/etc/rpx/rules.txt (content withheld)`
- `2026-12-07T18:08:56Z` `ssh <kn1011> /opt/etc/init.d/S99rpx start`
- `2026-12-07T18:09:05Z` `ssh <kn1011> atomically replace /opt/etc/rpx/rules.txt (content withheld)`
- `2026-12-07T18:09:06Z` `ssh <kn1011> /opt/etc/init.d/S99rpx reload`
- `2026-12-07T18:09:11Z` `ssh <kn1011> test ! -e /opt/etc/init.d/S10rpx-s01-acceptance`
- `2026-12-07T18:09:11Z` `ssh <kn1011> atomically replace /opt/etc/init.d/S10rpx-s01-acceptance (content withheld)`
- `2026-12-07T18:09:11Z` `ssh <kn1011> nohup sh -c 'sleep 1; ndmc -c "system reboot"' >/opt/var/tmp/rpx-s01-acceptance/reboot.log 2>&1 </dev/null &`
- `2026-12-07T18:14:07Z` `ssh <kn1011> rm -f /opt/etc/init.d/S10rpx-s01-acceptance`
- `2026-12-07T18:14:07Z` `ssh <kn1011> opkg remove rpx`
- `2026-12-07T18:14:10Z` `ssh <kn1011> rm -rf /opt/etc/rpx /opt/var/lib/rpx; mkdir -p /opt/etc/rpx /opt/var/lib/rpx; chmod 700 /opt/var/lib/rpx; cp -a /opt/var/tmp/rpx-s01-acceptance/config/. /opt/etc/rpx/; cp -a /opt/var/tmp/rpx-s01-acceptance/durable/. /opt/var/lib/rpx/`
- `2026-12-07T18:14:20Z` `ssh <kn1011> opkg install /opt/var/tmp/rpx-s01-acceptance/candidate.ipk`
- `2026-12-07T18:14:30Z` `ssh <kn1011> /opt/etc/init.d/S99rpx stop`
- `2026-12-07T18:14:31Z` `ssh <kn1011> /opt/etc/init.d/S99rpx start`
- `2026-12-07T18:14:32Z` `ssh <kn1011> cd /opt/etc/rpx && find . -type f -print | while IFS= read -r file; do case $file in ./rpx-rules.sh|./rpx-supervise.sh|./first-run.sh) continue ;; esac; [ -e /opt/var/tmp/rpx-s01-acceptance/config/$file ] || rm -f "$file"; done; cp -a /opt/var/tmp/rpx-s01-acceptance/config/. /opt/etc/rpx/`
- `2026-12-07T18:14:47Z` `ssh <kn1011> atomically replace /opt/var/tmp/rpx-s01-acceptance/foreign.before (content withheld)`
- `2026-12-07T18:14:53Z` `ssh <kn1011> atomically replace /opt/var/tmp/rpx-s01-acceptance/foreign.after (content withheld)`

## Limitations and exclusions

- External IPv6 was NOT-RUN; no genuine client/WAN fixture was available.
- Missing fixtures are NOT-RUN, never PASS. T05 remains the required healthy dual-stack/UDP contract proof.
- Public IP-echo/NTP availability is an external dependency; requests were bounded and contained no application payload or credentials.

## Final device disposition

- **disposition:** restoration failed; backup retained
- **config restored:** True
- **token preserved:** True
- **foreign unchanged:** False
- **service intent restored:** True
- **tested binary installed:** True
- **state:** running
- **reason:** operator-start

No tokens, subscription URLs, VLESS UUIDs, full configuration exports, or client application payloads are included. Token-bearing backups remained inside a mode-0700 router workspace and were removed only after verified restoration.

## Follow-up after SSH recovery

- The retained archive exists with mode 0700. The live configuration and admin token match the archive, and the archived IPK matches the local candidate. The installed binary matches the binary from the original run.
- The service is running in its original admin mode. The router accepted the reboot command, and the observer result belongs to the current kernel boot. The recorded result was `autostart-watch-timeout`.
- The current foreign firewall snapshot matches the saved post-restoration snapshot. Compared with the pre-test snapshot, one Keenetic cloud UDP rule changed its source port and two marked routing rules appeared. The archive is retained and the original foreign-state comparison remains failed.
- Three pinned IPv4 echo addresses and the IPv4 NTP fixture passed preflight again. A usable global IPv6 fixture remains unavailable.

## Physical retry on December 7, 2026

The retry repeated the IPv4 TCP and UDP checks, rule ordering, invalid reload rejection, and last-known-good recovery successfully. After password-based SSH reconnected, the router reported a live TPROXY daemon with both listeners active. The observer still timed out because it treated the on-device multiline lifecycle record as a single line. The runner now reads the record one field per line.

The rollback again restored the original configuration, token, running intent, and tested binary. The foreign-state comparison failed after two marked routes disappeared and two rules for a separate mark changed priority. The first run's private archive was copied to `/opt/var/tmp/rpx-s01-acceptance-prior.6bAHdK` before the retry.

A subsequent observer recorded a guarded startup followed by a running TPROXY daemon on the new boot. The client-side check then reported an absent IPv4 hook. That check recognized only the stable chain names even though a guard replacement can be active under a temporary name. The runner now checks both names in a single rules snapshot for each guard. The next physical run reported `state=failed reason=rules-up-failed` at boot and did not prove connectivity after reboot. The rollback restored the configuration, token, running intent, and tested binary. Foreign state again differed from its baseline, so both recovery archives were retained.

## Physical lifecycle diagnostics without reboot

| Check | Result | Evidence |
|---|---|---|
| Operator stop | PASS | IPv4 TCP and UDP were blocked, the guard counter increased, SSH stayed reachable, and restarting restored DIRECT. |
| Daemon crash | FAIL | The supervisor recorded `daemon-exited`. A focused repeat failed the check for the IPv4 forwarding guard. |
| NDM rebuild while running | FAIL | The pinned IPv4 echo timed out after the NDM trigger. |
| Direct invocation of the packaged NDM hook | PASS | With the IPv4 `RPX` mangle chain flushed, direct invocation restored DIRECT and increased the TCP TPROXY counter from 28 to 50. |
| NDM rebuild while stopped | PASS | Stopped status and the guard were retained. TCP and UDP stayed blocked and SSH stayed reachable. |
| Package removal | PASS | The tested rpx-owned objects were absent. Ordinary IPv4 TCP and UDP recovered and the foreign-state fingerprint was unchanged. |
| Restoration after these diagnostics | PASS | The archive matched the restored configuration, token, running intent, and tested binary. Foreign state matched the baseline for each diagnostic run. |

These runs did not repeat the reboot check. The direct hook result verifies the hook itself, while the actual running NDM rebuild remains failed. The original private archive is still retained. Overall T06 remains failed.

## Entware repair and regression coverage

The lifecycle scripts now share a kernel file lock across start, stop, daemon exit, and NDM callbacks. Entware's xtables wrappers retry short resource contention. Crash cleanup checks that the mangle chains are gone, and a callback with no live daemon removes stale interception restored by an NDM table snapshot while retaining the guards.

The device runner verifies that KeeneticOS actually invoked its IPv4 mangle and filter callbacks. A temporary registration for an unused locally administered MAC triggers those callbacks without switching a port. The registration is removed and its absence is checked. The previous idempotent `ip hotspot` trigger produced no callbacks on this firmware. Post-rebuild and post-reboot success both require an active TPROXY hook and an observed TCP packet through it.

The Linux namespace suite replayed a stopped-state mangle snapshot and verified removal of the stale chain, with IPv4/IPv6 closure and non-policy connectivity intact. The lifecycle suite checked contention between independent lock holders and lock release after SIGKILL. Workspace tests, Clippy, IPK checks, and runner self-tests passed.
