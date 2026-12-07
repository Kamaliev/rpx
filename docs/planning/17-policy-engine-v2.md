# Policy Engine v2 implementation contract

## Baseline and integration boundaries

Work starts from the existing working tree, including the Mihomo migration.
Existing changes must not be discarded or silently folded into implementation commits.

The workspace has eight crates. `rpc-platform` owns Linux socket and interception
primitives; `rpc-proto` owns VLESS transport; `rpc-route` owns compiled Clash rules
and rule sources; `rpc-dns` owns DNS, Fake-IP and destination sets; `rpc-net` owns
TCP/UDP admission, outbound groups and connection registration; `rpc-intel` owns
learning and domain graphs; `rpc-ops` owns operational utilities; `rpc-daemon`
owns configuration, subscriptions, reload and the administration API/UI.

Reuse the existing `Router`, bounded logical condition parser, source loaders,
`RouteContext`, `Live`, `Outbounds`, connection registry and UI. Do not introduce
a second routing evaluator.

At baseline, TCP chose an outbound once at admission. UDP sessions retained their transport
until close/idle expiry. DNS obtains a current router snapshot but currently uses
one configured upstream. Fake-IP leases protect mappings used by live flows.
`Live` has bounded history but retained flows are not revoked on reload.
Subscription updates replace outbound snapshots; current generated node names
include labels and cannot serve as security identities.

Identified costs: conflict diagnostics compare all preceding rules; destination
and source CIDRs, keyword rules, port ranges and provider CIDRs are linear scans;
domain normalization allocates; graph publication clones compiled rules;
`Live::get` takes a read lock; group selection allocates candidate chains.
Optimize only after recording measurements.

Existing iptables lifecycle scripts remove interception on stop. The OpenWrt
include lives inside the replaceable fw4 table. Neither is an independent
persistent kill switch. Ordinary device overrides precede explicit rules;
learning/adaptive routes therefore cannot be reused as mandatory constraints.

## Ordered delivery and acceptance

| Stage | Implementation | Acceptance |
| --- | --- | --- |
| Baseline | Workspace analysis, reproducible matcher/compile/allocation benchmark | Existing workspace tests pass; archive raw host results with architecture and toolchain; do not report host numbers as MT7621 measurements |
| 1. Strict foundation | Explicit persistent node IDs separate from labels and endpoints; mandatory policy compiler; guard; endpoint pinning; bounded asynchronous IPv4/IPv6 verification; independent kernel protection; protected DNS; flow revocation | Unknown, removed, expired, mismatched or unavailable nodes block; no group/direct/learning override; packet capture verifies TCP/UDP/IPv6/DNS fail-closed during crash, restart and failed reload |
| 2. Declarative engine | Versioned configuration imported into existing compiled predicates; bounded AND/OR/NOT; complete flow metadata; stable priority/declaration ordering; legacy first-match; simulator/explanation | Reference equivalence, priority ties, unavailable metadata and invalid references tested; old configuration and Clash regression tests preserved |
| 3. Performance | Benchmark-selected domain/keyword/prefix/interval indexes; compact IDs; immutable publication; conservative kernel plan; cache only if useful | 100/1k/10k/100k mixed datasets; indexed/reference and kernel/full-policy equivalence; bounded memory under reload; allocation measurements; target-device instructions |
| 4. Adaptive routing | Separate selector using passive telemetry, EWMA, freshness, breaker, cooldown, hysteresis and sticky keys; bounded learning recommendations | No strict bypass; stale metrics never imply availability; failures and insignificant score changes do not cause route oscillation |
| 5. Administration | Existing UI policy editor and ordering, recursive conditions, validation/diff; strict status; simulator; bounded aggregate metrics | API/UI round trips; invalid policies do not publish; unsupported protection is explicit; explain has no traffic side effects |
| 6. Stabilization | Linux failure injection, boot/firewall/WAN/offload scenarios, migration, documentation | Supported-platform packet captures, full regression checks and documented hardware limits; no unsupported platform silently enables strict |

## Mandatory safety protocol

1. Parse, validate and compile without changing active state.
2. Install a protection superset covering old and new mandatory selectors.
3. Reject activation if required platform, boot, DNS, IPv6 or offload guarantees
   are unavailable. A polling firewall restorer cannot guarantee zero leaks while
   rules are absent.
4. Revoke affected TCP/UDP transports, including pre-existing DIRECT flows.
5. Publish the compiled policy snapshot and invalidate affected mappings/caches.
6. Remove obsolete protection only after no admitted old flow can bypass it.
7. Failed rollback retains the protection superset and blocks affected traffic.

Protection must survive daemon exit and never be removed by the ordinary
interception `down` command. A boot-time loader must install protection before
forwarding/offload; reload must preserve protection atomically. Never flush
unrelated tables or rules. A mark exemption alone is not proof of locked egress.
Allow only explicitly configured local destinations and validated proxy endpoints.
Hardware/flow offload requires a verified platform integration or strict is
unsupported.

Strict evaluation precedes ordinary routing, learning and selector choice.
Conflicting mandatory targets block. Missing metadata must not negate a
mandatory condition into an allow. Cached policy matches are never cached
authorizations: each admission checks the current guard.

Public-IP verification runs through the pinned transport, with bounded response
size, deadline, concurrency, retry/backoff and result TTL. Endpoint names cannot
be resolved again on the dial path after validation. Periodic verification does
not guarantee an unchanged egress address between probes; absolute fixed-IP
guarantees require server-side fixed SNAT.

## Validation environment

Development host: macOS. Linux testing uses the separate `rpx-policy-test` Lima
VM, with only this repository mounted read-only and service forwarding disabled.
Firewall experiments must remain in disposable namespaces within that VM.
Never run the Linux firewall scripts on macOS or the working router.

No MT7621 performance, Keenetic boot/offload guarantees or OpenWrt hardware
offload guarantees are confirmed by VM tests. Each must be recorded separately.

## Delivered behavior and support boundary

The daemon now integrates mandatory policies, endpoint-locked transports,
protected DNS, verification leases, flow revocation, declarative compilation,
indexed matching, selectors, API and UI. The baseline regression suite had
185 macOS tests; the final suite has 208 macOS and 209 Linux tests, plus a
separately executed ignored Linux namespace fixture. Scoped formatting,
Clippy on both platforms and the production UI build pass. Existing vendored
Rustls warnings remain unchanged.

The final daemon also cross-builds with `scripts/build-mipsel.sh -p rpc-daemon
--locked`: stripped static MIPS32r2 ELF, 6,843,960 bytes (about 6.53 MiB).
This is build compatibility, not execution, RSS, boot or offload certification
on the physical MT7621. Historical 1.6 MB binary figures do not describe this
expanded build.

The supported activation path is deliberately narrow and experimental:
controlled Linux, nftables, no hardware/flow offload, exclusive firewall
ownership, and systemd-networkd ordered after and requiring the boot guard.
Keenetic, OpenWrt and non-Linux strict activation are refused, not silently
downgraded. Target-router boot, WAN, firewall-manager and offload certification,
and new MT7621 performance measurements, remain unconfirmed.

No general-purpose kernel forwarding accelerator is installed for new policy
expressions. Existing ordinary DNS/set selective interception remains intact.
The strict kernel plan is a conservative safety guard, not a second evaluator
or a claim that arbitrary logical rules execute in the kernel.

## Configuration and migration

Legacy `rules FILE` remains first-match. Convert a raw Clash rule list, or a
YAML/JSON mapping containing only `rules`, using `rpx import-rules FILE`.
The output preserves declaration order and `no-resolve`; it is not an importer
for every setting in an arbitrary Mihomo configuration. Switch explicitly from
`rules FILE` to `policies FILE`; specifying both is rejected.

```text
outbound edge socks5://198.51.100.2:1080
node-id dedicated edge
policies /etc/rpx/policies.yaml
```

```yaml
version: 2
default: {type: direct}
device_groups:
  family: [192.0.2.2, aa:bb:cc:dd:ee:ff]
services:
  - name: video
    match: {domain_suffix: video.test}
rules:
  - id: video-proxy
    name: Video
    enabled: true
    priority: 500
    match:
      all:
        - service: video
        - not: {network: udp}
    action: {type: node, target: dedicated}
```

Higher priority wins; equal priority retains declaration order. Supported
conditions include domain/exact/suffix/keyword/regex, IPv4/IPv6 source and
destination CIDRs, port ranges, network, device, device group, interface,
service, UTC `time_range`, process name and existing geo/provider predicates.
Runtime process metadata is unavailable for forwarded traffic; simulation can
supply it. Interface metadata is trusted only for kernel-interface-bound
listeners (`inbound-interface` or `dns-interface`). Missing mandatory metadata
blocks instead of becoming an allow through NOT.

Actions are `direct`, `reject`, `node`, `group` and `strict`; targets are
required for the last three. V2 rejects `drop`, including during Clash import:
transparent TCP has already been accepted in userspace and explicit proxies
need a protocol response, so neither provides a silent packet blackhole.
Legacy Clash `DROP` remains a compatibility alias for userspace rejection,
not a silent drop. An ordinary `node:ID` route is not a mandatory constraint.

Node IDs are explicit case-sensitive ASCII identifiers, at most 64 characters.
They do not derive from labels or endpoints. A binding identifies one concrete
node, never a group, DIRECT, another alias or automatic fallback. If a
subscription removes/renames it, resolution fails closed; automatic identity
migration by matching subscription labels is intentionally not performed.
Changing bindings or endpoints requires an explicit protected restart.

The parser rejects duplicate/unknown fields and YAML aliases. Bounds include
16 MiB input, 100,000 ordinary rules, 256 mandatory policies/guards, 16 logical
levels and 256 terms per expression. Groups are capped at 256, with at most
256 members each and 4096 memberships/weights overall; device groups and
services are bounded too. These are parser limits, not a promise that every
100,000-rule mixture fits a 128 MiB router during reload.

## Strict configuration and lifecycle

Add these settings only on a verified controlled Linux installation:

```text
strict-interface lan
inbound-interface lan
socks 192.0.2.1:1081
dns 192.0.2.1:1053
dns-interface lan
strict-dns-server 192.0.2.53:53
```

Append a mandatory constraint to the policy document:

```yaml
egress_policies:
  - id: dedicated-egress
    match: {src_ip_cidr: 192.0.2.2/32}
    node: dedicated
    endpoint: 198.51.100.2:1080
    expected_public_ips: [203.0.113.10]
    verification_ttl_seconds: 120
    verification_url: http://203.0.113.20:8080/ip
    ipv6: block
```

All addresses above are documentation placeholders. The verification endpoint
must return HTTP 200 with a plain IP body. Currently only numeric-address HTTP
verification URLs and `ipv6: block` are supported. HTTP observations rely on
the configured verifier and transport trust; use server-side fixed SNAT for an
absolute egress-IP guarantee, not periodic public-IP observations.

Strict constraints run before device overrides, temporary learning routes,
graph inheritance and all selectors. Conflicting node requirements block.
TCP resolves strict domains using A-only DNS through the same pinned node,
then dials the numeric IPv4 target; a remote proxy cannot silently resolve
AAAA instead. Strict client DNS bypasses ordinary cache, Fake-IP and fallback.
UDP uses the pinned node's supported transport, otherwise blocks; no QUIC or
UDP DIRECT fallback is allowed. The DNS server itself must be unicast numeric
IPv4 with a nonzero port.

`inet rpx_strict_guard` protects **all forwarding on `strict-interface`**,
including flows established before activation. Use a dedicated protected
LAN/VLAN. Configure interception/proxy use separately; the guard does not
silently convert existing installations to intercept-all. Optional
`strict-local INTERFACE PRIVATE_CIDR` exceptions are interface-scoped; local
unprotected DNS ports 53/853 are not opened by these exceptions. Local INPUT
is restricted to configured daemon listeners/transparent sockets.

Marked egress is constrained after NAT to the pinned TCP proxy endpoint.
Separate control marks permit verification without authorizing data traffic.
Data marks require a kernel timeout-set lease: expiry stops even established
flows if the daemon/verifier dies or freezes. The monitor has bounded I/O,
response sizes, threads, retry/backoff and TTL; the reaper revokes registered
connections on guard failure. Large node counts may delay probes and expire
leases; that causes blocking, never an implicit allow.

Atomic owned-table replacement preserves protection on transaction failure.
Foreign table ownership and existing flowtables cause refusal. Neither daemon
exit nor the ordinary interception-down path removes the independent table.
External deletion of that table or enabling offload is outside the controlled
ownership profile and cannot be made leak-free by a polling restorer.

For boot installation, inspect `rpx strict-plan CONFIG` output and deploy its
exact root-owned script as `/etc/rpx/strict-guard.nft`, the supplied
`dist/systemd/rpx-strict-guard.service`, and the supplied networkd dependency
drop-in. Enable the guard before enabling protected forwarding. Startup checks
the exact script/unit, enabled services, effective Requires/After dependencies
and competing network managers. Do not copy this protocol onto Keenetic/fw4:
their integration is explicitly unsupported.

On live mandatory-policy publication, an admission barrier retires old
snapshots and revokes existing flows; retired TCP/UDP work cannot register a
new bypass. Rollback creates a fresh admission generation. Guard constraints,
verification URL, node bindings, DNS/listeners and interface configuration
cannot change via ordinary reload; the old guard remains installed on refusal.
Rule-only updates with unchanged guard constraints can publish normally.
DNS frontends use one admitted snapshot through the upstream exchange and cache
update, so a strict publication cannot race an old DIRECT DNS lookup. Queued
UDP resolvers and outbound workers also check admission before resolving or
opening a transport; SOCKS/direct datagrams and XUDP payload writes recheck
admission so already-queued packets cannot use a retired snapshot. An in-progress
system resolver, transport write or external ipset command can delay
publication; their execution is not yet independently bounded or cancellable.
The kernel guard remains necessary and this barrier does not replace pre-WAN
protection.

## Selectors, administration and observability

Existing select/url-test/fallback remain. Additional `proxy-group` strategies
are `adaptive`, `weighted`, `least-loaded`, `highest-throughput`,
`sticky-device`, `sticky-service` and `consistent-hash`.
Use `proxy-weight GROUP MEMBER WEIGHT` for positive integer weights.
Passive RTT/jitter/success/throughput and active-flow measurements are bounded;
throughput uses actual bytes and elapsed time, not RTT as a throughput proxy.
Three consecutive errors open a bounded exponential cooldown. Adaptive changes
require a 20% score improvement and 15-second dwell; sticky keys use stable
rendezvous hashing without an unbounded client map. URL-test probing runs on
one background monitor, not inside route selection. Strict never enters these
selectors.

The Rules screen includes a recursive condition editor, priority/order,
enabled/name/actions, import/export, validation, document diff and apply;
strict status/observed IP/TTL, selector metrics, simulation and explanation
are read-only observations until explicit Apply. Invalid input changes neither
disk nor the live router. Changing strict constraints requires protected restart,
not an unsafe Apply shortcut.

| API (under `/api/v1`) | Purpose |
| --- | --- |
| GET `/policies` | Export current document |
| POST `/policies/validate` | Validate/compile without publishing |
| PUT `/policies` | Persist and publish an admissible update |
| POST `/policies/import-clash` | Convert lists, without applying |
| GET `/egress` | Guard status, expected/observed IP, verification age/TTL |
| GET `/selectors` | Bounded aggregate passive observations |
| GET `/policy-metrics` | Rule counts, predicate compile time, decisions, failures and sampled latency |

Simulation reports mandatory policy ID, reasons, constraints, guard state,
expected/observed IP and real userspace/kernel execution mode. It neither probes
nor advances weighted selection state. ALLOW_AT_ADMISSION is not a promise
that a future dial or remote connection will succeed.

Latency has eight fixed buckets and one sample per 1024 counted route calls.
Explain/classify do not mutate traffic counters. Counters have no domain/flow
labels and use native-width atomics, including on 32-bit targets. Failed
verifications, mismatches and guard denials are counted separately from
mandatory policy blocks; they are events/checks, not unique blocked packets.
Runtime snapshot heap and kernel forwarding coverage are explicitly unknown,
not fabricated zeros. Heap measurements are available in the benchmark below;
there is no decision cache, so cache hit/miss figures are not applicable.

## Reproducing the measurements

```zsh
rustc --version
cargo run -p rpc-route --release --example policy_bench -- 100 1000 10000 100000 > policy-baseline.csv
```

Run the same binary/toolchain on the target router and record CPU model,
frequency, firmware, concurrent load and temperatures. The `rules` column counts
generated predicates, excluding the final MATCH. Snapshot/peak heap estimates
exclude the input text and include owned compiler structures; they are not RSS.
P50/P99 include timer overhead. The benchmark allocator is confined to the
example, not linked into the daemon. No cache exists yet, so cache hit/miss
measurements are not reported.

Baseline on macOS/aarch64, release profile, 4096 warmed samples:

| Dataset | Predicates | Compile ms | Snapshot heap MiB | Match P99 µs | Allocations/match |
| --- | --- | --- | --- | --- | --- |
| Exact | 100 | 0.310 | 0.023 | 0.250 | 3 |
| Exact | 1,000 | 3.835 | 0.219 | 0.084 | 3 |
| Exact | 10,000 | 198.300 | 2.825 | 0.084 | 3 |
| Exact | 100,000 | 20,485.688 | 24.006 | 0.084 | 3 |
| Suffix | 100,000 | 21,242.019 | 24.006 | 0.084 | 3 |
| Keyword | 100,000 | 21,051.284 | 20.480 | 2,201.000 | 3 |
| IPv4 | 100,000 | 14,656.354 | 24.813 | 62.042 | 3 |
| IPv6 | 100,000 | 14,896.757 | 25.251 | 61.584 | 3 |
| Nested logic | 100,000 | 61,433.164 | 55.355 | 3,597.958 | 100,003 |

These are a development-host baseline, not MT7621 latency/throughput guarantees.
The baseline compilation bottleneck was pairwise diagnostics and repeated
normalization/allocation in nested predicates. The implementation now uses
bounded/indexed diagnostics, borrowed normalization, interned outbound actions,
prefix/port indexes, Aho-Corasick keywords and necessary-domain logical anchors.
Unanchored complex expressions remain linear. Diagnostics report provable
overlaps, not an exhaustive theorem-proving result.

Final macOS/aarch64 measurements, same 4096-sample release benchmark:

| Dataset | Predicates | Compile ms | Snapshot heap MiB | P99 microseconds | Allocations/match |
| --- | --- | --- | --- | --- | --- |
| Exact | 100,000 | 26.444 | 23.53 | 0.084 | 0 |
| Suffix | 100,000 | 27.809 | 23.53 | 0.084 | 0 |
| Keyword | 100,000 | 53.366 | 22.17 | 0.084 | 0 |
| IPv4 | 100,000 | 35.115 | 32.46 | 0.084 | 0 |
| IPv6 | 100,000 | 37.464 | 32.90 | 0.084 | 0 |
| Anchored nested logic | 100,000 | 62.395 | 63.86 | 0.084 | 0 |
| Destination ports | 100,000 | 29.984 | 24.76 | 0.084 | 0 |

All 100/1k/10k/100k datasets are generated by the example. Inputs are synthetic
indexable matches, not a guarantee for arbitrary regex/logic or timer-free
latency. Peak compile heap for 100k anchored logic was about 75.9 MiB, excluding
input text, old snapshots and other daemon services. Configure `reload-history`
conservatively and measure total RSS before deploying large sets on small RAM.

`cargo run -p rpc-route --release --example snapshot_bench -- 10000` compares
pinned matching with `Live` snapshot acquisition and concurrent compilation.
Measured P99 was 0.125 microseconds in all three modes, with one publication
inside the concurrent window. This does not justify replacing the existing
bounded RwLock/Arc publication with another dependency. No decision cache was
added because the indexed common-case cost does not justify invalidation and
memory complexity. No cache-hit performance is invented.

`python3 -B scripts/bench-policy-flows.py --binary /path/to/rpx` is a bounded,
loopback-only Linux TCP/UDP SOCKS benchmark. It starts only a local test daemon
and echo peers, changes no firewall, and reports CSV for 1/4/8 concurrent flows.
Use `--connections 1 4 16 --rounds 128 --label baseline` with the old binary,
then the same command with the candidate binary. It includes Python/thread and
echo overhead and is not line-rate throughput certification. In the 2-vCPU
Lima VM, eight flows measured about 26,938 TCP and 55,052 UDP echoes/second;
these are fixture measurements, not MT7621 throughput numbers. Use the existing
`scripts/bench-device.py` for sustained device transfer CPU/RSS comparisons.
The <=2% DIRECT throughput target remains unconfirmed on physical hardware.

To rerun the kernel primitive tests in the separate VM:

```zsh
limactl start rpx-policy-test
limactl shell rpx-policy-test env RPX_REPO="$PWD" sh -c 'cd "$RPX_REPO" && CARGO_TARGET_DIR="$HOME/rpx-policy-target" cargo build -p rpc-platform --release --example strict_guard --locked'
limactl shell rpx-policy-test env RPX_REPO="$PWD" sh -c 'sudo env RPX_DISPOSABLE_LINUX=1 sh "$RPX_REPO/scripts/test-strict-guard-netns.sh" "$HOME/rpx-policy-target/release/examples/strict_guard"'
limactl stop rpx-policy-test
```

The script creates and removes only its own three namespaces and capture files.
It never modifies the VM's main namespace firewall or the host's firewall.
For the full runtime fixture, build the daemon test binary:

```zsh
limactl shell rpx-policy-test env RPX_REPO="$PWD" sh -c 'cd "$RPX_REPO" && CARGO_TARGET_DIR="$HOME/rpx-policy-target" cargo test -p rpc-daemon --no-run --locked'
```

Use the printed `rpx-*` test executable path as the argument to
`scripts/test-strict-daemon-netns.sh`, inside that VM with sudo and
`RPX_DISPOSABLE_LINUX=1`. The ignored `strict_runtime_tests` fixture must not run
in a host/main namespace.

The final kernel capture observed an allowed endpoint connection and zero
forbidden WAN packets for TCP, IPv6, DNS, UDP/QUIC, established DIRECT, DNAT,
failed transactions and 20 atomic replacements. A separate capture proved
kernel TTL expiry stops an established flow after the verifier has exited.
The full runtime capture exercised protected domain resolution/DNS, a DIRECT
adaptive-hook attempt, invalid reload, IP mismatch, DNS failure, node removal,
daemon crash and restart, again with zero forbidden WAN packets. Unit tests
also cover changed endpoints, expired verification, missing metadata,
conflicting policies, parser/import ordering and indexed/reference equivalence.

Actual device reboot/WAN/firewall-manager/offload transitions were not
certified. Cache-staleness tests are inapplicable because no decision cache
exists. These boundaries must not be interpreted as tested router support.

## KN-1011 read-only recheck, 2026-12-07

The existing SSH control connection was used for read-only inspection; no
router configuration, firewall, acceleration or service was changed. The
running kernel reports `4.9-ndm-5`, iptables 1.4.21 and ipset userspace 7.24;
`nft` and the `conntrack` utility were not found. Active IPv4/IPv6 forwarding,
`nf_conntrack_fastnat` and `nf_conntrack_fastroute` were all enabled. Loaded
TPROXY and socket modules and existing hash:ip/hash:net sets are present.
The ipset userspace help advertises timeouts; kernel timeout creation, expiry
and survival of firewall rebuild were not tested. Conntrack match help exposes
original/reply destination and original destination port. No `PPE` target was
seen in the inspected iptables chains, which does not establish that the
hardware or fast path is inactive or cannot bypass netfilter.

The existing Entware init and netfilter hook are present, but their existence
does not establish pre-WAN ordering or atomic preservation of a guard when
KeeneticOS rebuilds its tables. Prior device observations show rules disappear
during rebuild. `/proc/ndm` is absent on this device, so the daemon also
identifies Keenetic's `-ndm` kernel release when refusing unsupported strict
activation. Neither this detection nor a late Entware hook is a boot guard.

Keenetic remains unsupported until pre-forwarding boot protection, atomic
firewall/WAN lifecycle, expiring kernel leases, NAT endpoint enforcement,
existing flows, a working intercept-all path and per-segment offload exclusion
are demonstrated on the target. OpenWrt remains separately unsupported: its
fw4 include is replaced on reload and procd startup alone does not establish
pre-WAN or flow-offload protection. Runtime snapshot heap and kernel/userspace
coverage remain unmeasured; the API reports them as unknown. No new forwarding
fast path is installed.

The current Linux VM namespace fixtures were rerun: the kernel fixture
observed an allowed endpoint connection and no forbidden WAN packets in its
tested TCP/UDP/IPv6/DNS, pre-existing DIRECT, expiry and atomic-replacement
cases. The separate runtime fixture passed its protected DNS, invalid reload,
IP mismatch, DNS failure, node removal, crash and restart cases. These fixtures
do not test router boot, KeeneticOS firewall rebuild or hardware acceleration.
The additional DNS publication race and retired UDP worker/queued-datagram
regressions passed on Linux; the XUDP admission path was built but has not yet
been exercised against a real XUDP server in this change.
One Linux workspace run failed the unrelated
`websocket_producers_exist_only_while_subscribed` timing assertion; the isolated
test and a subsequent full workspace run passed. This is not evidence that
the timing-sensitive test is fixed.

Deployment and rollback on KN-1011 have not been performed for this version.
Before any authorized device trial, preserve the current binary, configuration
and policy files in a private backup, verify a local recovery path, and test
restoring them. The generic signed updater restores the previous binary after
a failed health check, but does not itself restart the old service or restore
configuration/firewall state; it is not a certified strict-mode rollback.
Do not install or activate strict on the device based on these VM results.
