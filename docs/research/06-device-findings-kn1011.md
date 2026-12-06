# S0: результаты probe на реальном устройстве

Сырой вывод пробы Keenetic Giga KN-1011 с KeeneticOS 5.1.10: [отчёт устройства](device-reports/probe-kn1011-5.1.10.txt).

## Ключевой вывод: целевая платформа — MIPS, не ARM64

| Параметр | Факт (✅ измерено) |
|---|---|
| Модель | Keenetic Giga **KN-1011** (hw_id KN-1011), KeeneticOS 5.1.10 |
| SoC | **MediaTek MT7621**, MIPS 1004Kc, 2 ядра × 2 потока = 4 логических CPU, ~880 МГц (BogoMIPS 583/поток) |
| Архитектура ядра | **mipsel (little-endian) 32-bit**, kernel `4.9-ndm-5` |
| Entware | 2025.05, `mipsel-3.4_kn`, **soft-float**, glibc 2.27 в /opt (на системе musl `ld-musl-mipsel-sf`) |
| RAM | 512 МБ (доступно ~300 МБ), без swap, HighMem 64 МБ |
| Крипто-ускорение | **нет** (ни ARMv8 CE, ни MIPS-аналога); есть только DSP ASE |
| ulimit -n | 1024 (поднять в init-скрипте) |

Следствия:
- Допущение Phase 0 «одна aarch64-сборка» **неверно** для этого устройства. Нужен target `mipsel-unknown-linux-musl` (tier 3, soft-float, nightly + build-std) — Rust-тулчейн, `ring`/AWS-LC, `ring` на mips32 только портируемый C-код. Это спайк S1 №1.
- 32-битный `usize`, нет нативных 64-битных атомиков (`AtomicU64` недоступен на mips32 → нужен `portable-atomic`/`Mutex`).
- Производительность TLS/AES-GCM/X25519 без ускорения и на слабом ядре: бюджет из `05-performance-budget.md` необходимо пересчитать; риск R-крипто повышается.
- Бинарник должен быть статическим (musl) и независимым от glibc 2.27 в /opt.

## Netfilter и инструменты

| Возможность | Статус |
|---|---|
| `xt_TPROXY` | ✅ загружен |
| `xt_socket` | ✅ модуль есть |
| `ipset` | ✅ `/opt/sbin/ipset`; модули `hash:ipport*`, `hash:netport`, `bitmap:*`, `list:set` (в выводе **не видно `hash:ip`/`hash:net`** — проверить) |
| `iptables` | ✅ v1.4.21 (legacy, Entware) |
| `nft` | ❌ отсутствует → бэкенд tproxy-nft неприменим |
| `/dev/net/tun` | ✅ есть |
| `conntrack`, `tc`, `perf`, `strace`, `dnsmasq` | ❌ нет |
| HW-offload | компоненты `ppe`, `hwnat`; `nf_conntrack_fastnat` в sysctl; взаимодействие с TPROXY — **не измерено** |
| IPv6 | компонент `ip6` есть, forwarding=1 |
| BBR | ❌ (только cubic/reno) |

## Влияние на ADR/план

- ADR (платформа/целевая сборка): основной target → **mipsel soft-float**, aarch64 — вторичный (другие модели).
- ADR интерцепции: основной бэкенд **tproxy-iptables (v1.4.21)**; nft — отложить.
- Memory/Perf: 4 потока (2 ядра с HT) — уточнить число воркеров tokio (2–3), стек 256 КиБ сохраняется.
- Нужны: S1 (кросс-сборка mipsel), проверка `hash:ip`/`hash:net` ipset, проверка PPE+TPROXY, замер крипто-пропускной способности на MT7621 (S5/S6), критичный для Go/No-Go.
- Go/No-Go: добавить критерий «TLS/REALITY throughput на MT7621 ≥ Mihomo/Xray на mipsel».

## S1: кросс-сборка (spikes/s1-mipsel)

- ✅ `cargo +nightly zigbuild --release --target mipsel-unknown-linux-musl` (nightly + build-std, zig 0.17 как линкер) собирает tokio-echo: **704 КБ**, static-pie, MIPS32r2 LE.
- ✅ **Запуск на KN-1011 подтверждён** только для non-PIE static (`spikes/s1-mipsel/build.sh`: `+soft-float`, `relocation-model=static`, `target-cpu=mips32r2`, 660 КБ). Дефолтный static-pie падает с `Illegal instruction` (SIGILL при старте, причина — самоперемещение PIE; FP-инструкций в бинарнике нет). Все проекты на mipsel собирать с `relocation-model=static`.
- (история) Таргета `mipsel-unknown-linux-muslsf` в rustc нет; собранный бинарник hard-float. Запуск на роутере (ядро эмулирует FPU или SIGILL) — **не проверен**; запасной вариант: `RUSTFLAGS="-C target-feature=+soft-float"`.
- Нативных 64-бит атомиков на mips32 нет → в спайке использован `AtomicU32`; в проекте нужен `portable-atomic`.

- ✅ S1 замер: tokio-echo (2 воркера) на KN-1011 — **RSS 496 КБ**, 3 потока, эхо работает.

## S6: crypto на MT7621 (spikes/s6-crypto, RustCrypto, чистый Rust, 1 поток, 16 КиБ блоки)

| Примитив | Результат |
|---|---|
| AES-128-GCM (soft) | 30.6 Мбит/с |
| AES-256-GCM (soft) | 27.3 Мбит/с |
| ChaCha20-Poly1305 | **145.6 Мбит/с** |
| SHA-256 | 144.8 Мбит/с |
| X25519 | 10.7 мс/операцию (handshake — некритично) |

Выводы:
- AES-GCM без аппаратного ускорения непригоден как bulk-шифр (≤30 Мбит/с на поток). **Клиент должен предлагать только ChaCha20-Poly1305** (или ставить его первым); сервер Xray это допускает.
- Потолок REALITY без Vision-direct ≈ 100–140 Мбит/с на 1 ядро (2 физ. ядра → теоретически до ~250, не проверено, ещё минус relay/syscalls).
- Vision-direct (после inner TLS 1.3 данные идут без внешнего шифрования) снимает crypto-нагрузку для большей части HTTPS-трафика → Vision критичен для проекта, не опционален.
- Замер на чистом Rust; ассемблерные реализации (OpenSSL/AWS-LC mips) могут дать плюс, проверить.
- Для Go/No-Go: сравнить с Xray/Mihomo на этом же роутере (Go на mipsle soft-float, вероятно, не быстрее).
- Влияние на ADR: отпадает идея AES-GCM-first; fingerprint ClientHello с одним ChaCha20 отличается от браузерного → усиливает R6.

## S2: TPROXY (spikes/s2-tproxy)

- ✅ **TPROXY через iptables 1.4.21 работает** на KeeneticOS 5.1.10: mangle/PREROUTING `-i br0` → `TPROXY --on-port --tproxy-mark 0x5a`, `ip rule fwmark 0x5a lookup 90 prio 90`, `ip route add local 0.0.0.0/0 dev lo table 90`. `IP_TRANSPARENT` (SOL_IP=0, opt=19) на сокет ставится без ошибок; `local_addr()` принятого сокета = оригинальный dst (203.0.113.50:80), peer = LAN-клиент.
- Конфликтов с существующими ip rule нет (используются fwmark 0x111, 0xffffaaa, 0xffffaab).
- ⏳ Не измерено: влияние mangle/TPROXY-правил на PPE/HWNAT для остального трафика (скорость до/после), переживание правил при перезагрузке netfilter KeeneticOS (нужен хук `/opt/etc/ndm/netfilter.d/`), UDP TPROXY.
- S2 замер скорости (curl 100 МБ с proof.ovh.net, правила S2 вкл/выкл): без правил 1.35/1.30 МБ/с, с правилами 1.21/**15.6** МБ/с, ранее без правил 15.1 МБ/с. Разброс определяется WAN/сервером, а не правилами: **деградации от mangle-TPROXY-правил не обнаружено** (канал ~125 Мбит/с достигнут с правилами). Замер грубый; точный вердикт по PPE нужен iperf3 LAN↔LAN/WAN-side (спайк S2b).

## S4: relay copy vs splice (spikes/s4-relay, LAN, thread-per-direction)

- **copy** (32 КиБ буфер): 209.7 МБ за 8.92 с = **188 Мбит/с**, CPU user=20 мс, **sys=8310 мс** (≈0.93 ядра, почти всё в ядре: сетевой стек/softirq/копирование). Узкое место — ядро и сетевой стек, а не userspace-код.
- **splice**: 209.7 МБ за 7.51 с = **223 Мбит/с** (+19%), sys=6180 мс. CPU на МБ: copy 39.6 мс → splice 29.5 мс (**−26%**).
- ✅ Критерий ADR-0006 (splice ≥15% по CPU) **выполнен** (−26% CPU, +19% throughput) → splice включать для прозрачных сегментов (DIRECT, Vision-direct). Один прогон, LAN→LAN, повторить ×3 для статистики.
- Потолок relay на MT7621 ≈ 190–220 Мбит/с до крипто: упирается в ядро/сетевой стек, т.е. реальный предел через REALITY определяется крипто (≈146 Мбит/с ChaCha) и числом ядер.

## S5: DNS-перехват и Fake-IP (spikes/s5-dns)

- ✅ **Перехват DNS без изменения настроек KeeneticOS**: `ndnproxy` держит `0.0.0.0:53`/`:::53`, но `iptables -t nat PREROUTING -i br0 -s <клиент> -d 192.168.1.1 -p udp --dport 53 -j REDIRECT --to-ports 5300` отдаёт запросы нашему процессу. Проверено на реальном клиенте: `www.example.org` → `198.18.0.1` (293 мкс), `apple.com` → реальный IP через `127.0.0.1:53` (ndnproxy, 50 мс). Upstream-настройки Keenetic (DoH 1.1.1.1/9.9.9.9) продолжают работать.
- Альтернатива: DHCP-пул `_WEBADMIN` имеет `dns-server 8.8.8.8 8.8.4.4`, может быть заменён на адрес ядра (но порт 53 занят ndnproxy → всё равно нужен REDIRECT или вторичный IP).
- Fake-IP, 100k записей на MT7621: **RSS +15.1 МиБ ≈ 154 Б/запись** (цель ADR-0008 ≤96 Б **не достигнута**: имя хранится дважды — ключ HashMap и Slot, плюс Box<str>). Резерв оптимизации: одна копия имени в арене + `hashbrown::HashTable<u32>`. Reverse lookup 5 нс. alloc 9.3 мкс/запись (включает `format!` в бенче).
- ⚠️ В реальном конфиге есть `ip name-server ... on Wireguard0` и `ip name-server 203.0.113.53 xsts.auth.xboxlive.com on ISP` — у ndnproxy есть домен-специфичные upstream, их надо сохранять, т.е. форвардить в ndnproxy, а не напрямую в интернет.

## Базовая линия Mihomo на том же роутере (Go/No-Go)

- Бинарник `/opt/sbin/mihomo`: **53.4 МБ**, процесс простаивает/работает с **RSS 95.9 МБ, 16 потоков**.
- Цели проекта: бинарник ≤15 МиБ, RSS ≤50 МиБ под нагрузкой, idle ≤15–20 МиБ → выигрыш по RAM ожидаем ≥2×, по размеру ≈3.5×; требует подтверждения на сопоставимой конфигурации правил (сколько правил/провайдеров загружено в Mihomo — уточнить).

## S7 — REALITY + VLESS + Vision на KN-1011 (реальный Xray-сервер)

- Клиент (патченный rustls, ChaCha20-only, Vision с direct в обе стороны) работает на роутере: mipsel non-PIE, бинарник 1,5 МБ.
- Handshake: ~255 мс (включая RTT до сервера). Короткий HTTPS-запрос: ~540 мс.
- Загрузка 100 МБ через SOCKS5: 7,4 с ≈ 108 Мбит/с, `direct_up/down=true`, `xtls=true`.
- Память: RSS 1,5 МБ (простой и под нагрузкой), 2 потока; Mihomo: ~96 МБ, 16 потоков.
- CPU `s7` ≈ 24% при загрузке, 43% idle на роутере в целом.
- Mihomo (минимальный конфиг, тот же сервер): RSS 33 МБ в простое, 9 потоков.
- Сравнение скорости под нагрузкой не получено: параллельные загрузки с proof.ovh.net через оба прокси не дали данных (вероятно, лимит источника). Отложено.

## S2b — влияние правила TPROXY на посторонний трафик

Загрузка 100 МБ (proof.ovh.net) с Mac через роутер, 2 раунда, `spikes/s2-tproxy/s2b.sh`:

| | скорость, МБ/с | sirq | idle |
|---|---|---|---|
| без правил | 14,4 / 14,9 | 22% / 19% | 16% / 44% |
| с правилами | 15,5 / 15,0 | 20% / 20% | 38% / 43% |

- Наличие правила TPROXY (на посторонний IP) не меняет скорость и CPU обычного трафика.
- `sirq` ≈ 20% на ~120 Мбит/с: этот поток, вероятно, и так идёт через CPU (возможно, перехвачен основным Mihomo). Утверждать, что PPE активен, нельзя.
- Не проверено: потолок PPE на гигабите (iperf3, два хоста в LAN) — не блокирует Go.

## S2c — UDP TPROXY и устойчивость правил

- **UDP TPROXY работает.** `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` (SOL_IP, опции 19 и 20) на mipsel: исходный dst виден (`203.0.113.50:5000`), ответ через transparent-сокет, привязанный к исходному dst, доходит до клиента с правильным src (`nc -u` получил ответ).
- **Пересборка netfilter сносит наши правила.** После смены политики подключения в веб-админке KeeneticOS пересобрала `mangle`, наша цепочка пропала.
- **Хук `/opt/etc/ndm/netfilter.d/*` работает.** Вызывается на каждую пересборку (`$table` = filter/nat/mangle, `$type` = iptables/ip6tables), хук вернул цепочку < 1 с. Порядок событий: filter → nat → filter ×3 → mangle → ip6tables.
- Правило проекта: идемпотентное восстановление в хуке по `table=mangle`/`nat`, плюс проверка присутствия цепочки.
- Окружение пользователя: XKeen + Mihomo (Hybrid: REDIRECT tcp → 5000, TPROXY udp → 5001, метки 0xffffaaa / table 111), `netfilter.d/proxy.sh` уже использует тот же механизм. Конфликтов с нашей меткой 0x5a / table 90 не обнаружено.

## Phase 2: проверка `rpc-net::relay` на роутере

`rpx relay splice` (библиотека `rpc-net`): 200 МБ за 7,93 с = **211 Мбит/с** (спайк S4: 223 Мбит/с, разница в пределах шума). Библиотека воспроизводит результат спайка.

## Phase 2: `rpx serve` (SOCKS5 + TPROXY + DIRECT + splice) на роутере

- SOCKS5 → DIRECT: `mirror.yandex.ru` 38,6 МБ за 2 с ≈ 13,7 МБ/с (~110 Мбит/с), код 200; `example.com`, `cloudflare.com` — 200.
- TPROXY TCP → DIRECT (без SOCKS, правило iptables на IP зеркала): 40,5 МБ получено, исходный dst определяется верно.
- **`proof.ovh.net` с роутера напрямую недоступен** (TCP/ping есть, TLS не проходит; MTU eth3 = 1500, MSS-clamp не помог). Прямой трафик Mac к OVH/Cloudflare speed-test тоже деградирован (1,3 МБ/с против 15 МБ/с через XKeen). Вероятно, фильтрация на стороне провайдера. Выводы: для бенчмарков использовать российские зеркала (`mirror.yandex.ru`); ранние неудачные замеры Mihomo/s7 на OVH объясняются этим, а не кодом.
- Заметка по эксплуатации: старые тестовые процессы (`s2`, `rpx`) на роутере блокируют замену бинарника («Text file busy») и порты — перед запуском нового проверять `pidof`.

## Phase 2: Fake-IP store (rpc-dns)

`rpx fakebench 50000` on KN-1011 (names ~40 chars): RSS +5880 KiB, ~120 B/entry (S5: 154, target: 96).
alloc 4.6 us/op, reverse lookup 83 ns/op. With typical ~20 char names expect ~100 B/entry; 65k entries ~ 8 MB.
Target of 96 B is not met for long names; optimisation (slab for names, smaller index) deferred.

### Fake-IP end to end on router (rpx serve --dns)

- `dig @router -p 5300 mirror.yandex.ru` -> 198.18.0.1 (fake A, upstream ndnproxy 127.0.0.1:53).
- SOCKS5 CONNECT 198.18.0.1:80 with Host: mirror.yandex.ru -> resolved back to the domain, 38.6 MB, code 200, ~17.8 MB/s.
- SOCKS5 CONNECT to an unissued 198.18.200.1 -> reply 4 (host unreachable), log `unknown fake ip`.
- Port 5300 was held by a stale spike process (`s5`); stop leftovers before tests.
- Not yet tested: real client path (Mac DNS redirected to rpx + TPROXY on 198.18.0.0/16).

### Routing rules on router (rpx --rules, rpc-route)

`examples/rules.txt` (5 rules): SOCKS5 to example.com -> `rejected by rule` (SOCKS reply 2); mirror.yandex.ru -> DIRECT, relayed.
Outbounds other than DIRECT/REJECT are parsed but refused until a proxy protocol exists (Phase 3).
Rule matching is hash lookup for DOMAIN/DOMAIN-SUFFIX, linear for KEYWORD and CIDR; no rule-set files or hot reload yet.

### Config file and SIGHUP reload on router

`rpx serve --config /tmp/rpx.conf` (examples/rpx.conf); `rpx check` validates config and rules.
Rules swapped via `kill -HUP $(pidof rpx)`: MATCH,REJECT -> new connection `rejected by rule`; MATCH,DIRECT -> passes again.
Connections started before a reload finish on the old rules. A broken rules file is rejected and the previous rules are kept (tested on host).
Listeners, DNS upstream and Fake-IP suffixes still need a restart.

## Реальный клиентский путь (DNS redirect + TPROXY Fake-IP)

- `dist/rpx-rules.sh up`: mangle-цепочка `RPX` отправляет TCP к 198.18.0.0/16 из br0 в TPROXY :12399.
- Mac использует 8.8.8.8, поэтому правило REDIRECT не должно ограничиваться `-d 192.168.1.1`: `-i br0 -s <client> -p udp --dport 53 -j REDIRECT --to-ports 5300`.
- Результат: `dig mirror.yandex.ru` → 198.18.0.1, `curl` → 200, 38.6 MB, ~17 MB/s. Счётчик цепочки `RPX` растёт.
- Наблюдение: KeeneticOS стирает наше nat-правило при перестройке netfilter, поэтому хук `dist/50-rpx.sh` должен восстанавливать и nat.

## rpc-proto: VLESS+REALITY+Vision outbound на роутере

- `rpx serve --config rpx-vless.conf`: `outbound proxy server.txt`, правила `DOMAIN-SUFFIX,ifconfig.me,proxy`, `DOMAIN-SUFFIX,yandex.ru,DIRECT`.
- `curl --socks5-hostname router:1080 http://ifconfig.me` → IP VPS (203.0.113.10), т.е. трафик идёт через REALITY-outbound; yandex напрямую: 38.6 MB, ~18.6 MB/s.
- Бинарь `rpx` для mipsel: 1.6 MB (с rustls+ring).

### Скорость VLESS-туннеля vs Mihomo (первый замер, ошибочный — см. A-4 ниже)

- Yandex mirror, plain HTTP, 38.6 MB: Mihomo (mixed-port 7890, тестовый конфиг S7) 17.3 MB/s; rpx `MATCH,proxy` 12.3 MB/s в первом замере и 4.2–4.6 MB/s в повторных.
- Причина разброса не выяснена (CPU rpx при замере не снят). Сравнение отложено; условие 1 Go/No-Go остаётся открытым.

## Soak E8-2/A-6: зависшие relay после полузакрытия

- Прогон 2 (10,6 ч, `rpx serve`, SOCKS5 127.0.0.1:11080, `curl -m 5 -x socks5h://… http://example.com/` раз в секунду, splice): RSS 2484 → 9788 КБ за первые ~3,8 ч, затем плато 9852 КБ; fd 10 → 40; 15 неудач curl (`getaddrinfo: Try again`).
- Диагностика `/proc/PID/task/*/stack`: 6 потоков в `tcp_splice_read → sk_wait_data`; апстрим-сокеты в FIN_WAIT2, клиентский — в CLOSE_WAIT. Это не утечка в пути ошибки DNS: curl по таймауту закрывает клиент, relay шлёт FIN апстриму, сервер не закрывает свою сторону, и downlink навсегда ждёт данных. Каждый такой случай держит 2 потока, 2 сокета и пайп.
- `SO_RCVTIMEO` не помогает: ядро читает таймаут на входе в `recv`/`splice`, уже заблокированный вызов он не будит.
- Исправление (`rpc-net::relay`): направление, завершившееся первым, ждёт второе не дольше `HALF_CLOSE_TIMEOUT` = 60 с, затем делает `shutdown` его сокета-источника; relay возвращает `TimedOut` («half-closed peer stayed silent»). Аналог `uplinkOnly`/`downlinkOnly` в Xray.
- Проверка на роутере: молчащий python-сервер, 3 соединения через SOCKS → fd 4 → 25 → через 65 с снова 4, в логе 3 × `half-closed peer stayed silent`.
- Прогон 3 (24 ч, `/tmp/rpx-soak3`, данные `/tmp/soak3/samples.csv`) запущен; критерий A-6: RSS ≤ +10% после прогрева, fd стабильны.
- Срез прогона 3 от 6 дек. 2026, 23:41 (UTC+5). Старт около 13:05, в CSV 551 точка за 10 ч 34 мин 25 с. Нагрузка: `curl` к `http://example.com/` через SOCKS5 на loopback с паузой 1 с между запросами. База RSS через 10 мин 28 с от первого замера: 6 372 КиБ. Через час от первого замера: 47 364 КиБ, через два часа: 76 328 КиБ. В последней точке: 89 368 КиБ RSS (+1302,5% к базе), из них 87 488 КиБ анонимной памяти по `/proc/PID/status` в момент выгрузки. RSS и его пик в последней точке совпали.
- fd: 12 в первой и последней точках, диапазон 5–19 за весь срез. Из 33 060 запросов 43 завершились ошибкой curl. В логе на момент выгрузки 35 таймаутов полузакрытия, записей `panicked at` нет. Тестовый процесс и сборщик продолжали работать. Порог RSS превышен, 24-часовой срез ещё не получен.
- Проверка 6 дек. на KN-1011: две сборки из одного состояния рабочего дерева до и после изменения пула потоков, по 6000 последовательных соединений через SOCKS5 к `localhost` с включённым admin API. RSS в простое до нагрузки: 1964 и 1960 КиБ. Сразу после нагрузки: 2984 и 2648 КиБ соответственно. В обеих последних точках по 5 fd. Проверка на локальном сервере не воспроизвела рост до 89 368 КиБ из прогона 3.
- Прогон 4 с новой сборкой (SHA-256 `4f6ac027641df11f50fede25e62264a3a128534c95e083cf1508bf70a783eaf5`) использует отдельные loopback-порты. Старт 6 дек. в 23:48:48, конец по таймеру 7 дек. в 23:48:48 (UTC+5). Тестовый каталог `/tmp/rpx-worker-check.gmUKiE/day` содержит `samples.csv` и статус прогона.

## A-4: скорость rpx против Mihomo (VLESS+REALITY+Vision)

Стенд: свой VPS (1 vCPU, Xray в docker), nginx отдаёт файл 100 МБ по HTTP (:18080) и TLS 1.3 (:18443). Клиент — Mac в LAN, curl через SOCKS5 на роутере; CPU процесса — `utime+stime` из `/proc/PID/stat` до и после. rpx и тестовый Mihomo (`/opt/sbin/mihomo`, тот же сервер, `flow: xtls-rprx-vision`, `client-fingerprint: chrome`) работают одновременно на разных портах. Скрипт: `scripts/bench-device.py`. Прямая загрузка с роутера по HTTP — 131 Мбит/с (потолок канала).

| Трафик | Прокси | МБ/с (3 прогона) | CPU, с на 100 МБ |
|---|---|---|---|
| HTTP | rpx | 4,98 / 5,21 / 5,10 | 19,3 / 18,4 / 18,7 |
| HTTP | Mihomo | 1,95 / 2,01 / 1,99 | 73,1 / 70,1 / 71,2 |
| HTTPS | rpx | 13,7 / 14,9 / 15,0 | 3,5 / 3,8 / 4,0 |
| HTTPS | Mihomo | 1,5 / 14,4 / 14,1 | 106,6 / 6,6 / 5,6 |

- Прежнее «Mihomo 17,3 МБ/с» — ошибка стенда: тестовый конфиг был в `mode: global`, а `GLOBAL` по умолчанию DIRECT, т.е. Mihomo качал мимо туннеля (проверено: внешний IP = WAN роутера). В `mode: rule` с `MATCH,x` трафик идёт через VPS.
- HTTPS: Vision-direct + splice работают, скорость упирается в канал; CPU rpx в 1,6 раза меньше. В одном прогоне Mihomo не перешёл на direct и упал до 1,5 МБ/с при 106 с CPU.
- HTTP (внешний TLS шифрует всё): rpx занимает одно ядро целиком (user ≈ 12 с, sys ≈ 7 с): ChaCha20 из ring (портируемый C) и relay в одном потоке. Mihomo загружает несколько ядер и всё равно в 2,5 раза медленнее.
- Если качать curl'ом на самом роутере, HTTPS ограничен расшифровкой в curl (≈ 10 МБ/с и при прямой загрузке), поэтому мерить нужно с LAN-клиента.
- Резерв по скорости HTTP: RustCrypto ChaCha (+42% к ring в S6), шифрование и расшифровка в разных потоках.
