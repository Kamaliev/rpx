# System Architecture Document

Статус: Draft (Phase 0). Решения со статусом *Proposed* подтверждаются спайками (`../planning/08-technical-spikes.md`).

## 1. Контекст

```
                  ┌──────────────────────────── Router (KeeneticOS / OpenWrt) ───────────────────────────┐
 LAN clients ───► │ netfilter: mangle PREROUTING                                                          │
  (DNS :53) ────► │   dst ∈ fakeip_range ∪ set:rpc_proxy ∪ (src ∈ set:rpc_learning)  ─► TPROXY ─┐         │
                  │   иначе ─► FORWARD ─► NAT ─► PPE/HWNAT ─────────────────────────────────────┼──► WAN │
                  │                                                                              ▼         │
                  │                          ┌──────────────── rpc (один процесс) ────────────────────┐    │
                  │                          │ Data Plane: inbound → identify → route → outbound      │──► WAN (VLESS/REALITY → Xray server)
                  │                          │ Control: DNS, Fake-IP, config, sets sync               │    │
                  │                          │ Mgmt: REST, Clash API, WS, SPA                         │◄── LAN admin
                  │                          │ Intelligence (opt.): learning, discovery, adaptive     │    │
                  │                          │ Persistence: snapshot I/O, SQLite thread               │    │
                  │                          └────────────────────────────────────────────────────────┘    │
                  └───────────────────────────────────────────────────────────────────────────────────────┘
```

Ключевая идея: **маршрутное решение для большинства трафика принимается на этапе DNS**, и в процесс попадает только трафик, которому нужна userspace-обработка (PROXY, REJECT с ответом, learning). Остальное остаётся в ядре и аппаратном ускорении.

## 2. Плоскости и их контракты

| Плоскость | Ответственность | Запрещено | Взаимодействие |
|---|---|---|---|
| **Data Plane** | accept (TPROXY/REDIRECT/SOCKS/HTTP), sniff первых байт, routing decision (1 раз), outbound connect, relay (copy/splice), UDP-ассоциации | SQL, файловый I/O, аллокации на чанк, блокирующие вызовы, логирование на пакет | читает `Arc<RuntimeSnapshot>` (arc-swap); пишет события в bounded ring (drop-on-full + счётчик) |
| **Control Plane** | DNS-сервер/резолвер, Fake-IP, синхронизация ipset/nft sets, компиляция правил, hot reload, health-check outbound'ов, таймеры TTL | долгие CPU-задачи в worker'ах data plane (компиляция правил — `spawn_blocking` с лимитом) | публикует новые снапшоты через `ArcSwap::store` |
| **Management Plane** | axum: REST v1, Clash API, WebSocket, SPA, auth | прямой доступ к структурам data plane кроме read-only снапшотов/счётчиков | команды → control plane через mpsc |
| **Intelligence** (feature-gated) | learning sessions, discovery, adaptive routing, классификация | влияние на data plane кроме публикации *временных политик* через control plane | читает события из ring, пишет в persistence |
| **Persistence** | snapshot Fake-IP, кэш правил, SQLite (отдельный OS-поток) | вызовы из data plane | очереди команд с батчингом |
| **Platform (Linux)** | сокеты (IP_TRANSPARENT, SO_MARK, SO_ORIGINAL_DST), splice, netfilter-бэкенды (iptables/ipset, nft), probe возможностей | — | trait-объекты только на границе инициализации, не в hot path |

## 3. Жизненный цикл соединения (TCP, TPROXY)

```
accept (IP_TRANSPARENT listener; local_addr = исходный dst)
  └─► ConnCtx { src, dst, inbound, device_id (по src IP/MAC из ARP-кэша), ts }
       └─► identify:
             1. dst ∈ fakeip_range → Fake-IP lookup (O(1)) → domain, source=FakeIp, confidence=exact
             2. иначе peek (MSG_PEEK / первые байты с тайм-аутом 300 мс, только если правила этого требуют):
                TLS ClientHello SNI / HTTP Host → source=Sniff
             3. иначе DNS correlation (кэш «ip → последний домен, запрошенный этим устройством») → source=DnsCorrelation, confidence<1
       └─► route(snapshot.rules, ctx) → Decision { outbound, rule_id, explain }  (1 раз)
       └─► outbound.connect(ctx) → stream
       └─► relay: splice (если обе стороны «прозрачные») | buffered copy | vision-aware copy
       └─► on close: ConnEvent{bytes, duration, result} → ring
```

UDP: ассоциация по (src, dst) с LRU-таблицей и idle-тайм-аутом; решение о маршруте — при создании ассоциации; ответы отправляются через сокет, привязанный к исходному dst (IP_TRANSPARENT). Для VLESS — XUDP (full-cone) поверх одного VLESS-соединения на устройство/outbound.

## 4. Структура репозитория (уточнение ТЗ §18)

ТЗ допускает изменение после исследования. 19 crates → **9**, т.к. большинство подсистем не имеют независимых потребителей, а границы, требующие изоляции, — это (а) data plane vs остальное, (б) отключаемые фичи, (в) `unsafe`.

```
router/
├── Cargo.toml                 # workspace, profile.release: lto="fat", codegen-units=1, panic="abort", strip
├── crates/
│   ├── rpc-daemon/            # bin: CLI, wiring, signals, init
│   ├── rpc-core/              # типы (ConnCtx, Decision, Domain), config schema+validation, snapshot, buffer pool, events ring, metrics, Secret<T>
│   ├── rpc-platform/          # Linux: сокеты, splice, netfilter backends (iptables/ipset, nft), probe. Единственный crate с `unsafe` для syscalls
│   ├── rpc-net/               # inbound (tproxy, redirect, socks5, http), outbound (direct, reject, socks5), relay, udp sessions, sniff (SNI/Host/QUIC)
│   ├── rpc-proto/             # vless, vision, reality (+ tls13 client state machine, clienthello templates). no_std-friendly парсеры, fuzz targets
│   ├── rpc-dns/               # dns server/resolver/cache, fake-ip store + snapshot
│   ├── rpc-route/             # rule compiler, matchers (domain/ip/geo/asn), explain, rule providers
│   ├── rpc-intel/             # [feature] learning, discovery, adaptive; SQLite persistence (отдельный поток)
│   └── rpc-api/               # axum: REST v1 (OpenAPI via utoipa), Clash API, WS, auth, embedded SPA
├── dashboard/                 # React+TS+Vite → dist/ встраивается rpc-api (feature "dashboard")
├── spikes/                    # одноразовые прототипы Phase 1
├── benchmarks/                # стенд, сценарии, результаты, micro-bench
├── fuzz/                      # cargo-fuzz targets
├── tests/                     # интеграционные: netns, интероп с Xray (docker)
├── packaging/{keenetic,entware,openwrt}/
├── configs/                   # примеры
├── scripts/                   # probe-device.sh, bench/*, release/*
└── docs/
```

Правило зависимостей (проверяется `cargo deny`/скриптом): `rpc-net` и `rpc-proto` не зависят от `rpc-api`, `rpc-intel`, SQLite, axum.

## 5. Модель потоков

- Tokio multi_thread, `worker_threads = min(ncpu, 2..4)` (на KN-1012 — 2), `thread_stack_size = 256 KiB`, `max_blocking_threads = 2`.
- Отдельный OS-поток: SQLite writer (батчи). Snapshot Fake-IP — `spawn_blocking` раз в N минут.
- Таймеры TTL: одно иерархическое колесо (tokio time), без per-entry задач.
- Без фоновой активности при отсутствии подписчиков (WebSocket-стримы, телеметрия агрегируется лениво).

## 6. Конфигурация и hot reload

1. Новый конфиг → парсинг/валидация (вне data plane) → компиляция правил → `RuntimeSnapshot { rules, outbounds, dns_policy, version }`.
2. Dry-run: `explain` для выборки последних 1000 соединений → diff решений показывается пользователю (preview).
3. `ArcSwap::store(new)`; существующие соединения продолжают со старым снапшотом (Arc), новые — с новым.
4. Версия сохраняется в истории (SQLite или файлы `configs/history/`); откат = store предыдущей.
5. Изменения netfilter sets применяются транзакционно (`ipset restore` в temp-set + `ipset swap`; nft — атомарный `nft -f`).

## 7. Отказоустойчивость

- Panic = abort (меньше кода, предсказуемость) → процесс перезапускается init-скриптом/procd; при рестарте Fake-IP восстанавливается из snapshot.
- Watchdog (shell, init-скрипт): если процесс не жив > N секунд — удалить правила перехвата (fail-open) или оставить (fail-closed) согласно конфигу.
- Изоляция подсистем: ошибки Intelligence/API логируются и отключают подсистему, не процесс.

## 8. Наблюдаемость

- Счётчики: атомики per-CPU-shard (без lock), агрегация при чтении.
- Соединения: таблица активных соединений (sharded slab), снапшот по запросу API.
- Логи: `tracing` + фильтр уровня, ring-buffer последних N строк в RAM; маскирование `Secret<T>`; в hot path только `debug!`/`trace!` за статическим фильтром (compile-time `max_level` в release — `debug`).

## 9. Связанные документы

- Детали компонентов: `03-technical-design.md`
- Альтернативы: `../research/05-architecture-alternatives.md`
- ADR: `../adr/`
