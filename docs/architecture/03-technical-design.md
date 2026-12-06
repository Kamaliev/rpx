# Technical Design Document

Статус: Draft. Уровень детализации — достаточный для оценки и спайков; финальные структуры уточняются по результатам S8–S10.

## 1. Общие типы (`rpc-core`)

```rust
pub struct DomainName(Arc<str>);          // нормализованный: lowercase, без завершающей точки, punycode
pub enum DomainSource { FakeIp, Sni, HttpHost, QuicSni, DnsCorrelation, CnameCorrelation, None }
pub struct Identity { domain: Option<DomainName>, source: DomainSource, confidence: u8 /*0..=100*/ }
pub struct ConnCtx {
    id: u64, network: Network /*Tcp|Udp*/, src: SocketAddr, dst: SocketAddr,
    inbound: InboundTag, device: Option<DeviceId>, identity: Identity, started: Instant,
}
pub struct Decision { outbound: OutboundId, rule: RuleRef, temporary: bool }
pub struct RuntimeSnapshot { version: u64, rules: CompiledRules, outbounds: Outbounds, dns: DnsPolicy, devices: DevicePolicies }
```

`Secret<T>`: Debug/Display/Serialize выводят `***`; явный `expose()`.

## 2. Buffer pool

- Пул фиксированных буферов (по умолчанию 16 КиБ; для TLS-записей — 16 КиБ + overhead) с глобальным лимитом `buffer_pool_bytes`.
- Буфер берётся только на время активного чтения/записи; idle-соединение не удерживает буферы (readiness → взять → прочитать → записать → вернуть). Это ключ к RAM-бюджету при многих idle keep-alive соединениях.
- TCP copy relay при исчерпании пула использует буфер 2 КиБ на стеке направления. Это сохраняет лимит heap-пула и позволяет другим направлениям продвигаться, пока выданные буферы заняты записью.

## 3. Inbound

| Inbound | Детали |
|---|---|
| TPROXY TCP | `socket2`: `IP_TRANSPARENT`/`IPV6_TRANSPARENT`, bind на `[::]:port` dual-stack (или 2 сокета, если v6only принудительно); `local_addr()` = исходный dst |
| TPROXY UDP | `IP_RECVORIGDSTADDR` + `recvmsg` (cmsg) для исходного dst; ответы — через временный сокет `IP_TRANSPARENT` + bind(orig_dst) + `SO_REUSEADDR`, кэшируемый в ассоциации; `recvmmsg` батчинг — по результатам замера |
| REDIRECT | `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` |
| SOCKS5 | RFC 1928 CONNECT + UDP ASSOCIATE, auth RFC 1929; лимит handshake 5 с |
| HTTP | CONNECT + absolute-form plain HTTP/1.1 (без keep-alive multiplexing в v1) |

Все исходящие сокеты ядра: `SO_MARK = config.routing_mark` (исключение из перехвата, T9).

## 4. Sniffing / Domain Identification

- Выполняется только если (а) dst не Fake-IP и (б) в снапшоте есть правила, зависящие от домена, для этого inbound/устройства.
- TCP: ожидание первых байт ≤ 300 мс (настраиваемо), чтение в буфер из пула, без потребления (данные затем передаются outbound'у первыми).
- Найденный SNI/Host участвует в выборе правила вместе с исходным IP. Для соединения с upstream сохраняются исходные IP и порт. Сопоставление Fake-IP имеет приоритет над сниффингом.
- Парсеры: TLS ClientHello (SNI, ALPN; ECH → помечается как `ech=true`, SNI внешний), HTTP/1 Host, QUIC Initial (расшифровка Initial-ключей по RFC 9001 — используем существующую реализацию HKDF/AES из крипто-бэкенда; CRYPTO-фреймы могут быть фрагментированы между несколькими пакетами — поддержка в Phase 5).
- DNS correlation: `DnsCorrelationTable` — per-device LRU `ip → (domain, ts, ttl)` (bounded, по умолчанию 8k на роутер). Confidence: 90 если единственный домен на IP для устройства в окне TTL, ниже — при множественности (shared IP/CDN).
- CNAME: при ответе upstream сохраняются цепочки `queried → cname* → A/AAAA`; правило по исходному домену применяется к конечному IP (важно для CDN-доменов сервисов).

## 5. DNS Engine (`rpc-dns`)

- Протокол: `hickory-proto` для (де)сериализации; сервер и кэш — свои (меньше аллокаций, контроль политики). Решение — ADR-0007 после S8.
- Upstream: UDP (с TCP-retry на TC), TCP (пул), DoT (rustls), DoH (HTTP/2, `h2` или hyper-client, pooled). Отдельные группы upstream: `direct`, `proxy` (запросы к ним идут **через** выбранный outbound), `bootstrap` (IP-литералы, для резолва DoH-хостнеймов).
- Политика на запрос:
  ```
  domain ─► DNS-policy matcher (тот же компилированный rule-set, но только доменные правила)
       DIRECT      → direct-upstream, Real-IP
       PROXY       → mode=fakeip: Fake-IP (без upstream); mode=realip: proxy-upstream → Real-IP + добавить IP в set rpc_proxy (TTL)
       REJECT      → NXDOMAIN / 0.0.0.0 (настраиваемо)
       UNKNOWN     → default policy; если устройство в learning → Fake-IP
  ```
- Кэш: bounded LRU (`max_entries`), ключ (qname, qtype, class, policy-bucket); TTL clamp [min,max]; negative cache по RFC 2308 (SOA minimum, cap 300 с); serve-stale (RFC 8767) опционально.
- Предотвращение петель: upstream-сокеты с `SO_MARK`; запрет upstream на собственный адрес слушателя; лимит глубины CNAME (8).
- Утечки: PROXY-домены никогда не уходят на direct-upstream (тест). AAAA для Fake-IP — из IPv6 fake-диапазона либо пустой ответ (настраиваемо).
- Защита (T4): слушает только LAN; rate limit на клиента (token bucket); ограничение размера ответа UDP (EDNS 1232).

## 6. Fake-IP Store

```
Pool: 198.18.0.0/15 (по умолчанию), IPv6: fdfe:dcba:9876::/64 (опц.)
index = ip - pool_base          // ip → index: арифметика, O(1)
by_domain: HashMap<DomainName, u32>            // domain → index
slots:     Vec<Slot>  (len = pool_size, lazily grown до max_entries)
Slot { domain: Option<DomainName>, last_answer: u32 /*sec since epoch base*/, active: u16, gen: u16, flags: u8 }
```

- Выделение: если домен есть — вернуть тот же индекс (стабильность), обновить `last_answer`. Иначе — следующий свободный слот; при `len == max_entries` — вытеснение clock-алгоритмом (второй шанс) среди слотов, у которых `active == 0 && now - last_answer > ttl_answer + grace` (grace по умолчанию = 2×DNS TTL ответа, покрывает кэш клиента). Если кандидата нет — ответ из политики переполнения (Real-IP fallback / SERVFAIL), счётчик + алерт (T5).
- `active` инкрементируется при открытии соединения на этот IP, декрементируется при закрытии (RAII-guard в ConnCtx).
- Per-device квота на новые выделения в минуту.
- Конкурентность: `parking_lot::RwLock` / шардирование по hash; чтение (lookup by ip) — горячий путь, запись — только из DNS. Спайк S9 сравнит с `DashMap`/RCU.
- Память: оценка ~70–90 Б/запись (строка домена ~20 Б + Arc header 16 + HashMap entry ~24–32 + Slot ~16).

### Snapshot формат v1

```
magic "RPCFIP\0\x01" | u32 header_len | header (pool, ttl, created_at, entries) |
records: [u32 index | u32 last_answer | u8 len | bytes domain]* | u32 crc32c(all previous)
```
- Запись: в `fakeip.snap.tmp` → `fsync` → `rename` → `fsync(dir)`. Только если `dirty` и прошло ≥ `snapshot_interval` (10 мин) или при штатной остановке.
- Загрузка: проверка magic/версии/CRC; при ошибке — файл переименовывается в `.corrupt`, старт с пустым пулом, предупреждение. Неизвестная версия → игнор с предупреждением.
- Журнал (опционально, по умолчанию выключен): append-only `[index, domain]` между снапшотами — для устройств с USB-хранилищем.

## 7. Routing Engine (`rpc-route`)

### Компиляция

Правила (упорядоченный список) → **сегменты**: последовательные правила, которые могут быть проверены одним индексом, объединяются. Пример: 20k DOMAIN-SUFFIX из GeoSite + 50 IP-CIDR + MATCH → 3 сегмента. Каждый сегмент возвращает «минимальный номер сработавшего правила» → приоритеты сохраняются точно.

| Тип | Индекс |
|---|---|
| DOMAIN | `HashMap<DomainName, RuleIdx>` (или fst) |
| DOMAIN-SUFFIX | хэш-набор суффиксов; lookup: перебор суффиксов по меткам справа налево |
| DOMAIN-KEYWORD | Aho-Corasick (`aho-corasick` crate) |
| IP-CIDR / SRC-IP-CIDR / GEOIP / ASN | prefix-trie (IPv4/IPv6 раздельно) → RuleIdx; GeoIP/ASN компилируются в CIDR-наборы при загрузке (только используемые коды) |
| DST-PORT / SRC-PORT | bitset 65536 бит (8 КиБ) или диапазоны |
| NETWORK, DEVICE | прямое сравнение |
| RULE-SET | разворачивается в сегменты указанных типов |
| MATCH | терминальный |
| Составные (AND/OR/NOT) | v1: не поддерживаются (кроме DEVICE+X через политику устройства) |

Устройства: `DevicePolicy` (override outbound / свой rule-set) проверяется до общего списка.

### Explain

`route_explain(ctx) -> Vec<Step>` — тот же код с записью трассы (feature-flag в рантайме: обычный путь не пишет трассу). Используется Rule Inspector и preview изменений.

### Конфликты

При компиляции: точные дубликаты, правила, полностью перекрытые ранее идущими (DOMAIN под DOMAIN-SUFFIX с другим outbound'ом — предупреждение), недостижимые правила после MATCH.

### Источники правил

Формат конфигурации — собственный (TOML/YAML) с импортом Clash/Mihomo rule-providers (`domain`, `ipcidr`, `classical`; text/yaml/mrs — mrs только если формат документирован; иначе — нет) и GeoSite/GeoIP в формате v2fly `.dat` (protobuf) — с конвертацией в компактный бинарный кэш при загрузке.

## 8. Outbound (`rpc-net`, `rpc-proto`)

- DIRECT: `TcpStream::connect` с `SO_MARK`, happy eyeballs (RFC 8305, упрощённо); DNS через direct-upstream.
- REJECT: TCP RST (SO_LINGER 0) или закрытие; UDP — drop; HTTP — 403 для HTTP-inbound.
- SOCKS5: клиент RFC 1928/1929, UDP ASSOCIATE.
- VLESS / REALITY / Vision — см. `../specifications/06-protocol-compatibility.md`.
- Группы: `select` (ручной выбор), `url-test` (latency-проверки с лимитом частоты), `fallback`. Health-check — только по расписанию с джиттером и при наличии трафика (не будить idle-систему).

## 9. Netfilter integration (`rpc-platform`)

- Сгенерированный идемпотентный скрипт правил (iptables-restore / nft -f), применяемый: при старте, из `netfilter.d`-хука KeeneticOS, при изменении режима.
- Sets: `rpc_proxy4/6` (hash:ip с timeout), `rpc_bypass4/6`, `rpc_learning_src` (устройства в обучении). Обновление — батчами через `ipset restore` (или netlink `NFNL_SUBSYS_IPSET` напрямую — оптимизация, если `ipset` exec слишком дорог при частых DNS-ответах; S2).
- Fail-open/closed — см. threat model T18.

Пример (iptables, IPv4, selective):
```
-t mangle -N RPC
-A RPC -m mark --mark $MARK -j RETURN                              # собственный трафик
-A RPC -d 198.18.0.0/15 -p tcp -j TPROXY --on-port $P --tproxy-mark $TMARK
-A RPC -d 198.18.0.0/15 -p udp -j TPROXY --on-port $P --tproxy-mark $TMARK
-A RPC -m set --match-set rpc_proxy4 dst -p tcp -j TPROXY --on-port $P --tproxy-mark $TMARK
-A RPC -m set --match-set rpc_proxy4 dst -p udp -j TPROXY --on-port $P --tproxy-mark $TMARK
-A PREROUTING -i br0 -j RPC
ip rule add fwmark $TMARK lookup 100 ; ip route add local 0.0.0.0/0 dev lo table 100
```

## 10. Learning Engine (`rpc-intel`, feature `learning`)

### Данные

`ConnEvent` (из ring): ts, device, dst ip/port, proto, domain, domain_source, confidence, outbound, result (ok/timeout/rst/tls_fail), bytes up/down, duration. `DnsEvent`: ts, device, qname, cname-chain, answers. Содержимое трафика не сохраняется.

### Сессия

```
Idle → Baseline(device, T_b=5 мин по умолчанию) → Armed (пользователь открывает приложение)
     → Active(T_a, temporary policy: новые соединения устройства → PROXY; dns для устройства → Fake-IP)
     → Analyze → Review (рекомендации) → Applied | Discarded
Любая ошибка / тайм-аут сессии (max 30 мин) → восстановление политики (temporary policy TTL)
```

### Оценка (лёгкая статистика)

Для домена d (нормализованного до eTLD+1 и до полного FQDN, оба уровня):

- `r_b = (count_b(d) + α) / (T_b)`, `r_a = (count_a(d) + α) / (T_a)` — частоты, нормированные по длительности (α — сглаживание Лапласа).
- `lift = r_a / r_b`; статистическая значимость — биномиальный тест / log-likelihood ratio (G-test) для count_a vs ожидаемого `r_b·T_a`.
- `temporal` — доля соединений фазы Active, начатых в первые 30 секунд после перехода в Armed. Для суффикса суммируются счётчики его хостов, вес признака равен 0,75.
- `recurrence` — доля предыдущих сессий того же сервиса в состояниях Review или Applied, где у домена или суффикса было минимум два соединения в Active и LLR ≥ 3,84. Расчёт использует фактическую длительность фаз и существующую ограниченную историю в памяти. Без подходящих сессий вклад нулевой, вес признака равен 1,0.
- `kb_prior` — домен известен базе знаний для этого сервиса или входит в загруженную категорию GeoSite с тем же именем.
- `cdn_penalty` — домен в списке общих CDN (cloudfront.net, akamaiedge.net, ...): никогда не авто-рекомендовать целиком, только конкретные FQDN и с явным подтверждением.
- `reachability` — в Baseline для домена и TCP-порта было неудачное подключение DIRECT без успешного подключения, а в Active прокси вернул данные. Признак применяется к FQDN и рассчитывается по наблюдаемым соединениям устройства.

`score = σ(w·features)` с фиксированными, документированными весами (v1 — вручную подобранные на собранных сессиях; без ML-моделей). Каждой рекомендации сопутствует список причин (`reasons: [{feature, value, contribution}]`).

## 11. Domain Discovery (`rpc-intel`, feature `discovery`)

- Passive — это та же Learning-сессия, но с фильтром по eTLD+1/родственным доменам, заданным пользователем.
- Provider — поиск по загруженным GeoSite / rule providers / KB (локально).
- Active — внешний агент (Docker-контейнер / скрипт с Playwright на ПК пользователя) подключается к API (`POST /api/v1/discovery/{id}/observations`, токен с узкими правами) и загружает список запрошенных доменов (HAR → домены). Роутер не запускает браузер.
- Объединение: dedup по FQDN, `sources: set`, итоговый confidence = max/комбинация.

## 12. Adaptive Routing (`rpc-intel`, feature `adaptive`)

- Сигналы — из ConnEvent DIRECT: timeout/RST/TLS fail по домену; агрегация в скользящем окне.
- Порог: ≥ K отказов от ≥ 2 устройств или ≥ K за окно, при этом сам WAN «жив» (контрольные домены отвечают) → кандидат.
- Проверка: семафор (≤ 2 параллельно), token bucket, экспоненциальный backoff; проба = TCP+TLS handshake с SNI домена напрямую и через proxy (без отправки пользовательских данных).
- Результат: временное правило (TTL 1–24 ч) + confidence; постоянное — только после подтверждения пользователем. Текущие соединения не переключаются (данные не переотправляются); переключаются только новые.
- Выключено по умолчанию; при выключении — 0 нагрузки (подписка на ring не создаётся).

## 13. Persistence (SQLite schema v1, кратко)

```
devices(id, mac, last_ip, hostname, first_seen, last_seen)
learning_sessions(id, device_id, service, started, ended, state, params_json)
learning_observations(session_id, domain, phase, count, first_ts, last_ts, bytes)   -- агрегаты, не сырые события
recommendations(session_id, domain, score, reasons_json, status)
knowledge(service, domain, kind, confidence, source, updated)
availability(domain, ts_bucket, direct_ok, direct_fail, proxy_ok, proxy_fail)
config_history(version, ts, author, sha256, body)
stats_hourly(ts, device_id, outbound, bytes_up, bytes_down, conns)
```
Retention: observations 30 дней, availability 14 дней, stats 90 дней (настраиваемо); `max_db_size` с удалением старейших; `VACUUM` вручную/ночью.

## 14. API (`rpc-api`)

- axum + tower: `RequestBodyLimitLayer(1 MiB)`, `ConcurrencyLimit`, тайм-ауты, auth middleware (Bearer; Clash `secret` для `/` совместимых путей).
- Clash API: `/version`, `/traffic` (WS/stream, 1 Гц), `/memory`, `/connections` (GET/DELETE, WS), `/proxies`, `/proxies/{name}` (PUT select), `/proxies/{name}/delay`, `/rules`, `/configs` (GET/PATCH/PUT), `/logs` (WS), `/providers/rules`, `/providers/proxies`. Формат JSON — по документации Clash/Mihomo, проверка совместимости — e2e с Zashboard.
- REST v1: ресурсы из ТЗ §16; OpenAPI генерируется `utoipa`, публикуется `/api/v1/openapi.json`.
  - `GET /api/v1/system` — метрики хоста из procfs: CPU (общий и процесса rpx), память, load average, температура, conntrack, счётчики интерфейсов, uptime, потоки/fd процесса. Недоступные поля (не Linux) — `null`.
  - `GET /api/v1/rules` — у каждого правила `payload` и `hits` (счётчик срабатываний с момента загрузки правил), плюс `policy_hits` для политик устройств. `classify`/explain счётчики не увеличивают.
  - `GET /api/v1/connections` — у соединения `rule`, `rulePayload`, `ruleLine` (переклассификация текущими правилами, после reload — приблизительно), `device` и реальная цепочка выхода `chains` (группа → узел).
- Встроенная панель: обзор (баннер проблем, KPI, график трафика, Sankey «устройство → правило → выход», доли выходов, топ направлений, срабатывания правил), соединения (группировка, детали, закрытие), правила (тестер «куда пойдёт» с трассировкой, неиспользуемые/предупреждения), устройства, система (CPU/RAM/conntrack/температура/интерфейсы), логи. Тёмная/светлая тема, адаптивная вёрстка.
- WS: продюсер данных стартует при первом подписчике и останавливается при последнем (ТЗ §16).

## 15. Сборка и упаковка

- Target: `aarch64-unknown-linux-musl` (статическая линковка — независимость от glibc Entware), `armv7-unknown-linux-musleabihf`, `x86_64-unknown-linux-musl`. Инструмент: `cargo-zigbuild` или `cross` (S1).
- Аллокатор: musl malloc медленный → `mimalloc` или системный с замером (S1; влияет на RSS и CPU).
- Release profile: `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, `opt-level` 3 vs "s" — по замеру.
- Entware: `.ipk` с init-скриптом `/opt/etc/init.d/S99rpc`, хуком `/opt/etc/ndm/netfilter.d/90-rpc.sh`.
- OpenWrt: пакет + procd init + fw4 include.
- Обновление: скачать → проверить minisign-подпись + sha256 → сохранить старый бинарник → заменить → перезапуск → health-check → откат при неудаче.
