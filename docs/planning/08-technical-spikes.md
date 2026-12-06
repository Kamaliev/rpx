# План технических экспериментов (Phase 1 — Spikes)

Каждый спайк отвечает на **один** вопрос, имеет гипотезу, метод, критерий успеха/провала и решение, которое он разблокирует. Код спайков — одноразовый (`spikes/<id>/`), в основной код не переносится без ревью.

| ID | Вопрос | Гипотеза | Метод | Критерий успеха | Разблокирует |
|---|---|---|---|---|---|
| S0 | Что реально есть на KN-1012? | aarch64, A53, Crypto Ext, ядро 4.9.x/5.x, iptables+ipset есть, TPROXY — под вопросом | `scripts/probe-device.sh` на 1–2 версиях KeeneticOS | Отчёт заполнен; таблица «подтверждено/нет» в `research/01-target-hardware.md` | все |
| S1 | Сборка и запуск Rust на Keenetic | `aarch64-unknown-linux-musl` статический бинарник работает в Entware без зависимостей | `cargo zigbuild`/`cross`; hello + tokio TCP echo | Запуск, RSS простоя tokio current_thread ≤ 2 МиБ | ADR-0002 |
| S2 | TPROXY на KeeneticOS | xt_TPROXY + xt_socket доступны (через компонент «Netfilter kernel modules») либо загружаются из Entware | iptables `-t mangle -j TPROXY` + `ip rule fwmark` + `IP_TRANSPARENT` listener; TCP и UDP, v4/v6 | Соединение клиента LAN доходит до слушателя с исходным dst; UDP-ответ с исходным src (IP_TRANSPARENT bind) | ADR-0003 (выбор механизма перехвата) |
| S3 | Влияние перехвата на HWNAT | Перехват только помеченного (ipset) трафика оставляет остальной трафик в PPE | B1 vs B9: пропускная способность и CPU DIRECT-потока при активном перехвате другого потока | DIRECT-поток при активном selective-перехвате: throughput ≥ 95% от B1, CPU softirq не растёт > 5 п.п. | ADR-0004 (Hybrid DNS + selective) |
| S4 | Минимальный TCP relay: copy vs splice | splice снижает CPU на A53 ≥ 30% для DIRECT-relay | Две реализации (tokio `copy_bidirectional` с пулом буферов и splice через pipe-пару на rustix + epoll readiness) | Измерение B3: cycles/byte, throughput, RSS | ADR-0006 |
| S5 | Стоимость шифрования на A53 | AES-128-GCM на aws-lc-rs/ring использует ARMv8 CE; ≥ 300 МБ/с на ядро | `cargo bench` AEAD 16 КиБ записи на устройстве; сравнение ring / aws-lc-rs / RustCrypto | Выбор крипто-бэкенда; подтверждение, что TLS не узкое место < 500 Мбит/с | ADR-0005 |
| S6 | REALITY-клиент | Форк rustls с хуком session_id/verifier (по образцу shoes/leaf) обменивается данными с Xray-сервером; своя криптография не нужна | Прототип на форке rustls (оценить прямое использование форка shoes); захват ClientHello → JA3/JA4 | Успешный обмен с Xray-сервером (2 последние версии + неверный shortId/publicKey корректно отвергаются); отчёт о расхождении фингерпринта с Chrome (вход для R6) | ADR-0005 |
| S7 | Vision | Padding + переход в direct-copy после inner TLS 1.3 работает с Xray-сервером; на клиенте direct-copy даёт splice | Прототип flow `xtls-rprx-vision` поверх S6 | Обмен с Xray-сервером; при скачивании после переключения процесс не шифрует (проверка CPU) | ADR-0006 |
| S8 | DNS | hickory-proto достаточен для парсинга/сборки; кэш и upstream — свои | Мини-резолвер UDP/TCP/DoT/DoH с кэшем | dnsperf: ≥ 5k qps hit на A53; RSS ≤ 3 МиБ при 4k записей | ADR-0007 |
| S9 | Fake-IP store | HashMap<Arc<str>,u32> + slab по индексу + clock-LRU даёт ≤ 96 Б/запись | Микробенч + измерение памяти 16k/64k записей; snapshot/restore | Lookup p99 ≤ 300 нс на A53; restore 64k ≤ 100 мс; корректная обработка битого snapshot | ADR-0008 |
| S10 | Routing matcher | Reverse-label trie / succinct set для 200k доменов ≤ 8 МиБ, lookup ≤ 2 мкс | Сравнение: HashSet суффиксов (обход меток), `fst`, aho-corasick для KEYWORD | Выбор структуры | ADR-0009 |
| S11 | Аппаратное профилирование | `perf` доступен или собирается для Entware; иначе — `/proc` сэмплинг | Попытка запустить perf; альтернатива — поток CPU-time | Есть воспроизводимый способ получить cycles/byte | Benchmark plan |
| S12 | Ресурсы панели | SPA ≤ 1.5 МиБ gzip, rust-embed не раздувает RSS (страницы бинарника не резидентны, пока не отдаются) | Сборка Vite + замер размера и RSS до/после запроса | Подтверждение бюджета | ADR-0010 |

## Порядок и зависимости

```
S0 ─┬─> S1 ─┬─> S2 ──> S3
    │       ├─> S4
    │       ├─> S5 ──> S6 ──> S7
    │       ├─> S8 ──> S9
    │       └─> S10, S11, S12
```

S0 — блокирующий: без отчёта с устройства архитектурные решения ADR-0003/0004/0006 остаются в статусе *Proposed*.

## Go/No-Go gate в конце Phase 1

- **Go**: S2 или REDIRECT-fallback работает; S6 обменивается данными с Xray; S4/S5 показывают, что целевая пропускная способность достижима при ≤ 100% одного ядра.
- **Pivot**: если TPROXY недоступен и не загружается → REDIRECT для TCP + TUN/отдельный UDP-путь; если REALITY-клиент на Rust-стеке нереализуем в разумные сроки → ADR о временном использовании boring (BoringSSL) с фингерпринтом.
- Дополнительный критерий (по S0/S6): TLS/REALITY throughput и RSS на MT7621 не хуже Mihomo/Xray, запущенных на том же роутере (mipsle).
- **No-Go**: если на целевом железе Rust-реализация не даёт выигрыша по CPU/RAM в B3/B4 против Mihomo на ≥ 15% — пересмотр целей проекта (ценность остаётся в hybrid-режиме и Learning, но не в «быстрее»).
