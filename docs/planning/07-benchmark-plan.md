# Benchmark Plan

Цель: воспроизводимое сравнение DIRECT / Mihomo / Xray-core / RPC при **одинаковых** серверах, протоколах, способе перехвата и условиях.

## 1. Стенд

```
 [Load generator: x86_64 Linux, 1 GbE]  ── LAN ──  [DUT: Keenetic KN-1012]  ── WAN ──  [Server: x86_64 Linux, 1 GbE]
   iperf3 / wrk / h2load / dnsperf                    RPC | Mihomo | Xray            Xray-core server (VLESS+REALITY+Vision)
   + clients emulation (netns)                                                         + iperf3 server + nginx + DNS (unbound)
```

- Изолированная сеть (без интернета), фиксированные версии ПО, фиксированная частота CPU сервера/генератора.
- DUT: заводская прошивка зафиксированной версии, одинаковый набор компонентов, перезагрузка перед серией.
- Все конфиги — в `benchmarks/configs/{direct,mihomo,xray,rpc}/`, генерируются из одного описания сценария (`benchmarks/scenarios/*.toml`), чтобы исключить расхождения.

## 2. Матрица сценариев

| ID | Сценарий | Перехват | Outbound | Нагрузка |
|---|---|---|---|---|
| B1 | Baseline DIRECT, без прокси | нет (HWNAT вкл.) | — | iperf3 TCP 1/8 потоков, UDP 500 Мбит/с |
| B2 | Baseline DIRECT, HWNAT выкл. | нет | — | то же (оценка стоимости software NAT) |
| B3 | DIRECT через процесс | TPROXY all | DIRECT | iperf3 TCP 1/8 |
| B4 | PROXY | TPROXY selective | VLESS+REALITY+Vision | iperf3 TCP 1/8 (download/upload) |
| B5 | PROXY, без Vision | TPROXY selective | VLESS+REALITY | то же |
| B6 | Много соединений | TPROXY selective | VLESS+REALITY+Vision | wrk/h2load 1k коротких HTTPS-соединений, 200 c/s new conns |
| B7 | UDP | TPROXY | VLESS UDP | iperf3 UDP, QUIC-загрузка |
| B8 | DNS | — | — | dnsperf: hit-ratio 0/50/95%, Fake-IP vs Real-IP |
| B9 | Hybrid: 90% DIRECT + 10% PROXY | selective | смешанный | суммарная пропускная способность и CPU |
| B10 | Soak | selective | смешанный | 24 ч, переменная нагрузка |
| B11 | Влияние подсистем | selective | VLESS | B4 × {логирование debug, Learning вкл., панель открыта (WS), Fake-IP vs Real-IP} |
| B12 | Режимы перехвата | REDIRECT vs TPROXY vs TUN | DIRECT | iperf3 TCP |

## 3. Метрики и инструменты

| Метрика | Инструмент на DUT / стенде |
|---|---|
| Throughput | iperf3 (JSON), wrk, h2load |
| CPU utilization (процесс / система, по ядрам) | `/proc/<pid>/stat`, `/proc/stat` сэмплинг 1 Гц (`scripts/bench/sample.sh`) |
| RSS / PSS | `/proc/<pid>/status`, `/proc/<pid>/smaps_rollup` (если ядро ≥ 4.14; иначе суммирование smaps) |
| CPU cycles per byte | `perf stat -e cycles` если доступен; иначе (CPU-time × freq) / bytes |
| Allocations | на DUT — счётчик глобального аллокатора (feature `alloc-stats`); на x86 — dhat/heaptrack |
| Context switches | `/proc/<pid>/status` (voluntary/nonvoluntary_ctxt_switches) |
| System calls | `strace -c -f` (отдельный прогон, т.к. сильно искажает) или `perf trace -s` |
| Concurrent connections | счётчики приложения + `conntrack -C` |
| Packet loss | iperf3 UDP, счётчики интерфейсов |
| Latency | `ping` под нагрузкой, wrk latency histogram, TCP connect time |
| DNS latency | dnsperf / `resperf` |

## 4. Протокол прогона

1. Перезагрузка DUT, ожидание 120 с, проверка простоя (`loadavg` < 0.1).
2. Запуск тестируемого ядра, прогрев 30 с.
3. 5 прогонов по 60 с, пауза 15 с; сэмплинг метрик всё время.
4. Отчёт: медиана, p5/p95, стандартное отклонение; прогоны с CV > 10% повторяются.
5. Сырые данные → `benchmarks/results/<date>/<scenario>/<core>/` (JSON + CSV), итог → markdown-таблица, генерируемая скриптом.

## 5. Правила честного сравнения

- Одинаковые: сервер Xray, ключи, flow, MTU, cipher suites (TLS_AES_128_GCM_SHA256 по умолчанию у REALITY, фиксируется), набор правил (конвертированный в формат каждого ядра), уровень логирования, режим DNS.
- Mihomo и Xray — официальные сборки для arm64 последней стабильной версии; фиксация версий в отчёте; GOGC/GOMEMLIMIT — по умолчанию и отдельной строкой «тюнинг».
- Нет утверждения «быстрее» без результата B3/B4/B6 с p-value (Mann–Whitney, α=0.05) или явным указанием доверительных интервалов.

## 6. Микро-бенчмарки (CI, x86_64 и aarch64 через реальный ARM-раннер или Raspberry Pi 3/4 как прокси A53/A72)

- `routing`: decision latency vs число правил (1k/20k/200k).
- `fake-ip`: allocate/lookup/evict; память на запись.
- `dns`: парсинг/сериализация, cache hit path.
- `vision`: padding/unpadding, throughput в памяти.
- `relay`: copy vs splice на loopback (Linux).
- Инструмент: `criterion` (или `divan`), результаты в `benchmarks/micro/`.

## 7. Порядок готовности

Phase 0 — этот документ + probe-скрипт. Phase 1 — скрипты стенда для B1–B4, B12 (нужны для решений по splice/TPROXY). Phase 3 — B4–B7. Phase 6 — полный набор + soak.
