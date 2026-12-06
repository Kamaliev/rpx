# Исследование целевого оборудования

Легенда: ✅ подтверждено источником · ⚠️ вероятно, требует проверки на устройстве (S0) · ❓ неизвестно.

## 1. Keenetic KN-1012

| Параметр | Значение | Статус | Источник |
|---|---|---|---|
| Модель | Keenetic **Giga** (RU) / **Hero** (global), KN-1012 | ✅ | https://keenetic.ru/ru/keenetic-giga, https://keenetic.com/global/keenetic-hero |
| SoC | MediaTek **MT7981B** (Filogic 820) | ✅ | там же; https://one.openwrt.org/hardware/MT7981B_Wi-Fi6_Platform_Datasheet_Open_V1.0.pdf |
| CPU | 2 × ARM Cortex-A53 @ 1.3 ГГц (ARMv8-A, in-order, 2-wide) | ✅ | там же |
| RAM | 512 МБ DDR4 | ✅ | vendor page |
| Flash | 256 МБ NAND | ✅ | vendor page |
| ARMv8 Crypto Extensions (aes, pmull, sha1, sha2) | Cortex-A53 поддерживает CE опционально (лицензируемая опция). Для MT7981 — ❓ | ❓ | проверить `grep Features /proc/cpuinfo` (S0) |
| Аппаратный NAT | MT7981 содержит PPE (Packet Processing Engine) + WED (Wi-Fi offload) | ⚠️ | datasheet; в KeeneticOS — собственная реализация/настройки `ppe` |
| Entware | `aarch64-k3.10` (рекомендация вендора) | ✅ | https://support.keenetic.ru/giga/kn-1012/ru/20980.html |
| Версия ядра KeeneticOS | ❓ (имя репозитория `k3.10` означает минимальную совместимость Entware, **не** версию ядра) | ❓ | S0 |
| xt_TPROXY / xt_socket | Используются community-скриптами Mihomo (проверяют наличие модулей) — значит, доступны как минимум на части сборок с компонентом «Модули ядра подсистемы Netfilter» | ⚠️ | https://github.com/OMchik33/Keenetic-Mihomo/blob/main/S99mihomo |
| ipset | Используется Kvas и MagiTrickle | ✅ (на сборках, где они работают) | qzeleza/kvas, MagiTrickle/MagiTrickle |
| nftables | ❓ (не используется известными проектами для Keenetic) | ❓ | S0 |
| Хуки netfilter | `/opt/etc/ndm/netfilter.d/*` вызываются при перезаписи таблиц системой; правила нужно переустанавливать | ✅ | https://github.com/ndmsystems/packages/wiki/Opkg-Component#ndmnetfilterd |

### Другие ARM64 Keenetic (вторичные цели)

| Модель | SoC | CPU |
|---|---|---|
| Hopper KN-3811, Hopper SE KN-3812 | MT7981B | 2×A53 1.3 ГГц |
| Ultra KN-1811 | MT7622B | 2×A53 1.35 ГГц |
| Peak KN-2710 (снят) | MT7622B | 2×A53 |

Следствие: **одна сборка `aarch64` под A53 покрывает все ARM64 Keenetic.** Оптимизация — `-C target-cpu=cortex-a53`; CE-ускорение должно выбираться **в рантайме** (детекция HWCAP), т.к. наличие CE не подтверждено.

## 2. Выводы для архитектуры

1. **2 ядра A53 — главное ограничение.** In-order ядро чувствительно к кэш-промахам и ветвлениям; отсюда приоритет: не пускать DIRECT в userspace (A2.2), splice для прозрачных отрезков, ограниченное число потоков (2 worker'а).
2. **Шифрование.** Без CE AES-GCM на A53 ≈ десятки МБ/с на ядро (оценка; измерить S5) → ChaCha20-Poly1305 может быть быстрее. REALITY использует TLS 1.3 cipher suite, выбираемый сервером из предложенных клиентом; фингерпринт Chrome предлагает AES-128-GCM первым. Если CE нет — это фундаментальный потолок пропускной способности PROXY, и бенчмарк обязан это показать, а не скрыть.
3. **RAM 512 МБ** — бюджет 50 МиБ реалистичен и оставляет запас системе (KeeneticOS + Wi-Fi драйверы занимают значительную часть).
4. **Flash NAND 256 МБ** — износ: snapshot редко, логи в RAM.
5. **Интеграция с KeeneticOS:** правила iptables переустанавливаются через `netfilter.d`-хук (система перезаписывает таблицы). Состояние перехвата — идемпотентный скрипт, генерируемый ядром, а не прямые вызовы при старте.
6. **HWNAT и перехват.** Пакеты, помеченные для TPROXY, проходят через локальный стек (INPUT), а не FORWARD, и не могут быть ускорены PPE; влияние на *неперехваченный* трафик — гипотеза S3 (ожидается отсутствие влияния, но некоторые реализации fastpath отключаются целиком при наличии определённых правил mangle — проверять).

## 3. OpenWrt (дополнительная цель)

| Параметр | Значение | Статус |
|---|---|---|
| Firewall | fw4 = nftables (OpenWrt ≥ 22.03) | ✅ (общеизвестно; см. openwrt.org/docs/guide-user/firewall/firewall_configuration) |
| TPROXY | `nft ... tproxy to :port meta mark set` (kmod-nft-tproxy, kmod-nft-socket) | ✅ |
| Flow offload | software (`flow_offloading`) и hardware (`flow_offloading_hw`, mtk_ppe для MT798x) | ✅ |
| Ядро | 5.15 (23.05), 6.6 (24.10) | ✅ |
| io_uring | доступен на 6.x, но не нужен (A4.4) | — |
| kTLS | CONFIG_TLS — зависит от сборки | ❓ |

Важно: при flow offload потоки, уже попавшие в flowtable, обходят хуки netfilter. Правила перехвата должны срабатывать **до** offload (prerouting mangle с более высоким приоритетом) — проверить в S3 для OpenWrt.

## 4. Что проверяет `scripts/probe-device.sh`

CPU features (CE), версия ядра, наличие модулей/целей iptables (`/proc/net/ip_tables_targets`), ipset/nft, политика маршрутизации, `/dev/net/tun`, sysctl сетевых буферов, libc Entware, свободная RAM, состояние PPE. Результаты прикладываются в `research/device-reports/`.
