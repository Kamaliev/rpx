# Product Requirements Document — Router Proxy Core (RPC)

Статус: Draft (Phase 0). Владелец: @Kamaliev.

## 1. Проблема

Mihomo и Xray-core на домашних ARM-роутерах (Keenetic, OpenWrt):

- пропускают через userspace весь перехваченный трафик, включая DIRECT, теряя аппаратное ускорение (PPE/HWNAT);
- потребляют 40–150 МиБ RSS (Go runtime + GC + правила), что критично при 256–512 МиБ RAM;
- не дают инструментов для выяснения, *какие домены нужны конкретному сервису*, — пользователи вручную собирают списки;
- плохо объясняют, почему соединение пошло тем или иным маршрутом.

## 2. Целевые пользователи

| Персона | Потребность |
|---|---|
| Продвинутый владелец Keenetic | Выборочная маршрутизация сервисов через VLESS/REALITY без деградации скорости остального трафика |
| Пользователь OpenWrt | То же, на fw4/nftables |
| «Семейный администратор» | Политики по устройствам, понятная панель, безопасные обновления |

## 3. Цели (Goals)

| ID | Цель | Метрика приёмки |
|---|---|---|
| G1 | Выборочный перехват: DIRECT-трафик остаётся в ядре Linux / HWNAT | В hybrid-режиме ≥ 95% байт DIRECT-трафика не проходит через процесс (счётчики netfilter vs счётчики RPC) |
| G2 | Совместимость с Xray-серверами | Интероп-тесты VLESS+REALITY+Vision против Xray-core последних 2 минорных версий — 100% pass |
| G3 | Низкое потребление ресурсов | См. `05-performance-budget.md` |
| G4 | Корректность | Нет утечек DNS/трафика в обход политики в тестах leak-suite |
| G5 | Обнаружение доменов сервиса | Learning-сессия выдаёт ранжированный список с confidence и причинами; ложное добавление общих CDN без подтверждения — 0 |
| G6 | Управляемость | Clash API совместим с Zashboard (основные экраны работают); собственная SPA |
| G7 | Простая установка | `opkg install` + один init-скрипт; откат одной командой |

## 4. Не-цели (Non-goals) для v1

- Серверная часть VLESS/REALITY (только клиент/outbound).
- Протоколы кроме VLESS / SOCKS5 outbound (Shadowsocks, Trojan, Hysteria, WireGuard — после v1).
- MITM / расшифровка TLS.
- Определение приложения-источника по пакету (физически невозможно на роутере; только корреляция).
- Запуск браузера на роутере.
- Гарантия обнаружения всех доменов сервиса.

## 5. Функциональные требования (сводно, MoSCoW)

| ID | Требование | Приоритет | Фаза |
|---|---|---|---|
| F-IN-1 | TPROXY TCP/UDP IPv4/IPv6 | Must | 1–2 |
| F-IN-2 | REDIRECT (fallback без TPROXY, только TCP) | Must | 2 |
| F-IN-3 | SOCKS5 (CONNECT, UDP ASSOCIATE), HTTP CONNECT/plain | Must | 2 |
| F-IN-4 | TUN | Could | после v1 |
| F-OUT-1 | DIRECT, REJECT, SOCKS5 | Must | 2 |
| F-OUT-2 | VLESS over TCP+REALITY с flow `xtls-rprx-vision` | Must | 3 |
| F-OUT-3 | VLESS over TLS (обычный) | Should | 3 |
| F-OUT-4 | VLESS UDP (XUDP / mux.cool packet encoding) | Must | 3 |
| F-DNS-1 | UDP/TCP/DoT/DoH upstream, кэш, negative cache, CNAME tracking | Must | 2 |
| F-DNS-2 | Split DNS (DIRECT/PROXY upstream), Fake-IP, Real-IP, Hybrid | Must | 2 |
| F-DNS-3 | Заполнение ipset/nft set реальными IP PROXY-доменов (Real-IP selective mode) | Must | 2 |
| F-FIP-1 | Fake-IP O(1), bounded, TTL+LRU, snapshot | Must | 2 |
| F-RT-1 | Правила DOMAIN*, IP-CIDR, SRC-*, PORT, GEOIP, GEOSITE, ASN, RULE-SET, DEVICE, NETWORK, MATCH | Must | 2 |
| F-RT-2 | Hot reload, atomic swap, откат, explain | Must | 2 |
| F-ID-1 | Domain identification: Fake-IP, SNI, HTTP Host, DNS correlation | Must | 2/5 |
| F-ID-2 | QUIC Initial SNI | Should | 5 |
| F-API-1 | Clash API subset для Zashboard | Must | 4 |
| F-API-2 | REST /api/v1 + OpenAPI | Must | 4 |
| F-UI-1 | SPA (разделы из ТЗ §15) | Should | 4–5 |
| F-LRN-1 | Learning Engine | Should | 5 |
| F-DSC-1 | Domain Discovery (passive / provider / external active agent) | Should | 5 |
| F-ADP-1 | Adaptive Routing | Could | 5 |
| F-PKG-1 | Entware/Keenetic, OpenWrt пакеты | Must | 7 |

Детальные критерии приёмки — `11-backlog.md`.

## 6. Нефункциональные требования

Приоритеты (ТЗ §21): корректность > безопасность > совместимость > стабильность > производительность > ресурсы > удобство > доп. функции.

- Ресурсы и производительность: `05-performance-budget.md`.
- Безопасность: `../architecture/04-threat-model.md`.
- Наблюдаемость: метрики без аллокаций в hot path, логи с маскированием секретов.
- Надёжность: падение learning/API/persistence не должно останавливать data plane; падение data plane не должно оставлять сеть без доступа (fail-open правила, см. TDD §9).

## 7. Допущения, требующие подтверждения

См. `09-risk-register.md` и `../research/00-unknowns.md`. Ключевое: наличие xt_TPROXY/xt_socket на KeeneticOS, поведение PPE при перехвате части трафика, наличие ARMv8 Crypto Extensions на SoC.
