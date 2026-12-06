# Prior art, библиотеки и лицензии

## 1. Существующие ядра

| Проект | Язык | Лицензия | Что берём как идеи | Ограничения |
|---|---|---|---|---|
| [Xray-core](https://github.com/XTLS/Xray-core) | Go | MPL-2.0 | Эталон протоколов VLESS/Vision/REALITY, сервер для интеропа | MPL-2.0: копирование файлов → эти файлы под MPL; clean-room по спецификации, выведенной из поведения/кода, — без копирования кода |
| [XTLS/REALITY](https://github.com/XTLS/REALITY) | Go | MPL-2.0 | Серверная логика REALITY (для понимания проверки) | то же |
| [Mihomo (ветка Meta)](https://github.com/MetaCubeX/mihomo/tree/Meta) | Go | GPL-3.0 | Clash API (совместимость интерфейса), правила, sniffer, Fake-IP | GPL-3.0: **не копировать код**; совместимость API/форматов допустима |
| [sing-box](https://github.com/SagerNet/sing-box) | Go | GPL-3.0-or-later + ограничение на имя | Идеи DNS-маршрутизации, rule-set | то же |
| [shoes](https://github.com/cfal/shoes) | Rust | MIT | REALITY/Vision/VLESS на Rust, интеграция с rustls | Можно заимствовать с сохранением уведомления MIT |
| [leaf](https://github.com/eycorsican/leaf) | Rust | Apache-2.0 | VLESS/Vision/REALITY, TUN, архитектура | Apache-2.0: NOTICE + изменения |
| [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) | Rust | MIT | Паттерны TPROXY/redir на Rust (`local-redir`), UDP-relay | — |
| [Zashboard](https://github.com/Zephyruso/zashboard) | Vue/TS | MIT | Целевой внешний клиент Clash API; UX-ориентир для своей панели | — |
| [uTLS](https://github.com/refraction-networking/utls) | Go | BSD-3 | Шаблоны ClientHello (фингерпринты) | атрибуция |

Mihomo: Fake-IP — либо bounded in-memory LRU в обе стороны, либо bbolt `cache.db` (persist; лимит памяти не применяется) ([pool.go](https://github.com/MetaCubeX/mihomo/blob/Meta/component/fakeip/pool.go#L157-L194)). Наш дизайн: in-memory всегда + snapshot (ТЗ §8) — сочетает оба.

Keenetic-проекты (как перехватывают трафик):
- **Kvas** — dnsmasq `ipset=/domain/set` + REDIRECT (nat) для прокси, mark для VPN ([dnsmasq](https://github.com/qzeleza/kvas/blob/main/opt/bin/main/dnsmasq#L9-L44), [hook](https://github.com/qzeleza/kvas/blob/main/opt/etc/ndm/netfilter.d/100-proxy-redirect#L10-L27)).
- **MagiTrickle** — ipset по dst → mark + connmark → таблица маршрутизации (policy routing), DNS через NFQUEUE или DNS-прокси ([source](https://github.com/MagiTrickle/MagiTrickle/blob/develop/src/backend/utils/netfilterTools/ipset-to-link.go#L84-L88)).
- **Keenetic-Mihomo** (community) — проверка `xt_TPROXY`/`xt_socket`, TPROXY TCP/UDP + fwmark ([S99mihomo](https://github.com/OMchik33/Keenetic-Mihomo/blob/main/S99mihomo#L154-L200)).
- **keenetic-zapret** — переустановка правил из `netfilter.d` ([hook](https://github.com/GuFFy12/keenetic-zapret/blob/main/opt/etc/ndm/netfilter.d/01-zapret.sh#L5-L16)).

Вывод: на Keenetic уже практикуется селективный перехват по ipset, заполняемому из DNS. Наш вклад — объединить DNS-сервер, Fake-IP, правила и наполнение sets в одном процессе (без dnsmasq и без exec на каждый ответ).

## 2. Библиотеки Rust (кандидаты)

| Задача | Кандидат | Лицензия | Комментарий / проверка |
|---|---|---|---|
| Runtime | tokio | MIT | стандарт де-факто |
| Сокеты | socket2, rustix | MIT/Apache, Apache/MIT | rustix — splice, cmsg; socket2 — опции |
| Буферы | bytes | MIT | |
| HTTP API | axum, tower, hyper | MIT | |
| OpenAPI | utoipa | MIT/Apache | |
| DNS | hickory-proto (+ hickory-resolver для DoH/DoT?) | MIT OR Apache-2.0 | S8: proto-only vs resolver — по RSS |
| TLS (обычный) | rustls | Apache/MIT/ISC | |
| TLS (REALITY) | форк rustls (как shoes/leaf) | — | ADR-0005 |
| Криптография | aws-lc-rs или ring | ISC/Apache/OpenSSL-like | обе детектируют AES/PMULL/SHA через AT_HWCAP на aarch64 ([ring](https://github.com/briansmith/ring/blob/main/src/cpu/aarch64/linux.rs#L38-L59), [aws-lc](https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/cpucap/cpu_aarch64_linux.c#L50-L65)); aws-lc-rs имеет pregenerated bindings для aarch64-musl |
| Config swap | arc-swap | MIT/Apache | |
| Логирование | tracing, tracing-subscriber | MIT | |
| SQLite | rusqlite (bundled) | MIT; SQLite — public domain | +~1 МиБ бинарника → только с feature `intel` |
| Embed | rust-embed | MIT | |
| Matchers | aho-corasick, fst | MIT/Unlicense | |
| Хэш | ahash / foldhash | MIT/Apache | DoS-устойчивость: random seed |
| LRU | собственный clock или `lru` | MIT | |
| Аллокатор | mimalloc | MIT | S1: vs musl malloc |
| Подпись обновлений | minisign-verify | MIT | |

Политика: `cargo deny` с allowlist лицензий (MIT, Apache-2.0, BSD-2/3, ISC, Unicode, Zlib, MPL-2.0 только как не модифицируемая зависимость). GPL-зависимости запрещены (проект не обязан быть GPL; лицензия самого проекта — решение владельца, рекомендация: MIT OR Apache-2.0 — **требует подтверждения**).

*Не является юридической консультацией.*
