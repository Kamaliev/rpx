# Technical Risk Register

Оценка: вероятность (В) и влияние (Вл) по шкале 1–5; приоритет = В×Вл.

| ID | Риск | В | Вл | P | Митигирование | Триггер / спайк | Владелец |
|---|---|---|---|---|---|---|---|
| R1 | xt_TPROXY / xt_socket недоступны на части сборок KeeneticOS | 3 | 5 | 15 | REDIRECT fallback (TCP); UDP — только при TPROXY; документация требований к компонентам | S0, S2 | platform |
| R2 | **Подтверждено на MT7621 (S6):** нет крипто-ускорения, AES-GCM 30 Мбит/с, ChaCha20 146 Мбит/с на поток → только ChaCha20 + обязательный Vision-direct | 5 | 4 | 20 | Предпочитать ChaCha20 в ClientHello? Нельзя без изменения фингерпринта → честный потолок в бенчмарках; Vision direct снижает объём шифрования | S0, S5 | proto |
| R3 | Selective-перехват ломает HWNAT/fastpath для всего трафика | 2 | 5 | 10 | Измерение S3; альтернатива — mark-based policy routing без TPROXY для DIRECT | S3 | platform |
| R4 | KeeneticOS перезаписывает таблицы netfilter → правила теряются | 4 | 4 | 16 | `netfilter.d`-хук, идемпотентный скрипт, периодическая проверка наличия цепочки | S2 | platform |
| R5 | Ошибки в TLS/REALITY state machine (безопасность) | 2 | 5 | 10 | Форк rustls (не своя state machine), фаззинг, интероп-CI, ревью | S6 | proto |
| R6 | Фингерпринт rustls-ClientHello детектируется и блокируется | 3 | 4 | 12 | v2: собственный builder по шаблонам uTLS; мониторинг полевых отчётов | S6 | proto |
| R7 | Xray меняет протокол (PQ key share, новые версии Vision/REALITY) | 4 | 3 | 12 | Nightly-интероп с Xray main, фиксация версий, быстрый цикл релизов | CI | proto |
| R8 | Rust-реализация не быстрее Mihomo/Xray на A53 | 3 | 3 | 9 | Ценность проекта не только в скорости (hybrid, learning); Go/No-Go gate в конце Phase 1 | S4, B3/B4 | lead |
| R9 | Fake-IP ломает приложения (кэш IP после перезапуска, hardcoded IP, LAN-сервисы) | 3 | 3 | 9 | Snapshot, fake-ip-filter (исключения), Real-IP по умолчанию для неизвестных вне learning | S9 | dns |
| R10 | DoH/DoT в браузерах/ОС клиентов обходит DNS ядра → политика не применяется | 4 | 3 | 12 | Опции: блокировка известных DoH-эндпоинтов, canary-домен `use-application-dns.net`, SNI-перехват в режиме all | — | dns |
| R11 | Learning даёт ложные срабатывания (общие CDN, фоновые сервисы ОС) | 4 | 2 | 8 | baseline, cdn_penalty, подтверждение пользователем, причины в UI | Phase 5 | intel |
| R12 | Износ NAND (snapshot/SQLite/логи) | 2 | 4 | 8 | Бюджет записи, USB-хранилище при наличии, логи в RAM | — | persistence |
| R13 | RAM-бюджет превышен из-за rule-sets (GeoSite целиком) | 3 | 3 | 9 | Компиляция только используемых категорий, fst/mmap | S10 | route |
| R14 | Кросс-компиляция aws-lc-rs для aarch64-musl | 2 | 2 | 4 | pregenerated bindings; fallback — ring | S1 | build |
| R15 | Утечки DNS/трафика при рестарте/падении | 3 | 4 | 12 | fail-open/closed конфиг, watchdog, leak-тесты | — | platform |
| R16 | Лицензионное заражение при заимствовании кода (GPL Mihomo/sing-box, MPL Xray) | 2 | 4 | 8 | Только MIT/Apache-код (shoes/leaf) с атрибуцией; cargo-deny; clean-room для Go-проектов | — | lead |
| R17 | Объём проекта (19 подсистем) превышает ресурсы | 4 | 4 | 16 | Жёсткий MVP-срез (Phase 2–3), intel-функции за feature-флагами, Go/No-Go | план | lead |
| R18 | Неизвестная версия ядра < 4.x ограничивает API (например, `smaps_rollup`, SO_REUSEPORT для UDP) | 2 | 2 | 4 | Probe + fallback | S0 | platform |
