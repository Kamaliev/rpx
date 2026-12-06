# Поэтапный план реализации

Оценки — в «идеальных неделях» одного разработчика, точность ±50% до завершения Phase 1. Каждая фаза завершается gate-проверкой; переход только при выполнении критериев.

| Фаза | Содержание | Оценка | Gate (критерии выхода) |
|---|---|---|---|
| **0. Research** | Этот комплект документов; probe-скрипт | 1–2 | Документы утверждены владельцем; S0-отчёт с устройства получен |
| **1. Spikes** | S0–S12 (`08-technical-spikes.md`); стенд бенчмарков B1–B4, B12 | 4–6 | Go/No-Go (см. spikes doc); ADR 0002–0010 → Accepted или пересмотрены |
| **2. Core MVP** | workspace; TPROXY/REDIRECT/SOCKS5/HTTP inbound; DIRECT/REJECT/SOCKS5 outbound; relay (copy+splice); DNS engine; Fake-IP + snapshot; routing (DOMAIN*, IP-CIDR, PORT, SRC, NETWORK, MATCH, RULE-SET, GEOIP); hybrid sets; config + hot reload + откат; метрики; init-скрипт для Keenetic (dev) | 8–10 | Backlog MVP-эпиков выполнен; leak-suite зелёный; RSS простоя ≤ 20 МиБ; 72 ч на собственном роутере без рестартов |
| **3. Protocols** | VLESS, REALITY (форк rustls), Vision (+splice downlink), XUDP; импорт vless://; группы select/url-test/fallback; интероп-CI | 6–8 | Матрица интеропа (`06-protocol-compatibility.md` §3) зелёная; B4–B7 измерены |
| **4. Management** | REST v1 + OpenAPI; Clash API subset; WS; auth; Zashboard e2e; собственная SPA: Overview, Proxies, Connections, Rules, Fake-IP, Logs, Settings | 6–8 | Zashboard e2e зелёный; security-чеклист T1–T3, T12, T14; SPA в бюджете |
| **5. Intelligence** | Domain identification (SNI/Host/QUIC/DNS-корреляция) в UI; Devices; Learning; Discovery (passive/provider/active agent); KB; Adaptive (выкл. по умолчанию); SPA: Devices, Learning, Discovery, Diagnostics | 8–10 | Learning на 5 эталонных сервисах: top-20 рекомендаций содержат ≥ 80% доменов эталонного списка, 0 авто-добавленных общих CDN |
| **6. Optimization** | Профилирование, soak 24 ч, B1–B12, сравнение с Mihomo/Xray, оптимизации (арена Fake-IP, thread-per-core, kTLS на OpenWrt) | 4–6 | Бюджет `05-performance-budget.md` подтверждён или пересмотрен с данными; отчёт сравнения опубликован |
| **7. Production** | ipk Entware/Keenetic, OpenWrt пакет, установщик, подписанные обновления + откат, backup/restore, документация пользователя | 4–5 | Установка с нуля ≤ 5 мин по инструкции; обновление и откат проверены на устройстве |

Итого: ~41–55 недель одного разработчика. Параллелизм: frontend (Phase 4–5) может идти параллельно с Phase 3 при наличии второго разработчика; Intelligence зависит от событий data plane (Phase 2).

## Критический путь

S0 → S2 → MVP перехват/DNS → S6 → VLESS/REALITY/Vision → интероп → Clash API → упаковка.

Минимально полезный релиз (**v0.1 «usable»**) = Phase 2 + Phase 3 + Clash API из Phase 4 (Zashboard как UI) + упаковка Keenetic. Собственная SPA и Intelligence — v0.2+.

## Ближайшие шаги (после утверждения Phase 0)

1. Запустить `scripts/probe-device.sh` на KN-1012 (нужен SSH-доступ к Entware) → `docs/research/device-reports/`.
2. Поднять Xray-сервер REALITY+Vision для интеропа (docker на x86_64).
3. S1 → S2 → S4/S5/S6 параллельно.
