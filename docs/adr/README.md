# Architecture Decision Records

Формат: Context → Decision → Consequences → Validation. Статусы: Proposed (ждёт спайка) · Accepted · Superseded.
Полный разбор альтернатив по критериям (CPU, RAM, сложность, совместимость, безопасность, тестируемость) — `../research/05-architecture-alternatives.md`.

| ADR | Тема | Статус | Подтверждающий спайк |
|---|---|---|---|
| 0001 | Структура workspace: 9 crates вместо 19 | Accepted | — |
| 0002 | Runtime: tokio multi_thread, ограниченные потоки, ~~aarch64-musl~~ → mipsel-musl (см. 0012) | Proposed | S1 ✅ |
| 0012 | Целевая платформа: mipsel soft-float (MT7621) основная, aarch64 вторичная | Accepted | S0, S1, S2, S6 ✅ |
| 0003 | Перехват: TPROXY (iptables/nft) + REDIRECT fallback, TUN после v1 | Proposed | S0, S2 |
| 0004 | Hybrid DNS + selective interception (DIRECT остаётся в ядре/HWNAT) | Proposed | S3 |
| 0005 | REALITY: форк rustls (v1), собственный ClientHello (v2 при необходимости) | Proposed | S5, S6 |
| 0006 | Relay: буферизованное копирование + splice для прозрачных отрезков | Proposed | S4, S7 |
| 0007 | DNS: hickory-proto + собственные сервер/кэш/политика | Proposed | S8 |
| 0008 | Fake-IP: in-memory O(1) store + бинарный snapshot | Proposed | S9 |
| 0009 | Routing: компиляция правил в индексированные сегменты | Proposed | S10 |
| 0010 | Management: axum, Clash API subset, встроенная SPA | Proposed | S12 |
| 0011 | Persistence: SQLite только для intel-данных, отдельный поток | Accepted | — |
| 0013 | Domain Dependency Graph: bounded graph, compiled inherited-policy lookup | Accepted for the initial manual-policy slice | — |
