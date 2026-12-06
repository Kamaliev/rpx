# ADR-0008: Fake-IP store

Status: Proposed (S9)

## Decision
In-memory: `HashMap<DomainName, u32>` + `Vec<Slot>`; ip→index арифметикой; clock-вытеснение с учётом активных соединений и grace-периода DNS-кэша клиента; квоты на устройство. Персистентность — бинарный snapshot v1 (magic, версия, CRC32C, tmp+fsync+rename), раз в 10 мин при изменениях и при остановке. SQLite/bbolt в hot path не используется.

## Validation
S9: lookup p99 ≤ 300 нс на A53, ≤ 96 Б/запись, восстановление 64k ≤ 100 мс, битый файл → чистый старт.
