# ADR-0011: Persistence

Status: Accepted

## Decision
RAM — всё runtime-состояние. Бинарные файлы — Fake-IP snapshot, кэш скомпилированных правил. SQLite (rusqlite bundled, WAL) — только learning/KB/история/статистика, в отдельном OS-потоке, пакетные транзакции не чаще 1/60 с, retention и `max_db_size`. Под feature `intel`.

## Consequences
Минимальная сборка без SQLite (−~1 МиБ). Износ флеша контролируется.
