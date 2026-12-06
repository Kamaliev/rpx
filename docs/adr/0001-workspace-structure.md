# ADR-0001: Структура workspace — 9 crates

Status: Accepted

## Context
ТЗ §18 предлагает 19 crates и допускает изменение. Большинство подсистем не имеют внешних потребителей; лишние границы увеличивают время сборки и публичный API.

## Decision
`rpc-daemon, rpc-core, rpc-platform, rpc-net, rpc-proto, rpc-dns, rpc-route, rpc-intel, rpc-api` (см. System Architecture §4). Подсистемы внутри crate — модули. Feature-флаги: `intel` (learning/discovery/adaptive + SQLite), `dashboard`, `clash-api`, `geoip`.

## Consequences
+ Изоляция `unsafe` в `rpc-platform`; парсеры протоколов в `rpc-proto` фаззятся отдельно. + Data plane не зависит от axum/SQLite (проверка в CI).
− Перенос модуля в отдельный crate позже — механическая работа, допустимо.
