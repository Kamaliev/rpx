# ADR-0006: Relay I/O

Status: Proposed (S4 ✅ на MT7621: splice −26% CPU, +19% throughput — критерий ≥15% выполнен; решение: splice для DIRECT/Vision-direct) (S4, S7)

## Decision
Универсальный путь — буферизованное копирование с пулом буферов (буфер только на время активной операции). splice() через pipe-пару — для отрезков без преобразования: DIRECT через процесс, SOCKS5-outbound после handshake, Vision после перехода в direct (downlink как минимум). Включается по умолчанию, только если S4 показывает выигрыш ≥ 15% cycles/byte на A53. kTLS — исследование Phase 6.

## Consequences
− Два пути relay → оба покрываются одним набором интеграционных тестов. − splice: 2 pipe fd на направление → учитывать в лимите fd; уменьшать pipe до 64 КиБ или меньше (F_SETPIPE_SZ).
