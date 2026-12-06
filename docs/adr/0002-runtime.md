# ADR-0002: Runtime и сборка

Status: Proposed (S1 ✅). **Пересмотрен ADR-0012: основной target — mipsel-musl, non-PIE; строки об aarch64/A53 ниже устарели.**

## Context
KN-1012: 2×Cortex-A53, 512 МБ RAM, Entware aarch64-k3.10; ядро неизвестно (io_uring маловероятен). Фактически проверенное устройство — KN-1011 (MT7621, ядро 4.9).

## Decision
- Tokio multi_thread, `worker_threads = min(ncpu, 4)`, stack 256 KiB, `max_blocking_threads = 2`.
- Target `aarch64-unknown-linux-musl`, статическая линковка, `-C target-cpu=cortex-a53`; криптоускорение — детекция в рантайме.
- Аллокатор — по замеру (musl malloc vs mimalloc).
- io_uring отклонён для целевой платформы.

## Validation
S1: RSS простоя ≤ 2 МиБ для tokio echo; работа бинарника на устройстве; сравнение аллокаторов.
