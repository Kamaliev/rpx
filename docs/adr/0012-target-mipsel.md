# ADR-0012: Целевая платформа — mipsel soft-float (MT7621) как основная

Status: Accepted (на основании S0/S1/S2/S6, см. research/06-device-findings-kn1011.md)

## Context
Реальное устройство: Keenetic Giga KN-1011, MT7621 (MIPS 1004Kc, 2 ядра × 2 потока), ядро 4.9-ndm-5, 512 МБ RAM, Entware mipsel-3.4_kn soft-float, iptables 1.4.21, без `nft`, без крипто-ускорения. Допущения Phase 0 об aarch64/A53 неверны для этой модели.

## Decision
- Основной target: `mipsel-unknown-linux-musl` (tier 3, nightly + build-std, линковка zig), **non-PIE static** (`relocation-model=static`, `+soft-float`, `target-cpu=mips32r2`). Static-pie падает с SIGILL.
- aarch64-musl остаётся вторичным target для моделей на MT7981/MT7622.
- Код 32-bit-safe: без `AtomicU64` (использовать `portable-atomic`), `usize` = 32 бит, лимиты размеров в `u32`.
- Перехват: единственный бэкенд v1 — `tproxy-iptables` (iptables 1.4.21 + `xt_TPROXY`, `xt_socket`). `tproxy-nft` — вне v1.
- Крипто: только ChaCha20-Poly1305 как bulk-шифр на клиенте (AES-GCM ≈ 30 Мбит/с, ChaCha ≈ 146 Мбит/с на поток). Vision-direct — обязательная часть v1.
- Tokio: 2 воркера (4 логических CPU, но 2 физических ядра), стек 256 КиБ.

## Consequences
+ Подтверждено: сборка, запуск (RSS 0.5 МБ у echo), TPROXY. − Крипто-потолок ~100–140 Мбит/с на поток без Vision-direct. − Сборка требует nightly. − Все метрики «на A53» в других ADR читать как «на MT7621».

## Примечание (2026-12-04)
Флаг `-C target-feature=+soft-float` помечен в rustc как «unknown and unstable» и будет удалён (rust-lang/rust#162235). Сборка пока работает; нужно пересмотреть способ задания soft-float (кастомная target-спецификация) до обновления nightly. Версию nightly в CI фиксировать.
