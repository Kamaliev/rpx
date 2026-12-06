# ADR-0005: TLS-стек для REALITY

Status: Proposed (S5 ✅ на MT7621: без аппаратного AES AES-GCM даёт 2–3,5 МБ/с, ChaCha20-Poly1305 — 20 (ring) / 29 (RustCrypto) МБ/с; решение: на устройстве только TLS13_CHACHA20_POLY1305_SHA256, провайдер ring, RustCrypto для ChaCha20 оценить отдельно) (S5, S6)

## Context
REALITY требует контроля session_id в ClientHello, своей проверки сертификата (HMAC-SHA512) и TLS 1.3. rustls не даёт этого без изменений. shoes (MIT) и leaf (Apache-2.0) реализуют REALITY-клиент на форке rustls; shoes имеет CI-интероп с Xray. Свои криптопримитивы запрещены ТЗ.

## Decision
v1: форк rustls с минимальными хуками (session_id generator, key_share доступ, custom verifier), крипто-провайдер aws-lc-rs или ring по S5. Рассмотреть использование форка shoes напрямую (MIT, атрибуция).
v2 (условно): собственный ClientHello-builder по шаблонам uTLS, если фингерпринт rustls станет причиной блокировок (R6).
Запасной вариант: boring (BoringSSL).

## Consequences
+ Проверенная state machine, быстрый путь к совместимости. − Сопровождение форка; фингерпринт ≠ Chrome в v1 (документируется честно).

## Validation
S6: интероп с Xray (2 версии), отказ при неверном ключе/shortId, отчёт JA3/JA4.
