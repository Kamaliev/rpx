# Протоколы: VLESS, XTLS Vision, REALITY

Источник истины — код Xray-core и XTLS/REALITY (формальной спецификации нет). Ссылки зафиксированы на ветку `main`; при реализации — **зафиксировать коммит** и указывать его в тестах интеропа.

## 1. VLESS

Запрос (клиент → сервер), источник: [encoding.go#L18-L53](https://github.com/XTLS/Xray-core/blob/main/proxy/vless/encoding/encoding.go#L18-L53), [addons.go](https://github.com/XTLS/Xray-core/blob/main/proxy/vless/encoding/addons.go#L17-L33):

```
u8   version = 0
[16] UUID
u8   addons_len
[N]  addons (protobuf: Addons{ Flow string = 1; Seed bytes = 2 }) — для Vision: Flow="xtls-rprx-vision"
u8   command: 1=TCP, 2=UDP, 3=Mux
--- для TCP/UDP:
u16  port (big-endian)
u8   addr_type: 1=IPv4, 2=Domain, 3=IPv6
[..] addr (domain: u8 len + bytes)
```

Ответ (сервер → клиент): `u8 version | u8 addons_len | addons` — затем поток данных.

UDP: `command=2` + длина-префиксные пакеты (`u16 len | payload`) для одного назначения; для full-cone — XUDP поверх Mux.Cool (`command=3`, адрес `v1.mux.cool`). XUDP требует отдельного разбора формата Mux.Cool — **задача Phase 3, спецификация — отдельный документ** после изучения `common/mux`.

## 2. XTLS Vision (`flow = xtls-rprx-vision`)

Источник: [proxy.go](https://github.com/XTLS/Xray-core/blob/main/proxy/proxy.go) (padding L501-L535, detection L624-L667, switch L361-L397).

- Цель: скрыть характерные длины inner-TLS-handshake (TLS-in-TLS) и после завершения inner-handshake перестать шифровать уже зашифрованные данные второй раз.
- Padding-блок: первый блок содержит UUID (16 Б) один раз, затем: `u8 command | u16 content_len | u16 padding_len | content | padding`. Команды: `0` continue, `1` end (padding завершён), `2` direct (переход в прямой режим).
- Фильтрация трафика: Vision анализирует первые записи inner-потока: признаки TLS ClientHello/ServerHello, версия TLS 1.3, cipher suite. Если inner — TLS 1.3 и получена полная запись Application Data → `direct`: последующие байты inner-TLS идут **в обход outer TLS** (по сырому TCP).
- Если inner — не TLS 1.3 (TLS 1.2, plain HTTP) — остаётся в режиме padding/обычного outer-TLS.
- Последствие для производительности клиента: после `direct` relay становится «прозрачным» — **возможен splice** между LAN-сокетом и TCP-сокетом к серверу. В Xray splice разрешён для downlink, uplink — TODO ([L338-L345](https://github.com/XTLS/Xray-core/blob/main/proxy/proxy.go#L338-L345), [L733-L778](https://github.com/XTLS/Xray-core/blob/main/proxy/proxy.go#L733-L778)).
- Сложность: точное воспроизведение логики фильтрации (сколько записей анализируется, длины padding — с использованием случайности и параметров `testseed`) важно для **отпечатка**, но для **совместимости** важно корректно парсить блоки сервера и корректно отправлять команды. Обе стороны тестируются интеропом.

## 3. REALITY (клиент)

Источник: [Xray reality.go#L107-L199](https://github.com/XTLS/Xray-core/blob/main/transport/internet/reality/reality.go#L162-L199), [XTLS/REALITY tls.go](https://github.com/XTLS/REALITY/blob/main/tls.go#L241-L275), [handshake_server_tls13.go](https://github.com/XTLS/REALITY/blob/main/handshake_server_tls13.go#L73-L166).

Параметры клиента: `serverName` (SNI маскировочного сайта), `publicKey` (X25519 сервера, base64url), `shortId` (≤ 8 Б hex), `fingerprint` (chrome/firefox/...), `spiderX` (путь для «паука» при неуспехе).

Алгоритм:
1. Построить ClientHello по шаблону фингерпринта (uTLS-эквивалент), с key_share X25519 (в новых версиях Xray также X25519MLKEM768 — см. риск R7), session_id = 32 нулевых байта (временно).
2. `shared = X25519(ephemeral_priv, server_pub)`; `auth_key = HKDF-SHA256(ikm=shared, salt=client_random[0..20], info="REALITY")` (32 Б).
3. Plaintext 16 Б: `[0..3] = версия Xray (x.y.z)`, `[3] = 0`, `[4..8] = unix_time (u32 BE)`, `[8..16] = shortId (дополнен нулями)`.
4. `session_id = AES-256-GCM(key=auth_key, nonce=client_random[20..32], plaintext, aad=ClientHello с нулевым session_id)` → 16 Б шифротекста + 16 Б тега = 32 Б; вписать в ClientHello.
5. Далее обычный TLS 1.3-handshake (ECDHE через тот же key_share). Сервер REALITY, если аутентификация успешна, отвечает своим временным сертификатом: Ed25519, где поле подписи сертификата = `HMAC-SHA512(auth_key, ed25519_public_key)`.
6. Клиент проверяет: тип ключа сертификата Ed25519 **и** подпись сертификата == HMAC. Иначе — сервер не REALITY (MITM или проброс на настоящий сайт) → клиент ведёт себя как браузер («spider»: может запросить `spiderX`) и **не отправляет** пользовательские данные.
7. CertificateVerify проверяется обычно (подпись handshake временным Ed25519-ключом).

Криптопримитивы (все — из существующих библиотек): X25519, HKDF-SHA256, AES-256-GCM, HMAC-SHA512, Ed25519 verify, TLS 1.3 key schedule (HKDF-Expand-Label), AES-128-GCM/ChaCha20-Poly1305 для записей.

## 4. Существующие Rust-реализации (для изучения, не копирования без проверки лицензии)

| Проект | Лицензия | VLESS | Vision | REALITY-клиент | Подход к TLS |
|---|---|---|---|---|---|
| [cfal/shoes](https://github.com/cfal/shoes) | MIT | ✅ | ✅ | ✅ (+ сервер) | [патченый rustls](https://github.com/cfal/shoes/blob/master/Cargo.toml#L21-L23) + AWS-LC, хук генерации session_id ([adapter](https://github.com/cfal/shoes/blob/master/src/reality/reality_rustls_adapter.rs#L195-L212)); [CI-интероп с Xray](https://github.com/cfal/shoes/blob/master/.github/workflows/reality-interop.yml); X25519MLKEM768 с fallback |
| [eycorsican/leaf](https://github.com/eycorsican/leaf) | Apache-2.0 | ✅ | ✅ | ✅ | [форк rustls + ring](https://github.com/eycorsican/leaf/blob/master/leaf/Cargo.toml#L262-L264), свой verifier ([stream.rs](https://github.com/eycorsican/leaf/blob/master/leaf/src/proxy/reality/stream.rs#L56-L91)) |

Вывод: **патченый rustls — проверенный в двух независимых проектах путь** к REALITY в Rust. Открытый вопрос — эквивалентность фингерпринта ClientHello браузеру (rustls формирует собственный порядок расширений/наборов; подмена шаблона требует более глубоких изменений). Риск R6.

## 5. Тесты совместимости

- Docker-стенд: Xray-core (2 последние минорные версии + текущий main nightly) как сервер VLESS+REALITY+Vision, dest=локальный nginx с валидным сертификатом.
- Тесты: TCP download/upload 1 ГБ с проверкой SHA-256; 1000 коротких соединений; UDP echo; неверный shortId → сервер проксирует на dest (клиент должен детектировать отсутствие REALITY-сертификата и не отправлять данные); неверный publicKey → то же; рассинхрон часов > допустимого.
- Захват ClientHello → JA3/JA4 → сравнение с эталоном фингерпринта (информативно в v1, блокирующе — после решения R6).
