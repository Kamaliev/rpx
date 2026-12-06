# Protocol Compatibility Specification

Статус: Draft. Детали форматов — `../research/03-protocols.md`. Эталон — Xray-core; версии фиксируются в `tests/interop/versions.toml`.

## 1. Матрица совместимости v1

| Outbound | Транспорт | Security | Flow | TCP | UDP | Статус v1 |
|---|---|---|---|---|---|---|
| VLESS | TCP (raw) | REALITY | xtls-rprx-vision | Must | Must (XUDP/Mux.Cool) | Phase 3 |
| VLESS | TCP | REALITY | — | Should | Should | Phase 3 |
| VLESS | TCP | TLS | xtls-rprx-vision | Should | Should | Phase 3 |
| VLESS | TCP | TLS / none | — | Could | Could | Phase 3 |
| VLESS | WS / gRPC / XHTTP / H2 | любые | — | Won't (v1) | — | backlog |
| SOCKS5 | TCP | — | — | Must | Must (UDP ASSOCIATE) | Phase 2 |

Ссылки импорта: `vless://uuid@host:port?security=reality&sni=...&fp=chrome&pbk=...&sid=...&flow=xtls-rprx-vision&type=tcp#name` — поддерживаемые параметры: `security, sni, fp, pbk, sid, spx, flow, type, encryption=none`. Неподдерживаемые значения → явная ошибка импорта, а не молчаливое игнорирование.

## 2. Обязательные свойства

| ID | Свойство | Проверка |
|---|---|---|
| P1 | Заголовок VLESS побайтно соответствует Xray (версия 0, addons protobuf с Flow) | unit-тест на эталонных векторах, снятых с Xray-клиента |
| P2 | Ответ сервера (версия + addons) парсится; неожиданная версия → закрытие | unit + fuzz |
| P3 | Vision: корректный парсинг блоков сервера (continue/end/direct), отправка UUID в первом блоке, padding-блоки; переход в direct только при условиях Xray (inner TLS 1.3 + полная Application Data запись) | интероп: HTTPS-загрузка через туннель (inner TLS 1.3), HTTP (без TLS), TLS 1.2 inner |
| P4 | REALITY: session_id = AES-GCM(auth_key, nonce=random[20..32], plaintext[16], aad=ClientHello) | интероп + unit с фиксированными ключами |
| P5 | REALITY: проверка Ed25519-сертификата по HMAC-SHA512; при несовпадении — данные не отправляются | интероп: неверный publicKey/shortId |
| P6 | Время клиента: предупреждение при отсутствии синхронизации (NTP) — REALITY чувствителен к рассинхрону (`maxTimeDiff` на сервере) | тест с ±смещением |
| P7 | TLS 1.3 only, ALPN по фингерпринту (h2, http/1.1) | захват |
| P8 | UDP: XUDP с GlobalID для full-cone (совместимо с Xray-сервером) | интероп UDP echo, DNS через UDP, QUIC-загрузка |
| P9 | Нет отправки пользовательских данных до завершения и проверки handshake | интероп + аудит кода |
| P10 | Post-quantum key share (X25519MLKEM768) — поддержка, если Xray-клиент с выбранным фингерпринтом его отправляет; иначе X25519 | захват + интероп с сервером, где PQ включён/выключен |

## 3. Тестовая матрица интеропа (CI, docker)

```
Xray server versions: [latest, latest-1, main-nightly(informational)]
× flow: [vision, none]  × security: [reality, tls]
× traffic: [tcp-1GB-sha256, 1000-short-conns, udp-echo, quic-download, inner-tls12, plain-http]
× negative: [wrong-pbk, wrong-sid, clock-skew+-120s, server-dest-only]
```
Блокирующие для релиза: все positive для `latest` и `latest-1` + все negative.

## 4. Фингерпринт

v1 честно декларирует: ClientHello формируется rustls-форком и **не идентичен** Chrome. Метрика: JA4 + порядок расширений vs uTLS `HelloChrome_Auto`. Решение о v2 (собственный builder) — по R6.

## 5. Clash API совместимость (для Zashboard)

| Endpoint | Методы | Обязательно для Zashboard |
|---|---|---|
| `/version` | GET | да |
| `/traffic` | WS | да |
| `/memory` | WS | да |
| `/connections` | GET, DELETE, WS; `/connections/{id}` DELETE | да |
| `/proxies`, `/proxies/{name}` | GET, PUT | да |
| `/proxies/{name}/delay`, `/group/{name}/delay` | GET | да |
| `/rules` | GET | да |
| `/configs` | GET, PATCH | частично (mode, log-level) |
| `/logs` | WS | да |
| `/providers/proxies`, `/providers/rules` | GET, PUT (update) | да |

Проверка: e2e Playwright-тест в CI: Zashboard (зафиксированная версия) против RPC — открыть каждый экран, отсутствие ошибок в консоли, корректные данные.
