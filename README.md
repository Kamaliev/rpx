# rpx — Router Proxy Core

**Лёгкое прокси-ядро на Rust для домашних роутеров (Keenetic / Entware, OpenWrt).**
Выборочно перехватывает трафик, маршрутизирует его по правилам и отправляет нужное через VLESS + REALITY + Vision. Весь остальной трафик остаётся в ядре Linux.

> Статус: **pre-alpha (0.2.0)**. Ядро работает на реальном Keenetic KN-1011 (MT7621, mipsel) с реальным Xray-сервером. Нагрузочные бенчмарки против Mihomo и 24-часовой soak ещё не закончены. Подробности в разделе [Статус](#статус).

---

## Зачем это нужно

Сейчас на роутерах обычно ставят Mihomo (Clash.Meta), Xray-core или sing-box. Это полноценные Go-ядра, рассчитанные на ПК и серверы, поэтому на роутере с 128–512 МБ RAM и слабым CPU у них есть проблемы:

- **Память.** На том же KN-1011 Mihomo с боевым конфигом занимает **≈ 96 МБ RSS и 16 потоков**, бинарник весит 53 МБ. rpx с VLESS + REALITY использует **≈ 1,5–2,6 МБ RSS и 2 потока**, бинарник для mipsel весит **1,6 МБ**.
- **Лишний трафик в userspace.** Типичная схема «перехватить всё и решить в прокси» гонит через процесс даже DIRECT-трафик и отключает аппаратное ускорение (HWNAT/PPE). rpx рассчитан на гибридный режим: в TPROXY попадает только трафик, который действительно идёт в прокси (Fake-IP-диапазон или nft/ipset-сеты, заполненные из DNS). Остальное ядро маршрутизирует само.
- **Шифрование на слабом CPU.** На MT7621 нет аппаратного AES: AES-GCM даёт ≈ 16–30 Мбит/с, ChaCha20 — ≈ 146 Мбит/с. Поэтому REALITY-клиент rpx предлагает только `TLS13_CHACHA20_POLY1305_SHA256`, а Vision-direct снимает лишнее шифрование.
- **Непрозрачная маршрутизация.** У rpx есть explain («почему соединение пошло этим путём»), откат правил на предыдущую версию и обучение: можно понять, какие домены на самом деле нужны сервису, а не собирать списки вручную.

## Возможности

| Область | Что реализовано |
|---|---|
| **Перехват (inbound)** | TPROXY TCP/UDP (IPv4/IPv6), REDIRECT как TCP-fallback (`interception auto`), SOCKS5 (CONNECT, UDP ASSOCIATE), HTTP proxy / CONNECT, авторизация |
| **Outbound** | DIRECT, REJECT, SOCKS5, **VLESS + REALITY + `xtls-rprx-vision`** (clean-room, совместимо с Xray), группы `select` / `url-test` / `fallback` |
| **Relay** | `splice(2)` zero-copy (на MT7621 тратит на 26% меньше CPU на МБ, чем copy), пул рабочих потоков, общий пул буферов, лимиты соединений, `SO_MARK` против петель |
| **DNS** | UDP/TCP/DoT/DoH upstream, bootstrap, кэш, negative cache, split DNS, **Fake-IP** (bounded, TTL+LRU, snapshot на диск), **Real-IP** с заполнением `rpc_proxy4/6` до отправки ответа клиенту |
| **Идентификация домена** | Fake-IP, сниффинг TLS SNI и HTTP Host (включая фрагментированный ClientHello), корреляция с DNS |
| **Правила** | Clash-синтаксис: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `SRC-*`, `PORT`, `GEOIP`, `GEOSITE`, `ASN`, `RULE-SET`, `DEVICE`, `NETWORK`, `MATCH`. Импорт v2fly `.dat` и Clash rule-providers (text/yaml). Hot reload по `SIGHUP` с атомарной заменой и откатом (`rpx rollback`) |
| **Политики устройств** | override по MAC (ARP/NDP) с fallback на IP |
| **Управление** | **Clash API**, совместимый с [Zashboard](https://github.com/Zephyruso/zashboard) (проверено на v3.30.0), REST `/api/v1`, встроенная SPA-панель (живая карта трафика устройство → правило → выход, тестер правил со счётчиками срабатываний, метрики CPU/RAM/conntrack/интерфейсов), `/api/v1/system`, WebSocket-потоки traffic/memory/connections/logs, токен ≥ 32 байт, привязка к LAN-интерфейсу |
| **Интеллект** | learning-сессии, scoring доменов с причинами, discovery (passive / provider / внешний Playwright-агент), adaptive routing (по умолчанию выключен), knowledge base |
| **Эксплуатация** | подписанные обновления с health-check и автооткатом (`rpx update`), зашифрованные бэкапы (`rpx backup/restore`), `.ipk` для Entware, init-скрипт и nftables-include для OpenWrt, хук `netfilter.d` восстанавливает правила после пересборки netfilter в KeeneticOS |

## Сравнение с похожими решениями

### Кратко

| | **rpx** | **Mihomo** (Clash.Meta) | **Xray-core** | **sing-box** | **XKeen** | **Kvas / MagiTrickle** |
|---|---|---|---|---|---|---|
| Язык / рантайм | Rust, без GC | Go | Go | Go | shell-обвязка над Xray/Mihomo | shell / Go + dnsmasq/ipset |
| Бинарник (mipsel) | **1,6 МБ** | ~53 МБ | ~25–30 МБ | ~30–40 МБ | как у ядра | малый, но нужно внешнее прокси-ядро |
| RSS на KN-1011 | **1,5–2,6 МБ** | 33 МБ (минимальный конфиг) / 96 МБ (боевой) | десятки МБ | десятки МБ | как у ядра | малый |
| Выборочный перехват (DIRECT остаётся в ядре) | ✅ встроенный: DNS → Fake-IP/сеты → TPROXY | ⚠️ обычно перехватывается всё | ⚠️ обычно перехватывается всё | ⚠️ обычно перехватывается всё | ⚠️ зависит от настройки | ✅ dnsmasq + ipset |
| VLESS + REALITY + Vision | ✅ клиент | ✅ | ✅ (эталон) | ✅ | ✅ (через Xray) | ❌ нужно внешнее ядро |
| Другие протоколы (SS, Trojan, Hysteria, WireGuard, TUN) | ❌ | ✅ | ✅ (частично) | ✅ | ✅ | ❌ |
| Clash API / Zashboard | ✅ основные экраны | ✅ (эталон) | ❌ | ✅ (Clash API) | через Mihomo | ❌ |
| Объяснение маршрута, откат правил | ✅ | ⚠️ частично | ❌ | ❌ | ❌ | ❌ |
| Обучение «какие домены нужны сервису» | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Зрелость, сообщество | ❌ pre-alpha, один автор | ✅ | ✅ | ✅ | ✅ (Keenetic-сообщество) | ✅ |
| Лицензия | **MIT / Apache-2.0** | GPL-3.0 | MPL-2.0 | GPL-3.0+ | — | — |

Цифры rpx и Mihomo измерены на одном роутере KN-1011 ([отчёт](docs/research/06-device-findings-kn1011.md)). Размеры остальных ядер приблизительные и зависят от сборки и версии.

### Плюсы rpx

- **Память в десятки раз меньше**: 1,5–2,6 МБ против 33–96 МБ у Mihomo на том же устройстве. На роутере с 128–256 МБ это разница между «работает рядом с прошивкой» и «OOM-killer».
- **Маленький бинарник** (1,6 МБ): помещается во внутреннюю флеш-память, ставится и обновляется быстро.
- **Гибридный перехват из коробки.** DNS-сервер, Fake-IP, правила и заполнение сетов работают в одном процессе, без dnsmasq и без вызова `ipset` на каждый DNS-ответ. DIRECT-трафик не проходит через userspace и может идти через HWNAT.
- **Подстройка под слабое железо**: `splice(2)`, ChaCha20-only REALITY, пул потоков вместо потока на соединение (на musl иначе RSS растёт), отсутствие фоновых пробуждений в простое.
- **Безопасная эксплуатация**: атомарный reload, откат правил по сигналу, подписанные обновления с автооткатом, fail-open (падение API или learning не останавливает data plane).
- **Совместимость с привычными инструментами**: Clash-синтаксис правил, v2fly geoip/geosite, Clash rule-providers, Zashboard.
- **Пермиссивная лицензия** (MIT / Apache-2.0). Код можно встраивать в прошивки и коммерческие продукты, в отличие от GPL-3.0 у Mihomo и sing-box.
- **Быстрее и экономнее Mihomo на том же роутере** (KN-1011, MT7621, VLESS+REALITY+Vision, свой сервер, файл 100 МБ, медиана 3 прогонов):

  | Трафик | rpx: Мбит/с, CPU на 100 МБ | Mihomo: Мбит/с, CPU на 100 МБ |
  |---|---|---|
  | HTTPS (Vision-direct) | ≈ 125, 3,8 с | ≈ 118, 6,0 с |
  | HTTP (шифрование туннеля) | ≈ 43, 18,7 с | ≈ 17, 71 с |

  Как воспроизвести: `scripts/bench-device.py`, подробности в [`docs/research/06-device-findings-kn1011.md`](docs/research/06-device-findings-kn1011.md).
- **Помощь в составлении правил**: обучение, scoring и discovery подсказывают домены сервиса и объясняют каждую рекомендацию. Общие CDN без подтверждения не добавляются.

### Минусы rpx (честно)

- **Pre-alpha.** Нет релизов и истории эксплуатации, проект одного автора. Mihomo, Xray и sing-box проверены миллионами пользователей.
- **Потолок шифрования на MT7621.** Трафик без внутреннего TLS (например, plain HTTP) шифруется ChaCha20 на одном ядре: ≈ 42 Мбит/с. Это в 2,5 раза быстрее Mihomo, но заметно ниже канала. HTTPS идёт через Vision-direct и упирается в канал. Сравнение сделано на одном сервере; на aarch64 не мерили.
- **Мало протоколов.** Outbound только VLESS (REALITY/Vision) и SOCKS5. Нет Shadowsocks, Trojan, Hysteria, WireGuard, TUN-режима, серверной части.
- **Неполный Clash API.** Основные экраны Zashboard работают, но выбор в `GLOBAL` не влияет на маршрутизацию, нет AND/OR-правил.
- **Отпечаток ClientHello** (JA3/JA4 против Chrome) ещё не сверен. Против активного DPI это пока риск.
- **Fake-IP занимает ≈ 120 Б на запись** при цели 96 Б.
- **Сборка под mipsel** требует nightly Rust, `build-std` и zig. Готовых бинарников пока нет.

### Когда что выбирать

- **rpx**: слабый роутер (MT7621, 128–256 МБ RAM), нужен один VLESS/REALITY-сервер и выборочная маршрутизация без потери скорости остального трафика, и вы готовы тестировать pre-alpha.
- **Mihomo / sing-box**: нужно много протоколов и подписок, TUN, зрелая экосистема, а память не критична.
- **Xray-core**: нужен эталонный VLESS/REALITY, в том числе серверная часть.
- **XKeen**: Keenetic, хочется готовую установку Xray/Mihomo «в один клик».
- **Kvas / MagiTrickle**: нужна только маршрутизация доменов в VPN-интерфейс (WireGuard/OpenVPN) по ipset, без прокси-протоколов.

## Как это работает

```
 LAN-клиент
     │  DNS :53 ──REDIRECT──►  rpx DNS ──┬─ DIRECT-домен → реальный IP (дальше трафик идёт в ядре / HWNAT)
     │                                    └─ PROXY-домен  → Fake-IP 198.18.0.0/16  или  реальный IP + rpc_proxy4/6
     │
     │  TCP/UDP к Fake-IP / IP из сета
     ▼
 iptables/nftables mangle ──TPROXY──► rpx inbound
                                          │  домен: Fake-IP → SNI/Host → DNS-корреляция
                                          ▼
                                    rpc-route (правила, устройства, geo, rule-sets)
                                          │
                     ┌────────────────────┼─────────────────────┐
                   DIRECT              SOCKS5        VLESS + REALITY + Vision
                 (splice)                              (ChaCha20, Vision-direct)
```

### Структура workspace

| Крейт | Назначение |
|---|---|
| [`rpc-platform`](crates/rpc-platform) | сокеты Linux: TPROXY, `SO_MARK`, `splice`, UDP с исходным адресом |
| [`rpc-net`](crates/rpc-net) | inbound (TPROXY/REDIRECT/SOCKS5/HTTP), relay, сниффер SNI/Host, статистика |
| [`rpc-dns`](crates/rpc-dns) | DNS-сервер, кэш, DoT/DoH, Fake-IP со snapshot |
| [`rpc-route`](crates/rpc-route) | компилятор и матчер правил, geoip/geosite/providers |
| [`rpc-proto`](crates/rpc-proto) | VLESS, REALITY, Vision (clean-room, поверх форка rustls) |
| [`rpc-intel`](crates/rpc-intel) | learning, scoring, discovery, adaptive routing, knowledge base |
| [`rpc-ops`](crates/rpc-ops) | подписанные обновления и откат, шифрованные бэкапы |
| [`rpc-daemon`](crates/rpc-daemon) | бинарник `rpx`: конфиг, Clash/REST API, встроенная SPA |

## Быстрый старт

### Сборка и тесты на хосте

```zsh
cargo test --workspace
cargo build --release -p rpc-daemon   # target/release/rpx
```

### Кросс-сборка для Keenetic KN-1011 (MT7621, mipsel soft-float)

```zsh
rustup toolchain install nightly --component rust-src
python3 -m pip install ziglang
cargo install cargo-zigbuild
scripts/build-mipsel.sh               # target/mipsel-unknown-linux-musl/release/rpx
```

Подробности в [ADR-0012](docs/adr/0012-target-mipsel.md).

### Пакет для Entware (Keenetic)

Подписанные пакеты для MIPS и ARM64 доступны в [GitHub Releases](https://github.com/Kamaliev/rpx/releases). Панель показывает доступную версию после проверки при запуске и затем проверяет релизы каждые 30 минут. На роутере `rpx upgrade` скачивает подходящий IPK, проверяет подпись встроенным ключом и передаёт пакет в `opkg`.

Для локальной сборки пакета без источника релизов:

```zsh
scripts/build-ipk.sh target/mipsel-unknown-linux-musl/release/rpx mipsel-3.4_kn 0.2.0
# на роутере:
opkg install rpx_0.2.0_mipsel-3.4_kn.ipk
```

При первой установке пакет запускает панель на IPv4-адресе домашнего интерфейса `br0`, порт `9090`. Интерактивный установщик выводит адрес и персональный токен администратора. Откройте адрес с устройства домашней сети, введите токен и в разделе **Servers** добавьте ссылку на сервер или подписку. На этом этапе работает только панель управления.

Команда `/opt/etc/init.d/S99rpx access` повторно показывает данные для входа в терминале владельца. Если домашний интерфейс ещё не получил адрес, повторите `/opt/etc/init.d/S99rpx start` после его появления. Для другого домашнего интерфейса задайте `LAN_IF` при запуске. При переходе на собственный конфиг замените содержимое `/opt/etc/rpx/rpx.conf`, явно укажите параметры `admin-*` для доступа к панели и перезапустите сервис. Токен хранится в `/opt/etc/rpx/admin.token`.

Пакет устанавливает init-скрипт, правила TPROXY/DNS и хук `/opt/etc/ndm/netfilter.d/50-rpx.sh`, который восстанавливает правила после пересборки netfilter в KeeneticOS.

Если порт 9090 занят, запишите свободный номер порта в `/opt/etc/rpx/admin.port` и перезапустите сервис. Этот файл используется в режиме первого запуска и сохраняется при обновлении пакета.

Для подготовки следующего релиза обновите версию workspace и lockfile, установите зависимости панели через `npm ci --prefix crates/rpc-daemon/ui-src` и запустите `scripts/build-release.sh Kamaliev/rpx /path/to/private-key.pkcs8 OUT_DIR`. Используйте тот же ключ подписи, что и при предыдущем выпуске. Опубликуйте оба IPK, подписи и контрольные суммы в релизе `v<версия>`.

### OpenWrt (fw4 / nftables)

Инструкция: [dist/openwrt/README.md](dist/openwrt/README.md).

### Минимальный конфиг

```text
# /opt/etc/rpx/rpx.conf
mode splice
socks 0.0.0.0:1080
tproxy 0.0.0.0:12399
dns 0.0.0.0:5300
dns-interface br0
dns-upstream 127.0.0.1:53
fake *
outbound proxy server.txt      # файл с одной vless://-ссылкой, не коммитьте его
rules rules.txt
```

```text
# rules.txt
DOMAIN-SUFFIX,ifconfig.me,proxy
DOMAIN-SUFFIX,yandex.ru,DIRECT
DOMAIN-KEYWORD,doubleclick,REJECT
MATCH,DIRECT
```

Полный пример со всеми опциями: [examples/rpx.conf](examples/rpx.conf).

### Серверы: ссылки и подписка

Раздел **Servers** в админке объединяет все источники узлов. Блок **Sources** показывает подписку и отдельные серверы, блок **Groups** — группы, выбранный узел и тест задержки.

Отдельный сервер: нажмите **+ Server link**, вставьте ссылку `vless://` (REALITY + Vision) или `socks5://` и при желании задайте имя. Серверы попадают в группу `manual` с ручным выбором узла; используйте её в правилах, например `MATCH,manual`. Список хранится рядом с файлом токена администратора (`admin.token.servers`, права `0600`) и переживает перезапуск. Имя `manual` зарезервировано: его нельзя использовать для подписки или outbound в `rpx.conf`.

Подписка: нажмите **+ Subscription**, задайте имя группы и интервал (например, `30m`), вставьте URL и нажмите **Add subscription**. Панель проверит подписку, покажет число узлов и запустит таймер. Для изменения интервала нажмите **Edit**, оставьте поле URL пустым и нажмите **Save**. Подписку, добавленную в панели, можно удалить кнопкой **Remove**. Эти изменения действуют сразу. Ошибка импорта сохраняет прежнюю подписку.

rpx поддерживает одну подписку. Настройки панели и её кэш хранятся рядом с файлом токена администратора. Настройки панели имеют приоритет над строкой в `rpx.conf`. При настройке через файл эта строка создаёт группу `home` и обновляет её каждые 30 минут:

```text
subscription home 30m https://provider.example/sub/YOUR_TOKEN
```

В файле правил укажите имя группы как действие, например `DOMAIN-SUFFIX,example.org,home` перед `MATCH,DIRECT`. Состав группы виден в панели **Servers**. Интервал задаётся положительным числом с суффиксом `s`, `m`, `h`, `d` или целым числом секунд. После изменения строки подписки перезапустите rpx.

При старте rpx читает последний успешный список с диска и сразу запрашивает свежий. Следующий запрос начинается через указанный интервал после завершения предыдущего. Подходят текстовые списки ссылок по одной на строку и их Base64-представление, включая URL-safe Base64. Поддерживаются VLESS + REALITY + Vision и SOCKS5. Другие схемы пропускаются. Ошибка загрузки, некорректная поддерживаемая ссылка или отсутствие пригодных узлов сохраняют предыдущую группу. Обновление применяется к новым соединениям.

Загрузку выполняет `curl` с проверкой сертификата для HTTPS. IPK устанавливает `curl` как зависимость. На других системах он должен быть доступен демону через `PATH`. Размер ответа ограничен 1 МиБ, группы — 256 уникальными узлами. Для кэша демону нужна запись в каталог конфига. Файл кэша создаётся с правами `0600`; если URL содержит персональный ключ, ограничьте также доступ к `rpx.conf`.

### Команды

```text
rpx serve --config FILE          запуск демона
rpx check FILE                   проверка конфига и правил
kill -HUP <pid>                   перечитать правила (атомарно, с откатом при ошибке)
rpx rollback PID [N]             откатить правила на N версий назад
rpx update TARGET NEW SIG PUBKEY HEALTH_CMD   подписанное обновление с автооткатом
rpx upgrade                     проверка подписи и установка IPK из GitHub Releases
rpx backup OUT ... / rpx restore BACKUP DIR  шифрованный бэкап
```

## Тестирование

- **Unit- и интеграционные тесты**: `cargo test --workspace`.
- **Сетевые сценарии в network namespace** (Linux, root): `scripts/test-*-netns.sh` (TPROXY TCP/UDP, REDIRECT, DNS, сниффинг, outbound).
- **Интероп с Xray**: `scripts/test-vless-interop.py`.
- **Fuzzing** (сниффер, DNS wire, ответ VLESS/Vision): [fuzz/README.md](fuzz/README.md).
- **E2E панели и Zashboard** (Playwright): `scripts/e2e/`.
- **Проверки на устройстве**: `scripts/probe-device.sh`, `scripts/soak-device.sh`, `scripts/load-device.py`.

## Статус

| Готово и проверено на KN-1011 | Открыто |
|---|---|
| TPROXY TCP/UDP, REDIRECT-fallback, восстановление правил в KeeneticOS | сравнение скорости на aarch64 и с несколькими клиентами |
| VLESS + REALITY + Vision с реальным Xray-сервером | сверка ClientHello (JA3/JA4), полная матрица интеропа Xray |
| DNS + Fake-IP, реальный клиентский путь | замер HWNAT/PPE на гигабите (iperf3) |
| Правила, SIGHUP reload, rollback | итог 24-часового soak (критерий: рост RSS ≤ 10%) |
| Clash API + Zashboard, встроенная SPA | проверка IPK на Entware AArch64 и procd/fw4 на OpenWrt |
| подписанное обновление и откат | оптимизация Fake-IP до 96 Б на запись |

Полный backlog с критериями приёмки: [docs/planning/11-backlog.md](docs/planning/11-backlog.md). План до v1: [docs/planning/14-roadmap-v1.md](docs/planning/14-roadmap-v1.md). Итог Phase 1: [Go/No-Go](docs/planning/13-go-no-go.md).

## Документация

- [PRD](docs/planning/01-PRD.md): проблема, цели, не-цели
- [Архитектура](docs/architecture/02-system-architecture.md) и [технический дизайн](docs/architecture/03-technical-design.md)
- [Модель угроз](docs/architecture/04-threat-model.md)
- [ADR](docs/adr/README.md): ключевые архитектурные решения
- [Бюджет производительности](docs/planning/05-performance-budget.md) и [план бенчмарков](docs/planning/07-benchmark-plan.md)
- [Замеры на реальном устройстве](docs/research/06-device-findings-kn1011.md)
- [Prior art и лицензии](docs/research/04-libraries-licenses.md)
- Полный индекс: [docs/README.md](docs/README.md)

## Ограничения и дисклеймер

- rpx — только клиент. Серверную часть VLESS/REALITY не содержит.
- MITM и расшифровки TLS нет и не будет. Домен определяется только по DNS, SNI и HTTP Host.
- Реализация VLESS/REALITY/Vision — clean-room, без копирования кода Xray (MPL-2.0) и Mihomo/sing-box (GPL-3.0).
- Используйте в соответствии с законодательством вашей страны и правилами вашей сети.

## Лицензия

Код распространяется на выбор под одной из двух лицензий:

- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT ([LICENSE-MIT](LICENSE-MIT))

Любой вклад в проект, если явно не указано иное, лицензируется так же — под обеими лицензиями, без дополнительных условий.

Форк rustls в [`vendor/rustls`](vendor/rustls) сохраняет свои лицензии: Apache-2.0 / MIT / ISC.
