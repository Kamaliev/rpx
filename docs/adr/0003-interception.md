# ADR-0003: Механизм перехвата

Status: Proposed (S0, S2)

## Context
Нужны TCP+UDP, IPv4/IPv6. TUN = userspace TCP-стек (дорого по CPU/RAM на A53). REDIRECT не поддерживает UDP. Наличие xt_TPROXY на KeeneticOS не гарантировано, но используется community-проектами.

## Decision
Бэкенды в `rpc-platform`: `tproxy-iptables` (Keenetic по умолчанию), `tproxy-nft` (OpenWrt fw4), `redirect` (fallback TCP; UDP-PROXY недоступен с явным предупреждением), `tun` (после v1). Автовыбор по probe; правила — идемпотентный скрипт, переустанавливаемый из `netfilter.d`. Собственный трафик — `SO_MARK` + исключение.

## Consequences
+ Минимальная нагрузка, нет userspace TCP-стека. − Зависимость от модулей ядра; два диалекта правил (iptables/nft).

## Validation
S2: TCP/UDP v4/v6 через TPROXY на KN-1012; S0 — список доступных целей.
