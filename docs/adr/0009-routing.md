# ADR-0009: Routing Engine

Status: Proposed (S10)

## Decision
Упорядоченные правила компилируются в сегменты с индексами по типу (hash/суффиксы, fst для больших наборов, Aho-Corasick для KEYWORD, prefix-trie для CIDR/GeoIP/ASN, bitset для портов). Результат — минимальный номер сработавшего правила (семантика «первое совпадение» сохраняется). Снапшот правил — immutable, замена через arc-swap. Explain — тот же код с трассировкой.

## Validation
S10: 200k доменов ≤ 8 МиБ, decision ≤ 5 мкс p99 на A53.
