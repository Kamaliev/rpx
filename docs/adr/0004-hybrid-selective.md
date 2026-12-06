# ADR-0004: Hybrid DNS + selective interception

Status: Proposed (S3)

## Context
Главная причина высокой нагрузки существующих ядер на роутерах — весь трафик LAN проходит через userspace, DIRECT теряет HWNAT.

## Decision
DNS-сервер ядра — единственный резолвер LAN. Решение по доменным правилам принимается при DNS-запросе: DIRECT → реальный IP (трафик идёт через ядро/PPE), PROXY → Fake-IP (или Real-IP + ipset), неизвестные → политика по умолчанию (Fake-IP для устройств в learning). Перехватываются только dst ∈ Fake-IP range ∪ `rpc_proxy` set ∪ src ∈ `rpc_learning`. Режим «перехватывать всё» — опция.

## Consequences
+ DIRECT ≈ 0 CPU процесса. + Домен для PROXY известен точно (Fake-IP).
− Правила по портам/SNI не действуют на неперехваченный трафик. − Клиенты с DoH/hardcoded DNS обходят политику (опциональная блокировка DoH, документировано). − Смена категории домена требует истечения TTL у клиента.

## Validation
S3: DIRECT-поток при активном перехвате другого потока ≥ 95% throughput baseline; leak-тесты.
