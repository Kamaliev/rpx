# Router Proxy Core — документация Phase 0

| # | Документ | Путь |
|---|---|---|
| 1 | Product Requirements Document | [planning/01-PRD.md](planning/01-PRD.md) |
| 2 | System Architecture Document | [architecture/02-system-architecture.md](architecture/02-system-architecture.md) |
| 3 | Technical Design Document | [architecture/03-technical-design.md](architecture/03-technical-design.md) |
| 4 | Threat Model | [architecture/04-threat-model.md](architecture/04-threat-model.md) |
| 5 | Architecture Decision Records | [adr/README.md](adr/README.md) |
| 6 | Protocol Compatibility Specification | [specifications/06-protocol-compatibility.md](specifications/06-protocol-compatibility.md) |
| 7 | Performance Budget | [planning/05-performance-budget.md](planning/05-performance-budget.md) |
| 8 | Benchmark Plan | [planning/07-benchmark-plan.md](planning/07-benchmark-plan.md) |
| 9 | Technical Risk Register | [planning/09-risk-register.md](planning/09-risk-register.md) |
| 10 | Поэтапный план реализации | [planning/10-implementation-plan.md](planning/10-implementation-plan.md) |
| 11 | Backlog с критериями приёмки | [planning/11-backlog.md](planning/11-backlog.md) |
| 12 | Roadmap до v1: удобство, админка, протоколы | [planning/14-roadmap-v1.md](planning/14-roadmap-v1.md) |
| 13 | Детальный план до v1: шаги, оценки, риски | [planning/15-plan-v1.md](planning/15-plan-v1.md) |
| — | План технических экспериментов (Phase 1) | [planning/08-technical-spikes.md](planning/08-technical-spikes.md) |

Исследования:
- [research/00-unknowns.md](research/00-unknowns.md) — неизвестные параметры и ограничения
- [research/01-target-hardware.md](research/01-target-hardware.md) — KN-1012 (MT7981B, 2×A53), KeeneticOS, OpenWrt
- [research/06-device-findings-kn1011.md](research/06-device-findings-kn1011.md) — **S0: реальное устройство — KN-1011, MT7621, mipsel (не ARM64)**
- [research/03-protocols.md](research/03-protocols.md) — VLESS, Vision, REALITY
- [research/04-libraries-licenses.md](research/04-libraries-licenses.md) — prior art, библиотеки, лицензии
- [research/05-architecture-alternatives.md](research/05-architecture-alternatives.md) — альтернативы по критериям ТЗ §21

Инструменты: [`../scripts/probe-device.sh`](../scripts/probe-device.sh) — read-only проба возможностей устройства (S0).
