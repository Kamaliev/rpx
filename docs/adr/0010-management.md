# ADR-0010: Management plane

Status: Proposed (S12)

## Decision
axum + tower; Clash API subset (для Zashboard) + REST v1 с OpenAPI (utoipa); WebSocket-продюсеры живут только при подписчиках; SPA (React/TS/Vite/Tailwind/shadcn) собирается в CI, ассеты предварительно сжаты и встраиваются rust-embed (feature `dashboard`). Bind только на LAN, обязательная авторизация.

## Validation
S12: SPA ≤ 1.5 МиБ сжатых; RSS не растёт при закрытой панели.
