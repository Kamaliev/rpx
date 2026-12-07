# ADR-0013: Domain Dependency Graph

Status: Accepted for the initial manual-policy slice

## Context

RPX already separates the intelligence layer (`rpc-intel`), compiled routing rules (`rpc-route`), DNS policy, and the admin API. Graph traversal and confidence work must stay out of connection and packet hot paths. Automatic policy changes must remain opt-in, and shared-domain ambiguity must fail closed rather than select a route by confidence alone.

## Decision

- Keep graph state in `rpc-intel` as interned ASCII/IDNA domain names, compact numeric node and edge IDs, forward/reverse adjacency lists, and configured node/edge/degree bounds.
- Use a versioned text snapshot with a SHA-1 corruption checksum, written through a temporary file and atomic rename. Do not add a database or graph framework for this bounded state.
- Compile manually confirmed or statistically trusted, inheritance-capable edges into an exact-domain policy table. Traverse only within configured depth and work limits; multiply edge confidence along a path as a ranking heuristic, not as a calibrated probability.
- Apply inherited entries after device and explicit rules but before `MATCH`. Explicit child rules stop propagation. Conflicting parent actions produce no inherited policy.
- Keep graph routing disabled by default. `auto` requires a graph snapshot path. Manual edge changes are persisted and publish a new route snapshot synchronously.

## Consequences

- Route lookup uses a precompiled hash lookup and never walks the graph.
- Existing configurations retain their routing behavior unless graph auto mode is explicitly enabled.
- Manual graph management, snapshot import/export, confidence/status storage, and rule inheritance are implemented.
- DNS/traffic evidence collection, per-device edge scopes, scheduled decay/eviction, strict-policy metadata inheritance, incremental compilation, graph metrics, and performance benchmarks are not yet implemented. Automatic modes other than `auto` currently do not produce observations; they are reserved for the learning-engine phase.
- The snapshot checksum detects accidental corruption but is not an authenticity mechanism. Protect the file with the same filesystem permissions as the RPX configuration.

## Validation

Unit and API tests cover normalization, bounds, negative evidence, manual decisions, cycles, non-transitive CNAME edges, path limits, shared-policy conflicts, snapshot integrity, route precedence, and live add/delete behavior. Performance targets remain unmeasured.
