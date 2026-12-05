# ADR-0003: SQLite first, PostgreSQL from M6

- **Status:** accepted
- **Date:** 2026-11-18
- **Refs:** PLAN.md §3.4

## Context

Small installations should run without an external database; highly available installations need several control plane instances.

## Decision

Until M5, `opngw-control` uses SQLite only (WAL mode). From M6, PostgreSQL is added as a second backend. Data access goes through a repository layer (traits) only, using `sqlx` with separate migrations per backend and portable SQL features only.

## Consequences

- No SQL in business logic.
- From M6, tests run against both backends.

Implemented in M6 by ADR-0150 (PostgreSQL engine), ADR-0151 (highly available control plane), ADR-0152
(migration tool) and ADR-0153 (sync API with several instances).
