# ADR-0064: SQLite databases

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 5 of `docs/plans/m19-data-services.md` (D1 model)

## Context

Hosted applications and APIs need small relational databases without running a database server:
one SQLite file per database, reachable over HTTP from anywhere the application runs, safe to
offer to tenants (no file access, bounded cost per request).

## Decision

- **Crate `opngw-database`** with the engine and the query API; the database node (next step)
  wraps it like the storage node wraps `opngw-storage`. SQLite through `rusqlite` 0.43 (the same
  bundled SQLite build as `sqlx`), because the engine needs SQLite's authorizer, progress handler,
  run-time limits and database configuration.
- **One writer per database:** a dedicated thread owns the connection; requests queue on it. WAL
  journal, `synchronous = NORMAL`, foreign keys on, `trusted_schema` off, defensive mode on.
- **Query API:** `POST /v1/databases/{id}/query` with `Authorization: Bearer <token>`; the body is
  one statement `{"sql": "…", "params": […]}` or `{"batch": [ … ]}`. Every request is one
  transaction: all statements or none. Parameters are JSON `null`, booleans (0/1), numbers,
  strings or `{"blob": "<base64>"}`; results are `columns`, `rows` (arrays, blobs as
  `{"blob": …}`) and `meta` (`changes`, `last_row_id`, `duration_ms`) per statement. Errors are
  `{"error": {"code", "message"}}` with 400 (invalid, SQL), 401/403/404, 403 `denied`,
  408 `timeout`, 413 `too_large`, 507 `full`.
- **Refused:** attaching databases (also limited to zero), transaction control and savepoints
  (each request is a transaction), every pragma outside an allowlist of introspection and harmless
  settings, `load_extension`, virtual tables, `VACUUM` (also `VACUUM INTO`, which writes a copy to
  any path), several statements in one entry.
- **Limits:** database size through `max_page_count` (per database, from the control plane), 30 s
  per request (progress handler, then the transaction is rolled back), 100 000 rows and 32 MiB of
  values per response, 100 statements per batch, 100 kB of SQL and 100 parameters per statement,
  16 MiB per value, 4 MiB per request.
- **Tokens:** the node receives only SHA-256 hashes of the tokens allowed for a database and
  compares the hash of the presented token; the tokens themselves stay with the control plane and
  the application.
- **Removal:** a database the control plane no longer lists is closed and its files (database,
  WAL, shared memory) are deleted.

## Consequences

- Throughput per database is bounded by one writer; reads queue behind writes. Read replicas and
  WAL shipping to the object storage (durability, point-in-time recovery) are the next parts of
  M19.
- Applications talk HTTP/JSON, not the SQLite file format; drivers for common ORMs are open.
