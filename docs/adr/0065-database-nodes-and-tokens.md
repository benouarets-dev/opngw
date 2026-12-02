# ADR-0065: Database nodes, databases and tokens

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 5 of `docs/plans/m19-data-services.md`; engine in ADR-0064,
  the same pattern as storage nodes (ADR-0061)

## Context

The SQLite engine (ADR-0064) serves the databases it is given and accepts the tokens whose hashes
it knows. The control plane owns databases and tokens as tenant resources and hands them to the
nodes that keep the files.

## Decision

- **Node role `database`**, joined with a setup key of that role; the node is
  `opngw-agent database` (enrollment and token rotation shared with the runner and storage node),
  serving the query API on a private address (default `127.0.0.1:9100`). Like every role but
  edges and gateways it receives nothing of the data plane.
- **Databases** belong to a tenant: a random id (the node addresses databases only by id), a name
  unique in the tenant (1–63 lowercase letters, digits, hyphens) and a size limit (default 1 GiB,
  1 MiB to 10 GiB).
- **Tokens:** up to 20 per database, each 256 random bits, shown once in the creation response;
  the control plane stores only the SHA-256, and the node receives only that hash. Nothing secret
  crosses the stream, so no vault is needed.
- **Database API** (`opngw.database.v1.Database/Watch`) next to the sync, runner and storage APIs:
  the complete state (databases with their limits and token hashes) whenever a newer version
  exists; SQLite triggers increase the version on every change including tenant removal, the
  tenant API wakes open streams, and streams also check every 30 seconds. An open stream ends when
  the node is removed or its approval withdrawn.
- **Tenant API** under `/tenants/{tenant}/databases` (paged, searchable) and
  `…/databases/{id}/tokens`; `config:write` for changes, every change audited (never a token).
- **Files stay on restart:** a restarted node answers 404 until it has the state again; only a
  received state removes databases (and deletes their files).

## Consequences

- One database node per installation until replication and WAL shipping (next part of M19); a
  second node would hold separate files for the same databases.
- Tokens cannot be shown again; rotating means creating a new token and revoking the old one.
