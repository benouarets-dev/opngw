# ADR-0152: Moving a control plane store from SQLite to PostgreSQL

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** ADR-0150 (PostgreSQL store, mirrored migrations), ADR-0151 (highly available
  control plane), ADR-0037 (audit hash chain), vault sealing of secrets; ROADMAP M6 ("SQLite →
  PostgreSQL migration tool")

## Context

Existing installations run on SQLite. Moving to a highly available control plane means moving
their data into PostgreSQL without losing a row, without re-encrypting secrets and without
breaking the audit hash chain, which hashes stored values byte for byte.

## Decision

### 1. Command

```
opngw-control --config control.toml --migrate-to postgres://opngw:…@db:5432/opngw [--dry-run]
```

The source is `[database] url` of the configuration (a SQLite URL). The command runs offline: every control
plane instance is stopped. It refuses to start when the SQLite file is locked by another process
(`BEGIN IMMEDIATE` fails within 5 s), and keeps that lock for the whole run so nothing can write.

### 2. Preconditions

1. The source is migrated to the newest version known to this binary (opening it applies pending
   SQLite migrations, as every start does); then the tool writes a `VACUUM INTO` backup next to the
   file: `control.db.pre-postgres-<timestamp>`.
2. The target database exists; the tool runs the PostgreSQL migrations itself. A target that is in
   use (it has users) is refused. Seed rows the migrations wrote are replaced by the source's rows
   in the same transaction.
3. The set of applied migration versions of source and target must be identical after step 1 and
   2 (the checksums differ by engine and are not compared).

### 3. Copy

- Tables are read from `sqlite_master` (excluding `sqlite_%` and `_sqlx_migrations`) and must
  equal the target's tables, column by column; a difference aborts the run.
- Order: topological by foreign keys (`pragma_foreign_key_list`);
  tables with self-references are copied row by row, parents first. A cycle across tables aborts with the
  tables named — none exists today.
- All tables are copied in **one PostgreSQL transaction**; any error rolls the target back to
  empty. Rows are streamed in primary-key order in batches of 1 000 with multi-row `INSERT`.
- Values are copied with their storage class: `TEXT` → `text`, `INTEGER` → `bigint`, `REAL` →
  `double precision`, `BLOB` → `bytea`, `NULL` → `NULL`. No value is parsed or re-formatted, so
  timestamps, JSON, ids and hashes stay byte-identical.
- Identity columns get `setval` to the copied maximum.

### 4. Sealed vault data

Secrets, private keys and tokens are stored sealed (vault ciphertext in `TEXT`/`BLOB` columns).
The tool copies the ciphertext bytes and never opens the vault; the vault key is outside the
database and stays where it is. The checksums of §5 cover the sealed columns byte for byte, so a
successful verification proves that every sealed value arrived unchanged.

### 5. Verification

Before commit, per table on both sides:

- the row count, and
- a SHA-256 over all rows in primary-key order, each value encoded as `type tag ‖ length ‖ bytes`
  (integers as 8-byte big endian, reals as IEEE-754 bits, text as UTF-8, blobs raw).

Any difference aborts and rolls back. The audit hash chain (ADR-0037) hashes stored values, which
the checksums prove unchanged; `opngw audit verify` works on the new store as before. The tool
prints the counts and checksums as JSON, also written to `control.db.migrated-to-postgres.json`
next to the source.

### 6. After the move

The tool prints the `[database] url` to set. The SQLite file is left untouched (read-only use
afterwards is fine) and is the rollback: switch the URL back as long as no instance has written to
PostgreSQL.

## Consequences

- Downtime of the control plane for the duration of the copy (gateways keep serving their last
  signed snapshot meanwhile, as in any control plane outage).
- Exactness rests on copying storage values without interpretation and on the checksum
  comparison; schema equality is guaranteed by the mirrored migrations (ADR-0150 §4).
- No live replication from SQLite to PostgreSQL; it is not worth its complexity for a one-time
  move of a database that is usually well below a gigabyte.
