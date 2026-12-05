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
opngw-control store migrate --from sqlite:///var/lib/opngw/control.db \
                            --to postgres://opngw:…@db:5432/opngw [--config control.toml] [--dry-run]
```

`--from` defaults to `[database] url` of the configuration. The command runs offline: every control
plane instance is stopped. It refuses to start when the SQLite file is locked by another process
(`BEGIN IMMEDIATE` fails within 5 s), and keeps that lock for the whole run so nothing can write.

### 2. Preconditions

1. The source is migrated to the newest version known to this binary (the tool runs pending
   SQLite migrations first, after a `VACUUM INTO` backup next to the file:
   `control.db.pre-postgres-<timestamp>`).
2. The target database exists and is either empty or contains only `_sqlx_migrations`; the tool
   runs the PostgreSQL migrations itself. A target with rows in any store table is refused
   (`--dry-run` lists them).
3. The set of applied migration versions of source and target must be identical after step 1 and
   2 (the checksums differ by engine and are not compared).

### 3. Copy

- Tables are read from `sqlite_master` (excluding `sqlite_%` and `_sqlx_migrations`) and must
  equal the target's tables; a table on one side only aborts the run.
- Order: topological by foreign keys (`pragma_foreign_key_list`); the target transaction runs with
  `SET CONSTRAINTS ALL DEFERRED` for deferrable keys, and tables with self-references are copied
  in passes (rows whose parent is already present first). A cycle across tables aborts with the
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
database and stays where it is. After the copy the tool reads every sealed column from the target
through the same decoding the store uses and compares it byte for byte (part of §5); with
`--config` it additionally unseals one value per key version on the target as a probe, so a wrong
key file shows up before the first start.

### 5. Verification

Before commit, per table on both sides:

- the row count, and
- a SHA-256 over all rows in primary-key order, each value encoded as `type tag ‖ length ‖ bytes`
  (integers as 8-byte big endian, reals as IEEE-754 bits, text as UTF-8, blobs raw).

Any difference aborts and rolls back. After commit the tool verifies the audit hash chain on the
target (`audit::verify` over the stored records, ADR-0037) and prints a table of counts and
checksums plus a summary line, also written to `control.db.migrated-to-postgres.json` next to the
source.

### 6. After the move

The tool prints the `[database] url` to set. The SQLite file is left untouched (read-only use
afterwards is fine) and is the rollback: switch the URL back as long as no instance has written to
PostgreSQL. `install.sh --database-url … --migrate-store` runs the tool between stopping and
starting the control plane.

## Consequences

- Downtime of the control plane for the duration of the copy (gateways keep serving their last
  signed snapshot meanwhile, as in any control plane outage).
- Exactness rests on copying storage values without interpretation and on the checksum
  comparison; schema equality is guaranteed by the mirrored migrations (ADR-0150 §4).
- No live replication from SQLite to PostgreSQL; it is not worth its complexity for a one-time
  move of a database that is usually well below a gigabyte.
