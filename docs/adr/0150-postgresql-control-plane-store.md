# ADR-0150: PostgreSQL as the second engine of the control plane store

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** ADR-0003 (SQLite first, PostgreSQL from M6, portable SQL only), ROADMAP M6
  ("PostgreSQL as second backend, tests against both backends"); followed by ADR-0151 (highly
  available control plane), ADR-0152 (migration tool) and ADR-0153 (sync API with several
  instances)

## Context

The control plane store is one `SqliteStore` of about 31 000 lines in
`crates/opngw-control/src/store/`: roughly 1 050 `sqlx::query`/`query_as`/`query_scalar` calls with
`?` placeholders, 300 write transactions opened with `BEGIN IMMEDIATE`, 90 `FromRow` structs and
133 migrations in `migrations/sqlite/`. ADR-0003 kept the schema portable on purpose: ids are
UUIDv7 as `TEXT`, timestamps fixed-width RFC 3339 `TEXT` (`clock::format`), JSON as `TEXT`,
booleans as `INTEGER` 0/1. Rust code binds strings (`id.to_string()`, `clock::format(..)`) almost
everywhere, so very little depends on the SQLite driver's type mapping.

What stands in the way of a second engine:

1. **Placeholders.** `?` is SQLite syntax; PostgreSQL wants `$1 … $n`. Thirteen places build SQL with
   `QueryBuilder` or `format!` and repeat `?` dynamically.
2. **Write serialization.** `BEGIN IMMEDIATE` takes SQLite's single writer lock. The store relies on
   it: read-then-write sequences (audit hash chain, quota checks, revision counters, "is this the
   last owner") are correct only because no other writer runs in between.
3. **Dialect.** `LIKE` is ASCII case-insensitive in SQLite and case-sensitive in PostgreSQL;
   `instr`; scalar `MAX(a, b)`; `INSERT OR IGNORE`/`OR REPLACE`; a few `json_` functions; `SUM`
   returns `NUMERIC` in PostgreSQL; `PRAGMA`/`VACUUM INTO` (backups) exist only in SQLite.
4. **Types.** `INTEGER` is 64 bit in SQLite and 32 bit in PostgreSQL; text ordering in PostgreSQL
   follows the database collation, in SQLite it is bytewise; booleans are decoded from 0/1.
5. **One store type, one engine.** `SqliteStore` holds a `SqlitePool`; `server.rs`, `main.rs`,
   `api/acme.rs`, `email/mod.rs` and the integration tests name it.

## Decision

### 1. Selecting the engine

The existing `[database] url` selects the engine by its scheme; there is no new section:

```toml
[database]
url = "sqlite:///var/lib/opngw/control.db"          # default, unchanged
# url = "postgres://opngw:…@db.internal:5432/opngw?sslmode=verify-full"
# max_connections = 16                               # optional, PostgreSQL only (default 16)
```

`postgres://` and `postgresql://` open PostgreSQL, `sqlite:` SQLite; anything else is a start error.
The password may come from `OPNGW_DATABASE_PASSWORD` instead of the URL (compose secrets). The
minimum server version is PostgreSQL 14 (`GENERATED … AS IDENTITY`, `pg_advisory_xact_lock`,
`ON CONFLICT … WHERE`); the store checks `server_version_num` at start and refuses older servers.

### 2. One store, the `Any` driver behind a small shim

`SqliteStore` becomes `SqlStore` over `sqlx::Any` with both drivers installed;
`pub type SqliteStore = SqlStore;` keeps every existing name, and **no `Store` trait method or
signature changes**. The pool field is a `store::db::Db` (an `AnyPool` plus the engine), and
transactions are `store::db::Tx` instead of `Transaction<'_, Sqlite>`. `Db`, `Tx` and the
connection type implement `sqlx::Executor` themselves and delegate to the `Any` connection after
one rewrite step for PostgreSQL. This is the only place that knows the engine; the query text in
the store modules stays as it is:

| SQLite text in the store | sent to PostgreSQL |
|---|---|
| `?` outside string literals and quoted identifiers | `$1`, `$2`, … in order |
| `LIKE` (keyword) | `ILIKE` (keeps SQLite's case-insensitive matching) |
| `instr(a, b)` | `strpos(a, b)` |
| bound `bool` | bound `BIGINT` 0/1 (the PostgreSQL schema has no `BOOLEAN` columns, §4) |

SQLite receives the text unchanged, so the SQLite engine keeps today's behaviour. The rewrite is a
single pass over the bytes (string literals `'…'`, identifiers `"…"`, comments) and is cached per
static query text.

Everything else is written once in SQL that both engines accept:

- `INSERT OR IGNORE` → `INSERT … ON CONFLICT DO NOTHING`; `INSERT OR REPLACE` → `ON CONFLICT (…) DO
  UPDATE SET …` (SQLite ≥ 3.24 has both).
- scalar `MAX(a, b)`/`MIN(a, b)` → `CASE WHEN a > b THEN a ELSE b END`.
- `SUM(x)` → `CAST(SUM(x) AS BIGINT)` (and `COALESCE` where it was implied).
- `TRUE`/`FALSE` are not used in SQL text; flags are compared with `= 1`/`= 0`.
- `json_*` calls are replaced by Rust-side parsing or by a helper `db.json_text(column, key)`
  returning `json_extract(c, '$.k')` or `(c::jsonb ->> 'k')` — the one per-engine SQL helper.
- `RETURNING` is fine in both (SQLite ≥ 3.35).

Row decoding: the `Any` driver decodes `bool` only from a boolean value, while both schemas store
flags as integers. Rust `bool` fields of `FromRow` structs carry `#[sqlx(try_from = "db::Flag")]`
(`Flag` decodes 0/1 and `true`/`false`), tuple rows use `Flag` directly. `Uuid`/`OffsetDateTime`
were already read as `String` and parsed in Rust; the few exceptions become strings (the compiler
finds them, `Any` has no impl for those types).

The dependency on `AnyArguments.values` (public but `#[doc(hidden)]` in sqlx 0.9) for the bool
rewrite is pinned: the workspace depends on `sqlx = "=0.9.1"` and a unit test covers the rewrite,
so an sqlx upgrade that changes it fails the gate instead of the database.

### 3. Write transactions

`Db::begin_write()` replaces `begin_with("BEGIN IMMEDIATE")` (same call shape, mechanical change):

- SQLite: `BEGIN IMMEDIATE`, as today.
- PostgreSQL: `BEGIN` (READ COMMITTED), then `SELECT pg_advisory_xact_lock(7_421_000_150)` — one
  installation-wide write lock held until commit or rollback.

So the store keeps exactly the single-writer semantics it was written for, across every control
plane instance (ADR-0151) sharing the database. Reads outside write transactions stay concurrent.
The control plane writes a few hundred rows per second at most; a single PostgreSQL write lock is
far from that limit, and finer locks can replace it per table later without touching callers.
Deadlocks between the advisory lock and row locks cannot occur because every writing transaction
takes the advisory lock first; plain statements outside transactions (`execute(&self.pool)`)
stay single-statement and atomic on both engines.

### 4. The PostgreSQL schema: a mirror with the same numbers

`migrations/postgres/` mirrors `migrations/sqlite/` file by file: **same number, same name, same
resulting tables, columns, constraints and indexes**. Type mapping:

| SQLite | PostgreSQL |
|---|---|
| `TEXT` | `TEXT COLLATE "C"` (bytewise ordering and comparison, like SQLite; timestamps and slugs sort the same) |
| `INTEGER` | `BIGINT` |
| `INTEGER PRIMARY KEY [AUTOINCREMENT]` | `BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY` |
| `REAL` | `DOUBLE PRECISION` |
| `BLOB` | `BYTEA` |
| `CHECK (x IN (0, 1))` on flags | unchanged (flags stay `BIGINT`) |

SQLite's table rebuilds (`CREATE TABLE x_new … INSERT … DROP … ALTER … RENAME`) become direct
`ALTER TABLE` statements in PostgreSQL where that is the intent; triggers become PL/pgSQL
functions with the same effect; `PRAGMA` lines are dropped. The first mirror is produced by
`scripts/pg-migrations.py` (a one-shot translator kept in the repository for reference) and then
reviewed by hand; it is a source file like any other from then on, not generated at build time.

`store::db::tests::schemas_match` (run on both engines, §6) compares the final schemas: table and
column names, nullability, primary keys, unique constraints and indexes, read from
`sqlite_master`/`pragma_table_info` and `information_schema`/`pg_indexes`. A migration that
diverges between the engines fails that test.

### 5. Rule for every new migration (from this ADR on)

1. A migration is **a pair**: `migrations/sqlite/NNNN_name.sql` and
   `migrations/postgres/NNNN_name.sql`, same number and name, in the same commit.
2. Both produce the same schema (§4 mapping); the store code stays engine-neutral (§2).
3. `scripts/check.sh` fails when one side of a pair is missing (guard "Migrations: SQLite and
   PostgreSQL pairs"), next to the existing guard against duplicate numbers.
4. Data migrations (`UPDATE … SET`) are written in the portable subset of §2 or once per engine.

The guard is active as soon as `migrations/postgres/` exists, which is the commit that adds the
complete mirror; until then new migrations are SQLite files only and are mirrored by that commit.

### 6. Tests against both engines

- The store's integration tests (`tests/*.rs` that open a store) take their store from
  `common::store()`: SQLite in memory by default, PostgreSQL when `OPNGW_TEST_POSTGRES_URL` is set.
  Every test run against PostgreSQL creates its own database (`opngw_test_<uuid>`) on that server
  and drops it afterwards, so tests stay parallel.
- `scripts/check.sh` runs the Rust tests once as today (SQLite) and the store-facing test binaries
  a second time against PostgreSQL when `OPNGW_TEST_POSTGRES_URL` is set (the dev host sets it to
  its own container `opngw-m6-pg`, PostgreSQL 17). Without the variable the step is skipped with a
  line saying so; the release gate sets it.
- Tests that are SQLite-specific by nature (`VACUUM INTO` backups, upgrade path from old SQLite
  files) stay SQLite-only and say so.

### 7. What stays SQLite-only

`SqlStore::backup` (`VACUUM INTO`) and `opngw-control backup`/`restore` refuse PostgreSQL with a
pointer to `pg_dump`/the provider's backups; the documentation says so. The SQLite engine remains
the default for single-instance installations (ADR-0003) and is not deprecated.

## Consequences

- One store implementation; adding a query means writing portable SQL once.
- SQLite behaviour is unchanged by construction (text passes through, same `BEGIN IMMEDIATE`);
  the cost is the `Any` driver's dynamic dispatch and the loss of `Uuid`/`time` decoding, which the
  store did not use.
- PostgreSQL writes are serialized installation-wide. That is a deliberate trade: correctness of
  the existing read-then-write code over write throughput the control plane does not need.
- Every future migration costs a second file; the guard and the schema comparison keep the two
  from drifting.
- Pinning sqlx to 0.9.1 means sqlx upgrades are deliberate and re-run both engines.

## Addendum 2026-12-06: SQLite under a slow disk

TST answered `500 database is locked` in bursts of 30–60 s. The cause was the host's storage: a
single 4 KiB synchronous write took up to 41 s (IO pressure "full" around 45 % on the Proxmox
pool), so whichever writer held SQLite's write lock stalled and every other writer gave up after
the 5 s busy timeout. The store now makes that rarer and gentler:

- `busy_timeout` is 30 s on every pooled SQLite connection: a stalled writer is slow, not stuck,
  and a wait beats a 500.
- Hot paths do not write when nothing changes. A node token lookup (every request of every
  node) reads first and writes only to promote a rotated token; the 5 s cluster tick
  (ADR-0153 §3) refreshes a connected node's `last_seen_at`/`connected_instance` only when it is
  older than 15 s or names another instance, in one write transaction.
- Transactions that write start with `begin_write` (`BEGIN IMMEDIATE`), never a deferred
  `begin` that upgrades to a write later; deferred `begin` is for read-only snapshots.
- A store that stays busy past the timeout (SQLite `BUSY`/`LOCKED`, PostgreSQL serialization
  failure, deadlock or lock timeout, an exhausted pool) answers `503 busy` with `Retry-After: 2`
  instead of a `500`, so clients know the request is safe to retry.

## Addendum 2026-12-07: slow transactions are logged with their caller

On TST every writer of the control database waited 30 s for the write lock (and failed with
`database is locked`), but no statement of the holder was slow: the time went into a commit
(SQLite in WAL mode writes the frames at commit; a stalling disk blocks it) or between
statements, which statement logging does not show. Every transaction of the store now records
where it was started (`Db::begin_write`, `begin`, `begin_with` take `#[track_caller]`) and logs
`slow transaction: other writers waited for it` with that place, how long it was held and how
long its commit or rollback took when it held the lock for a second or longer, on SQLite and on
PostgreSQL (where write transactions hold the installation-wide advisory lock).

The store's rule stands: no network, object storage or KV I/O inside a transaction, and large
writes in batches of at most 100 rows per transaction.
