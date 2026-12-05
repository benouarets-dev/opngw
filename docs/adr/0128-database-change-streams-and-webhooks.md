# ADR-0128: Database change streams and database webhooks

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M31 items "Database change streams (PostgreSQL logical replication, SQLite update
  hooks)" and "Database webhooks into workflows or Queues"; ADR-0064 to ADR-0067 (SQLite engine,
  database nodes, backups), ADR-0068 (PostgreSQL resources), ADR-0083 (bindings, database
  editor, runner call `Queries`), ADR-0087 and ADR-0091 (workflows), ADR-0090 (Queues),
  ADR-0125 (SQLite read replicas, bookmarks), ADR-0126 (opngw's PostgreSQL image); Supabase
  Realtime's `postgres_changes` and Supabase Database Webhooks as the model for the events,
  Cloudflare D1 for the SQLite side (it has no change stream)

## Context

Applications want to react to what changes in their database without polling it: send a mail
when an order is inserted, rebuild a search index when a row changes, keep an audit trail.
Supabase offers two products for this on PostgreSQL: Realtime's `postgres_changes` (a logical
replication slot read by the Realtime server and pushed to subscribed browsers) and Database
Webhooks (a trigger that sends an HTTP request per row). opngw has the pieces to deliver such
events durably — Queues (ADR-0090) and workflows (ADR-0087, ADR-0091) are at-least-once, retry
and keep history — but nothing that produces them.

What the two engines offer:

- **SQLite** (opngw-database, pinned by the agent at v0.1.0): SQLite's update hook
  (`sqlite3_update_hook`) gives only the table and the rowid, fires before the commit (a rolled
  back write would already have been reported) and lives in the engine process: using it means a
  new engine release and agent release. ADR-0125's WAL frames and bookmarks describe pages, not
  rows: a page image says nothing about which row of which table changed without decoding SQLite's
  b-tree format, and the replication endpoints are not in the engine tag the agent builds with.
  **Triggers** need no engine change: the engine's authorizer allows persistent triggers (only
  temporary ones are refused), they run in the writing transaction (a rolled back write leaves
  nothing), and the control plane already reaches every database through the query API with its
  own token (ADR-0083).
- **PostgreSQL** has logical decoding: a replication slot keeps the WAL from its position on and
  an output plugin turns it into row changes, in commit order, without touching the writing
  transactions. Three plugins are candidates: `pgoutput` needs a publication, and a publication
  `FOR ALL TABLES` makes every `UPDATE` and `DELETE` on a table without a replica identity (no
  primary key) fail — an application's write would break because change streams are on;
  `wal2json` is in neither the official image nor opngw's (ADR-0126); `test_decoding` ships with
  PostgreSQL's contrib modules in every image opngw runs, needs no publication and prints each
  change as text with column names, types and values.

## Decision

### 1. Enabling: `changes` on the database resource

```yaml
resources:
  db:
    kind: postgres              # or kind: sqlite
    changes:
      tables: [orders, customers]   # optional; default every table
      retention: 1d                 # optional; 1h–7d, default 1d
      webhooks:                     # §6
        - name: new-orders
          tables: [orders]
          events: [insert]
          queue: order-events
  order-events: { kind: queue }
```

- `changes: true` is `changes: {}`. Allowed on `kind: sqlite` resources and on `kind: postgres`
  resources that opngw runs for the environment (not `provider: external`, not a `database:`
  binding of a standalone database); refused elsewhere with a hint.
- `tables` (at most 100): SQLite table names; PostgreSQL `schema.table` or `table` (= `public.table`).
  Unknown tables are not an error (they may be created by a later migration). Tables whose name
  starts with `opngw_` or `sqlite_`, SQLite's virtual and shadow tables, and PostgreSQL's system
  schemas and schemas starting with `opngw_` (vector indexes, ADR-0126) are never captured.
- Every environment of the application has its own stream (previews included); branches
  (ADR-0120) start without pending events.

### 2. Events

Every change of a captured table is one event, JSON in UTF-8, with Supabase's Database Webhooks
names:

```json
{
  "id": "db:0000000000000042",
  "cursor": "0000000000000042",
  "database": "db",
  "engine": "sqlite",
  "type": "UPDATE",
  "schema": "main",
  "table": "orders",
  "commit_timestamp": "2026-12-05T10:00:00.123Z",
  "primary_key": { "id": 42 },
  "record": { "id": 42, "status": "paid", "total": 1200 },
  "old_record": { "id": 42 }
}
```

- `type`: `INSERT`, `UPDATE`, `DELETE`, or `TRUNCATE` (PostgreSQL only; `primary_key`,
  `record` and `old_record` are null).
- **`cursor`** orders the events of one stream: compared as strings, a larger cursor is a later
  event. SQLite: the change log's sequence number in 16 lowercase hex digits; PostgreSQL: the
  transaction's commit LSN (16 hex digits) and the change's position in it (8 hex digits),
  `<lsn>-<n>`. Clients treat it as opaque. `id` is `<resource>:<cursor>`, unique per environment.
- **`record`** is the row after the change (null for `DELETE`). **`old_record`** has the
  primary key columns before the change for `UPDATE` and `DELETE` (null for `INSERT`), as
  PostgreSQL's default replica identity gives them; a PostgreSQL table with `REPLICA IDENTITY
  FULL` gets the whole old row, as on Supabase. **`primary_key`** has the primary key columns of
  the row (from `old_record` for `DELETE`); null for a table without one (PostgreSQL then gives
  no `old_record` either).
- **SQLite's `record` is read, not captured**: the trigger records the table, the operation and
  the primary key (§3); the control plane reads the row when it reads the event, usually within
  seconds. A row changed again meanwhile shows its newer state; a row deleted meanwhile has
  `record: null`. PostgreSQL's `record` is the row as committed.
- **Values** as the database editor and the bindings RPC give them (ADR-0083): `null`, booleans,
  numbers, integers outside ±(2^53 − 1) and PostgreSQL's `int8` and `numeric` as decimal
  strings, `json`/`jsonb` as JSON, SQLite blobs as `{"blob": "<base64>"}`, everything else as
  text (PostgreSQL's text format). PostgreSQL columns stored out of line (TOAST) that an
  `UPDATE` did not change are left out of `record`, as logical decoding does not carry them.
- **Size:** an event is at most 64 KiB; a larger one keeps everything but `record` and
  `old_record`, which become null, and gets `"too_large": true`.

### 3. SQLite: triggers into a change log

- The control plane creates, through the query API with its token, a table
  `opngw_changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, tbl TEXT NOT NULL,
  op TEXT NOT NULL, pk TEXT, old_pk TEXT)` and per captured table three triggers
  `opngw_changes_<table>_insert|update|delete` (`AFTER … FOR EACH ROW`) that insert the table,
  the operation, the time in milliseconds and the primary key as a JSON object (`json_object`
  over `NEW`/`OLD` of the key columns; the `rowid` for a table without a primary key; blob keys as
  hex). The triggers run in the writing transaction: a rolled back write records nothing, a
  committed one always does, and the order of `seq` is the commit order (one writer).
- **Only key columns:** a trigger that names a column makes SQLite refuse `ALTER TABLE … DROP
  COLUMN` of that column ("error in trigger"), so a trigger with every column would break an
  application's migrations. Primary key columns cannot be dropped, and renames rewrite the
  triggers. Hence the row is read later (§2).
- **Keeping triggers current:** every pass reads the schema's tables and the log's triggers
  (`sqlite_schema`, `pragma_table_list`, `pragma_table_info`; names, types and the length of each
  table's SQL) and rewrites the triggers in one transaction when that changed: a new table is
  captured from the pass after its creation (writes in between are not), a dropped table's
  triggers go with it. `trusted_schema` is off on database nodes; `json_object`, `hex`, `iif`,
  `typeof` and `unixepoch` are innocuous built-ins and work in triggers.
- Writes, `changes` and `last_row_id` of the application's statements are unchanged (trigger
  writes do not count); each captured write costs one extra row in the same transaction. The
  log is part of the database file, its size and its backups; the triggers and the table are
  visible to the application and the editor, like the queue database's tables.

### 4. PostgreSQL: logical decoding through a slot

- **Every instance opngw runs** starts with `wal_level=logical` (it was `replica`; archiving
  and point-in-time recovery work unchanged) and `max_slot_wal_keep_size=1GB`, and its start
  script creates, as the superuser, a role `<database>_changes` with `LOGIN REPLICATION` and
  `CONNECT` on the database and nothing else. It has no password: only the container's loopback
  trusts it, which the runner's `Queries` call uses (ADR-0083). The script changes for every
  instance, so each restarts once at its next deployment; standalone databases (ADR-0081) get
  the same.
- **The slot** `opngw_changes` (plugin `test_decoding`) is created by the control plane as that
  role through `Queries` when `changes` is on, and dropped when it is turned off (the next pass
  of the deployment without it). A slot exists only while a stream needs it, so nothing holds
  WAL for a database without changes; `wal_level=logical` for every instance means turning the
  stream on and off never needs a restart, and a slot never keeps an instance from starting (a
  server refuses to start with a logical slot and a lower `wal_level`).
- **Reading:** `pg_logical_slot_peek_changes` (nothing is consumed by reading) with
  `include-timestamp` and `skip-empty-xacts`, numbered and grouped by transaction in the same
  statement, filtered to changes after the cursor and limited to 500 per request. The control
  plane parses the text (`table <schema>.<table>: <OP>: <column>[<type>]:<value> …`, with
  `old-key:` and `new-tuple:` for updates) and turns values into JSON by type (§2). Primary keys
  come from `pg_index` (one query per pass when a table is new to the stream).
- **Advancing:** `pg_replication_slot_advance` to the commit LSN of the newest transaction every
  webhook has delivered in full (§5), plus one, so the WAL before it can be removed. A transaction
  larger than one read is read again from its start in the next request and filtered by the
  cursor.
- **Lost slots:** a slot that fell more than 1 GiB behind is invalidated by PostgreSQL rather
  than filling the instance's volume. The control plane then drops and recreates it, records the
  gap in the stream's state (`status: "reset"`, `reset_at`) and continues: events between are
  lost, the webhooks' cursors stay valid (later LSNs are larger).

### 5. The pump in the control plane

- The hosting loop (every 2 s) looks at every live deployment with `changes`. Per stream one
  task at a time, under a lease in the control plane's database (`database_change_streams`,
  migration 0150: 30 s, renewed while a pass keeps delivering), so several control planes never
  read one stream together. SQLite streams are looked at every 2 s, PostgreSQL streams every 5 s
  (a statement through the runner).
- A pass: keep the capture current (§3, §4), read up to 500 events after the oldest webhook
  cursor, deliver them (§6), trim the source, record the state: `status` (`starting`,
  `active`, `reset`, `error`), the newest cursor seen (`head`), the events pending in the source
  and the oldest one's time, the last error.
- **Trimming:** an event stays in the source until every webhook delivered it, and at most the
  stream's `retention`; without webhooks events stay for the retention, for the API (§7). SQLite
  deletes from `opngw_changes`; PostgreSQL advances the slot. Events a webhook has not
  delivered when they leave the source are counted as `dropped` for it.
- **Latency:** an event is read at the latest one pass (2 s SQLite, 5 s PostgreSQL) after its
  commit, plus the time the previous pass of the stream took. While webhooks still have events
  after a read, the pass reads again at once (up to 5 minutes, as a queue's delivery task).

### 6. Database webhooks

```yaml
changes:
  webhooks:
    - name: new-orders            # [a-z0-9-], at most 40 characters, unique per resource
      tables: [orders]            # optional; default every captured table
      events: [insert, update]    # optional; insert, update, delete, truncate; default all
      queue: order-events         # a kind: queue resource of the manifest
    - name: audit
      workflow: audit             # or a kind: workflow component of the manifest
```

- At most 10 webhooks per resource; exactly one of `queue` and `workflow`; the tables of a
  webhook must be captured (`changes.tables`, when given, must list them).
- **Each webhook has its own cursor** (`database_webhooks`, migration 0151): its deliveries
  never wait for another webhook's target, and a webhook that failed does not receive again what
  it already got.
- **Delivery to a queue:** one message per matching event, at most 100 per batch, JSON
  (`content_type: json`) with the event as its body plus `"webhook": "<name>"`, written into the
  environment's queue database like a send (ADR-0090: 128 KiB per message, the queue's
  `delivery_delay`, the dispatcher is signalled). The message id is
  `chg-<resource>-<webhook>-<cursor>` and the insert ignores an id that is still in the queue,
  so a batch sent again after a failure adds no duplicates while the first copy waits.
- **Delivery to a workflow:** one instance per matching event, with the event as its `params`
  and the instance id `<webhook>-<cursor>` (ADR-0091's ids: at most 100 characters of
  `A–Z a–z 0–9 _ -`); an id that exists counts as delivered, so a retried batch never starts an
  instance twice.
- **At least once, in order.** The cursor of a webhook moves past a batch (matching events and
  the ones the filter skipped) only after every matching event of it was written to its
  target. A failure — the queue database not reachable, the workflow missing from the live
  deployment, the target refusing — retries the same batch after 1 s, doubling up to 5 minutes,
  for as long as the events stay in the source (the retention); then they count as dropped.
  Consumers that cannot tolerate a duplicate use the event's `id` (ADR-0090's consumers already
  see at-least-once deliveries).
- **History:** every batch is recorded (`database_webhook_deliveries`, migration 0151; the 100
  newest per webhook: time, events, status `delivered` / `failed` / `dropped`, the first and last
  cursor, duration, error ≤ 4 KiB).
- A webhook removed from the manifest loses its cursor and history with the next pass; one
  added starts at the stream's newest event (it does not replay what was pending before).

### 7. Tenant API

Under `/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}`, in the OpenAPI
document:

- `GET …/changes` (`config:read`) → `{"streams": [{"resource", "engine", "tables", "retention_seconds",
  "status", "error", "reset_at", "head", "pending", "oldest_pending_at", "updated_at",
  "webhooks": [{"name", "queue" | "workflow", "tables", "events", "cursor", "delivered",
  "dropped", "attempts", "next_attempt_at", "last_error", "last_delivery_at"}]}]}`; resources
  with `changes` in the live deployment, `status: "starting"` before the first pass.
- `GET …/changes/{resource}/events?after=&limit=` (`config:read`, limit 1–100, default 50) →
  `{"events": […], "cursor": <the last event's cursor while more follow, else null>}`: the
  events still in the source (§5), oldest first — the stream for tools, resumable with the
  cursor while events are retained. Reading never consumes anything.
- `GET …/changes/{resource}/webhooks/{webhook}/deliveries?before=&limit=` (`config:read`) →
  the history, newest first.
- `POST …/changes/{resource}/webhooks/{webhook}/retry` (`config:deploy`, audited
  `application.changes.retry`) → `204`: a failing webhook tries again at the next pass instead of
  waiting for its backoff.
- Errors: `404 not_found` (no such environment, resource with `changes` or webhook),
  `409 not_running` (the database is not running), `502 unavailable` (database node or runner
  not reached).

### 8. Applications and SDKs

- Applications consume a stream through a webhook: into a Queue (push consumer, or pull for
  long-running workers) or a workflow. No new binding: the event is a queue message body or a
  workflow's `params`.
- The SDKs add the event's type and a parser in all four languages (parity feature
  `database-changes`): TypeScript `DatabaseChange` and `parseDatabaseChange(body)`, Go
  `DatabaseChange` and `ParseDatabaseChange`, Python `DatabaseChange` and
  `parse_database_change`, Rust `DatabaseChange` and `DatabaseChange::parse`.

### 9. Not in this step

- Pushing events to browsers over WebSockets with row-level security checks per subscriber
  (Supabase Realtime): it needs the claims of ADR-0129 and Realtime's connections (M27).
- Row filters on webhooks (`filter: status=eq.paid`), a per-webhook batch size, HTTP endpoints
  as targets (an application forwards from a workflow).
- Streams of standalone PostgreSQL databases (ADR-0081) and of KV and queue databases;
  console views.

## Consequences

- No engine release: SQLite streams run on every database node, PostgreSQL streams on every image
  opngw runs (the official one included).
- Every PostgreSQL instance restarts once at its next deployment (the new start script) and writes
  slightly more WAL (`wal_level=logical`); a stream's slot holds up to 1 GiB of WAL while its
  webhooks fail or the control plane is down, counted against the instance's volume.
- A captured SQLite write costs one more row in its transaction; the log is visible in the
  database (`opngw_changes`) and in its size.
- SQLite events carry the row as read shortly after the commit, PostgreSQL events the committed
  row: the difference is documented, and code that needs the exact old values uses PostgreSQL
  with `REPLICA IDENTITY FULL`.
- A new SQLite table is captured from the pass after its creation; writes in its first seconds
  are not. Migrations that create a table and fill it at once should not rely on its events.
