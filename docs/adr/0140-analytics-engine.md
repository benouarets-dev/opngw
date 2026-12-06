# ADR-0140: Analytics Engine-like event storage

- **Status:** accepted
- **Date:** 2026-12-06
- **Context:** M30 item "Analytics Engine-like event storage" (the Turnstile and Pub/Sub parts of
  the same ROADMAP line are separate decisions); Cloudflare Workers Analytics Engine as the model:
  the `analytics_engine_datasets` binding, `writeDataPoint`, the SQL API
  (`POST /client/v4/accounts/{account}/analytics_engine/sql`) and its SQL reference; ADR-0122 A3
  (the first, per-application mapping onto SQLite resources), ADR-0090 (KV namespaces and queues
  as databases of the database nodes), ADR-0136 (Pipelines: JSON batches in a bucket, no Parquet
  or Iceberg yet), ADR-0150 (portable control store SQL)

## Context

Analytics Engine stores high-cardinality events written from Workers without waiting
(`env.X.writeDataPoint({blobs, doubles, indexes})`) and answers SQL over them through an HTTP API.
A dataset belongs to the account: every Worker that binds the same dataset writes into the same
table, and `SHOW TABLES` lists them. Data is kept three months.

ADR-0122 A3 mapped each Wrangler dataset onto a SQLite resource of the application, written by the
isolate host. That works for one Worker but not as Analytics Engine: datasets are per application
instead of per account, no SQL API exists, nothing is pruned, and only isolates can write.

## Decision

### 1. Storage: one SQLite database per tenant on the database nodes

Three places were weighed:

| | Control store table | Per-tenant SQLite on a database node | Parquet / Iceberg in a bucket |
|---|---|---|---|
| Write volume | every data point is a write to the control plane's store, which every API request shares | writes go from the runner's bindings proxy straight to the database node, as D1 queries do | needs a batching writer; Pipelines (ADR-0136) writes JSON only, no Parquet yet |
| Tenant isolation | a `tenant_id` column in one shared table | one file per tenant: its own size limit, backup, restore and deletion | a prefix in the tenant's system bucket |
| Query engine | two dialects (SQLite and PostgreSQL stores, ADR-0150) | one dialect: SQLite | none yet (no R2 SQL, no catalog) |
| Reuse | store only | database nodes, tokens, replication, backups, the editor's query path | the Pipelines layout, but the engine is missing |

**Decision:** one SQLite database per tenant, `_analytics_engine`, of kind `sqlite` on the database
nodes. It is created on the first deployment that binds a dataset, like a KV namespace's database
(ADR-0090), and recorded in `analytics_engine_databases` (migration 0160). Its name starts with
`_`, which no API-created or provisioned database can have (slugs), so it never collides with a
tenant's database; the database list and the database API hide it (404), so it cannot be edited,
dropped or deleted by hand. It is deleted with the tenant. Its size limit is
`[analytics_engine] max_bytes` (default 10 GiB).

The table:

```sql
CREATE TABLE IF NOT EXISTS data_points (
  dataset TEXT NOT NULL, timestamp INTEGER NOT NULL,  -- Unix milliseconds
  index1 TEXT NOT NULL DEFAULT '',
  blob1 TEXT … blob20 TEXT,                            -- NULL = not written
  double1 REAL NOT NULL DEFAULT 0 … double20 REAL NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS data_points_time ON data_points (dataset, timestamp);
CREATE INDEX IF NOT EXISTS data_points_index ON data_points (dataset, index1, timestamp);
```

One table for all datasets keeps the SQL translation free of dynamic identifiers and retention a
single statement. `_sample_interval` is not stored: opngw never samples, so it is the constant 1.

Datasets are registered in `analytics_engine_datasets` (migration 0161, `tenant_id`, `name`,
`created_at`) when a deployment binds them, so `SHOW TABLES` and the console list them without
scanning the data. The applications that write a dataset are its bindings
(`environment_bindings` of kind `analytics_engine`, target = the dataset).

### 2. The binding

- **opngw.yaml:** `kind: analytics_engine` with `dataset` (default: the resource's name; 1–64
  characters, letters, digits, `_` and `-`) and the usual `binding`.
- **Wrangler:** `analytics_engine_datasets: [{binding, dataset}]` becomes such a resource (named
  after the dataset). The ADR-0122 A3 mapping (`analytics-<dataset>` SQLite resources and
  `OPNGW_ANALYTICS`) is replaced; existing data in those resources stays where it is.
- **Provisioning:** the tenant's analytics database is linked to the environment
  (`opngw-analytics-engine`) with a token of its own in the secret `opngw-analytics-engine-token`,
  which no component receives. Every binding is an `environment_bindings` row of kind
  `analytics_engine`, target the dataset, address the database node.
- **Runner:** `Binding{kind: "analytics_engine", database_id, token, settings: {"dataset"}}`.
- **Bindings RPC:** `POST /v1/analytics_engine/{name}/write` with `{"data_points": [{"blobs",
  "doubles", "indexes"}]}` (1–250 points) → `204`. The proxy validates every point (§3) and sends
  one batch (`CREATE TABLE IF NOT EXISTS …`, one `INSERT` per point, all values bound) to the
  database node. `OPNGW_BINDINGS` describes it as `{"kind": "analytics_engine", "dataset"}`.
  Blobs and indexes travel as strings; binary values as `{"base64": …}` and are stored as their
  UTF-8 decoding with replacement characters (Cloudflare stores bytes, its SQL shows strings).
- **SDKs** (all six languages): `writeDataPoint` validates synchronously and throws Cloudflare's
  errors; the write itself is fire-and-forget. In isolates, the points of one invocation are sent
  together after the response (`ctx.waitUntil`); in the other languages each call is one request
  on a background task, and failures are logged, never raised.

### 3. Limits and errors as Cloudflare's

| Limit | Value | Error (`TypeError` in isolates) |
|---|---|---|
| blobs | 20 | `writeDataPoint(): Maximum of 20 blobs supported.` |
| cumulative blob size | 16,000 bytes | `writeDataPoint(): Cumulative size of blobs exceeds 16000 bytes).` |
| doubles | 20 | `writeDataPoint(): Maximum of 20 doubles supported.` |
| indexes | 1 | `writeDataPoint(): Maximum of 1 indexes supported.` |
| index size | 96 bytes | `writeDataPoint(): Size of indexes[0] exceeds 96 bytes).` |
| data points per invocation | 250 | further points are dropped with a logged warning (Cloudflare drops them) |

`null` blobs and indexes are allowed (a `NULL` blob, an empty index). Doubles must be numbers.
The proxy repeats every check and answers `400 invalid` with the same message.

### 4. The SQL API

`POST /client/v4/accounts/{tenant}/analytics_engine/sql` and
`POST /api/v1/tenants/{tenant}/analytics_engine/sql`, the body the SQL text (Cloudflare's), needs
`config:read` on the tenant (Cloudflare's "Account Analytics Read"). The text is parsed by a
hand-written parser of Cloudflare's documented subset and translated into SQLite SQL with every
literal bound as a parameter; identifiers are only ever the fixed column names, never user text.

- **Statements:** `SELECT <exprs> [FROM <dataset>] [WHERE] [GROUP BY] [HAVING] [ORDER BY …
  [ASC|DESC]] [LIMIT n|ALL] [OFFSET n] [FORMAT JSON|JSONEachRow|TabSeparated]`, `SHOW TABLES`,
  `SHOW TIMEZONES`, `SHOW TIMEZONE` (`Etc/UTC`). No subqueries, joins, unions or `LIMIT BY`.
- **Columns:** `dataset`, `timestamp`, `index1`, `blob1…20`, `double1…20`, `_sample_interval`.
- **Expressions:** literals (strings, numbers, `true`/`false`, `NULL`, `INTERVAL '<n>' <unit>`),
  `+ - * / %`, comparisons, `AND OR NOT`, `[NOT] IN (…)`, `[NOT] LIKE`, `IS [NOT] NULL`, aliases.
- **Functions:** `count()`, `count(DISTINCT x)`, `sum`, `avg`, `min`, `max` (with `DISTINCT` for
  sum and avg), `countIf`, `sumIf`, `avgIf`, `argMax`, `argMin`, `quantileExactWeighted(q)(x, w)`,
  `quantileWeighted(q, x, w)`, `quantile(q)(x)`; `toStartOfInterval(t, INTERVAL 'n' unit)`,
  `toStartOfMinute|FiveMinutes|TenMinutes|FifteenMinutes|Hour|Day|Week|Month|Year`,
  `toDateTime`, `now()`, `today()`, `toUnixTimestamp`, `toYear`, `toMonth`, `toDayOfMonth`,
  `toDayOfWeek`, `toHour`, `toMinute`, `toSecond`, `toYYYYMM`, `intDiv`, `abs`, `round`,
  `floor`, `ceil`, `lower`, `upper`, `length`, `concat`, `if`. Time zones other than UTC are
  refused.
- **Quantiles** have no SQLite aggregate: the query collects each group's values
  (`json_group_array`) and the control plane computes the exact (weighted) quantile, as
  ClickHouse's `quantileExactWeighted` does. A quantile may be ordered by but not used in `HAVING`
  or inside another expression.
- **Types and output:** the translator types every expression (`String`, `Float64`, `UInt64`,
  `DateTime`) and names it in `meta`. `DateTime` values are printed as `YYYY-MM-DD hh:mm:ss`.
  `FORMAT JSON` (the default) answers `{"meta": [{"name", "type"}], "data": [{…}], "rows",
  "rows_before_limit_at_least"}`, `JSONEachRow` one object per line, `TabSeparated` tab-separated
  lines. 64-bit integers are JSON numbers in `JSON` and strings in `JSONEachRow` as ClickHouse
  prints them (`UInt64` quoted in `JSONEachRow`).
- **Limits:** 10,000 rows per answer (more need `LIMIT`/`OFFSET`), 30 s, 64 KiB of SQL.
- **Errors:** Cloudflare's SQL API answers a failed query with status 4xx/5xx and the message as
  plain text; opngw does the same (`422` for a query it does not understand or a missing
  dataset, `400` for an empty body, `403`/`404` for access, `504` for a timeout), the message
  naming the position (`… at position 17`).
- **Paging in the console:** the console sends the same SQL with a `LIMIT`/`OFFSET` of its own
  page when the query has none (opngw API `?page=&per_page=`).

### 5. Retention

Cloudflare keeps data three months. `[analytics_engine] retention_days` (default 92, 1–3650)
sets it per installation. The control plane's background jobs (the `jobs` lease holder,
ADR-0151) delete older points every hour from every tenant's analytics database in steps of
50,000 rows (`DELETE … WHERE rowid IN (SELECT rowid … LIMIT 50000)`), so the database node is
never blocked for long. No per-tenant setting in this version.

### 6. Console and local development

- Console: Analytics → Datasets (the tenant's datasets with the applications that write them,
  paged), a dataset page and a SQL page (query box, results table, paged with `page`/`per_page`).
- `opngw dev`: the SDKs' dev runtimes store points in their `state.sqlite` in the same table and
  answer the write route; they do not serve the SQL API (it is the control plane's).

## Consequences

- One more system database per tenant that writes Analytics Engine data; its size counts against
  the database node, not the tenant's database quota.
- High write rates go to the database node of the tenant's analytics database; the control plane
  sees only queries and the hourly pruning.
- The dialect is a documented subset: queries Cloudflare accepts with functions outside the list
  are refused with a message naming the function.
- Deviations from Cloudflare: no sampling (`_sample_interval` is always 1), UTC only, quantile
  functions only in the select list and `ORDER BY`, binary blobs stored as text, data points of
  an invocation beyond 250 dropped as Cloudflare does but logged, no `topK`, `first_value` and
  `last_value` in the first version.
