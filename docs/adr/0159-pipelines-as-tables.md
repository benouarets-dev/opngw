# ADR-0159: Pipelines as tables: streams, sinks, an Iceberg REST catalog and SQL

- **Status:** accepted
- **Date:** 2026-12-07
- **Context:** v0.2.0, ROADMAP M23 ("Pipelines as tables"); ADR-0136 §1 and its addendum
  (Pipelines of a Workers project: a hidden queue, gzip NDJSON files under
  `<pipeline>/dt=…/hr=…/`), ADR-0105 (the control plane reads and writes a tenant's buckets with
  its console key), ADR-0131 §4 (Cloudflare-shaped APIs under `/client/v4/accounts/{tenant}`),
  ADR-0140 (Analytics Engine: a SQL API, control store write volume), ADR-0150 (store rules),
  ADR-0151 (background jobs on the lease holder); Cloudflare Pipelines (streams, sinks and
  pipelines of the `pipelines/v1` API, the HTTP ingest endpoint), R2 Data Catalog (now "Basin
  Catalog", an Apache Iceberg REST catalog per bucket) and R2 SQL (now "Basin SQL")

## Context

ADR-0136 maps Wrangler's `pipelines` binding onto a queue per pipeline that the Worker drains
into gzip NDJSON files. Cloudflare's current Pipelines are account objects instead: a **stream**
receives records (HTTP ingest endpoint, Worker binding), a **sink** describes where files go
(an R2 bucket as JSON or Parquet, or an Iceberg table of R2 Data Catalog), and a **pipeline**
connects them with SQL (`INSERT INTO sink SELECT … FROM stream`). R2 Data Catalog serves the
Iceberg REST catalog that Spark, PyIceberg, DuckDB, Trino or Snowflake use, and R2 SQL queries
those tables over HTTP. Wrangler (`wrangler pipelines streams|sinks|pipelines …`,
`wrangler r2 bucket catalog …`, `wrangler r2 sql query`) and Cloudflare's SDKs speak these APIs.
None of it exists in opngw; everything needed underneath does: tenant buckets the control plane
reads and writes (ADR-0105), background jobs, a store.

## Decision

### 1. Streams, sinks and pipelines are tenant objects of the control store

- **Tables** (migration 0190): `pipeline_streams`, `pipeline_sinks`, `pipeline_pipelines` (id,
  tenant, name, the definition as JSON, timestamps, a version); names unique per tenant. Ids are
  32 lower-case hex digits (a UUIDv7 without dashes), as Cloudflare's.
- **API** in Cloudflare's paths and envelope (`{"result", "success", "errors", "messages"}`,
  lists with `result_info` and `page`/`per_page`), under `/api/v1/tenants/{tenant}/pipelines/v1`
  and `/client/v4/accounts/{tenant}/pipelines/v1` (so Wrangler works with
  `CLOUDFLARE_API_BASE_URL`): `streams`, `sinks` and `pipelines` (list, create, get, delete;
  lists filter by `name`), `validate_sql`. Reading needs `config:read`, changing `config:write`;
  changes are audited. A stream or sink a pipeline uses cannot be deleted (`409`), as on
  Cloudflare. Definitions do not change after creation (Cloudflare's PATCH of a stream's `http`
  and `worker_binding` is the one exception and is kept).
- **Names** are SQL identifiers (`[A-Za-z_][A-Za-z0-9_]*`, at most 128 characters): pipelines
  name streams and sinks in SQL.
- **Schemas** take Cloudflare's field types: `bool`, `int32`, `int64`, `uint32`, `uint64`,
  `float32`, `float64`, `decimal128` (`precision`, `scale`), `string`, `timestamp` (`unit`),
  `json`, `binary`/`bytes`, `list` (`items`), `struct` (`fields`), each with `required`.
  `sql_name` and `metadata_key` are kept and not used. A stream without a schema is
  **unstructured**: each record becomes one `value` column of type `json`.
- **Not in this version:** Worker bindings to a stream (`pipelines: [{ binding, stream }]`; the
  `pipeline` form stays ADR-0136's per-project queue), `basin_catalog` sinks under that name
  (`r2_data_catalog` is the same thing), schema inference (`inferred`), Parquet input formats.

### 2. The HTTP ingest endpoint

- `POST {endpoint}` with a JSON array of objects (`Content-Type: application/json`), at most
  5 MiB per request. The stream's `endpoint` is
  `<tenant origin>/api/v1/pipelines/streams/<stream id>/ingest` on the management API's
  listener (no Cloudflare credential is needed to reach it; the stream decides, below).
- `http.enabled: false` answers `404`. `http.authentication: true` needs
  `Authorization: Bearer <token>`: a management token of the tenant with the new scope
  `pipelines:send` (Cloudflare's "Pipelines Send") or `config:write`, or a person with
  `config:write`. `http.cors.origins` answers preflights and sets
  `Access-Control-Allow-Origin` for those origins (`*` allowed).
- Records are checked against the stream's schema and normalised (integers in range, floats,
  strings, timestamps from RFC 3339 or numbers in the field's unit, `binary` as base64, missing
  optional fields as `null`, unknown fields dropped). **Invalid records are accepted and dropped**
  as on Cloudflare; the answer is `200 {"success": true, "result": {"committed": <valid
  records>}}`. A body that is not a JSON array answers `400`.
- **Durability before the answer:** the valid records are written as one staged object per
  pipeline that reads the stream, `__pipelines/<pipeline id>/incoming/<ms>-<uuidv7>.ndjson`, into
  that pipeline's sink bucket before `200` is sent. A stream no pipeline reads accepts and drops
  records (there is nowhere to keep them). The control store sees no write per request (the
  reason ADR-0140 kept data points out of it).

### 3. Pipelines: SQL over each batch on SQLite

- `sql` is `INSERT INTO <sink> SELECT … FROM <stream> …`; the `SELECT` (with `WHERE`,
  expressions, `CASE`, functions, `GROUP BY` within one batch) runs on **SQLite**, in process,
  with rusqlite on the libsqlite3-sys sqlx already links (no new engine, pure-Rust rule kept as
  for the store itself). Cloudflare's pipelines run DataFusion's dialect; ordinary projections
  and filters read the same, dialect differences are documented.
- At roll time (§4) the staged records are loaded into a temporary in-memory table named after
  the stream, whose column types carry the field types (`"INTEGER int64"`, `"TEXT string"`, …;
  timestamps as integers in the field's unit, `json`/`list`/`struct` as JSON text, `binary` as
  blobs). The statement must be one read-only statement; `ATTACH` is impossible
  (`SQLITE_LIMIT_ATTACHED` 0), a progress handler stops it after 30 s.
- **Output types:** the sink's schema when it has one (each output row is checked against it as
  at ingest, invalid rows are dropped and counted); otherwise a column that is a stream column
  keeps its type, a computed column takes the type of its first non-null value (`int64`,
  `float64`, `string`, `binary`; `string` when all are null).
- `validate_sql` and pipeline creation prepare the statement against an empty table: errors
  answer `400` with SQLite's message; the answer names the stream and sink as `tables`.
- A pipeline's `status` is `running`; a roll that keeps failing sets `failure_reason` (the last
  error) and `status: "failed"` until a roll succeeds again.

### 4. Rolling files into the sink

- A background job (ADR-0151's lease holder, every 5 s) looks at each pipeline's staged objects
  (a listing of its `incoming/` prefix in key order). It **rolls** when the oldest is older than
  the sink's `rolling_policy.interval_seconds` (default 300, at least 1) or the staged bytes reach
  `file_size_bytes`. One roll takes staged objects in key order up to 64 MiB or 1,000 objects,
  runs the SQL, writes one file and then deletes the staged objects.
- **Keys of `r2` sinks:** `<path>/<partition>/<prefix><first staged name><suffix>.<ext>`, the
  partition from `partitioning.time_pattern` (default `year=%Y/month=%m/day=%d`; `%Y %m %d %H
  %M %S` in UTC of the first staged record) and the extension `.json`, `.json.gz` or
  `.parquet`. The key depends only on the first staged object: a roll repeated after a crash
  between the write and the deletes rewrites the same object with the same or more records, so
  a file does not appear twice; delivery is at least once (as ADR-0136).
- **Formats:** `json` (NDJSON, `compression` `uncompressed` or `gzip`) and `parquet` with the
  `parquet` and `arrow` crates (Apache-2.0): `compression` `uncompressed`, `snappy`,
  `gzip` (miniz_oxide), `lz4` (LZ4_RAW, lz4_flex) or **`zstd`** (Wrangler's default, also the
  default here). zstd goes through the parquet crate's `zstd` feature (zstd-sys, the C
  reference library, built by `cc` like libsqlite3-sys; checked for aarch64-gnu and x86_64-musl
  as well): an exception to the pure-Rust rule, as for SQLite, because the format's default codec
  is zstd and R2 SQL must read what other Iceberg writers (PyIceberg, Spark) write with it.
  `r2_data_catalog` sinks write the sink's Parquet codec (default zstd). `row_group_bytes` bounds row groups (estimated from the batch's size).
- **Buckets** are the tenant's own (`config.bucket` must name one); `account_id`,
  `credentials` and `token` of the sink config are accepted and not stored: the control plane
  writes with the tenant's console key (ADR-0105) and never answers secrets.

### 5. An Iceberg REST catalog per bucket (R2 Data Catalog)

- **Enabling:** `POST /client/v4/accounts/{tenant}/r2-catalog/{bucket}/enable` (and
  `basin-catalog`, and the same under `/api/v1/tenants/{tenant}`), `GET …/r2-catalog/{bucket}`,
  `POST …/disable`, `GET …/r2-catalog` (list). The catalog is a row of `pipeline_catalogs`
  (bucket, warehouse id). Its warehouse name is `<tenant id without dashes>_<bucket>` (Wrangler
  splits it at the first `_`), its URI `<tenant origin>/api/v1/tenants/<tenant>/iceberg/<bucket>`
  (below `/tenants/<tenant>`, where management tokens of the tenant reach).
  Disabling keeps the files and forgets the tables; a purging drop removes files only below the
  catalog's own `__r2_data_catalog/<warehouse id>/`.
- **The REST catalog** implements the Iceberg REST catalog specification's core:
  `GET /v1/config`, namespaces (list, create, load, exists, drop when empty, properties),
  tables (list, create, load, exists, drop with or without purge, rename, commit with every
  requirement and the table-metadata updates of format v2, register), `POST …/metrics` (`204`).
  Authentication is a `Bearer` management token (PyIceberg's `token`): `config:read` to read,
  `config:write` to change. Namespaces and tables are rows of `pipeline_catalog_namespaces` and
  `pipeline_catalog_tables`; a commit writes the next `metadata/<n>-<uuid>.metadata.json` and
  swaps the table's `metadata_location` only if it is still the one the commit started from
  (optimistic, as every Iceberg catalog).
- **Layout:** as Cloudflare's, `__r2_data_catalog/<warehouse id>/<table uuid>/{data,metadata}/`
  in the bucket.
- **Storage credentials:** `X-Iceberg-Access-Delegation: vended-credentials` (and every load)
  answers `config` with `s3.endpoint` (`[hosting] storage_endpoint`), `s3.region` `auto`,
  `s3.path-style-access` and an access key of the tenant limited to the catalog's bucket,
  created on enabling (write access) and kept sealed in the vault; a reading token gets the same
  key: object storage keys have no per-prefix rights, and the bucket is the tenant's own.
- **`r2_data_catalog` sinks** name `namespace` (default `default`) and `table_name`; creating
  the first roll creates the namespace and the table from the output schema when they do not
  exist (unpartitioned, field ids depth first from 1, unsigned integers as `long`, timestamps as
  `timestamptz` in microseconds). A table that exists must be unpartitioned and have a column of
  a written type for each output column it receives (by name). Each roll writes one Parquet data
  file (the sink's codec, default zstd) with the table's field ids and commits an append snapshot: a manifest and a
  manifest list in Avro (`apache-avro`, Apache-2.0, pure Rust, default features off: null and
  deflate codecs; manifests written by others with snappy are refused) carrying Iceberg's
  manifest schemas with their field ids, and the next metadata file. The snapshot's summary
  carries `opngw.pipeline-batch=<first staged name>`; a repeated roll whose batch is already the
  current snapshot's skips the commit.

### 6. SQL over the tables (R2 SQL)

- `POST /api/v1/accounts/{tenant}/r2-sql/query/{bucket}` (R2 SQL's own path; tokens reach it
  like `/tenants/{tenant}`), also below `/api/v1/tenants/{tenant}` and
  `/client/v4/accounts/{tenant}`, and `basin-sql` for `r2-sql`; the body
  `{"query", "warehouse"}`, the answer Wrangler prints: `{"success", "errors", "messages",
  "result": {"request_id", "schema": [{"name", "type"}], "rows": [{…}], "metrics":
  {"r2_requests_count", "files_scanned", "bytes_scanned"}}}`. Needs `config:read`.
- `SHOW DATABASES`/`SHOW NAMESPACES`, `SHOW TABLES IN <ns>` and `DESCRIBE <ns>.<table>` are
  answered from the catalog. Every other statement runs on SQLite as in §3: each
  `<namespace>.<table>` the query names after `FROM`, `JOIN` or a comma of a `FROM` list
  (one-level namespaces whose names are SQL identifiers) is loaded from the
  current snapshot's data files (Parquet through arrow) into an attached temporary database named
  after the namespace, then the query runs read-only with the same guards. Joins, subqueries,
  CTEs, set operations, window functions and aggregates come with SQLite; DataFusion-only syntax
  (`ILIKE`, `::`, `QUALIFY`, `DISTINCT ON`, `GROUPING SETS`, struct field access) is not
  translated and fails with SQLite's message (`400`).
- **Limits:** without a `LIMIT` of its own at the top level, 500 rows (Cloudflare's default);
  at most 10,000 rows; at most 256 MiB of data files and 2,000,000 rows read per query (`413`
  beyond); 30 s. Delete files (Iceberg v2 row deletes) are not applied: a table with delete
  files answers `422`.
- Data is read by the control plane per query; there is no file pruning beyond reading only the
  tables the query names. A real columnar engine (DataFusion is pure Rust) would scale further
  but adds a large dependency tree and build time; SQLite keeps the build and matches the sizes
  self-hosted pipelines produce. Revisit when a table outgrows the limits.

## Consequences

- Wrangler's `pipelines streams|sinks|pipelines`, `r2 bucket catalog` and `r2 sql` commands and
  Iceberg clients (PyIceberg, Spark, DuckDB, Trino) work against opngw with another base URL.
- Ingest costs one object write per pipeline and request; files roll at the sink's interval.
- New dependencies in opngw-control: `parquet`, `arrow-array`, `arrow-schema`, `arrow-json`
  and `apache-avro` (Apache-2.0) and `rusqlite` (MIT, same libsqlite3-sys as sqlx); no C beyond
  SQLite.
- The existing per-project pipelines of ADR-0136 are unchanged (JSON files of the Worker).
- Lands in three steps, each a ROADMAP sub-item: streams/sinks/pipelines with ingest and
  JSON/Parquet files (§1–§4); the catalog and `r2_data_catalog` sinks (§5); SQL (§6).
