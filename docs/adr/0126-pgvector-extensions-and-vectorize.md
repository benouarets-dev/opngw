# ADR-0126: pgvector, the extensions allow-list and a Vectorize-compatible binding

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M31 items "pgvector: vector columns and HNSW/IVFFlat indexes, typed in Strata",
  "A Vectorize-compatible binding on pgvector" and "Extensions allow-list (PostGIS, pg_trgm, …)
  through the manifest"; ADR-0068 (PostgreSQL resources), ADR-0081 (standalone databases),
  ADR-0083 (bindings, bindings RPC), ADR-0106 (minor upgrades of instances), ADR-0120 (branches),
  ADR-0121 §11 (PostgreSQL from isolates), ADR-0122 (Workers projects, `unsupported_binding`
  `vectorize`); Cloudflare Vectorize (V2) as the model for the binding

## Context

opngw's PostgreSQL instances run the official `postgres:<major>-alpine` image. It ships the
contrib modules (`pg_trgm`, `citext`, `hstore`, …) but neither pgvector nor PostGIS, and nothing
in `opngw.yaml` creates an extension: the owner role is no superuser, so an application can only
create the few extensions PostgreSQL marks as trusted. Strata already types `vector(n)` columns
(`number[]` in TypeScript, `[]float32` in Go) and has the three pgvector distance operators in
TypeScript, but no typed way to declare HNSW or IVFFlat indexes and nothing on the Go side.

Workers projects that use Vectorize are refused today (ADR-0122: `unsupported_binding`). opngw's
answer to vector search is pgvector (no own vector engine, no GPU inference: ROADMAP M30), so a
Vectorize-compatible binding has to sit on PostgreSQL.

## Decision

### 1. opngw's PostgreSQL image

- **opngw builds its own image per major version**, `<registry>/postgres:<major>-<release>` (for
  example `ghcr.io/benouarets-dev/opngw/postgres:18-0.1.10`, plus a floating `:<major>`), in the
  release workflow next to the other images (`deploy/postgres/Dockerfile`, `ARG PG_MAJOR`,
  linux/amd64 and linux/arm64).
- **Based on `postgres:<major>-alpine`**, the image instances run today: same musl C library,
  same locale behaviour and data format, so an existing instance moves to it through an ordinary
  minor upgrade (ADR-0106: backup first, roll back on failure). A Debian base (PGDG packages)
  would be simpler to build but changes collation behaviour under existing text indexes, which
  corrupts them silently.
- **Added:** pgvector **0.8.7** and PostGIS **3.6.4** (the mature 3.6 branch; 3.7.0 is a month
  old), both built from pinned, checksummed source tarballs in a build stage; the final stage
  copies only the installed files and the runtime libraries (GEOS, PROJ, json-c, libxml2,
  protobuf-c). PostGIS is built **without raster** (no GDAL: no out-of-database raster files, a
  large attack surface and image size), without SFCGAL and without the tiger geocoder. The
  contrib modules come with the base image unchanged.
- **Installer:** new installations configure opngw's image for 16, 17 and 18 in `[hosting]
  postgres_images` (pinned by digest, as today). An update replaces configured
  `docker.io/library/postgres:<v>-alpine@…` entries by opngw's image of that release; other
  entries an operator set stay. Instances keep their pinned image until an upgrade (ADR-0106)
  moves them; the console offers it as for every newer configured image. If the image cannot be
  pulled (local builds, air-gapped mirrors without it) the installer falls back to the official
  image with a warning: contrib extensions work, `vector` and `postgis` are refused (§2).

### 2. Extensions allow-list

- **Manifest:** `extensions: [vector, postgis, pg_trgm]` on a `kind: postgres` resource that
  opngw runs (not `provider: external`, not a `database:` binding of a standalone database: their
  extensions are managed where the database is). Names are PostgreSQL's extension names; each at
  most once; unknown names are refused with the list of allowed ones (`pgvector` hints at
  `vector`). Versions are not chosen in the manifest: each image carries one version of every
  extension.
- **The list** (`opngw_core::manifest::POSTGRES_EXTENSIONS`):
  - from opngw's image: `vector` (pgvector), `postgis`;
  - contrib: `pg_trgm`, `btree_gin`, `btree_gist`, `citext`, `cube`, `earthdistance`,
    `fuzzystrmatch`, `hstore`, `intarray`, `isn`, `lo`, `ltree`, `pgcrypto`, `seg`,
    `tablefunc`, `tcn`, `tsm_system_rows`, `tsm_system_time`, `unaccent`, `uuid-ossp`,
    `bloom`, `dict_int`.
- **Not allowed, and why:** untrusted languages (`plperlu`, `plpython3u`, `pltclu`: arbitrary
  code as the server's OS user; the image does not even contain them); file access (`file_fdw`,
  `adminpack`, `postgis_raster` with out-db rasters); outgoing connections (`dblink`,
  `postgres_fdw`: the instance would open connections from the runner's networks on the tenant's
  behalf); superuser introspection and repair tools (`pageinspect`, `pg_buffercache`,
  `pg_visibility`, `pg_walinspect`, `pgstattuple`, `pg_surgery`, `amcheck`, `pg_freespacemap`,
  `pgrowlocks`, `pg_prewarm`); modules that need `shared_preload_libraries` (`pg_stat_statements`,
  `auto_explain`: they come with M31's advisors and query logs, which configure them); `xml2`
  (deprecated) and `sslinfo` (no TLS inside the environment's network).
- **Installation:** the superuser creates them, since several (PostGIS, pgvector) are not
  trusted and the tenant never gets superuser. The instance's start script runs, in the
  background like `BYPASSRLS` today, `CREATE EXTENSION IF NOT EXISTS "<name>" CASCADE` and
  `ALTER EXTENSION "<name>" UPDATE` for every listed extension in the resource's database, so
  adding one later takes a redeploy and a newer image's version is applied after an upgrade.
  They live in schema `public`, which the owner role owns, so the application uses them without
  grants (`GRANT USAGE` is not needed for functions and types in `public`).
- **Removing** an extension from the list does not drop it: its objects may hold data (a
  `vector` column, a `geometry` column). Dropping it is an explicit `DROP EXTENSION` by an
  operator; the documentation says so.
- **Refusals at deployment:** `vector` or `postgis` on an instance pinned to an image that lacks
  them (the official image's repository) is refused with "upgrade the database to opngw's
  PostgreSQL image first"; a vectorize index stored in an instance (§4) adds `vector` to the
  instance's extensions implicitly.
- **Standalone databases** (ADR-0081) get the same list through their API and console later
  (M31 table editor work); not in this step.

### 3. pgvector in Strata

- **Columns:** `vector(name, { dimensions })` (exists), PostgreSQL only.
- **Indexes:** `index(name).on(column).using("hnsw" | "ivfflat")` with an operator class per
  **metric**: `cosine` → `vector_cosine_ops`, `l2`/`euclidean` → `vector_l2_ops`,
  `innerProduct` → `vector_ip_ops`, plus `l1` → `vector_l1_ops` (HNSW only). A typed shorthand
  `vectorIndex(name).on(column).hnsw({ metric, m, efConstruction })` /
  `.ivfflat({ metric, lists })` produces the same DDL; migrations diff method, operator class and
  storage parameters.
- **Defaults: HNSW** with pgvector's `m = 16`, `ef_construction = 64` (left out of `WITH` unless
  set). HNSW needs no training data, so it can be created on an empty table (the normal case in a
  migration) and keeps its recall as rows arrive; IVFFlat's lists are fixed from the rows present
  when it is built and degrade on an empty or growing table. IVFFlat stays available
  (`lists` required, `rows / 1000` is the documented starting point) for large, mostly static
  tables where build time and memory matter.
- **Queries:** `cosineDistance`, `l2Distance`, `innerProduct` (pgvector's `<=>`, `<->`, `<#>`,
  the last being the negative inner product) and `l1Distance` (`<+>`, so an `l1` index has a
  query that uses it) as typed `number` expressions for `select` fields and `orderBy` (ascending
  is nearest first), in TypeScript and in Go (`strata.CosineDistance`, `strata.L2Distance`,
  `strata.InnerProduct`, `strata.L1Distance`); `strata generate go` emits vector indexes, and a
  Go `VectorIndex` also gives the distance of its own metric (`Distance`).
- **The metric is required** in `vectorIndex(...)`: HNSW is the recommended method, but an index
  built for another metric than the queries use is silently not used, so there is no default
  metric.

### 4. Vectorize: where the indexes live

- **A Vectorize index is a resource of the application**, `kind: vectorize`:

  ```yaml
  resources:
    db: { kind: postgres }
    embeddings:
      kind: vectorize
      binding: VECTORIZE          # optional, as for every resource (ADR-0122)
      dimensions: 768             # optional: fixed by the first write when left out
      metric: cosine              # cosine (default) | euclidean | dot-product
      store: db                   # optional when the application has one PostgreSQL resource
      metadata_indexes: { genre: string, year: number }
  ```

- **It is stored in a PostgreSQL resource of the same application, which opngw runs**: the
  environment's own instance (ADR-0068). There is no shared, platform-wide vector database.
  Reasons: tenant isolation stays as it is (one instance per environment, its own roles and
  network); backups, point-in-time recovery, upgrades and the database editor cover the vectors
  without new machinery; preview branches (ADR-0120) get the index's table like every other
  table (empty with `branch: schema`, copied with `branch: data`); size and memory count against
  the instance the tenant chose. A shared instance would be a new multi-tenant data service with
  its own isolation, quotas, backups and noisy neighbours (HNSW graphs want memory).
- **Without a PostgreSQL resource** the manifest is refused with a hint. The Wrangler translation
  (ADR-0122) adds one for the project, `kind: postgres` named `vectorize`, when the configuration
  has `vectorize` bindings and no PostgreSQL resource: that is the per-environment, platform-managed
  instance, visible in the manifest instead of hidden.
- **Layout in the store** (created by the bindings proxy on first use, as the owner role):
  schema `opngw_vectorize`; a catalog table `opngw_vectorize.indexes (name, dimensions, metric,
  mutation, processed_at)`; one table per index `opngw_vectorize."<resource>"` with
  `id text primary key`, `namespace text`, `vector vector(<dimensions>)`, `metadata jsonb`; an
  HNSW index on `vector` with the metric's operator class (`m = 16`, `ef_construction = 64`), a
  B-tree on `namespace`, and one B-tree expression index per metadata index. The application
  role has no rights on the schema (the SDK goes through the binding); the owner role and the
  editor see it.
- **Configuration changes:** a changed `metric` rebuilds the HNSW index on the next call;
  changed `dimensions` are refused on every call (`400 invalid`, "the index stores N
  dimensions") until the index is emptied and dropped through the editor, as Cloudflare does not
  change an index's dimensions either. Metadata indexes added later index existing vectors too
  (unlike Cloudflare, where vectors have to be upserted again).

### 5. The binding

- **The bindings proxy executes it** (ADR-0083): the SDKs and isolates call the bindings RPC,
  the proxy runs SQL on the store with a small pool (4 connections per binding, idle after five
  minutes) as the owner role, at the instance's address in the environment's network, which the
  runner already finds for isolates (ADR-0121 §11). The control plane is not in the data path. The
  binding set carries the store's database, owner role and password and the index settings
  (runner call `Bindings`, `Binding.settings` = JSON, new field 19).
- **RPC (v1 additions), JSON with Cloudflare's field names:**
  - `POST /v1/vectorize/{name}/insert` and `…/upsert` with `{"vectors": [{"id", "values",
    "namespace"?, "metadata"?}]}` → `{"mutationId", "count", "ids"}`. `insert` keeps an existing
    id unchanged (Vectorize skips it), `upsert` replaces the whole vector, metadata and namespace
    included.
  - `POST /v1/vectorize/{name}/query` with `{"vector" | "id", "topK"?, "namespace"?,
    "returnValues"?, "returnMetadata"?: "none" | "indexed" | "all" | bool, "filter"?}` →
    `{"count", "matches": [{"id", "score", "values"?, "namespace"?, "metadata"?}]}`; `id` is
    `queryById` (an unknown id gives no matches).
  - `POST /v1/vectorize/{name}/get_by_ids` with `{"ids"}` → `{"vectors": […]}` (values,
    namespace and all metadata, in the order found).
  - `POST /v1/vectorize/{name}/delete_by_ids` with `{"ids"}` → mutation as above.
  - `GET /v1/vectorize/{name}` → `{"dimensions", "metric", "vectorCount",
    "processedUpToDatetime", "processedUpToMutation"}` (Vectorize's `describe()`, plus the
    metric).
  - Errors as in ADR-0083: `400 invalid` (shape, limits, dimensions, filter), `404
    binding_not_found`, `409 wrong_kind`, `413 too_large` (a batch over the limit), `502
    unavailable` (the store does not answer or refuses the credential), `504 timeout`
    (statements over 30 s).
- **Scores like Vectorize:** `cosine` → `1 - (a <=> b)` (1 is identical, higher is closer),
  `euclidean` → `a <-> b` (0 is identical), `dot-product` → `a <#> b`, the negative dot product
  (lower is closer), so matches are ordered by score as Vectorize orders them.
- **Consistency:** mutations are synchronous; a mutation is visible to the next query (Vectorize
  is eventually consistent: code written for it keeps working). `mutationId` is the index's
  mutation counter as a decimal string, `processedUpToMutation` the same counter as a number and
  `processedUpToDatetime` the time of the last mutation in Unix milliseconds.
- **Search:** `ORDER BY vector <op> $1 LIMIT topK` uses the HNSW index; `hnsw.ef_search` is set
  to `max(40, 2 × topK)` per query, and with a namespace or filter `hnsw.iterative_scan =
  strict_order` (pgvector ≥ 0.8), so filtered queries still return `topK` matches when that many
  exist (Vectorize applies the filter before `topK` as well).

### 6. Metadata filters to SQL

The filter's keys are paths (`a.b` is `metadata #> '{a,b}'`); keys combine with AND.

| Vectorize | SQL on `v = metadata #> path` |
|---|---|
| `{k: x}`, `{k: {$eq: x}}` | `v = to_jsonb(x)` |
| `{k: {$ne: x}}` | `v IS DISTINCT FROM to_jsonb(x)` (a missing key matches) |
| `{k: {$in: [..]}}` | `v = ANY(array of jsonb)` |
| `{k: {$nin: [..]}}` | `NOT coalesce(v = ANY(...), false)` (a missing key matches) |
| `$eq: null` / `$ne: null` | `v IS NULL OR v = 'null'` / the negation |
| `$lt`, `$lte`, `$gt`, `$gte` with a number | `jsonb_typeof(v) = 'number' AND v < to_jsonb(x)` (numeric order) |
| … with a string | `jsonb_typeof(v) = 'string' AND (metadata #>> path) COLLATE "C" < x` (byte order) |

- **Rules as Vectorize's:** values of `$eq`/`$ne` are strings, numbers, booleans or null; `$in`
  and `$nin` take arrays of those; range operators take strings or numbers; on one key either one
  of `$eq`, `$ne`, `$in`, `$nin`, or a lower (`$gt`/`$gte`) and/or an upper (`$lt`/`$lte`)
  bound; keys are non-empty, at most 512 characters, contain no `"` or `|`, do not start with
  `$`; the compact JSON of the filter is under 2048 bytes. Anything else is `400 invalid`. All
  values are bound parameters. Paths are `text[]` literals (`'{"a","b"}'::text[]`: every element
  double-quoted with `\` and `"` escaped, `'` doubled) built from validated keys, the same text in
  the metadata indexes' expressions and in the filters, so the planner can use those indexes; no
  other part of a filter reaches the SQL text.
- **Unlike Vectorize, every property can be filtered**, not only those with a metadata index;
  metadata indexes make filters on them fast and decide what `returnMetadata: "indexed"` returns
  (the indexed properties, strings cut to their first 64 bytes on a character boundary, as
  Vectorize does).

### 7. Limits (Vectorize's)

| | |
|---|---|
| dimensions | 1 – 1536 (32-bit floats) |
| vector id | 1 – 64 bytes |
| namespace | at most 64 bytes |
| metadata per vector | 10 KiB (compact JSON) |
| vectors per insert or upsert | 1000 |
| ids per `getByIds` / `deleteByIds` | 1000 |
| `topK` | 1 – 100, at most 50 with `returnValues` or `returnMetadata: "all"`; default 5 |
| metadata indexes per index | 10 (`string`, `number`, `boolean`) |
| filter | under 2048 bytes |

Vectors per index (Vectorize: 20 million) and namespaces per index are bounded by the instance's
size instead of a count.

### 8. SDKs, isolates and Wrangler

- **TypeScript:** `env.vectorize(name)` and, in isolates, the binding itself implement
  Cloudflare's `Vectorize` class shape exactly (`describe`, `query`, `queryById`, `insert`,
  `upsert`, `deleteByIds`, `getByIds`, with `VectorizeVector`, `VectorizeMatches`,
  `VectorizeAsyncMutation`, `VectorizeIndexInfo`, `VectorizeQueryOptions`); `Float32Array` and
  `Float64Array` values are accepted. **Go, Python (sync and async) and Rust** get the same
  operations with their naming (`Env.Vectorize`, `env.vectorize`, `Env::vectorize`); the parity
  gate tracks them. The dev runtimes keep vectors in memory and search exhaustively with the same
  scores, filters and limits.
- **Isolates:** the vectorize kind gets its entrypoint in the agent's Cloudflare module (like
  `email`), which forwards to the bindings RPC.
- **Wrangler:** `vectorize: [{ binding, index_name }]` becomes `kind: vectorize` named
  `index_name` with `binding`, metric `cosine` and dimensions fixed by the first write (Wrangler's
  configuration does not carry them; `opngw.yaml` overrides). Without a PostgreSQL resource the
  translation adds `vectorize` (`kind: postgres`). The `unsupported_binding` entry for
  `vectorize` goes away.

## Consequences

- One more image per major version in every release; arm64 builds of PostGIS take minutes under
  emulation, acceptable for a release.
- Vector search, geospatial queries and trigram search work on every new instance and after an
  upgrade on existing ones; applications cannot load arbitrary code into PostgreSQL.
- Vectorize applications run unchanged against PostgreSQL in their own environment, with
  stronger consistency and freer filters; recall and latency follow pgvector's HNSW, not
  Cloudflare's engine.
- The bindings proxy gains a PostgreSQL client (sqlx) and SQL it owns; the agent release with it
  (0.1.6) is needed before `kind: vectorize` bindings answer; older proxies answer
  `404 unknown_call`, which the SDKs surface as an error, and the release notes name the agent
  version.

## Addendum: advisors and query logs (2026-12-06)

ROADMAP M31 "Advisors (security and performance) and query logs". Supabase shows findings about
a database (its `splinter` lints: row level security off on exposed tables, foreign keys without
an index, unused and duplicate indexes, …) and the statements it spends its time on
(`pg_stat_statements`). The decision above kept `pg_stat_statements` out of the allow-list
because it needs `shared_preload_libraries`; this addendum loads it for every instance and builds
both features on it and on the catalogs. Nothing changes in the agent or the database engine.

### Statement statistics in every instance

- Every PostgreSQL instance opngw runs starts with `-c shared_preload_libraries=pg_stat_statements
  -c pg_stat_statements.track=top`; its start SQL (as the superuser, like the claims helpers)
  creates the extension in the instance's database and grants `pg_read_all_stats` to the owner
  role, so the owner sees the application role's statements. A changed command restarts an
  instance at its next deployment; until then the statistics answer `409
  query_stats_unavailable`. `auto_explain` stays out (it only writes to the server log).

### Advisors

- `GET /tenants/{t}/postgres/{instance}/advisors` runs one read-only catalog query as the owner
  role over the runner (as the editor does) and answers findings with `name`, `category`
  (`security`, `performance`), `level` (`error`, `warn`, `info`), `title`, `detail`,
  `remediation`, `schema`, `table` and `object`, errors first; `category` and `level` filter,
  `offset`/`limit` page, `total` counts. The lints, with Supabase's names:
  - `rls_disabled_in_public` (error): a table of a user schema that the application role can
    use and read or write, with row level security off. "Exposed" in opngw means reachable by the
    application role (ADR-0068 grants), since there is no PostgREST.
  - `policy_exists_rls_disabled` (error): policies on a table without row level security.
  - `rls_enabled_no_policy` (info): row level security without a policy (only the owner sees
    rows).
  - `unindexed_foreign_keys` (info): no index whose leading columns are the key's columns.
  - `unused_index` (info): `idx_scan = 0` since the statistics were reset, neither unique nor
    primary.
  - `duplicate_index` (warn): indexes of one table with the same columns, operator classes,
    collations, options, expressions and predicate.
  - `no_primary_key` (info): a table (not a partition) without a primary key.
  System schemas, `auth` and objects that belong to extensions (PostGIS' `spatial_ref_sys`) are
  left out.
- `GET /tenants/{t}/databases/{id}/advisors` does the same for a SQLite database over the
  editor's token with the `PRAGMA`s the engine allows (`foreign_key_list`, `index_list`,
  `index_info`; at most 500 tables): `unindexed_foreign_keys` and `duplicate_index`. SQLite keeps
  no index statistics and has no row level security, so the other lints do not apply.
- Nothing is stored: every request reads the catalogs again.

### Query statistics and the slow-query log

- `GET /tenants/{t}/postgres/{instance}/query-stats` reads `pg_stat_statements` live: the 200
  most expensive statements of the owner and application roles in the instance's database by
  `order` (`total`, `mean`, `calls`, `max`) with calls, total, mean and longest time and rows,
  paged. Texts are PostgreSQL's normalized statements (constants as `$1`), cut at 4 KiB, so
  values of the tenant's data do not appear.
- **Sampling:** every five minutes (from the hosting loop) the control plane reads the same 200
  statements of every running instance (application environments' and standalone databases')
  and keeps their cumulative counters in `database_query_counters`. The difference to the
  previous sample is a *window*; a window whose mean time reaches 100 ms becomes an entry of
  `database_query_samples` (statement, window start and end, calls, total and mean time, the
  statement's longest call, rows). A reset of the statistics (fewer calls than before) starts
  the window over. Entries and counters are kept 7 days (migration 0157; the window start is part
  of a unique key, so several control planes sampling at once write a window once).
- `GET /tenants/{t}/postgres/{instance}/query-logs` lists the entries newest first, with
  `min_mean_ms` (at least the 100 ms threshold), `since` and `offset`/`limit`, and `total`.
- The CLI: `opngw db advisors <db>` (`--postgres <instance>`), `opngw db query-stats <instance>`,
  `opngw db query-logs <instance>`.

### Consequences

- `pg_stat_statements` costs a little shared memory and time per statement in every instance; it
  is what every managed PostgreSQL turns on.
- The log is sampled: a statement that is slow only within a quiet window of many fast calls
  does not show, and individual slow executions with their parameters are not recorded.
- SQLite databases have advisors but no query log yet: the engine would have to report slow
  statements itself (a later opngw-database release).
- The console pages are a later step; the table editor, the relation view and the RLS policy
  editor (ROADMAP M31) read the same catalogs through the editor's API.

## Addendum: table, relation and policy editor (2026-12-06)

ROADMAP M31 "Table editor, schema and relation view, RLS policy editor on top of the database
editor". Supabase's table and policy editors sit on `pg-meta`: a structured view of the catalog
and generated DDL. The database editor (ADR-0083) only lists tables and columns and runs SQL;
this addendum adds the structure and the statements, as an API the console (opngw-fd) and the
CLI use. No migration, no agent or engine change.

### Structure

- `GET /tenants/{t}/postgres/{instance}/editor/schema?schema=public&table=` reads one schema (or
  one table) in a single read-only catalog statement as the owner role over the runner (as the
  advisors do): tables, views, materialized, foreign and partitioned tables (at most 500,
  `truncated` beyond) with columns (type, nullability, default, primary key, identity,
  generated), indexes (key columns in order, `null` for an expression, unique, primary, partial
  predicate, method, definition), foreign keys (name, columns, referenced schema/table/columns,
  `on_delete`/`on_update` as `no_action`, `restrict`, `cascade`, `set_null`, `set_default`,
  definition), row level security (`enabled` = `relrowsecurity`, `forced` =
  `relforcerowsecurity`) and policies (name, command `all|select|insert|update|delete`,
  permissive, roles with `public`, `USING`, `WITH CHECK`), plus the instance's owner and
  application roles for the policy editor. The relation view is the foreign keys of the schema.
- `GET /tenants/{t}/databases/{id}/editor/schema` does the same for a SQLite database over the
  editor's token with the allowed `PRAGMA`s (`table_xinfo`, `foreign_key_list`, `index_list`,
  `index_info`) in batches of 100: SQLite foreign keys have no names and may refer to the primary
  key without naming columns; partial predicates come from the index's statement in
  `sqlite_schema`; `row_security` is `null`.

### Changes

- Indexes: `POST …/editor/indexes` (`table`, `columns`, `unique`, `where`, PostgreSQL `method`
  `btree|hash|gin|gist|spgist|brin`, a default name `<table>_<columns>_idx|_key`), PostgreSQL
  `PATCH …/editor/indexes/{schema}/{name}` (rename), `DELETE …/editor/indexes/{schema}/{name}`.
  pgvector indexes stay with Strata and migrations (they need operator classes).
- Foreign keys (PostgreSQL): `POST …/editor/foreign-keys`, `PATCH …/foreign-keys/{schema}/
  {table}/{name}` (PostgreSQL cannot change a constraint's columns or actions: one `ALTER TABLE`
  drops and adds it), `DELETE`. SQLite cannot add or drop a foreign key of an existing table
  without rebuilding it (with its indexes, triggers and the views that name it); that stays with
  migrations, so SQLite has no foreign key routes.
- Row level security (PostgreSQL): `PUT …/editor/tables/{schema}/{table}/row-security`
  `{ enabled, forced? }` (`ENABLE|DISABLE`, `FORCE|NO FORCE`).
- Policies (PostgreSQL): `POST …/editor/policies` (`command`, `permissive`, `roles`, `using`,
  `with_check`; refused when the command cannot take the expression: insert has only
  `with_check`, select and delete only `using`), `PATCH …/policies/{schema}/{table}/{name}`
  (as `pg-meta`: name, roles, `using`, `with_check`; the command needs a new policy), `DELETE`.
  Follow-up (2026-12-06): `using` and `with_check` of the `PATCH` are absent (unchanged), `null`
  (removed) or an expression (set). `ALTER POLICY` can only replace an expression, so a removal
  reads the policy from the catalog and answers `DROP POLICY` + `CREATE POLICY` with its command,
  `permissive`, roles and the expressions that stay (one `DO` block, dry runs too; a comment on
  the policy is not carried over); a policy left without an expression its command needs is
  refused (drop it instead). The console's Branches tab needs to know whether a SQLite database
  belongs to an application, so `GET …/databases` and `GET …/databases/{id}` answer
  `application: { id, environment, resource } | null` (one query per page); PostgreSQL instance
  views already carry `kind`, `application`, `environment` and `resource`.
- **Generated, previewable SQL:** identifiers are always quoted; expressions are the caller's
  SQL in parentheses (who may apply them may run any SQL in the editor anyway). Every change
  answers `{ sql, statements, dry_run, applied, duration_ms }`; `dry_run: true` (in the body,
  `?dry_run=true` for `DELETE`) returns the statements without touching the database, so the
  console shows them first.
- **Permissions:** reading and dry runs need `config:read`; applying needs `config:deploy`, as the
  editor's `write`. PostgreSQL changes run as the owner role (the owner of the tables) in the
  runner's one-statement transaction; several statements become one `DO` block with a dollar tag
  the statements do not contain, so a change applies wholly or not at all. SQLite changes run as
  one batch (one transaction).
- **Audit:** applied changes are audited as `database.schema` and `postgres.schema` with the
  operation (`index.create`, `foreign_key.alter`, `policy.drop`, …), the statements (first 1 KiB)
  and whether they succeeded; dry runs are not.
- Errors: `400 invalid` for input the generator refuses, `400 sql_error` with `sqlstate` and
  `position` from the database, `403` without `config:deploy`, `409 not_running`.
