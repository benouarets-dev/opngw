# ADR-0083: Bindings — data services only inside the installation

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** M19 data services; ADR-0012 (PKI, node identities), ADR-0053 (runners),
  ADR-0062/0063 (object storage, buckets in the manifest), ADR-0066 (SQLite in the manifest),
  ADR-0068 (managed PostgreSQL), ADR-0072 (tenant network isolation), ADR-0080 (PostgreSQL jobs
  on the runner), ADR-0081 (standalone PostgreSQL, superseded in part by this ADR)

## Context

Applications reached their buckets and SQLite databases through the public endpoints
`s3.<domain>` and `db.<domain>` (tenant networks may not reach private addresses, ADR-0072), and
standalone PostgreSQL databases were to be reached through a public PostgreSQL listener on the
gateways (ADR-0081). Every data service was reachable from the internet, protected only by
credentials. Cloudflare Workers shows the other model: a Worker reaches its D1 database, R2
bucket or Hyperdrive through **bindings** declared in its configuration; nothing of the data
plane has a public address, the binding itself is the capability, and one runtime process
(workerd) serves the bindings of many Workers.

Cloudflare's bindings are in-process capabilities plus Cap'n Proto RPC between its services;
WebRTC plays no role in them. opngw runs applications as containers, so a binding is a network
path inside the installation: native protocols (and an HTTP/2 RPC for the SDKs) inside the
environment's private network, and mutual TLS wherever traffic leaves it.

## Decision

### Bindings in `opngw.yaml`

- Every data resource is a binding named by its resource name: `files: { kind: bucket }`,
  `cache: { kind: sqlite }`, and the new reference to a standalone database of the tenant,
  `db: { kind: postgres, database: <name> }` (no `version`, `grants` or `owner`: the database has
  them). A PostgreSQL instance of the environment (`{ kind: postgres }`, ADR-0068) keeps running
  as a component in the environment's network. External resources (ADR-0073) are not bindings.
- Binding names share the component namespace (they resolve in the environment's network): a
  component with the name of a bucket, SQLite or PostgreSQL resource is an error (as it already
  was for PostgreSQL instances), and names starting with `opngw` are reserved.
- **Provided values** (names unchanged, so manifests need no change):
  - bucket: `<r>-endpoint` = `http://<r>` (was `https://s3.<domain>`); `-bucket`, `-region`,
    `-access-key-id`, secret `<r>-secret-access-key` as before;
  - SQLite: `<r>-url` = `http://<r>/v1/databases/<id>/query`, `-database-id`, secret `<r>-token`;
  - standalone PostgreSQL: `<r>-host` = `<r>`, `<r>-port` = `5432`, `-database`, `-user`
    (`<name>_app`), `-owner-user` (`<name>_owner`), secrets `<r>-password`,
    `<r>-owner-password`, `<r>-url`, `<r>-owner-url`
    (`postgres://…@<r>:5432/<database>?sslmode=disable`); no superuser password. The passwords are
    copied from the database into the environment's sealed secrets at every deployment.
- Bindings are recorded per environment at every deployment (table `environment_bindings`,
  migration 0088: application, environment, name, kind, target id). A deployment that references
  an unknown standalone database is refused (`422`).
- **Without `[hosting.bindings]`** in `control.toml` (an installation not updated yet) buckets and SQLite
  keep the public endpoints of ADR-0063/0066 and PostgreSQL references are refused.

### One shared bindings proxy per runner host

Like workerd's binding layer, one process serves every environment of a host.

- **`opngw-agent bindings`** runs once per runner host (compose service `bindings`, container
  `opngw-bindings`, agent image, read-only, no capabilities, no Docker socket). It sits in the
  platform network `opngw` and the runner **connects it to every environment network that has
  bindings**, with network aliases for that environment's binding names plus `opngw-bindings`.
  Aliases are per network, so `files` in one environment and `files` in another resolve to the
  proxy's address in each network. The runner disconnects it before it removes a network and
  reconnects it after the proxy container was recreated.
- **The arriving network identifies the caller.** The proxy listens once on `:80` (HTTP: S3,
  SQLite query API, SDK RPC) and once on `:5432` (PostgreSQL), on all addresses. The local
  address a connection arrives on is the proxy's address in exactly one environment network; the
  peer address must lie in that network's subnet as well (no capability in tenant containers can
  forge either: `NET_ADMIN` is never granted, `NET_RAW` is dropped). The proxy then knows the
  environment and its bindings; anything else is closed. HTTP connections are routed by the
  `Host` of their first request (`files`, `cache`, `opngw-bindings`), PostgreSQL connections by
  the binding whose database the startup message names (`SSLRequest` is answered `N`: the
  environment's network is private and plain, as for an own instance).
- **Configuration from the runner.** The runner receives its environments' bindings from the
  control plane over a new runner call `Bindings` (a stream like `Watch`, separate from the signed
  assignment so older runners are unaffected) and writes them, with the identities, to a file in
  a volume only the runner and the proxy share; the proxy reloads it when it changes. The control
  plane sends a binding set only for environments assigned to that runner. Each binding carries
  the environment's credential the SDK endpoint uses: the bucket's name and access key, the
  SQLite database id and token, the PostgreSQL database with both roles and passwords.
- **Mutual TLS beyond the environment.** For every binding connection the proxy opens a TLS 1.3
  connection to the gateways' bindings listener (`[hosting.bindings] address`, e.g. `gateway:7443`, in
  the platform network only; never published on the host). It presents the **environment's
  identity** and names the binding by SNI (`<name>.binding.opngw`); it trusts only gateway node
  identities of the infrastructure CA (ADR-0012 addendum).
- **Identity of an environment:** a client certificate of the infrastructure CA with the single
  URI SAN `spiffe://opngw/environment/<application id>/<environment>`, valid 90 days, issued by
  the control plane for the runner the environment is assigned to, sent with the binding set and
  renewed when a third of its lifetime is left. Keys are generated by the control plane and travel
  only over the runner's authenticated stream (like secrets).
- **Gateways' bindings listener** (`[listener] bindings_address`, e.g. `0.0.0.0:7443`): TLS 1.3
  with the node identity, client certificate required and checked against the infrastructure CA
  of the snapshot. The snapshot's `bindings` (left out while empty) list per environment its
  bindings with kind and targets; a connection whose identity and SNI do not name a listed
  binding is closed after the handshake, otherwise it is spliced as bytes to the target:
  bucket → `[hosting.bindings] storage` (e.g. `storage:9000`), SQLite → `[hosting.bindings] database` (e.g.
  `database:9100`), standalone PostgreSQL → the instance's published address on its runner.
- **Authorization:** an environment reaches only the bindings of its manifest — the proxy checks
  it by network, the gateway again by identity and SNI. For PostgreSQL the binding is the
  database; for buckets and SQLite the binding is the service and the credential (an access key
  for one bucket, a token for one database) is the second line, as before.
- **Host firewall unchanged:** tenant networks still reach no private address (ADR-0072). Their
  only way out to the data services is the proxy inside their own network, which itself talks to
  the gateway over the platform network.

### PostgreSQL pooling (Hyperdrive-like)

- For standalone databases the proxy terminates the client's PostgreSQL session: it checks the
  role's password with SCRAM-SHA-256 (the proxy receives the passwords with the binding set) and
  answers with the server's parameters and a cancel key of its own. It keeps a pool of server
  connections per environment, binding and role on each host (**budget: 10**; clients wait up to
  10 s for a free connection, then get `53300` and the session ends). Server connections use the
  binding's mutual-TLS path and authenticate as the role (SCRAM-SHA-256 or cleartext, as the
  server asks); idle ones are closed after five minutes.
- **Transaction pooling:** a server connection belongs to a client from the first message of a
  transaction until `ReadyForQuery` reports idle again with no `Query` or `Sync` outstanding, for
  the simple and the extended protocol (unnamed statements and portals). Session state does not
  survive between transactions: `SET` without `LOCAL`, `LISTEN`, advisory locks held across
  transactions, temporary tables and `WITH HOLD` cursors are not supported in pooled sessions,
  and startup options other than user and database (`options`, `application_name`, …) are not
  passed on.
- **Session fallback:** a client that prepares a **named** statement (pgx's default statement
  cache, `node-postgres` with `name:`) keeps its server connection for the rest of its session,
  which then closes it (its state is not handed to anyone else); such clients do not share
  connections. pgx users get pooling with `default_query_exec_mode=exec` or `cache_describe`.
- Cancel requests with the proxy's key are passed to the server connection the client currently
  holds.
- Messages are passed on as they arrive (the proxy reads only their first bytes), so large rows
  and `COPY` data are never held in memory.
- An application's own instance (ADR-0068) is not pooled: it lives in the environment's network
  and its components connect directly.

### SDK endpoint (bindings RPC, version 1)

The `@opngw/sdk` packages (TypeScript first, Go next) use the bindings through one endpoint per
environment, like `env.CACHE`, `env.FILES` and Hyperdrive in Workers; native drivers keep working
through the names above.

- **Endpoint:** `http://opngw-bindings` (the shared proxy, `Host: opngw-bindings`), HTTP/1.1 and
  HTTP/2 with prior knowledge, inside the environment's network only.
- **Environment of every component** (runners from agent 0.1.5 on pass these `OPNGW_`
  variables through):
  - `OPNGW_BINDINGS_URL=http://opngw-bindings`;
  - `OPNGW_BINDINGS={"<name>": {"kind": "bucket" | "sqlite" | "postgres"}, …}`; PostgreSQL
    entries (bindings and the environment's own instances) also carry the application role's
    `host`, `port`, `database` and `user`;
  - `OPNGW_BINDING_<NAME>_PASSWORD` for each PostgreSQL entry (the name in upper case, `-` as
    `_`; a secret reference to `<r>-password`), so the SDK builds the connection string without
    a call, like Hyperdrive's `connectionString`.
- **Contract** (JSON in UTF-8; additions within v1 are backwards compatible, anything else is
  `/v2`; the proxy uses the environment's credentials itself, the SDK sends none):
  - `GET /v1/bindings` → `{"version": 1, "bindings": {"<name>": {…}}}` with the entries of
    `OPNGW_BINDINGS` for the bindings the proxy serves (an own PostgreSQL instance is not a
    binding: it is only in `OPNGW_BINDINGS`).
  - **SQLite** (D1-like): `POST /v1/sqlite/{name}/query` with `{"sql", "params"}` or
    `{"batch": [{"sql", "params"}, …]}` (one transaction) → `{"results": [{"columns": […],
    "rows": [[…]], "meta": {"changes", "last_row_id", "duration_ms"}}]}`. Parameters: `null`,
    JSON booleans (stored as 0/1), numbers (integers exact up to 64 bits), strings,
    `{"blob": "<base64>"}`. Values as in ADR-0064, except that **integers outside ±(2^53 − 1)**
    (in rows and `last_row_id`) are decimal strings, as in the database editor. SQL errors are
    `400 sql` (ADR-0064's code; the editor's `sql_error` is its own API); the query API's other
    errors pass through with their status and code (`denied`, `timeout`, `too_large`, `full`).
  - **Buckets** (R2-like). The key is the rest of the path after `/objects/`: `/` stays a
    separator, each segment is percent-encoded (the proxy decodes the whole rest, so `%2F` is a
    `/` as well), at most 1024 bytes.
    - `GET /v1/buckets/{name}/objects/{key}`: the body streamed with `content-type`,
      `content-length`, `etag` (quoted), `last-modified`, `cache-control`, `content-encoding`,
      `content-disposition`, `content-language`; `Range` → `206` with `content-range`, an
      unsatisfiable range → `416 range_not_satisfiable` with `content-range: bytes */<size>`;
      `if-match` / `if-none-match` → `412 precondition_failed` / `304`.
    - `HEAD`: the same headers without a body.
    - `PUT` (≤ 5 GiB) with `content-type` and the other headers above → `{"key", "size",
      "etag"}`; with `content-length` the body is streamed in one request, without it (chunked)
      the proxy stores it in parts of 8 MiB (a multipart upload) when it is longer.
    - `DELETE` → `204`, also for a missing object.
    - **Custom metadata:** `x-opngw-meta-<name>` request headers on `PUT` are stored (S3's
      `x-amz-meta-<name>`, at most 2 KiB together) and returned on `GET` and `HEAD`.
    - `GET /v1/buckets/{name}/objects?prefix=&delimiter=&cursor=&limit=` (limit 1–1000, default
      1000) → `{"objects": [{"key", "size", "etag", "uploaded"}], "prefixes": […],
      "truncated", "cursor"}`; `uploaded` is ISO 8601 in UTC with milliseconds
      (`2026-12-03T10:00:00.000Z`), `cursor` is always present: the next page's cursor while
      `truncated`, else `null`. Entity tags in JSON carry no quotes (R2's `etag`; the header is
      the quoted `httpEtag`).
  - **PostgreSQL** (Hyperdrive-like): `GET /v1/postgres/{name}?role=app|owner` →
    `{"connection_string", "host", "port", "database", "user", "password"}` for the native
    driver; the connection goes through the pooling proxy. Standalone databases only (an own
    instance is described in the environment, see above).
  - **Errors:** `{"error": {"code", "message"}}`; the code is also in the header
    `x-opngw-error`, which is all a `HEAD` answer carries. Codes: `400 invalid`,
    `404 binding_not_found` (no binding of that name in the environment),
    `404 object_not_found`, `404 unknown_call`, `405 method_not_allowed`, `409 wrong_kind`,
    `412 precondition_failed`, `413 too_large`, `416 range_not_satisfiable`,
    `502 unavailable` (the data service is not reachable or refused the environment's
    credential — redeploying the environment renews it), `504 timeout`; SQLite's codes as above.
  - No WebSockets; HTTP/2 streams carry large objects in both directions.

### Nothing public

- **The gateways' public PostgreSQL listener is removed** (`[listener] postgres_address`,
  `[hosting] postgres_domain`/`postgres_port`, the snapshot's `postgres_routes`, certificates
  for those hosts, the allow list). Old settings are accepted and ignored with a warning.
- **Object storage and SQLite are not public by default.** Applications use bindings; the control
  plane, database nodes (backups, ADR-0067) and runners (PostgreSQL backups, ADR-0069) use
  `storage:9000` and the sync API inside the installation, and the console talks only to the
  control plane. `install.sh` adds the platform routes `s3.<domain>` and `db.<domain>` only with
  `--public-storage` / `--public-database` (for tools outside the installation, such as a
  developer's `aws` CLI); `--update` drops them unless the flag is given again.
- **Standalone PostgreSQL** is reached only through bindings and the database editor. The
  instance view (`GET /tenants/{t}/postgres…`) loses `endpoint` and gains `bindings`
  (`[{"application": {"id", "name"}, "environment", "resource"}]`); `PATCH` (allow list) is
  gone; `POST …/connection` returns database, roles and passwords without host or URLs; deleting
  a database an environment binds answers `409 in_use`.

### Database editor

Console users browse and query databases from opngw itself. Paths under
`/api/v1/tenants/{tenant}`: `{db}` is a SQLite database id (`/databases/{db}/editor/…`) or a
PostgreSQL instance id (`/postgres/{db}/editor/…`, application or standalone). Both kinds answer
the same shapes; SQLite has the single schema `main`.

- `GET …/editor/schemas` → `{"schemas": ["public", …]}` (system schemas left out).
- `GET …/editor/tables?schema=` → `{"tables": [{"schema", "name", "kind"}]}`, kind `table`,
  `view`, `materialized_view`, `foreign_table` or `partitioned_table`.
- `GET …/editor/tables/{schema}/{table}` → `{"schema", "name", "kind", "columns": [{"name",
  "type", "nullable", "default", "primary_key"}]}`.
- `GET …/editor/tables/{schema}/{table}/rows?page=&per_page=` (per page 1–200, default 50;
  ordered by the primary key, else by the physical position: SQLite's `rowid`, PostgreSQL's
  `ctid` for tables and materialized views, so pages neither overlap nor skip rows) → a result
  whose column types are the declared ones of the table description on both engines.
- `POST …/editor/query` with `{"sql", "write": false, "role": "app" | "owner"}` → a result; one
  statement per request.
- **Result:** `{"columns": [{"name", "type"}], "rows": [[…]], "row_count", "truncated",
  "command", "changes", "duration_ms"}`. Values: `null`, booleans, numbers (integers up to 32 bits
  and floating point), 64-bit integers and `numeric` as strings (no precision lost),
  `json`/`jsonb` as JSON, everything else as text (`bytea` as `\x…`, SQLite blobs as
  `{"blob": "<base64>"}`). `type` is the PostgreSQL type name (`oid:<n>` for types without a
  known name); for SQLite the declared type where known, else `null`.
- **Read-only by default.** PostgreSQL runs the statement in `BEGIN READ ONLY` and rolls back;
  SQLite statements are first compiled with `EXPLAIN` and refused when the program opens a
  write transaction (what `sqlite3_stmt_readonly` checks). Both answer a statement that would
  write with `403 read_only` (PostgreSQL's SQLSTATE 25006 is mapped to it). `write: true`
  commits (PostgreSQL) or runs the statement as is (SQLite).
- **Roles (PostgreSQL):** the application role by default (row-level security applies), the
  owner role on request; never the superuser.
- **Permissions:** reading needs `config:read`; `write: true` or `role: owner` needs
  `config:deploy`.
- **Limits:** statement ≤ 64 KiB; at most 1000 rows and 4 MiB of values per result (`truncated`
  when more); PostgreSQL `statement_timeout` 10 s and `lock_timeout` 3 s; each request ≤ 20 s.
- **Errors:** `400 invalid` (empty, too long, several statements), `400 sql_error` with
  `message` (plus `sqlstate`, `position` for PostgreSQL), `403 read_only`, `404 not_found`,
  `409 not_running`, `502 unavailable` (runner or database node not reached), `504 timeout`.
- **Audit:** every query: `database.query` / `postgres.query` with the subject `database:<id>` /
  `postgres:<instance>` and `{"statement": <first 1 KiB>, "write", "role", "ok"}`.
- **How it runs.** SQLite: the control plane calls the database node's query API
  (`[hosting.bindings] database`) with its own token per database (derived from the sealed backup seed;
  only its SHA-256 reaches the node). PostgreSQL: a new runner call `Queries` (a stream like
  `Logs`: the runner keeps it open, the control plane sends a query and waits for the answer by
  id). The runner runs `nc 127.0.0.1 5432` in the instance's container (`docker exec`; the image
  trusts only the container's own loopback) and sends the whole exchange at once: startup as the
  chosen role, `SET statement_timeout`, `BEGIN READ ONLY` (or `BEGIN`), the statement with the
  extended protocol and a row limit, `ROLLBACK` (or `COMMIT`); it returns columns with type ids
  and rows as text, which the control plane turns into the result. Runners without `Queries`
  (agent before 0.1.5) answer `502 unavailable`.

### Isolation of databases

Enforced (cheap mechanisms, no per-instance sidecar):
- **PostgreSQL:** one container per instance with its own volume and network (an application
  instance shares only its environment's network, a standalone instance is alone in its own);
  reachable from outside it only through its binding (gateway → the address published on the
  runner's private address, which tenant networks cannot reach). No privileges,
  `no-new-privileges`, Docker's default seccomp profile, PID, memory and CPU limits; from agent
  0.1.5 PostgreSQL containers drop every capability except `CHOWN`, `DAC_OVERRIDE`, `FOWNER`,
  `SETGID` and `SETUID` (the entrypoint's), and run with a read-only root file system (writable:
  the data volume, `/var/run/postgresql` and `/tmp` as tmpfs).
- **SQLite:** one file per database, opened only by the id the control plane hands out with its
  token hashes; a size limit per database (`max_page_count`), no attaching, extensions or
  temporary tables (ADR-0064).

Left for later: user-namespace remapping (a host-wide Docker setting `install.sh` does not
change), a size limit for PostgreSQL volumes (Docker's local volumes have none without XFS
project quotas), and a process per tenant on the database node.

### Resource cost

Measured on 2026-12-03:

- **Bindings proxy** (one per runner host; release build of `opngw-agent`, macOS arm64): binary
  11.7 MB (the agent image the runner already uses), 4.7 MiB resident when idle with one
  environment, about 42 MiB with 1000 open SDK connections (≈ 38 KiB each). The allocator keeps
  that memory after the connections close. Server connections of the PostgreSQL pool count
  against the same budget, at most ten per environment, binding and role.
- **Hardened PostgreSQL 18 instance** (`postgres:18-alpine`, read-only image, five
  capabilities, tmpfs for `/var/run/postgresql`, `/tmp` and `/docker-entrypoint-initdb.d`; Docker
  29 on Debian 13, x86_64, inside an LXC container): 22.4 MiB resident and no measurable CPU when
  idle after the first start; the image is 123 MB. The end-to-end test of the editor (agent,
  `OPNGW_TEST_DOCKER_SOCKET`) starts it with the runner's container configuration and runs its
  statements through `nc` on the container's loopback.
- Per environment nothing runs besides its own components: the proxy only joins its network.

### Verified on a real Docker host

`scripts/e2e-devhost.sh` (2026-12-03; Docker 29 on Debian 13, x86_64, 2 CPUs, 2 GB, inside an LXC
container; `install.sh --configure-only` with the repository's compose file: control, gateway,
runner, bindings proxy, storage and database node, internal registry; images from x86_64 binaries
cross-compiled with cargo-zigbuild):

- **SDK RPC in a real environment network:** an application (Python, standard library) reached
  `http://opngw-bindings`: `GET /v1/bindings` listed `cache`, `files` and `db`; SQLite batch in
  one transaction with a 64-bit integer returned as `"9007199254740993"`, a bad statement
  `400 sql`; bucket `PUT` with custom metadata, `GET`, `Range` (`206`), list by prefix, `DELETE`
  (`204`), then `HEAD` `404 object_not_found`. All checks, including PostgreSQL below, took 1.3 s
  through the gateway.
- **PostgreSQL pooling through the proxy** (standalone PostgreSQL 18, `pg8000` with SCRAM-SHA-256,
  simple protocol, no named statements): 20 concurrent client sessions with three transactions each
  ran on exactly **10 server connections** (`pg_stat_activity` of the application role, 10 distinct
  backend pids) in 1.1 s, without errors.
- **Nothing else reachable from the environment's network:** with `opngw-firewall.service`
  installed, connections to the gateway's bindings listener (`:7443`) and HTTPS port, the storage
  node, the database node, the sync API, the internal registry, published ports on the bridge
  address and the host's own address (`:22`, `:443`) all timed out; only `opngw-bindings:80`
  answered. (The host's address on this LAN is private, so the firewall also drops `:443`; on a
  public address the gateway stays reachable.)
- **Nothing public on the host** but the gateway (`80`, `443`, edge listener `8445`) and the
  sync API (`8444`), by `ss -ltn` on the host and by connecting from another machine (`3000`,
  `3001`, `5000`, `5080`, `5432`, `7443`, `8080`–`8082`, `9000`, `9090`, `9100` closed).
  Applications' ports and the standalone database's port are bound to the bridge address
  `10.233.0.1` only.
- **Proxy restarts and sleeping environments:** after the proxy container was recreated, the
  runner attached it again to the network of an environment that was asleep at the time (no
  container of its own running), and the bindings answered after its next wake.
- The proxy used 2.8 MiB resident with two environments; the whole installation (seven
  containers, two applications, one PostgreSQL) about 390 MB of the host's memory.
- Found and fixed on the way: a standalone database's workload had an empty environment, which
  runners refuse together with the rest of their assignment, so a runner with a standalone
  database ran nothing (opngw b517349).

### Compatible with what comes next

Scale-to-zero for containers, an isolate runtime (workerd) for JavaScript, TypeScript and Wasm
components, and workflows and cron on demand fit this design: bindings are named in the manifest
and resolved by the platform; the proxy identifies callers by network (an isolate host identifies
them by isolate instead and speaks the same RPC); a sleeping environment keeps its network, so its
bindings resolve as soon as it wakes. SQLite is the default database; PostgreSQL stays an explicit
choice and always a dedicated, isolated instance (no shared PostgreSQL tier), reached through its
binding and pooled by the proxy.

### SQLite is the default database (addendum, 2026-12-04)

PLATFORM.md §3.6 and §5 item 5: like D1 for Workers, a new application starts on SQLite.

- **Starters** (`POST /tenants/{t}/applications` with `starter`, the creation wizard, the
  framework detection) declare a SQLite resource `db` unless the request says otherwise:
  `starter.database` is `sqlite` (default), `postgres` (an instance of each environment) or
  `none`. The component reaches it as `env.db` (SDK) or `${db-url}` with the secret `db-token`.
- **Why SQLite first:** a database is a file on a database node, not a process; it costs nothing
  while idle, has continuous backups and point-in-time restore (ADR-0067), the editor, and the
  D1-like SDK binding; isolates can use it (PostgreSQL in isolates needs the socket binding,
  ADR-0086). Strata keeps queries portable, so moving later does not mean rewriting them.
- **PostgreSQL when the application needs it** (`kind: postgres`, always a dedicated instance):
  several writers that must not wait for each other (SQLite serializes writes per database, every
  request is one transaction), interactive transactions across round trips, row-level security
  for tenant isolation in the database, PostgreSQL features (`jsonb` operators, extensions,
  `LISTEN`/`NOTIFY`, logical replication), data beyond the SQLite size limit of the database node,
  or an existing PostgreSQL schema and drivers (Manduo's pgx).
- Manifests that already declare their resources are unchanged; nothing is added at deployment.
- Until database branching (M31), pull request previews refuse an application's own SQLite
  databases (ADR-0100); an application that needs previews before then is created with
  `database: none` and binds a database later.

### Conditional requests in RPC v1 (addendum, 2026-12-04)

R2's `onlyIf` for reads and writes, as additions within v1 (old SDKs send none of them):

- **Headers** on `GET`, `HEAD` and `PUT …/objects/{key}`: `if-match` and `if-none-match`
  (entity tag lists or `*`), `if-unmodified-since` and `if-modified-since` (IMF-fixdate,
  `Sun, 06 Nov 1994 08:49:37 GMT`, to the second; R2's `uploadedBefore` / `uploadedAfter`). A
  date that is not an IMF-fixdate is `400 invalid` (the storage node would ignore it). Evaluated
  in RFC 9110's order: a date condition yields to the entity tag condition of its side.
- **Reads:** the storage node evaluates them; `if-match` / `if-unmodified-since` →
  `412 precondition_failed`, `if-none-match` / `if-modified-since` → `304` (with `etag` and
  `last-modified`).
- **Writes:** a condition that does not hold → `412 precondition_failed`, nothing stored. The
  storage node checks only `If-Match: <etag>` and `If-None-Match: *` atomically, so the proxy
  reads the current object (`HEAD`), evaluates every condition itself (a date condition needs an
  existing object; `if-match: *` needs one, `if-none-match: *` needs none) and pins what it read
  with `If-Match: "<etag>"` or `If-None-Match: *` on the `PUT` or, for a body stored in parts,
  on the completion of the multipart upload. An object that changes between the read and the
  write fails with `412` as well, so the write is never based on a state that is gone.
- The SDKs map them to R2's shape: a failed condition on `get` returns the object without a
  body, on `put` returns `null` (TypeScript); Go fails with `ErrPreconditionFailed` /
  `ErrNotModified`.
- The PostgreSQL accessor's `connection_string` percent-encodes user, password and database
  (it did not before; the SDKs rebuilt an escaped one).

### Durable Objects and PostgreSQL from isolates (addendum, 2026-12-04)

ADR-0121 extends RPC v1 with `/v1/objects/{namespace}/{id}/…` (the Durable Object client in
every runtime, routed by the proxy to the environment's object hosts, and the calls of a class
host for its held WebSockets) and lets the proxy serve PostgreSQL on an isolate's socket (a
startup message instead of an HTTP request), so isolates connect with workerd's `hyperdrive`
binding through the same pool. "No WebSockets" above stays true for the data services; the
proxy holds the WebSockets of objects in class hosts (ADR-0121 §7).

## Consequences

- No data service has a public address by default; applications reach exactly their bindings.
- Applications must be redeployed once after the update so their variables point at the binding
  names; until then they keep using the public endpoints, which `install.sh --update` keeps only
  with the `--public-…` flags.
- Traffic between gateway and storage node, database node or PostgreSQL instance stays plain
  inside the platform's private network, as for public traffic before.
- Tools outside the installation cannot reach standalone databases anymore; people use the
  database editor, exports (ADR-0080) or an application.
