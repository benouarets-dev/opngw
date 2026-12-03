# ADR-0080: Export and import of managed PostgreSQL

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** the console's Databases page; managed PostgreSQL (ADR-0068), its backups (ADR-0069)
  and point-in-time restore (ADR-0070)

## Context

People want a copy of an application's database (to inspect it, to move it elsewhere) and to load
one (from a previous host, from another environment). The control plane cannot reach an
instance: it runs on a runner, in the environment's private network. The runner already drives
the instance's container through the Docker API (`docker exec` for WAL archiving and base
backups) and holds the PostgreSQL backup bucket's key. Runners are released from their own
repository, pinned to an opngw tag, and must keep working when the control plane is upgraded
first.

## Decision

- **Instances in the tenant API:** `GET /tenants/{t}/postgres` lists the PostgreSQL instances of
  the tenant's applications (every environment × every `kind: postgres` resource run by opngw,
  from the stored manifests; paged with `offset`/`limit`, filtered by `q`), each with its id (the
  workload id, stable per application, environment and resource, and the key prefix of its
  backups), application, version, role names, whether the environment is deployed, the container
  state, the newest base backup, the earliest restorable time and the last export and import.
  `GET /tenants/{t}/postgres/{instance}` reads one.
- **Jobs:** an export or import is a row of `postgres_jobs` (migration 0085), keyed by the
  workload id (application, environment and resource are optional columns, so instances that no
  application declares can reuse it) with `pending → running → succeeded | failed`, a message,
  the requester and times. One pending or running job per instance (a partial unique index). Both
  need `config:deploy`, as a restore does: an export gives every row away, an import replaces
  them. Creating one and downloading an export are audited (`application.postgres.export`,
  `application.postgres.import`, `application.postgres.export.download`). Jobs no runner took in
  15 minutes (the instance does not run, or its runner predates this ADR) and jobs without a
  result after 8 hours fail.
- **Delivery to the runner:** two new runner RPCs, `PostgresJobs` (a stream like `Builds`: queued
  jobs of the runner's workloads now and when new ones are queued; handed out once, again after
  the runner reconnects) and `PostgresJobResult`. A job is generic: a script run with `sh -c` as
  `postgres` in the container of replica 0, an optional input object copied in as
  `/var/lib/postgresql/opngw-job/input` (on the volume) and an optional output object the
  script's standard output is stored as. The runner accepts only workloads of its assignment with
  `postgres_backup` and keys below `postgres/<workload>/`. The scripts are made by the control
  plane next to the init script they mirror, so they are tested in this repository and change
  without a runner release; they run with no more power than the instance's start command, which
  the control plane writes already. Not new fields on the signed workload: `Workload` denies
  unknown fields, so older runners would reject every assignment.
- **Export:** `POST …/postgres/{instance}/exports` queues `pg_dump -Fc` as the superuser over the
  local socket. The instance keeps serving (no restart, an MVCC snapshot). The runner streams the
  output to a file and uploads it to `postgres/<workload>/exports/<job>.dump`.
  `GET …/exports/{job}/download` streams it (through a file of the control plane) as
  `<application>-<environment>-<resource>-<yyyymmdd-hhmmss>.dump` for seven days; then the file is
  removed.
- **Import:** `POST …/postgres/{instance}/imports?confirm=<resource>&file_name=…` with the dump as
  the raw request body (at most 10 GiB). The resource name guards against accidents. The control
  plane streams the body to a file, recognizes the format (`PGDMP` = custom, else plain SQL),
  stores it at `postgres/<workload>/imports/<job>` and only then queues the job; the file is
  removed once the job finished. The import runs online through `docker exec`, not as a
  stop-first replacement (ADR-0070): it needs a running server, and the database it replaces must
  stay usable until the new one is complete.
- **Replace semantics:** the script creates a new database `opngw_import` from `template0`, gives
  it exactly the privileges of the init script (`postgres_setup`, shared with it: owner of the
  database and of `public`, `CONNECT` revoked from `PUBLIC`, connect and usage for the application
  role, the default privileges unless `grants: explicit`), and restores into it **as the owner
  role**: `pg_restore --no-owner --no-tablespaces --no-security-labels --no-subscriptions
  --no-publications --exit-on-error`, plus `--no-acl` unless `grants: explicit` (the default
  privileges grant the application role the same rights a fresh migration run would; with
  explicit grants the dump's grants are kept, so role names must match). Plain SQL runs through
  `psql -v ON_ERROR_STOP=1` as the owner; it must not set other owners or grant to unknown roles
  (`pg_dump --no-owner --no-acl`). As the owner, a dump cannot create roles, superuser objects or
  untrusted extensions; the roles keep their passwords and `BYPASSRLS` (`owner: bypass-rls`),
  which live outside the database. Only when the restore succeeded the live database is swapped:
  its connection limit drops to 0 (applies to both roles), open sessions are ended, it is renamed
  to `opngw_previous`, `opngw_import` takes its name and the old one is dropped; applications
  reconnect. Any failure before leaves the live database as it was; a swap interrupted between
  the renames is repaired at the start of the next import.
- **The state before stays reachable:** database creation, renames and drops are WAL-logged, so a
  point-in-time restore (ADR-0070) to a time before the import brings the old database back.
- **Files:** exports and imports share the PostgreSQL backup bucket but are not backups: the
  WAL/base retention ignores them, tenant archives (ADR-0071) leave them out, and the table is not
  exported with a tenant.
- **Checked with a real Docker Engine** (PostgreSQL 16, 17 and 18, the generated component with
  `owner: bypass-rls`): an export while serving; an import of it with an application session open
  (ended by the swap) brings back the rows, drops what was created after, leaves the database,
  `public` and every table owned by the owner role, forced row-level security, `CONNECT` revoked
  from `PUBLIC`, the default privileges and the policy applying to the application role, which
  cannot create tables; `grants: explicit` keeps the dump's narrow grants; a plain SQL import; a
  broken custom or SQL dump and `CREATE ROLE … SUPERUSER` fail without touching the database; an
  interrupted swap is repaired.

## Consequences

- An import replaces the whole database: data written between the export and the import is gone
  (but restorable to a point in time). Database-level settings (`ALTER DATABASE … SET`) of the old
  database do not move over.
- Exports and imports take disk: the control plane holds the uploaded or downloaded file once,
  the runner a copy in its state directory, the instance's volume the input during an import, and
  the new database exists next to the old one until the swap.
- A plain SQL dump can run psql meta-commands (`\connect`, `\!`) inside the instance; it gains
  nothing the tenant does not have already (the superuser password is one of its secrets).
- Runners without `PostgresJobs` leave jobs queued; they fail after 15 minutes with a message.
