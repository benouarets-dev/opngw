# ADR-0120: Database branches for previews

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M31 item 1 (database branching); ADR-0100 (pull request previews), ADR-0064 to
  ADR-0067 (SQLite on database nodes, their backups), ADR-0068 to ADR-0070 and ADR-0080
  (managed PostgreSQL, its backups and its export and import jobs), ADR-0083 (bindings; SQLite is
  the default database of new applications), ADR-0092 (online SQLite snapshots on runners)

## Context

ADR-0100 gave every pull request a preview environment but refused previews of applications with
an own SQLite database: the database would be created per pull request and outlive it. Since the
ADR-0083 addendum new applications get SQLite by default, so most new applications had no
previews. A preview with an own PostgreSQL instance got an empty instance, which is rarely what a
reviewer wants to look at.

A preview needs a database of its own (its code is not reviewed yet and must not write into the
base environment's data), with the base's schema and, where wanted, its data, created before the
preview's migrations run and removed with the preview.

## Decision

### When and from what

- A **branch** is made per database resource the first time a preview deploys: when its pull
  request is opened or reopened, or when a preview is opened through the API (below). The base is
  the environment the pull request's **base branch** deploys (as a push to it would: the
  environment with that `branch`, else the default branch's — usually `production`; the
  environment with `pull_requests: true` only lends its settings), **at that moment**: its current
  SQLite database, or its running PostgreSQL instance. Later pushes to the pull request keep the branch; a reopened
  pull request gets a new one (closing removed the old one).
- **Migrations run on the branch:** a preview's deployment waits in `pending` until its branches
  are ready; only then does its release step (migrations) run, so the pull request's migrations
  apply to the branched schema exactly as they will to the base after the merge. Without a release
  step the services start once the branches are ready.
- **No merge of data.** "Merge to the parent" is the pull request's merge: the base environment
  deploys the merged code and runs the same migrations on its own data. Nothing written in a
  preview flows back.
- A base environment that has no database yet (never deployed) gives an empty branch, said so in
  the branch's message.

### What is copied: `branch: schema | copy | empty`

A resource of `kind: sqlite` or `kind: postgres` run by opngw may say what its branches get:

```yaml
resources:
  db: { kind: sqlite, branch: copy }
```

- `schema` (**default**): the tables, indexes, views and triggers of the base, plus the rows of
  migration history tables (`_prisma_migrations`, `__drizzle_migrations`, `d1_migrations`,
  `_sqlx_migrations`, `schema_migrations`, `knex_migrations`, `knex_migrations_lock`,
  `goose_db_version`, `flyway_schema_history`, `alembic_version`, `django_migrations`,
  `__EFMigrationsHistory`, `SequelizeMeta`, `atlas_schema_revisions`, `migrations`), so the
  migration tool sees the base's history and runs only the pull request's new migrations. No other
  rows.
- `copy`: every row of the base, consistent at one moment.
- `empty`: a new empty database; the release step builds it from scratch (and may seed it).

**Why `schema` by default.** The base environment of previews is usually production, and its rows
are personal data of real people. A preview runs code nobody has reviewed yet, under a public
preview address, often with debug output and with more people looking at it. Copying production
rows there is a new processing of personal data that needs its own justification under the GDPR
(purpose limitation and data minimisation, Art. 5(1)(b) and (c); security of processing, Art. 32),
and Art. 25(2) asks for data protection **by default**: only the data needed for the purpose.
Reviewing a pull request needs the schema; it needs real rows only in some teams and for some data,
so copying them is an explicit choice in the manifest (`branch: copy`), visible in review of the
manifest itself. Masking (rewriting columns while copying) is left out: rules per column are easy
to get wrong and give a false sense of safety; teams that need realistic data seed it in their
release step.

`branch` is refused on other kinds, on `provider: external` and on references to a standalone
PostgreSQL database (`database: <name>`): those live outside the environment and stay shared
between a preview and its base, as before.

### SQLite: a copy on the database node

- The control plane creates the preview's database as for any environment (ADR-0066:
  `<app>-<environment>-<resource>`, its own token) with the base's size limit, and hands it to the
  database nodes with the new field `HostedDatabase.branch_of` (field 7: the base database's id)
  for `copy`.
- The node (agent 0.1.6, `opngw-agent database`) copies before its engine opens the file: when
  the branch's file does not exist and the backup bucket holds no backup of the branch itself, it
  takes **SQLite's online backup of the base in one step** from a read-only connection — one read
  transaction in WAL mode, so one committed state, while the base keeps serving (its writer is not
  blocked; only its checkpoint waits for the reader, which the engine already tolerates) — into a
  temporary file, checks it with `PRAGMA quick_check` and renames it into place. This is the
  snapshot ADR-0092 measured for Durable Objects; the engine crate (`opngw-database`) is unchanged.
  A node that lost its disk later restores the branch from the branch's own backups, not from the
  base again. A missing base file leaves the branch closed (retried with the next state), never
  empty.
- The copy needs every approved database node at agent 0.1.6 or later; with an older one the branch
  fails with that message instead of silently starting empty (older nodes ignore the field).
- `schema`: the database starts empty and the control plane copies the schema through the query
  API with its editor token (ADR-0083): the base's `sqlite_schema` entries in creation order
  (tables, then indexes, views and triggers) and the migration history rows (one
  `INSERT … SELECT … FROM json_each(?)` per table), in one batch where it fits.
- **When it shows:** the branch is ready once the branch answers the control plane's query
  (`copy`: the node copied it before opening it) or the schema is in. `branched_at` is that moment
  for SQLite (the copy is taken between `created_at` and it, seconds apart).

### PostgreSQL: `pg_dump` and `pg_restore` through the instance jobs

The preview has an own instance (ADR-0100) in its own network, with its own volume, roles and
passwords. Evaluated:

| Option | For | Against |
|---|---|---|
| `CREATE DATABASE … TEMPLATE <base>` | fast file copy | only inside one cluster, and the template must have no other connection: production would have to stop serving for every branch; a branch in the base's cluster would also share its roles, so preview code could reach production |
| Base backup + WAL of the base (ADR-0069/0070) restored into the preview instance | physical copy, no load on the base | copies the base's roles **with their passwords**, needs the same major version (a pull request that upgrades PostgreSQL could not branch), copies the whole cluster, and restoring another workload's backups needs a new field in the signed workload, i.e. a runner release; always `copy`, never `schema` |
| Logical replication (publication/subscription) | could stay current | needs `wal_level = logical` and a replication slot on production that holds WAL while a preview lives; a preview should not follow production anyway |
| **`pg_dump -Fc` of the base, `pg_restore` into the branch** (chosen) | the export and import jobs of ADR-0080 exist and need no runner change; an MVCC snapshot while the base serves; works across major versions; `--no-owner` restores as the preview's owner role, so the preview's roles and passwords stay its own; `schema` is a `pg_dump` option | reads the base's rows once per branch (load on production); slower than a file copy for large databases |

- **Flow:** once the preview's instance is healthy (the gate starts it alone first), the control
  plane queues an export job on the base instance (`copy`: `pg_dump -Fc`; `schema`: the same with
  `--exclude-table-data` for every table except the migration history tables above), copies the
  dump within the PostgreSQL backup bucket from `postgres/<base>/exports/` to
  `postgres/<preview>/imports/` (through a temporary file of the control plane), queues an import
  job on the preview's instance (ADR-0080's script: a new database with the init script's
  privileges, restored as the owner, swapped in) and removes both files afterwards. `branched_at`
  is the start of the export job (the snapshot `pg_dump` takes). These jobs show in the instances'
  job lists like other exports and imports.
- **Size limit:** the export script refuses a base larger than **5 GiB** (`pg_database_size`) for
  `copy` (exit with a message; the branch fails): a dump and restore of that size takes minutes to
  tens of minutes and twice the disk while it runs. `schema` has no limit.
- **Timeouts:** a PostgreSQL branch must be ready within **60 minutes** of its deployment entering
  `pending`, a SQLite branch within **10 minutes**; otherwise the deployment fails with the reason.
  The jobs keep their own limits (15 minutes in the queue, 8 hours running). A base instance that
  does not run (its environment asleep or failing) delays the branch until that timeout.
- A failed branch fails the deployment with its message; the next push to the pull request tries
  the branch again.

### How the preview reaches its branch

Nothing changes for applications: the branch is the preview environment's own resource.

- SQLite: the preview's binding `<r>` points at the branch's database id (`environment_bindings`),
  `${<r>-url}` and `${<r>-database-id}` carry the branch's id, `<r>-token` is the branch's own token.
  The base's token never reaches the preview.
- PostgreSQL: `<r>` resolves to the preview's instance in the preview's network; `<r>-url`,
  `<r>-owner-url` and the passwords are generated for the preview environment.

### Lifecycle and quotas

- **Removal with the preview** (pull request closed, or `DELETE …/previews/{number}`):
  - every database linked to the preview environment (SQLite branches, and the KV namespaces and
    queues the preview had) is deleted; the database node deletes the files and their backups;
  - a PostgreSQL branch is dropped first: a job on the preview's instance stops WAL archiving,
    drops the database (`WITH (FORCE)`), checkpoints and empties the local WAL archive. The
    environment's workloads are removed once that job finished (or failed, or after 10 minutes);
    then the control plane deletes the instance's objects in the backup bucket (its base backups
    and WAL, which hold branch data). Until then the preview is listed with its branches in
    `removing`.
  - What remains: the runner keeps the instance's volume (an empty cluster and recycled WAL
    segments), as for every removed environment (ADR-0100); removing volumes of removed workloads
    is a runner change for later.
- **Quota:** at most **10 previews with database branches per application** at a time; a further
  preview is refused with `422 branch_quota` (close a pull request). A SQLite branch has the base's
  size limit; a PostgreSQL branch counts against the runner like any instance.
- Records: table `database_branches` (migration 0132; application, environment, resource, kind,
  mode, base environment and database or workload, status, message, jobs, times). Not part of
  tenant exports, like `application_previews`. Audit: `application.database.branch` when a branch
  is planned, `application.database.unbranch` when it is removed.

### Previews without GitHub and the view

- `PUT /tenants/{t}/applications/{id}/previews/{number}` (`config:deploy`) opens or updates a
  preview by hand: `{ "branch", "base"?, "title"?, "images"? }`, deployed with the application's stored
  manifest (or built from `branch` of its repository when components need builds); `base`
  (optional, default: the default branch) names the branch it would go into. It is what the
  webhook does without GitHub, for applications deployed from the CLI and for the end-to-end test.
- `GET …/applications/{id}/environments` lists a preview's branches under `databases`:
  `resource`, `kind`, `mode`, `status` (`pending`, `copying`, `ready`, `failed`, `removing`),
  `source_environment`, `created_at`, `branched_at`, `message` — so the console can show
  "branched from production at 14:02".
- ADR-0100's block on SQLite in previews is lifted; buckets and sign-in resources still block
  previews.

## Consequences

- Most applications get previews again; their data is the base's schema unless the manifest asks
  for a copy.
- A `copy` branch of PostgreSQL reads the whole base once per opened pull request; large or busy
  databases should use `schema` and seed in the release step.
- SQLite copies need database nodes on agent 0.1.6; until then only `schema` and `empty` work.
- Left for later: branches by hand in the console (a branch without a preview), data masking,
  removing runner volumes of removed workloads, buckets and sign-in resources in previews, and a
  branch of a standalone PostgreSQL database.
