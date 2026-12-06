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
  - What remained at first: the runner kept the instance's volume (an empty cluster and recycled
    WAL segments); since the addendum below the runner removes it once the backups are deleted.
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
- ADR-0100's block on SQLite in previews is lifted; buckets and sign-in resources followed in the
  addendum below, so nothing blocks previews any more.

## Consequences

- Most applications get previews again; their data is the base's schema unless the manifest asks
  for a copy.
- A `copy` branch of PostgreSQL reads the whole base once per opened pull request; large or busy
  databases should use `schema` and seed in the release step.
- SQLite copies need database nodes on agent 0.1.6; until then only `schema` and `empty` work.
- Left for later: branches by hand in the console (a branch without a preview), data masking and a
  branch of a standalone PostgreSQL database. Removing runner volumes of removed workloads and
  buckets and sign-in resources in previews followed in the addendum below.

## Addendum: buckets, sign-in and every other resource in previews; runner volumes (2026-12-04)

Previews of applications with a bucket or a sign-in resource were still refused (`422
preview_unsupported`): both would have been created per pull request and outlived it, and a
sign-in resource would have registered a client for unreviewed code in the base environment's
user directory. This addendum gives every resource kind a preview behaviour; no resource refuses a
preview any more. The records stay in `database_branches` (now one row per branched resource,
kinds `sqlite`, `postgres`, `bucket` and `oidc`; migration 0134 rebuilds the table for the new
CHECKs and adds `target_id`, the preview's own directory or bucket).

### Buckets: `branch: empty | copy`

- A preview gets **its own bucket** (`<app>-<preview>-<resource>`) with **its own access key**
  that reaches only it, made like any environment's at its first deployment (ADR-0063). The
  preview's bindings and `${<r>-bucket}`, `${<r>-access-key-id}`, `<r>-secret-access-key` name
  that bucket and key; the base's key is never copied into the preview (bucket keys are generated
  per environment, not inputs).
- `empty` (**default**): the bucket starts empty. Same reasoning as `schema` for databases, more
  so: buckets hold uploads (avatars, documents, invoices, exports), often more personal than rows,
  and a bucket has no schema a review would need. A `schema`-like mode does not exist for buckets
  (key prefixes are not a schema; a "keys without contents" copy would leak file names, which are
  often personal data themselves): `branch: schema` is refused on a bucket.
- `copy`: before the preview's release step, the control plane copies the base bucket's **current
  objects** into the preview's bucket **server side** (S3 `CopyObject` with the tenant's console
  key, ADR-0105; the storage node re-encrypts each object under the preview bucket's data key, no
  byte passes through the control plane). Content type and metadata come along; earlier versions,
  delete markers and the base's versioning and lifecycle settings do not (a preview is
  short-lived). It is not a snapshot: objects listed at `branched_at` are copied one by one; one
  changed meanwhile arrives in its newer version, one deleted meanwhile is skipped.
- **Size limit for `copy`: 1 GiB and 10,000 objects**, checked on the listing before the first
  copy (the branch fails with the sizes and the hint to use `empty` and seed in the release step).
  A copy reads and writes every byte on the storage nodes that serve production and doubles the
  bucket's disk use per open pull request; with the quota of 10 branched previews that is at most
  10 GiB more per application, and at the storage node's throughput a full copy takes seconds to a
  minute (10,000 requests of a few milliseconds), well inside the 10-minute gate. Larger buckets
  are what `empty` plus seeding is for, as for PostgreSQL above 5 GiB.
- Needs `[hosting] backup_endpoint` (the object storage as the control plane reaches it, as for the
  bucket browser); without it a `copy` branch fails with that message. `empty` needs nothing.
- **Removal with the preview:** the bucket, its access key and the link are deleted in one
  transaction; the storage nodes delete the bucket's objects and blobs with the next state
  (ADR-0061). The key stops working at once.

### Sign-in resources: `branch: empty | shared`

A sign-in resource (`kind: oidc`, ADR-0076) is a web client of a tenant user directory (created
with the directory when the manifest gives a `domain`), with the component's hosts as redirect
URIs. A preview runs code nobody has reviewed under a public address; whoever opens the link
signs in there. Evaluated:

| Option | For | Against |
|---|---|---|
| Client of the base directory with the base's redirect URIs (what the code did) | nothing to set up | the preview's code gets the client secret of a client real users trust; redirects go to production, so sign-in does not even work |
| **Own empty directory per preview** (chosen default) | real people's accounts, sessions, MFA and tokens never reach preview code; tokens carry the preview directory's issuer and audience, so production APIs that check them refuse them | testers create accounts (sign-up as configured in the base) or are invited; federation and SCIM of the base are not copied |
| Base directory, preview's own client with only preview redirect URIs (offered as `shared`) | staff sign in with their real accounts (company SSO through the base directory) | a person signed in to the base directory is signed in to the preview at once: preview code receives their ID token and, with API scopes, access tokens it can replay against production APIs |
| Copy of the base directory's people | realistic data | copies password hashes, passkeys and second factors: credentials must never be duplicated, and it is never data-minimal; refused (`branch: copy` on a sign-in resource) |

- `empty` (**default**): the preview's first deployment creates a directory
  `<directory>-<app>-pr-<n>` (shortened to 100 characters) on the host
  `pr-<n>-<app>-<first label of the base directory's domain>.<rest>` (shortened to a 63-character
  label; the application's name keeps two applications sharing a directory apart), so the
  wildcard DNS record that serves the preview's routes usually serves its sign-in pages too. Sign-up,
  passwords and the MFA policy follow the base directory; people, groups, organizations, identity
  providers, SCIM, branding and keys do not. Its domain counts as verified when the base
  directory's is (a derived name of a proven directory, like the preview's route hosts, which are
  never verified either); certificates follow as for other directories. Preview directories do
  not count against the tenant's limit of user directories; the branch quota bounds them (10
  per application). The client is a web client with the **preview's** route hosts
  (`pr-<n>-…`) as redirect and sign-out URIs and the manifest's scopes.
- `shared`: the preview gets its own client in the base directory (named like the application,
  with the preview's number) whose redirect and sign-out URIs are only the preview's hosts. It is
  an explicit choice in the manifest, visible in review; the ADR's warning applies.
- `${<r>-issuer}`, `${<r>-client-id}`, `${<r>-directory-id}` and `<r>-client-secret` of the
  preview name its directory and client; the base's client secret never reaches the preview.
- **Removal with the preview:** `empty` deletes the preview's directory with everything in it
  (people who signed up there, sessions, refresh tokens, clients, keys); `shared` deletes the
  preview's client (its refresh tokens end). The base directory and its clients are never touched:
  the control plane only deletes the directory or client recorded in the branch (`target_id`), and
  never one that is the branch's base (`source_id`).

### Every other kind

| Kind | In a preview | At removal |
|---|---|---|
| `sqlite`, `postgres` (run by opngw) | branch, above | above |
| `kv`, `queue` | own, empty | deleted with the preview's databases |
| `durable_object` | own storage on the runner, empty. A copy would be meaningless: object ids derive from the namespace's unique key, which contains the environment (ADR-0121), so the same name gives another id in the preview | the environment's `object_storage` and backup records go; its backups (`objects/<tenant>/<app>/<env>/` in the runners' bucket) are deleted after the same 2-minute grace as PostgreSQL's; the runner removes the environment's objects directory (below) |
| `workflow` | own instances, none at the start | the preview's instances with their steps, events and history are deleted |
| cron triggers | run in the preview as written, against the preview's own resources | their run records go |
| email (`triggers.email`, ADR-0111) | a preview receives mail only from a routing rule that names its environment; nothing is set up per preview | rules naming it stay (tenant configuration) and reject mail like any environment without a deployment |
| `service` | reaches the other application as the base does (the target decides) | nothing to remove |
| `provider: external`, `postgres` with `database:` | shared with the base, inputs copied (ADR-0100) | nothing to remove |

### Runner volumes of removed workloads

The runner never removed volumes, so a removed preview left its PostgreSQL instance's volume (an
empty cluster and recycled WAL) and any component volume behind. The runner cannot tell on its own
which absent workload is gone for good: a sleeping environment's containers are left out of the
assignment too (ADR-0085), and a database must never lose its volume to a nap.

- The **control plane decides**: when a preview's environment is retired, the volumes of its
  workloads on each runner and its Durable Objects directory are recorded as retired (table
  `retired_volumes`, migration 0134). A PostgreSQL instance's volumes are **held** until its
  backups are deleted (above); only then are they released. Nothing else is ever retired:
  production and branch environments, standalone PostgreSQL databases and every environment that
  still has a deployment keep their volumes.
- The signed assignment carries the released ones as `retired_volumes` (Docker volume names
  without the `opngw-` prefix) and `retired_objects` (`<tenant>/<application>/<environment>`), so
  they are covered by the control plane's signature like the workloads. Only runners that report
  agent **0.1.6** or later get them: older agents refuse unknown fields in an assignment.
- The runner removes a retired volume only if it carries its `managed` label, no workload of the
  current assignment mounts it, and no container uses it (Docker refuses that anyway); it removes
  a retired objects directory only if no workload of the assignment belongs to that environment.
  Removing what is already gone is a no-op, so entries are simply repeated.
- An environment that is assigned workloads again (a reopened pull request) is no longer retired:
  its entries are dropped in the same transaction. Entries are forgotten 7 days after their
  release; a runner that was offline longer keeps those volumes for an operator to remove.

### Consequences of the addendum

- Every application gets previews; what each resource holds there is said in the manifest and in
  `GET …/environments` (`databases` for SQLite and PostgreSQL as before, `resources` for buckets
  and sign-in).
- A removed preview leaves nothing: no bucket, object or key, no directory or client, no database,
  backup, workflow instance or volume (with agent 0.1.6 on the runners).
- Left for later: copying bucket objects in the background beyond the limit; a preview
  directory's own branding.

## Addendum: manual branches without a preview (2026-12-06)

ROADMAP M31 "Manual database branches in the console". Neon and Supabase let a developer branch
a database by hand to try a migration or a fix; previews only branch at a pull request's first
deployment. A manual branch reuses this ADR's records and machinery for one database, with no
deployment and no migration of the store.

- **What it is:** a branch record of the application environment `branch-<name>` (never
  deployed, never listed as an environment) for the base's resource. `<name>` has 1–30
  lowercase letters, digits and `-`, starts with a letter, and is unique per application. Modes
  as in the manifest: `schema` (default), `copy`, `empty`. Only databases of application
  environments can be branched (the records are keyed by application); a manual branch is not
  branched again, and standalone databases are copied with an export and an import (ADR-0080).
- **SQLite:** `POST /tenants/{t}/databases/{id}/branches` records the branch, then makes a new
  database linked to `branch-<name>` (the record first, so a database node never sees a branch
  without its base). `copy` is the database node's copy (`branch_of`, agent 0.1.6 or later on
  every approved node), `schema` the control plane's copy of the schema and migration history
  through the query API, `empty` is ready at once. The branch is an ordinary database: editor,
  tokens and bindings by id.
- **PostgreSQL:** `POST /tenants/{t}/postgres/{instance}/branches` makes a standalone database
  (ADR-0081) named `<name>` with the base's major version and grants on the runner with the
  fewest workloads; its id is the record's `target_id`. Once it runs, an export job on the base
  (`branch_export_script`, `copy` refused above 5 GiB) and an import job into the branch fill
  it. Its roles are `<name>_owner` and `<name>_app`; the import first creates the base's roles
  there without login and makes the branch's roles their members, so policies and grants of the
  dump that name the base's roles apply to the branch's. The branch is reached as any standalone
  database (editor, `POST …/connection`, a binding `{ kind: postgres, database: <name> }`).
- **Progress:** the hosting loop drives open manual branches every tick (`branches::manual::step`,
  with the previews' SQLite step; PostgreSQL waits for the standalone database to run, then for
  the base). A branch not ready within 10 minutes (SQLite) or 60 minutes (PostgreSQL) fails;
  removing it and branching again retries.
- **Listing and removal:** `GET …/branches` lists a base's branches with name, kind, mode,
  status, message, base, times, copied bytes and the branch's `database_id` (SQLite) or
  `postgres_instance` and `postgres_database` (PostgreSQL). `DELETE …/branches/{name}` removes the
  SQLite branch's database (the node deletes the file and its backups) or the standalone database
  (refused with `409 in_use` while an environment binds it; its backups expire after seven days
  as for every removed standalone database), then the record.
- **Limits and rights:** manual branches count against the 10 branched environments of an
  application (`422 branch_quota`), with the previews. Listing needs `config:read`, creating and
  removing `config:write` (as creating a database). Creations and removals are audited
  (`application.database.branch`, `application.database.unbranch`, `postgres.create`,
  `postgres.delete`), and so are the export and import jobs.
