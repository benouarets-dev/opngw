# ADR-0071: Export and import of a complete tenant

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** moving a tenant to another installation (or back after a mistake) with everything it
  owns; M19 data services

## Decision

- **One archive, encrypted with a passphrase.** Header `OPNGWTX1`, a random salt and the Argon2id
  parameters (64 MiB, three passes); the key is derived from the passphrase. The body is
  AES-256-GCM in chunks of up to 1 MiB, the nonce is the chunk's index and the additional data is
  the header plus whether the chunk is the last, so chunks cannot be reordered, swapped between
  archives, dropped or appended, and a truncated archive is noticed. Weak cost parameters in a
  header are refused. The archive is written to a work directory next to the control plane's
  database and streamed; the passphrase has at least 12 characters and is never stored.
- **Rows by schema.** `store::transfer::TABLES` lists every table that belongs to a tenant (by
  `tenant_id`, or through its user directories, applications, pools, zones, providers, buckets,
  keys and databases), parents first, with the columns sealed by the vault and their contexts.
  Rows are read and written by the columns the database has, so a column added later travels
  without code. `EXCLUDED` lists the other tables with a reason; a test fails when a table with a
  tenant reference is in neither list.
- **Secrets.** Sealed columns are opened with the source's vault on export and sealed with the
  target's on import (same contexts, since ids are kept). Hashes (API keys, tokens, passwords,
  recovery codes) and passkeys travel as they are, so people of user directories sign in as before.
- **What is left out:** accounts of the installation (users, memberships, invitations, management
  tokens, sessions, SCIM accounts, console SSO identities; the importing organization's members
  manage the tenant), runtime state and counters, sign-ins in progress, certificates issued by the
  source's own CA, application deployments (their images live in the source's registry), and
  everything that the target checks when it is created: deployed configurations (deploying checks
  host conflicts with other tenants), public certificates (issued again for the deployed hosts),
  GitHub installations (binding needs proof of access) and verified domains of user directories
  (verified again). The tenant's audit records are in the archive for reading
  (`audit.jsonl`); the target's hash chain records the import.
- **An archive is untrusted input,** even from an owner: before the transaction commits, every
  table must hold exactly the imported rows within the new tenant's scope, and every foreign key of
  an imported row must point to an object of the new tenant, so no row attaches to another tenant
  (a target in its pool, a key linked to its bucket, a user in its directory). Exactly one tenant
  row, each table once, only known tables; names and slugs are checked like new ones; references to
  accounts always become the importing person; state of the source (restore requests, export
  cursors) is reset. The Argon2id parameters in the header are bounded on both sides (8 MiB–1 GiB,
  1–10 passes, 1–8 lanes); key derivation, encryption and parsing run on blocking threads; one
  export or import runs at a time; archives are limited to 64 GiB and the rows to 1 GiB.
- **Import.** `POST /organizations/{org}/tenants/import` (raw body, passphrase in
  `X-Opngw-Passphrase`, optional `name` and `slug`) inserts every row in one transaction into
  the organization. Ids are kept: an import is a move, refused while the tenant (or a globally unique
  name such as a bucket) exists here. References to accounts that do not exist become the
  importing person. Afterwards the configuration is republished and storage and database nodes are
  woken.
- **Data.** With `[hosting] backup_endpoint` set, the archive also holds the data, read through
  the object storage: every object of the tenant's buckets (with its content type; read with a
  temporary read-only access key of the tenant that is removed afterwards) and the backups of its
  SQLite databases and PostgreSQL instances (from the platform backup buckets, under
  `databases/<id>/` and `postgres/<workload>/`). The manifest comes last and counts them. On
  import, every data entry is checked against the imported rows before the transaction commits
  (objects only into the tenant's buckets, backups only under its databases and instances);
  afterwards backups are written back under the same keys (leftovers under those keys are removed
  first) and objects through a temporary write key. A database node restores a database that is
  missing locally from its backup. Each PostgreSQL instance gets a restore request for all its
  archived WAL (`RESTORE_LATEST_MS`; the WAL shipped before the export can end before the export
  time, and PostgreSQL refuses to start when a target time is not reached), applied before its
  container is first created when the application is deployed again. The data is as recent as
  the shipped backups (WAL is shipped continuously). If writing the data fails after the rows were
  imported, the import reports it; the tenant stays and can be removed and imported again.
- **Export.** `POST /tenants/{tenant}/export` with the passphrase returns the archive. Both need an
  owner or admin of the organization (`org:manage`), since the archive holds every secret and
  person of the tenant; both are audited.

## Consequences

- Moving keeps routes, keys, people and secrets working; bucket and database contents follow in
  the same archive. An archive can be large (all objects); it is written to and read from disk
  next to the control plane's database, one file at a time.
- An archive is as sensitive as the passphrase is weak: the console asks for a long one.
