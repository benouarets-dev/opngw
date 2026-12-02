# ADR-0067: Continuous database backups

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 5 of `docs/plans/m19-data-services.md`; engine in ADR-0064,
  object storage in ADR-0060/0061

## Context

A database node holds the only copy of its databases. Losing the disk must not lose data, and a
mistake (a bad migration, a deleted table) should be undone to a point in time.

## Decision

- **Generations:** a database's history is a series of generations. A generation starts with a
  snapshot: the worker checkpoints the WAL into the file (`wal_checkpoint(TRUNCATE)`; the worker
  owns the only connection, and SQLite's automatic checkpoints are off) and copies the file. A new
  generation starts when the database opens and when the WAL exceeds 64 MiB.
- **WAL segments:** after every committed request the worker reads the WAL from where the last
  segment ended up to the last committed frame, verified by the WAL salts and cumulative checksums
  (frames of rolled-back transactions and torn writes are never shipped), and queues it as the next
  segment. Segments of a generation concatenated reproduce its WAL file exactly.
- **Layout:** `databases/<id>/<generation>/snapshot` and
  `databases/<id>/<generation>/wal/<sequence>-<unix ms>`, generations named by their start time;
  an uploader per database sends them in order and retries until the store accepts them.
- **Restore:** the newest generation that started before the requested time, its snapshot and its
  contiguous segments up to that time are written as the database file and its WAL; SQLite applies
  the WAL when the database opens. Because segments end at commits, every restore point is a
  committed state. A database node restores a database whose file is missing before it opens it
  (a replaced disk, a new node); if the restore fails the database stays unavailable rather than
  starting empty.
- **Retention:** generations older than seven days are removed, the two newest complete ones are
  always kept; removing a database removes its backups.
- **Where:** a platform bucket `opngw-backups` on opngw's object storage. Its data key and its
  access key are derived (HMAC-SHA256) from a random seed sealed with the vault
  (`storage_backup`); storage nodes serve it like any bucket, tenant keys cannot reach it (tenant
  bucket names never start with `opngw-`, and the bucket has no tenant). Database nodes receive
  endpoint and key over their authenticated stream (`[hosting] backup_endpoint`, e.g.
  `http://storage:9000`); without it databases have no backups.
- **Client:** a small S3 client in `opngw-database` (path-style, `SigV4` from `opngw-storage`,
  multipart for snapshots above 16 MiB); it works against any S3.

## Consequences

- The recovery point is the last uploaded commit; uploads queue in memory while the storage is
  unreachable (a long outage grows the queue and leaves snapshot copies on disk until it ends).
- **Point-in-time restore:** `POST /tenants/{t}/databases/{id}/restore` with a time in the last
  seven days records a restore request (id and time) on the database; the node receives it with
  the state, closes the database (queued requests finish, later ones fail briefly), writes the
  backup as of that time, records the request id in `<id>.restored` so it is applied once, and opens
  the database again, which starts a new generation. Older generations stay, so a restore can
  itself be undone within the retention window.
- Backups live on the same host as the databases in a single-host installation; an external S3
  endpoint protects against losing the host.
