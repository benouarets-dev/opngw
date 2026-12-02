# ADR-0069: Backups of managed PostgreSQL

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 6 of `docs/plans/m19-data-services.md`; managed PostgreSQL
  in ADR-0068, object storage in ADR-0060/0061, database backups in ADR-0067

## Context

A generated PostgreSQL instance keeps its data in one volume on one runner. Losing the host or a
bad migration must not lose data. Runners already drive the instances' containers through the
Docker API; the official image has `pg_basebackup` and `gzip` but no S3 client.

## Decision

- **WAL archiving in the instance:** the generated component starts PostgreSQL with
  `wal_level=replica`, `archive_mode=on`, `archive_timeout=300` and an `archive_command` that
  copies finished segments (via a temporary name) into `/var/lib/postgresql/archive` on its
  volume. Archiving never depends on the network.
- **The runner moves them:** every minute the runner (which runs the instance) lists that
  directory with `docker exec` as `postgres`, uploads each segment gzip-compressed, and deletes it
  after the upload. If the storage is unreachable, segments wait on the volume.
- **Base backups:** once a day (and when none is in the bucket) the runner runs
  `pg_basebackup -D - -Ft -X fetch -Z gzip` in the container, streams the output into a file in
  its state directory and uploads it (multipart). The object name carries the WAL segment that was
  current before the backup started; segments before it are not needed for that backup.
- **Layout:** `postgres/<workload>/wal/<segment>.gz` and
  `postgres/<workload>/base/<unix ms>-<segment>.tar.gz` (the workload id is stable per
  application environment and resource).
- **Retention:** base backups older than seven days are removed, the two newest are kept, and WAL
  segments before the first segment of the oldest kept base backup are removed.
- **Bucket and key:** a second platform bucket `opngw-postgres-backups` with its own data key and
  access key, derived from the same sealed seed as the database backup bucket (ADR-0067) under
  other labels. Runners get it from `Runner.BackupTarget` (authenticated, runners only; the secret
  is never in a signed assignment); database nodes cannot reach it, runners cannot reach the
  SQLite backups. Runners already have full control of the instances they run, so the key adds no
  access to data they could not read.
- **Checked with a real Docker Engine:** an instance started like the generated component, a base
  backup, rows inserted afterwards, archived segments; a new instance restored from only the
  uploaded objects (base backup extracted, segments as `restore_command` source,
  `recovery.signal`) had every row, including those written after the base backup.

## Consequences

- The recovery point is at most `archive_timeout` (5 minutes) plus the upload interval behind; a
  busy database archives full segments sooner.
- Restores to a point in time through the API and console: ADR-0070.
- Each archive timeout switches to a new 16 MiB segment if anything was written; compression
  keeps the stored size close to the WAL actually produced.
