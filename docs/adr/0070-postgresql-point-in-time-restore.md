# ADR-0070: Point-in-time restore of managed PostgreSQL

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 6 of `docs/plans/m19-data-services.md`; managed PostgreSQL
  (ADR-0068) and its backups (ADR-0069)

## Decision

- **Request:** `POST /tenants/{t}/applications/{id}/postgres/{environment}/{resource}/restore`
  with a time in the last seven days (`config:deploy`, audited) records the request
  (`application_postgres_restores`, one per environment and resource) and rolls the environment's
  latest deployment out again. The console offers it in the application's settings for each
  PostgreSQL resource.
- **Delivery:** deployments put the request (`id`, time) on the instance's workload. That changes
  its fingerprint, so the runner replaces the instance; workloads with volumes are replaced
  stop-first, so the old server has shut down before anything touches the data.
- **Rebuild on the runner,** before it creates the new container, once per request id (a marker
  in its state directory): it picks the newest base backup that started before the time, downloads
  it and every WAL segment from its first segment on (plus timeline history files), packs them into
  a tar and copies that into a helper container of the instance's image on the instance's volume
  (Docker's archive API, no network). The helper keeps the WAL the stopped server had not archived
  yet and its own `pg_wal` (never overwriting the uploaded copies), so every time up to the stop is
  covered; it replaces the data directory with the base backup and writes `recovery.signal` with
  `restore_command`, `recovery_target_time`, `recovery_target_action = 'promote'` and
  `recovery_target_timeline = 'latest'`.
- **Recovery:** the instance starts normally, replays the WAL up to the time, promotes, and
  continues on a new timeline; its archiving ships the new timeline's history and segments.
- **Data directory:** `PGDATA` is `/var/lib/postgresql/pgdata`. Images up to version 17 declare
  a volume at `/var/lib/postgresql/data`; data there lived in an anonymous volume a replaced
  container never got back. Found by the restore test; instances created before this change keep
  their data only until their container is replaced.
- **Checked with a real Docker Engine:** rows written after the requested time are gone, rows
  before it (including ones only in the WAL after the base backup) are back, the instance is
  writable on timeline 2.

## Consequences

- The database is unavailable while the runner downloads and rebuilds; queries during recovery
  are read-only (hot standby).
- A time inside a base backup's run, or later than the newest WAL, fails the recovery; the
  instance then does not start and the deployment fails, and another time can be requested.
