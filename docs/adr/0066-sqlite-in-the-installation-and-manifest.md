# ADR-0066: SQLite databases in the installation and the manifest

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 5 of `docs/plans/m19-data-services.md`; ADR-0062 and
  ADR-0063 for the same pattern with buckets, ADR-0064/0065 for the engine and nodes

## Decision

- **Installation:** `install.sh` runs a database node (`database` service, agent image,
  `OPNGW_DATABASE_KEY`, declared setup key `local-database`, volume `database-data`) and a
  platform route `db.<domain>` (`--database-domain`) to `database:9100` with a 60 s timeout (the
  node stops a request after 30 s; request bodies stay within the gateways' default limit).
  `[hosting] database_endpoint` is the address applications receive.
- **Manifest:** `resources: { <name>: { kind: sqlite } }` provides `${<name>-url}` (the query URL,
  `<endpoint>/v1/databases/<id>/query`), `${<name>-database-id}` and the secret `<name>-token`.
  The first deployment of an environment creates the database `<application>-<environment>-<name>`
  (random suffix when taken, 1 GiB limit) and a token in one transaction with the link
  (`application_databases`); later deployments reuse them, a revoked token is replaced, a deleted
  database is created again (empty). Removing the application keeps the database.
- **Console:** Hosting → Databases lists, searches, creates and deletes databases; a database's
  page shows its query path and its tokens (created once-visible, revoked).
- Provisioning of buckets and databases lives in `crate::provision`.

## Consequences

- One database node per installation until WAL shipping and replicas (next step).
- Applications call the query API through the gateway (TLS, logs); an internal address for
  applications on the same host is open, as for buckets.
