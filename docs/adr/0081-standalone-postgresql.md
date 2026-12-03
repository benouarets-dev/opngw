# ADR-0081: Standalone managed PostgreSQL

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** the console's Databases page creates SQLite databases (ADR-0065); people want to
  create PostgreSQL there too, without an application. Managed PostgreSQL (ADR-0068) exists as a
  resource of an application environment, with backups, point-in-time restore, export and import
  (ADR-0069, ADR-0070, ADR-0080)

## Context

An application's instance lives in its environment's private network and nobody else reaches it
(ADR-0072). A standalone database has no application: it must be reachable from applications of
any environment and from outside (a developer's `psql`, a BI tool), so it needs a public endpoint
with TLS. The gateway proxied HTTP only, and runner assignments came from application deployments
alone (`runner_workloads.application_id` references an application).

## Decision

- **API next to the application instances** (ADR-0080), so the SQLite endpoints stay as they are:
  `POST /tenants/{t}/postgres` with `{ "name", "version"?: "16"|"17"|"18" (default 18),
  "grants"?: "default"|"explicit", "owner"?: "default"|"bypass-rls", "allow"?: [CIDR] }`
  (`config:write`, like creating a SQLite database); `PATCH /tenants/{t}/postgres/{instance}`
  `{ "allow" }`; `DELETE /tenants/{t}/postgres/{instance}` with `{ "confirm": "<name>" }`;
  `POST …/{instance}/restore` `{ "at" }` (`config:deploy`, ADR-0070 for this workload);
  `POST …/{instance}/connection` (`config:deploy`, audited) returns host, port, database, both
  roles with their passwords and `sslmode=verify-full` URLs — listings never carry passwords.
  Standalone databases are listed by `GET /tenants/{t}/postgres` first, with `kind: standalone`,
  `application: null`, `environment: null` and an `endpoint` (host, port, allow list); export,
  import and their jobs work unchanged because jobs are keyed by workload. `name` is 1–40
  lowercase letters, digits and `-` (not `postgres`, `template0/1` or `opngw…`), unique per
  tenant; the database and roles are `<name>`, `<name>_owner`, `<name>_app` (`-` becomes `_`),
  made by the same generated component and init script as an application's (`postgres_component`
  with the name in place of the application's).
- **Placement:** table `postgres_instances` (migration 0086) holds name, version, options, allow
  list, host, runner, the workload (`pg-<12 hex>`, own network and volume, port 5432 published on
  the runner's private address, `postgres_backup`) and the three passwords, generated at creation
  and sealed together with the vault (`postgres-instance:<id>`). The database is assigned to the
  approved runner with the fewest workloads at once; a runner's assignment is its
  `runner_workloads` plus its `postgres_instances`, so runners need no change, and the `Secrets`
  call answers for these workloads from the sealed passwords. WAL archiving, base backups,
  point-in-time restore, export and import come with the workload as for application databases.
- **Reachability through the gateway:** `[listener] postgres_address` (e.g. `0.0.0.0:5432`, off by
  default) on gateways, and a host per database `<name>.<tenant slug>.<org slug>.<[hosting]
  postgres_domain>` (a wildcard DNS record points to the gateways; without `postgres_domain` the
  databases have no public host). Certificates come from the existing ACME machinery (HTTP-01,
  one per host, requested like the hosts of live applications). The listener accepts:
  - classic negotiation: an 8-byte `SSLRequest`, answered `S`, then TLS;
  - direct TLS (PostgreSQL 17+, `sslnegotiation=direct`), which must offer ALPN `postgresql`.

  ALPN `postgresql` is selected whenever the client offers it (libpq 17+ always does); older
  clients in the classic negotiation offer none and get none. `GSSENCRequest` is answered `N`, a
  plaintext startup gets a FATAL error ("TLS connections only"). The certificate and the database
  are chosen by SNI (libpq sends it; connecting by IP address does not work); the allow list is
  checked before the handshake completes. The decrypted connection is then spliced as bytes to the
  instance's published address (inside the installation's private network; PostgreSQL behind it
  sees a plain connection and authenticates with SCRAM). The routes travel in the snapshot as
  `postgres_routes` (host, targets, allow list), only for databases whose container runs and left
  out while empty, so gateways of an older release keep accepting snapshots until the first
  standalone database runs.
- **Applications use a standalone database through an external resource** (ADR-0073):
  `resources.db: { kind: postgres, provider: external }` with the connection URL as the input
  secret `db-url`. A reference such as `{ kind: postgres, database: <name> }` that fills the values
  by itself is left for later: it ties deployments to another resource's lifecycle (removing a
  database in use) and to its secrets.
- **Delete** removes the instance and its runner stops the workload; backups stay until their
  seven-day retention ends, and the data volume stays on the runner (as for removed application
  environments).
- Audited: `postgres.create`, `postgres.update`, `postgres.delete`, `postgres.restore`,
  `postgres.connection.reveal`, and for jobs `postgres.export`, `postgres.import`,
  `postgres.export.download` with the subject `postgres:<instance>`.
- **Checked:** the listener against a real PostgreSQL 18 with `psql` 18, `sslmode=verify-full` in
  both negotiations, a plaintext attempt refused with the message, GSSAPI declined, unknown hosts,
  missing ALPN on direct TLS and the allow list refused (fake upstream); the standalone workload
  started in Docker as the runner starts it, both roles logging in over TCP with their passwords,
  the application role unable to create tables, an export and an import; the API from creation to
  removal against a storage node (placement, assignment, routes once the container is reported,
  connection, export job, allow list, restore request, removal, audit).

## Consequences

- A database reachable from the internet: protected by TLS, generated 32-character SCRAM
  passwords and the optional allow list; never without TLS. Gateways do not inspect queries.
- Clients behind a TCP load balancer reach the listener with the balancer's address (no PROXY
  protocol on this listener yet), so allow lists need direct connections.
- Not yet: moving standalone databases with a tenant export (ADR-0071), moving one to another
  runner, removing the volume of a deleted database, PostgreSQL port publishing in
  `install.sh`/compose (the listener is configured by hand), and a manifest reference to a
  standalone database.

## Addendum 2026-12-03: superseded in part by ADR-0083

Data services have no public addresses anymore. The public PostgreSQL listener of the gateways
(`[listener] postgres_address`, `[hosting] postgres_domain`/`postgres_port`, the snapshot's
`postgres_routes`, the certificates for those hosts and the allow list) is removed; old settings
are ignored with a warning. Applications reach a standalone database through a binding,
`resources.<r>: { kind: postgres, database: <name> }`, which provides the same values as an
instance of the environment (the "reference left for later" above); people use the database
editor. The instance view drops `endpoint` and lists the environments that bind the database;
`PATCH` (allow list) is gone; `connection` returns database, roles and passwords only; a bound
database cannot be deleted (`409 in_use`). Placement, the workload, backups, point-in-time
restore, export and import stay as decided here.
