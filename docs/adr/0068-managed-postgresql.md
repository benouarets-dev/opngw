# ADR-0068: Managed PostgreSQL per application environment

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 6 of `docs/plans/m19-data-services.md`; runners (ADR-0053),
  generated secrets (ADR-0055), resources in the manifest (ADR-0063)

## Context

Applications such as Manduo need PostgreSQL with two roles: an owner that runs migrations and an
application role that row-level security applies to (no `BYPASSRLS`). Running the database as a
hand-written worker component works but repeats the same image, volume, passwords and role setup in
every manifest, and the roles are easy to get wrong.

## Decision

- **Resource:** `resources: { <name>: { kind: postgres, version: "18" } }` (16, 17 or 18; default
  18). The manifest parser turns it into a generated worker component of that name: the official
  `postgres:<version>-alpine` image, port 5432 over TCP (never routed), one replica, a volume at
  `/var/lib/postgresql` with `PGDATA` at `/var/lib/postgresql/pgdata` (not `…/data`, where images
  up to 17 declare an anonymous volume; ADR-0070), and
  the environment's private network, so other components reach it as `<name>` and may
  `depends_on` it. A component of the same name is an error.
- **Roles:** the generated component starts with an exact command (a new `command` field that
  wins over `start`) that writes an init script and hands over to the image's entrypoint. On the
  first start (empty data directory) the script creates `<app>_owner` (owner of the database and
  of `public`) and `<app>_app` (`LOGIN NOBYPASSRLS`, connect and usage, default privileges on
  tables, sequences and functions the owner creates), revokes the database from `PUBLIC`, and the
  superuser keeps its generated password. Checked against PostgreSQL 17 and 18 under the runner's
  container restrictions: the owner creates tables and policies, the application role sees only
  rows its policy allows and cannot create tables.
- **Values:** `${<name>-host}`, `${<name>-port}`, `${<name>-database}`, `${<name>-user}`,
  `${<name>-owner-user}` as variables; `<name>-password`, `<name>-owner-password`,
  `<name>-url` and `<name>-owner-url` (`postgres://…@<name>:5432/<db>?sslmode=disable`, the
  private network has no TLS) and `<name>-superuser-password` as secrets. Passwords are generated
  once per environment (letters and digits); URLs are computed at every deployment.
- **Pinned images:** runners only run images pinned by digest. `[hosting] postgres_images` maps
  versions to pinned images; `install.sh` pulls `postgres:{16,17,18}-alpine` and writes their
  digests. A deployment of a version that is not configured is refused.

## Consequences

- A changed instance is stopped before its replacement starts (runners replace every workload
  with volumes this way), so the database is briefly unavailable during a deployment that changes
  it; two servers never share the data directory.

- Each environment (including previews) has its own instance and volume; previews leave volumes
  until removed.
- Not yet included: base backups and WAL archiving to the object storage, connection pooling,
  rolling minor upgrades (a new digest replaces the container; the data volume stays), password
  rotation (roles are created only on the first start).

## Addendum 2026-12-02: explicit grants

`resources.<name>.grants: explicit` leaves out the default privileges (tables, sequences,
functions of the owner for the application role): applications whose migrations grant narrow
rights themselves (append-only audit tables, private `SECURITY DEFINER` functions) would
otherwise have them widened silently. Without it the init script is unchanged.

## Addendum 2026-12-02: owner bypassing row-level security

`resources.<name>.owner: bypass-rls` gives the owner role `BYPASSRLS`. Applications that force
row-level security on every table run their cross-tenant administration (creating a tenant,
`SECURITY DEFINER` functions such as a self-service sign-up) as an owner that a superuser used to
be; a plain owner fails with "new row violates row-level security policy". The start script
retries `ALTER ROLE … BYPASSRLS` on the local socket until it succeeds, so the option reaches
instances created before it. The application role stays `NOBYPASSRLS`; without the option the
start script is unchanged.
