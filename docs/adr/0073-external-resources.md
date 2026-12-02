# ADR-0073: External resources in the application manifest

- **Status:** accepted
- **Date:** 2026-12-02
- **Context:** M19 promises that an application can swap an opngw bucket or database for one
  elsewhere (Supabase, a self-hosted PostgreSQL or MySQL, any S3) "by changing one line in
  `opngw.yaml`" (ADR-0063, ADR-0066, ADR-0068 provide the opngw side)

## Decision

- `resources.<name>.provider` is `opngw` (default) or `external`. External is allowed for
  `bucket`, `postgres` and the new kind `mysql`, which exists only as external; SQLite is always
  opngw's (its query API is opngw's own). An external PostgreSQL resource has no `version`.
- **Same names.** An external resource provides the variables and secrets its opngw counterpart
  provides, so components need no change. The only exception is `db-superuser-password`, which an
  external PostgreSQL database does not have.
- **Asked for through the existing inputs (ADR-0055).** The parser adds the connection details to
  the manifest's declared inputs: for a bucket the variables `<r>-bucket`, `-endpoint`, `-region`,
  `-access-key-id` and the input secret `<r>-secret-access-key`; for a database one input secret
  `<r>-url` (plus, for PostgreSQL, the template secret `<r>-owner-url = ${<r>-url}`). Missing values
  appear in the console form and in `422 missing_inputs` like any other input.
- **One URL per database.** At every deployment the control plane reads `<r>-url`, takes host,
  port, database and user as variables and stores the password as `<r>-password` (and
  `<r>-owner-password`); the owner is the same role. Setting a URL that cannot be read is refused
  with `400`, and a stored one that cannot be read is reported as a missing input.
- Nothing is created for external resources: no bucket, key, database, instance, backups or
  point-in-time restore; tenant export carries their sealed values like other secrets.

## Consequences

- Credentials are sealed with the vault like every application secret and never logged.
- Applications reach external services only at public addresses (ADR-0072); a database in the
  host's private network needs a public address or a later allow list.
- A separate owner role for an external PostgreSQL database can be expressed with the manifest's
  own secrets; migrations then use that secret instead of `<r>-owner-url`.
