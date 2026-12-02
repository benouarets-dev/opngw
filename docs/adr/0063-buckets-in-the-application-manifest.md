# ADR-0063: Buckets in the application manifest

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 4 of `docs/plans/m19-data-services.md`; ADR-0055 (generated
  secrets and variables), ADR-0061 (buckets and access keys)

## Context

A hosted application that stores files needs a bucket and credentials per environment. Creating
them by hand and copying the key into secrets is error-prone, and a key that reaches every bucket
of the tenant gives an application more than it needs.

## Decision

- **`resources` in `opngw.yaml`:** `resources: { <name>: { kind: bucket } }` (lower-case name, at
  most 32 characters, at most 16 resources). Later kinds (SQLite, PostgreSQL) join the same section.
- **Provided values:** a bucket provides the variables `<name>-bucket`, `<name>-endpoint`,
  `<name>-region` (`auto`) and `<name>-access-key-id`, usable as `${…}` in component variables and
  secret templates, and the secret `<name>-secret-access-key` for `secrets` maps and templates.
  These names count as declared when the manifest is checked; declaring a secret or variable of the
  same name is an error.
- **Provisioning at deployment:** before a deployment of an environment, opngw creates on first use
  a bucket `<application>-<environment>-<name>` (a random suffix when the name is taken) and a
  read/write access key that reaches only that bucket, in one transaction with the link
  (`application_buckets`); the secret is stored sealed like a generated application secret and
  reaches containers only through the runner's secrets call. Later deployments reuse both. A
  revoked key is replaced (the replaced key is removed), a deleted bucket is created again, empty.
- **Endpoint:** `[hosting] storage_endpoint` (the public S3 address, written by `install.sh`);
  deployments of applications with buckets are refused without it.
- **Data outlives the application:** removing an application removes only the link; buckets and
  keys stay tenant resources in the console until someone deletes them.

## Consequences

- Each environment (including previews) gets its own bucket; previews leave buckets behind until
  they are deleted in the console.
- Applications use path-style S3 addressing against the public endpoint; an internal endpoint for
  applications on the same host (without the round trip through the gateway) is open.
