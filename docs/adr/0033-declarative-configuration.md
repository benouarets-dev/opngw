# ADR-0033: Declarative configuration

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §9 (developer experience), §11, M7

## Context

The draft of a tenant (pools, APIs with versions and documents, routes, firewall rules, lists,
managed ruleset settings) could only be changed one object at a time, through the console or the
management API. Teams that keep their configuration in Git need one document that describes the
desired state and one step that makes the draft match it, with a preview before anything changes.

## Decision

- **Document.** `ConfigDocument` with `format: 1` and the sections `pools`, `apis` (with
  `versions` and OpenAPI `schema`s), `routes`, `rules`, `lists` and `waf`. The fields are those of
  the management API. Objects refer to each other by name instead of id: a route names its `api`,
  `pool` and `access.oauth.directory`. Unknown fields are rejected, so typos do not pass silently.
- **Sections.** An absent section stays as it is; a present section replaces all objects of its
  kind, and an empty list removes them. Firewall rules can so stay in the console while routes come
  from Git.
- **Identity.** Objects keep their ids where they are found again: pools, APIs and lists by name,
  routes by host, prefix and version, rules by description (rules run in document order). Quota
  counters, security events and deployment diffs keep referring to the same objects; an object
  whose content did not change also keeps its timestamp. Applying an exported document changes
  nothing.
- **Validation.** Every object goes through the checks of its endpoint; errors name the place
  (`routes[2]: unknown pool "shop"`). Names must be unique per kind, at most one version per API
  can be stable, and routes kept from absent sections must still find their API, version and pool.
  Finally the result is checked like a deployment (overlapping routes, access rules, rule
  expressions), so an applied draft can be deployed.
- **Versions.** The document states each version's status. A version that becomes `deprecated` or
  `retired` gets the current time as `deprecated_at`; one that already was keeps its date.
- **Endpoints.** `GET /api/v1/tenants/{tenant}/config` exports the draft with every section.
  `PUT /api/v1/tenants/{tenant}/config` applies a document to the draft in one transaction and
  returns the changes per kind (`added`, `changed`, `removed`); `?dry_run=true` only reports them.
  Applying does not deploy: a deployment stays an explicit step with its own permission.
- **Contents.** The document holds no secrets and nothing that is not part of the draft:
  directories, API keys, certificates and members are managed separately and only referenced.
- **Body limit.** 16 MiB, since the document carries the OpenAPI documents of all APIs.

## Consequences

- The configuration of a tenant can live in Git and be reviewed as a diff; a pipeline previews with
  a dry run and applies on merge.
- The document format is versioned; a later format can be read next to `format: 1`.
- Concurrent changes in the console between export and apply are overwritten in the sections the
  document contains (last writer wins); the dry run shows what an apply would change.
- Command line tool: `opngw config export [-o file]` and
  `opngw config apply -f file [--dry-run | --deploy]` with `OPNGW_URL` and a management token
  (`OPNGW_TOKEN`, ADR-0034) whose tenant is the target. Files are YAML (serde-saphyr, pure Rust)
  or JSON; key order is kept, so an export reads in the order of the format. A `schema` may name
  an OpenAPI `file` next to the configuration instead of carrying the `document`. Version names may
  be written as numbers (`name: 2`). `--deploy` deploys only when the draft differs from the newest
  deployment. Guide: `docs/guides/declarative-configuration.md`.
