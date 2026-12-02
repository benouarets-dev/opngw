# ADR-0032: OpenAPI import

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §5.3, §11 (developer experience), M7

## Context

Setting up an API took several steps: create the API, a version, a route with host and prefix,
then upload the OpenAPI document for validation. Most of this is already in the document: the
title, the version and the server URL. Validation knew one document per API, so versions with
different documents could not be validated, and it ignored `servers`, so the paths of a document
with a base path (`https://api.example.com/v1`) never matched.

## Decision

- **Endpoint.** `POST /api/v1/tenants/{tenant}/apis/import` takes the document (JSON; the console
  converts YAML), the target pool, the access rule and optionally the API, version, version status,
  validation mode (default `monitor`) and host. `dry_run` reports without storing.
- **What it creates.** Everything lands in the draft in one transaction:
  - **API:** the given one, else the API named like `info.title` (created if missing). Importing
    the same document again updates the same API.
  - **Version:** with a version name, that version (created as `draft` if missing). `status`
    changes it with the usual lifecycle rules (a new stable version deprecates the old one).
  - **Document:** on the version, without a version name on the API.
  - **Route:** one route per import, from the first server URL. Its host is the URL's host (none for
    `localhost` and IP addresses, which name a developer machine), its prefix the URL's path. A
    leading version segment (`/v2` for version `2`) is left out, because the gateway selects
    versions by it. The prefix is not stripped. Access, limits and timeouts are route settings, so
    one route keeps them in one place; the document decides which paths are valid.
  - An existing route of the same API with the same host, prefix and version is kept unchanged. One
    of another API is a conflict (`409`).
- **Documents per version.** A version can carry its own document
  (`PUT/DELETE …/apis/{id}/versions/{name}/schema`). Its routes are validated against it, routes
  of versions without one against the API's document. Draft versions are not deployed, nor are
  their documents.
- **Server base paths.** Validation matches document paths relative to the base paths of
  `servers` (variables replaced by their defaults), and as they are, for routes that strip the base
  path. The gateway passes the version it selected, so a base path starting with `/v2` also
  matches after the gateway has removed that segment.
- **Body limit.** Endpoints that take a document accept 2 MiB plus 64 KiB; the rest of the
  management API stays at 64 KiB. Before, the schema endpoint was limited to 64 KiB by mistake.
- **Console.** "Import OpenAPI" on the APIs page (document, API and version, route with pool, host
  and access). The API page shows the document per version, with replace and remove.

## Consequences

- One step from an OpenAPI document to a validated, versioned route; CI pipelines can import on
  every release and check the result with `dry_run` first.
- Operations are not turned into routes one by one. Several routes per API (different access per
  path) are still created by hand and can share the API's or the version's document.
- `security` and `securitySchemes` of the document are not mapped to access rules: access is an
  explicit choice of the import.
