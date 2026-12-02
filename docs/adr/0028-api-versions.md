# ADR-0028: API versions

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §5.3, M7

## Context

APIs evolve, and clients need time to move. Tenants want several versions of an API running side
by side. Clients choose a version by path or header, the default path serves the current version,
and old versions are retired on a plan the clients can see.

## Decision

- **Model.**
  - An API has versions. Each version has a name (1–32 characters `a-z`, `0-9`, `.`, `-`), a status
    (`draft`, `beta`, `stable`, `deprecated` or `retired`), a deprecation time, a sunset time and a
    migration link.
  - Versions are stored with their API (a JSON column), so they are part of the draft, the change
    view, discard and every deployment without extra tables.
  - A route belongs to one version or none. Routes of different versions of the same API may share
    host and prefix, so the uniqueness key of routes now includes the version.
- **Lifecycle.**
  - At most one version per API is `stable`. Making a version stable deprecates the previous
    stable one, and the deprecation time is recorded.
  - `draft` versions are not deployed.
  - A version with routes cannot be deleted.
- **Selection on the gateway.**
  - The path `/v{name}/…` selects a version, and the segment is removed before the route sees the
    path (prefix stripping and OpenAPI validation apply to the rest).
  - Otherwise the header `Api-Version: {name}` selects a version.
  - Otherwise unversioned routes and the stable version answer. Beta and deprecated versions are
    reachable only when selected.
  - An unknown version name falls back to ordinary routing, so a real route `/v2` keeps working.
  - Two tenants may not share a host and prefix, even with different versions.
- **Responses.**
  - Every versioned response carries `Api-Version`.
  - Deprecated versions add `Deprecation: @<unix time>` (RFC 9745), `Sunset` with an HTTP date
    (RFC 8594) and `Link: <…>; rel="deprecation"` to the migration guide.
  - Retired versions answer `410 Gone` with `{"error":"version_retired"}`.
- **Metrics.** Route ids carry the version (`api.example.com/users@v2`), so request metrics,
  rate limits and quotas are counted per version.

## Consequences

- Clients that use the default path move to a new stable version automatically. The docs
  recommend that production clients pin a version.
- Usage per version and API key (planning retirements): ADR-0035.

## Addendum (2026-11-24): retirement at the sunset

- A deprecated version whose sunset has passed answers `410 Gone` like a retired one
  (`RouteVersion::is_retired`). The gateway decides with its own clock, so the version retires on
  time without a deployment; its stored status stays `deprecated` until someone sets `retired`.
- The console shows such a version as retired ("sunset reached").
- A sunset applies only to deprecated versions; a stable or beta version with a sunset keeps
  serving.
- Retirement process: guide `docs/guides/api-versions.md`.

## Addendum (2026-11-24): the firewall sees the path without the version segment

- `http.path` and `http.uri` in rules, and `path_prefix` of WAF exceptions, are compared with the path
  the route sees. Before, rules before and after authentication and the exceptions for path, query,
  cookies and headers saw the path as sent, so `http.path starts_with "/admin"` did not match
  `/v2/admin` although it reaches the same endpoint. Body inspection already used the route's path.
- The new field `api.version` is the version of the selected route, however it was selected (path,
  header or default), and empty for unversioned routes. **Breaking:** rules and exceptions
  that contain the version segment of a versioned API (`http.path starts_with "/v2/admin"`) no longer
  match and have to be rewritten (`http.path starts_with "/admin"`, with `api.version == "2"` if only
  that version is meant). Unversioned routes with a prefix like `/v2` are unaffected.
- Nodes older than this change do not know `api.version` and leave such rules out (with an error log):
  update the nodes before using the field.
