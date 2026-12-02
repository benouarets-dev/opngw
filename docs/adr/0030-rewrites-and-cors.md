# ADR-0030: Rewrites and CORS

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §5.2 and §9 (traffic management), M7

## Context

Routes could only strip their prefix. Tenants put opngw in front of services whose paths do not
match the public API, need to add or hide headers, and serve browser clients from other origins.
Without CORS in the gateway every target has to implement it. Routes that need a credential then
fail their preflight with 401, because browsers send preflights without credentials.

## Decision

- **Prefix rewrite.**
  - `rewrite.prefix` replaces the matched route prefix: `/api/users` with prefix `/api` and
    `rewrite.prefix = "/internal/v1"` becomes `/internal/v1/users`.
  - `strip_prefix` is the special case `"/"`. Both together are rejected.
  - OpenAPI validation sees the rewritten path, as it already saw the stripped one.
  - Regular expressions are not supported. Prefix replacement covers the cases we know of and
    cannot be misconfigured into catastrophic matching.
- **Header rewrites.**
  - `rewrite.request_headers` and `rewrite.response_headers` each have `set` (replaces all values)
    and `remove`, at most 32 headers each.
  - Protected headers cannot be rewritten: hop-by-hop headers, `host`, `content-length`,
    `x-request-id`, `x-forwarded-for`, `x-opngw-*` (the identity header) and `access-control-*`
    (owned by the CORS settings).
  - Request edits run after the forwarding headers and firewall `set_header` actions, and before
    the identity header is attached. Response edits apply to target responses only, not to the
    gateway's own error answers.
- **CORS.**
  - `cors = { origins, methods, headers, expose_headers, credentials, max_age_seconds }`.
  - Origins are exact (`https://app.example.com`), one subdomain level (`https://*.example.com`),
    or `*`. `*` cannot be combined with other origins or with `credentials`, as the Fetch standard
    requires.
  - **Preflights** (`OPTIONS` with `Origin` and `Access-Control-Request-Method`) are answered by the
    gateway right after route selection, before rate limits, firewall rules and authentication.
    A preflight carries no credentials and never reaches the target. The answer is `204`. If the
    origin, method or a requested header is not allowed, the `204` has no CORS headers and the
    browser blocks the request. There is no separate error status, as browsers do not show it.
  - **Actual requests** from an allowed origin get `Access-Control-Allow-Origin` (the origin
    itself, or `*`), `Allow-Credentials` and `Expose-Headers`, plus `Vary: Origin`. This applies to
    every response of the route, including the gateway's own 401, 403 and 429, so browser clients
    can read them.
  - CORS headers the target sends are replaced: the route's settings apply.
  - Without `cors`, the route behaves as before and preflights go to the target.
- **Console.** The route dialog has "Rewrites" and "CORS" sections, and the routes table shows
  badges.

## Consequences

- Targets no longer need their own CORS handling, and credential-protected routes work from
  browsers.
- Preflights skip rate limits. They are answered locally and cheaply. Abuse of the route itself
  is still limited on the actual requests.
- Path rewrites beyond prefix replacement (regular expressions, query rewrites) are out of scope
  until there is a concrete need.
