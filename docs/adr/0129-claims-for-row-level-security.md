# ADR-0129: Claims for row-level security

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M31 item "Claims for RLS policies from opngw's user directories (auth.uid()-like
  helpers)"; ADR-0011 (signed identity header), ADR-0048 (user directories), ADR-0068 (PostgreSQL
  resources: owner and application roles, `NOBYPASSRLS`), ADR-0083 (bindings, PostgreSQL pooling),
  ADR-0126 (start script run by the superuser); Supabase's `auth.uid()`, `auth.jwt()` and
  `auth.role()` and PostgREST's `request.jwt.claims` setting as the model

## Context

opngw's PostgreSQL resources already separate an owner role (migrations) from an application
role that row-level security applies to (ADR-0068), and Strata types RLS policies. What is
missing is a way for a policy to know *which end user* a statement runs for. Supabase answers
with a convention: PostgREST puts the verified JWT's claims into the transaction setting
`request.jwt.claims`, and helpers in schema `auth` read it (`auth.uid()` is the `sub` claim), so
a policy says `USING (owner_id = auth.uid())`.

In opngw the end user's identity reaches the application, not the database: the gateway checks
the API key, OAuth token (opngw's user directories included) or Zero Trust session and passes the
caller to the target as the signed header `X-Opngw-Identity` (ADR-0011), which the SDKs verify
(`verifyIdentity`). The application then talks to PostgreSQL with its own role, through the
bindings proxy's pool or a direct connection. Neither the proxy nor PostgreSQL sees the request
the statement belongs to.

## Decision

### 1. Helpers in every instance opngw runs

The start script (ADR-0126 §2) creates, as the superuser at every start, schema `auth` and these
functions in the resource's database:

| Function | Returns |
|---|---|
| `auth.jwt()` | `jsonb`: the claims of the current transaction (`request.jwt.claims`), `{}` when none were set |
| `auth.uid()` | `text`: the claim `sub`; null without one |
| `auth.role()` | `text`: the claim `role`; else `authenticated` with a `sub`, `anon` without |
| `auth.has_scope(scope text)` | `boolean`: whether the claim `scopes` (an array) contains `scope` |

- All are `LANGUAGE sql STABLE` with an empty `search_path` (nothing a role puts on its path can
  change what they call). Policies write `(SELECT auth.uid())`, as Supabase recommends, so the
  planner evaluates the helper once per statement instead of once per row.
- `auth.uid()` is `text`, not `uuid` as on Supabase: opngw's subjects are not always UUIDs
  (`key:<id>` for API keys). A policy on a `uuid` column compares `owner_id::text = auth.uid()` or
  casts `auth.uid()::uuid` when every caller comes from a directory with UUID subjects.
- **Ownership:** the schema and functions belong to the superuser; the owner and application
  roles get `USAGE` on the schema and `EXECUTE` on the functions. Neither role can replace them,
  so a policy cannot be defeated by redefining `auth.uid()`.
- **Applications that already have a schema `auth`** (for example migrated from Supabase): a
  function of that name owned by another role is left alone; only missing functions and those the
  superuser owns are written. The script never fails because of it.
- The setting's name `request.jwt.claims` is PostgREST's, so policies written for Supabase run
  unchanged apart from the `uuid` comparison.

### 2. Who sets the claims: the application, per transaction

- The application sets the claims in the **transaction** whose statements the policies should see,
  with `SELECT set_config('request.jwt.claims', $1, true)` (`true`: local to the transaction; it
  ends with `COMMIT` or `ROLLBACK`). Transaction-local settings are safe with the bindings proxy's
  pool (ADR-0083) and with any other pooler in transaction mode: the next transaction on the same
  server connection starts without claims.
- **The claims of an opngw identity** (the verified `X-Opngw-Identity`, ADR-0011):

  ```json
  {"sub": "…", "role": "authenticated", "iss": "…", "auth_method": "oauth",
   "tenant": "…", "organization": "…", "scopes": ["…"], "permissions": ["…"],
   "key_id": "…", "client_id": "…"}
  ```

  `iss`, `tenant`, `organization`, `key_id` and `client_id` only when the identity has them. The
  identity header carries no personal claims (ADR-0011), so neither do the claims; a policy that
  needs an e-mail address joins the application's own table. Users of opngw's user directories
  (ADR-0048) arrive as OAuth identities whose `sub` is the user's id in the directory and whose
  `iss` is the directory's issuer.
- **Other identities:** applications that sign users in themselves (a `kind: oidc` resource, their
  own sessions) pass any JSON object; only `sub`, `role` and `scopes` mean something to the helpers.
- **No claims, no user:** a transaction without the setting sees `auth.uid()` null and
  `auth.role()` `anon`, so a policy `USING (owner_id = auth.uid())` hides every row.

### 3. SDKs

All four SDKs add the same two pieces (parity feature `postgres-claims`), driver-independent so
they work with every PostgreSQL client the languages use:

- **Claims of an identity:** TypeScript `identityClaims(identity)`, Go `IdentityClaims(identity)`,
  Python `identity_claims(identity)`, Rust `identity_claims(&identity)` — the object of §2 from the
  SDK's verified identity.
- **The statement that sets them:** TypeScript `claimsStatement(claims)` →
  `{ sql: "SELECT set_config('request.jwt.claims', $1, true)", params: [<JSON text>] }`, Go
  `ClaimsStatement(claims) (string, []any, error)`, Python `claims_statement(claims,
  paramstyle="numeric" | "format")` (`$1` for asyncpg, `%s` for psycopg), Rust
  `claims_statement(&claims) -> (String, Vec<String>)`; plus the setting's name as a constant
  (`CLAIMS_SETTING`).
- The application runs the statement first in its transaction, then its queries, with its usual
  driver. The documentation shows it for `pg`/`postgres.js`, pgx, psycopg/asyncpg and sqlx.

### 4. Trust

- The claims are as trustworthy as the code that sets them: the application role can set any
  value, as PostgREST can on Supabase. Policies protect users from one another while the
  application derives the claims from a verified identity; they do not protect the data from the
  application itself, whose role is the boundary (ADR-0068).
- The SDKs build claims only from an identity their `verifyIdentity` returned (or from what the
  application passes explicitly); they never read the unverified header.

## Consequences

- RLS policies can name the end user on every PostgreSQL instance opngw runs, with Supabase's
  helper names; the bindings proxy and the gateway stay unchanged.
- The helpers arrive with the start script that ADR-0128 changes as well: each instance restarts
  once at its next deployment. Standalone databases (ADR-0081) get them too.
- SQLite has no row-level security; the claims are PostgreSQL only.
- Not in this step: running database editor queries "as a user" (the runner's `Queries` call sends
  one statement), Strata helpers that wrap a transaction with claims, and pushing change events
  (ADR-0128) per subscriber through these policies (M27).
