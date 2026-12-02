# ADR-0034: Management API tokens

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §3.3 (management API: "session, API token"), §4.3, M7 (`opngw config apply`)

## Context

The management API only accepted console sessions. Sessions start with a passkey or SSO in a
browser, so the command line tool and pipelines (`opngw config apply`, ADR-0033) had no way to
authenticate. PLAN §4.3 plans management API tokens with scopes and an expiry date.

## Decision

- **Personal tokens.** A user creates tokens in the console (settings → API tokens) or with
  `POST /api/v1/me/tokens`; the secret `opngw_pat_<256 bits, base64url>` is shown once. Only its
  SHA-256 is stored, as for sessions (the secret carries full entropy, so a fast hash suffices).
  The prefix lets secret scanners recognize leaked tokens.
- **Limits.** Every token is bound to **one tenant**, has at least one **scope** and an **expiry**
  of 1–365 days. Scopes: `config:read`, `config:write`, `config:deploy`, `audit:read`, `people:read`, `people:manage` (ADR-0051), each
  standing for one permission. A user holds at most 50 tokens.
- **Rights.** A token acts as its owner, limited by its grant: `Actor::can` intersects the owner's
  current rights with the token's tenant and scopes. Creating a token with a scope the owner does
  not hold in the tenant is rejected, and removing the owner from the tenant takes the token's
  rights away with it.
- **Reach.** Tokens work only on the public (tenant) surface, never on the private platform
  console, and only for paths under `/api/v1/tenants/{their tenant}/` (except `members` and `idp`)
  and `GET /api/v1/token`, which describes the token for the command line tool. Account endpoints
  (tokens, passkeys, sessions, recovery codes) stay session-only, so a leaked token cannot create
  further tokens or take over the account.
- **Transport.** `Authorization: Bearer <token>`. Such requests carry no ambient credential, so the
  origin check against CSRF does not apply to them.
- **Visibility.** The list shows tenant, scopes, expiry and when the token was last used
  (recorded at most once a minute). Creating and revoking are audited; changes made with a token
  are recorded under its owner.

## Consequences

- Pipelines authenticate without a browser: `OPNGW_TOKEN` with `config:read config:write` applies
  configuration; a separate token with `config:deploy` deploys it.
- Tokens are personal: when the owner leaves, their tokens stop working. Service accounts (tokens
  that belong to the tenant rather than a person) and showing the token in audit records are left
  for later.
- A token outlives an SSO session of its owner; enforcing SSO does not revoke existing tokens.
