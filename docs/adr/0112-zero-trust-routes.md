# ADR-0112: Zero Trust routes

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** PLAN §9.1, M14; builds on ADR-0011 (authentication and the signed identity header),
  ADR-0048 (user directories) and ADR-0109 (enterprise SSO and SCIM for applications)

## Context

M14 put identity-aware access in front of internal web applications: a route with
`access.zero_trust` admits a browser only with a signed `opngw_zt` session cookie, evaluates a
policy (email, email domain, groups, roles, MFA, source CIDR) and forwards the person in
`X-Opngw-Identity`. Its design lived only in PLAN §9.1 and the code, and two parts did not hold:

- **Sign-in without `login_url` could not finish.** The gateway redirected browsers to
  `<issuer>/oauth2/authorize?redirect_uri=<path>`: no `client_id`, `response_type`, `state` or PKCE,
  and a relative `redirect_uri`. The OpenID provider of a user directory (ADR-0048) answers such a
  request with its error page, and nothing on the gateway could have taken a code anyway. Only a
  custom `login_url` page that posts a token to `/.well-known/opngw/zt/session` worked.
- **Sessions outlived the person.** A session ended only when its cookie expired (default one hour,
  at most a day). Disabling or deleting a person, "sign out everywhere" and SCIM deprovisioning
  (ADR-0109) ended the directory's sessions and tokens, but not the gateway's.

## Decision

### 1. The rule

`RouteAccess.zero_trust` (`ZeroTrustRule`) replaces every other credential of the route (an `mtls`
rule may be combined and is checked first):

| Field | Meaning |
|---|---|
| `directory` | Token issuer or user directory of the route's tenant, by name (in snapshots: id) |
| `emails`, `email_domains` | Allowed addresses / domains, case-insensitive; empty = any (≤ 100 each) |
| `groups`, `roles` | The person needs at least one of them when not empty (≤ 100 each) |
| `allowed_cidrs` | Source networks; empty = any (≤ 100) |
| `require_mfa` | `amr` contains `mfa`, `hwk`, `otp`, `totp`, `webauthn` or `fido`, or `mfa: true` |
| `session_ttl_seconds` | Lifetime of the `opngw_zt` cookie, 300–86 400, default 3 600 |
| `login_url` | Own sign-in page (`https://…` or `/…`) instead of the directory's sign-in |

Denials answer `403` with the reason as `error`: `cidr_denied`, `mfa_required`, `email_denied`,
`group_denied`, `role_denied`, and for the sign-in below `sign_in_expired`, `state_mismatch`,
`issuer_mismatch`, `nonce_mismatch`, `sign_in_failed`.

### 2. Sign-in through the user directory

A user directory has a **Zero Trust client**: a public client (no secret; PKCE protects it) whose
`client_id` is derived from the realm id (SHA-256 of `opngw:zero_trust:` and the id, as a UUID),
named "Zero Trust access", with the `groups` scope. The sign-in API creates it on first use; the
management API lists it but refuses changes. The snapshot carries it with the directory
(`DirectoryConfig.sign_in`: `client_id`, `authorization_endpoint`, `token_endpoint`).

It has no registered addresses. It may send codes to `https://<host>/.well-known/opngw/zt/callback`
— https, default port, no query — when `<host>` matches (exactly, or a `*.suffix` wildcard) a route
of the newest published configuration whose `zero_trust.directory` is this realm and which has no
`login_url`. Routes without a host get no directory sign-in.

A browser (`GET`/`HEAD`, `Accept: text/html`, not gRPC) without a valid session on a route without
`login_url` whose directory has `sign_in`:

1. The gateway generates `state`, `nonce` and a PKCE verifier (32 random bytes each) and sets the
   **flow cookie** `opngw_zt_flow`: a JWS signed with the gateway's identity key (audience
   `opngw:zero_trust_flow`, so it is no session) with state, nonce, verifier, return path, host,
   directory and expiry; `Path=/.well-known/opngw/zt/callback; HttpOnly; Secure; SameSite=Lax;
   Max-Age=600`. It answers `302` to `authorization_endpoint` with `response_type=code`,
   `client_id`, the callback as `redirect_uri`, `scope=openid email profile groups`, `state`,
   `nonce`, `code_challenge` (S256).
2. The person signs in at the directory (passkey, password, federation, enterprise SSO — ADR-0048,
   ADR-0109); the directory returns to the callback with `code`, `state` and `iss` (RFC 9207).
3. `GET /.well-known/opngw/zt/callback` on any gateway of the cluster: the flow cookie must verify
   against the cluster's identity keys, be for this host and directory and not be expired; `state`
   must equal its state (constant-time) and `iss` the directory's issuer. The gateway exchanges the
   code at `token_endpoint` (`grant_type=authorization_code`, `redirect_uri`, `client_id`,
   `code_verifier`; https, or http on the own device for development directories on `localhost`,
   five seconds). The ID token must verify with the directory's keys from the snapshot, with the
   issuer, `aud` = the client id, expiry and the flow's `nonce`.
4. The policy is evaluated on the ID token's claims (`sub`, `email`, `groups`, `roles`, `amr`); on
   success the gateway sets `opngw_zt`, removes the flow cookie and answers `303` to the return
   path (local paths only).

Parallel sign-ins in one browser share the flow cookie; the older one fails with `state_mismatch`
and starts again from the application.

With `login_url`, the gateway redirects to it with `redirect_uri=<return path>` (a local path, not
an OAuth parameter); that page obtains a directory token and posts it to
`/.well-known/opngw/zt/session` (`Authorization: Bearer` or form `token`, optional `to`). Token
issuers that are not user directories have no `sign_in`: without `login_url` browsers get `401`.
API clients always get `401` and may send a directory access token as `Authorization: Bearer`; the
gateway accepts it and also sets the cookie.

### 3. The session cookie

`opngw_zt` is a JWS signed with the gateway's Ed25519 identity key (ADR-0011), verifiable by every
gateway from the snapshot's identity keys: issuer `opngw`, audience `opngw:zero_trust`,
`sub`, `email`, `groups`, `roles`, `mfa`, `dir` (directory id), `host` (the application's host:
no replay across applications), `iat`, `exp`. Attributes `Path=/; HttpOnly; Secure; SameSite=Lax;
Max-Age=session_ttl_seconds`. Cookies with the `opngw_` prefix never reach the target.
`GET /.well-known/opngw/zt/logout?to=/path` removes it. The policy is evaluated on every request,
so a changed rule applies at once; claims (groups, roles) are those of the sign-in until the session
ends.

### 4. Revocation

The control plane records **revocations** (`realm_revocations`: realm, person, time; migration
0118) when a person is disabled, deleted (by an administrator or themselves), signed out everywhere
by an administrator, resets their password or passkey by mail, or is deactivated or deleted by SCIM
(ADR-0109). Each publishes a new configuration version; the snapshot carries the revocations of the
last 24 hours and 5 minutes with the directory (`DirectoryConfig.revoked`: `sub`, `at`). A gateway
rejects a session cookie, or a Bearer token, of that `sub` with `iat ≤ at` — browsers start a new
sign-in, which the directory refuses for disabled and deleted people. Older revocations are not
needed (no session lives longer than a day) and are deleted with the directory's other expired
records.

**Bounded staleness:** a revocation takes effect when the version reaches the gateway — usually
within a second over the sync stream (ADR-0027 rollouts may delay non-canary gateways). A gateway
cut off from the control plane keeps its last version; there sessions end at the latest at their
`exp` (`session_ttl_seconds`, at most 24 hours). A sign-in completed in the same second as a
revocation is rejected once and repeated.

Removing a person from a group or role does not revoke; the old claims hold until the session
expires. Signing out at the directory does not end gateway sessions; `/.well-known/opngw/zt/logout`
does.

### 5. The identity header

Targets receive `X-Opngw-Identity` as for every authenticated route (ADR-0011) with
`auth_method = "zero_trust"`, `sub` (the directory's subject), `issuer` (the directory's issuer),
`tenant`, `scopes` = the person's groups and `permissions` = their roles. Personal data (email,
name) is not in the header.

## Consequences

- Zero Trust routes on a user directory work without any page of their own; the gateway is an
  ordinary OIDC relying party of the directory and holds no client secret.
- The code exchange is a call from the gateway to the directory's public address (through the
  gateways to the sign-in application); gateways must be able to reach it.
- Every revocation publishes a configuration version; mass deprovisioning publishes many. The list
  in the snapshot is bounded by a day of revocations.
- The old redirect without `login_url` to non-directory issuers is gone; such routes need
  `login_url` or Bearer tokens.
