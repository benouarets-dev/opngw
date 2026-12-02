# ADR-0011: Authentication, default-deny and the signed identity header

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §3.3, §5.4, §5.5, D6, M3

## Decision

**Default-deny.** Every route carries an explicit `access` rule: `{ public = true }`, API keys and/or
OAuth tokens of a directory, each with required scopes. A route without a rule is rejected when the
configuration is loaded, deployed or saved in the management API; at runtime a missing rule means 401.

**API keys.** Format `opngw_live_<id>_<secret>` (12-character id, 256-bit secret). Only the SHA-256 of the
secret is stored and distributed – a fast hash is sufficient for high-entropy secrets and lets the
gateway verify without a slow KDF per request. Keys belong to a tenant and only open routes of that
tenant. Clients send them in `X-Api-Key` or `Authorization: Bearer`. Keys are *live* configuration:
creating, rotating (new key, old key expires after an overlap, default 24 h) or revoking publishes a new
signed version immediately, without a deployment of the tenant draft.

**OAuth/OIDC.** Directories per tenant (issuer, JWKS URI over HTTPS, at least one audience, algorithms).
The gateway validates JWT access tokens itself with `ring`: RS256, ES256, EdDSA only (`none` and HMAC
are never accepted), `iss`, `aud`, `exp`/`nbf` with 60 s leeway, scopes from `scope` or `scp`. JWKS are
cached (10 min, refetch on unknown `kid` at most every 30 s), fetched with public CA roots only.
Opaque tokens (introspection, RFC 7662) were deferred at first (they need a client secret on every
node) and added later, see the addendum.

**Identity header.** For authenticated routes the gateway removes the caller's credential and sends
`X-Opngw-Identity`: a compact JWS (`alg: EdDSA`, `typ: opngw-identity+jwt`) with `iss = "opngw"`,
`aud = <target pool id>`, `sub`, `tenant`, `auth_method`, `key_id`/`client_id`, `scopes`, `iat`,
`exp` (60 s), `jti`, `request_id`. No personal claims (e-mail, name). Client-supplied `x-opngw-*`
headers are always removed. Public routes get no identity header.

**Keys of the identity header.** Every gateway generates its own Ed25519 key (`identity.pk8`, mode
0600) – the private key never leaves the node. The public key is reported in `Subscribe`; the control
plane stores it and republishes, so every gateway serves the keys of *all* gateways at
`/.well-known/opngw/jwks.json`. Targets may therefore fetch the JWKS from any gateway.

## Alternatives

| Option | Why not |
|---|---|
| One shared signing key distributed in the snapshot | private key on every node and on disk in clear (snapshots are not encrypted yet) |
| Argon2id for API keys | per-request cost on the hot path without benefit for 256-bit secrets |
| `jsonwebtoken` crate | extra dependency tree and backend choice; `ring` is already in use |
| Introspection in M3 | needs node secrets before snapshot encryption |

## Consequences

- A compromised gateway can forge identities only until it is removed (its key disappears from the
  JWKS with the next version); targets must cache the JWKS for at most a few minutes.
- Key rotation of the identity key (periodic new key, old key kept for verification) follows with the
  node certificate rotation in M6.
- "Last used" of API keys needs usage reporting from the gateways (M8 usage/analytics).

## Addendum (2026-11-22): token introspection

- **Per directory, optional:** endpoint (HTTPS), client id and client secret. Tokens that are not
  `header.payload.signature` go to the endpoint (`token`, `token_type_hint=access_token`, HTTP Basic
  with form-encoded id and secret, RFC 6749 §2.3.1); JWTs keep being verified locally.
- **The secret never travels in the snapshot.** The control plane seals it with the vault
  (`introspection:<secret_id>`, needs `[pki]`) and the snapshot only carries a `secret_id` that
  changes with every new secret. Nodes fetch it with the authenticated sync RPC
  `IntrospectionSecret` and keep it in `state_dir/secrets/<secret_id>` (mode 0600) for restarts while
  the control plane is down – the same treatment as listener keys. Secrets no longer referenced are
  deleted. This replaces the "encrypted snapshot" idea: per-node encryption would break the shared,
  signed snapshot and deltas.
- **Validation like a JWT:** `active`, `exp`/`nbf` with 60 s leeway, `iss` must match if present,
  and **`aud` must contain one of the directory's audiences** (otherwise tokens for other APIs of the
  same IdP would pass); scopes from `scope`.
- **Cache per token hash:** active answers until `exp`, at most 60 s; inactive or invalid ones 10 s;
  10 000 entries per directory; reused across configuration versions while endpoint, client and
  secret stay the same. Endpoint failures are not cached and deny the request
  (`introspection_unavailable`).
- **Private IdPs:** `idp_ca` in `gateway.toml` adds CA certificates for JWKS and introspection
  endpoints; public CA roots stay trusted.

