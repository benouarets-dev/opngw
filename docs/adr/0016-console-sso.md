# ADR-0016: Console single sign-on

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §4.5, ADR-0009, M9, D18

## Context

Organizations want to sign in to the console with their identity provider (Entra ID, Okta,
Keycloak, …) and to force their people to do so; platform operators want the same for platform
admins, with a way in when their IdP is down.

## Decision

- **Two levels:** one platform IdP (platform admins) and one IdP per tenant. SAML 2.0 is the
  preferred protocol; OpenID Connect comes first because it reuses the existing JWT validation
  (D18 decides the SAML signature implementation: an own strict verifier, no OpenSSL).
- **Binding instead of flags per tenant:** an account is bound to at most one IdP
  (`users.sso_idp_id`). Bound accounts are sent to their IdP after entering their e-mail address;
  passkeys and recovery codes are refused. Enforcing "for all" binds every member (platform: every
  platform admin) and reports accounts bound elsewhere as conflicts instead of rebinding them.
  "Enforce for new" is implemented with database triggers (new tenant membership, new platform
  admin), so no code path can forget it.
- **Super admin:** exactly one (unique partial index), never bound – a trigger unbinds an account
  that becomes super admin. Hand-over keeps the previous one as platform admin.
- **Platform fallback:** accounts bound to the platform IdP may still use passkeys through
  `/login/passkey` (break-glass); tenant-bound accounts never.
- **Account matching:** the first SSO sign-in links the IdP subject to the account that started it,
  and only if the ID token names the account's address (`email` unless `email_verified=false`,
  `preferred_username`, `upn`). Later sign-ins must come from the same subject. Single-tenant
  issuers are required in practice (documented for Entra ID) – this avoids the "nOAuth" class of
  account takeover through mutable e-mail claims.
- **OIDC:** authorization code flow with PKCE (S256), `state` and `nonce` stored server-side
  (single use, 10 minutes), discovery issuer must equal the configured issuer, ID token signature
  via the IdP's JWKS, issuer/audience/lifetime/nonce checked. Client secrets are sealed with the
  PKI vault. HTTPS only, HTTP for loopback addresses (tests, local IdPs).
- **Browser flow stays BFF (ADR-0009):** the IdP redirects to the console (`/auth/sso/callback`),
  whose server completes the sign-in with the control plane and relays the session cookie. Because
  the cookie is `SameSite=Strict` and the callback is part of a cross-site navigation, the callback
  answers with a page that navigates to `/` itself (a plain redirect would not send the new cookie).

## Consequences

- An IdP outage locks out tenant-bound members until an admin releases them; platform admins keep
  the passkey fallback, the super admin is never affected.
- Just-in-time creation of members and group → role mapping are not part of this step (M9 list).
- SAML adds a second protocol client behind the same binding and callback model.

## Addendum (2026-11-24)

SAML 2.0: ADR-0047. Just-in-time members: ADR-0043. Roles by group: ADR-0045. SCIM: ADR-0046.
