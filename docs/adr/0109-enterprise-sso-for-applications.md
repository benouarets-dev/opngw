# ADR-0109: Enterprise SSO for applications

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** PLAN §5.12, M20; builds on ADR-0048 (user directories), ADR-0050 (organizations and
  roles), ADR-0043 (verified domains), ADR-0046 (SCIM), ADR-0047 (SAML verifier, D18) and the
  directory federation of M17

## Context

A tenant's application signs people in with its user directory (ADR-0048). Its enterprise
customers are organizations in that directory (ADR-0050), and they want their employees to sign in
with their own identity provider (Entra ID, Okta, Keycloak, AD FS), be created and removed by it,
and not keep a separate password. Everyone else keeps passkeys and passwords.

opngw already has every protocol piece for the console: an OIDC client with PKCE, a strict SAML
verifier (ADR-0047), verified domains with home tenants (ADR-0043) and a SCIM 2.0 server
(ADR-0046). The directory federation of M17 is different: one upstream for the whole directory,
chosen from a button, with hosts approved by the installation. Enterprise SSO belongs to one
organization, is chosen by the person's address, and is configured by the customer.

## Decision

### 1. A connection per organization

- An organization of a directory has **at most one SSO connection**: **SAML 2.0** (the same
  verifier and rules as the console, ADR-0047: signed response or assertion, SHA-256 or better,
  no encryption, single-use request) or **OIDC** (authorization code with PKCE, ID token checked
  against the provider's keys, nonce). The settings reuse the console's `ProviderConfig`; SAML
  metadata can be pasted and fills entity id, sign-on URL and certificates. The OIDC client
  secret is sealed with the vault (`realm-sso-secret:{id}`) and never returned.
- **opngw as service provider** per organization, known before anything is saved, so the customer
  can register it first: entity id `<issuer>/sso/saml/<org>`, assertion consumer service
  `<issuer>/sso/saml/acs` (POST binding), OIDC redirect URI `<issuer>/sso/callback`, where
  `<issuer>` is the directory's own domain (ADR-0048). Metadata XML is offered for SAML.
- **Identity provider URLs** must use HTTPS (no allowlist: customers bring arbitrary providers,
  as for the console); plain HTTP to loopback only with `[login] allow_localhost`
  (development), because the setup link (below) lets outsiders enter URLs.
- **Certificates** are shown with subject, fingerprint and end of validity, and the connection
  reports `certificates_expire_at` (the earliest end). Validity is not enforced (ADR-0047),
  rotation is done by adding the new certificate (up to five) before removing the old one; the
  console warns 30 days ahead.
- A connection is **enabled** explicitly. Disabled connections do not take part in discovery or
  sign-in; the test sign-in works regardless.

### 2. Domains and home realm discovery

- An organization claims e-mail domains (at most 20): adding one returns a TXT record
  `_opngw-verification.<domain>` = `opngw-verification=<256-bit token>`, `…/verify` looks it up
  (the resolver of ADR-0043). A verified domain belongs to **one organization per directory**
  (partial unique index); unverified claims block nobody. Different directories may verify the
  same domain independently.
- **Discovery:** the sign-in page asks for the address first (it already does for passwords).
  `POST /login/v1/sso/discover` answers with the provider's URL when the address is in a
  verified domain of an organization with an enabled connection, and with `204` otherwise. It
  says nothing about accounts, only that a domain uses SSO (as ADR-0043).
- Directories without passwords show a "single sign-on" address field next to passkeys.

### 3. Sign-in

- Started by discovery (or the test), the pending sign-in (`realm_sso_requests`, 10 minutes,
  single use) is bound to the browser cookie of the sign-in pages and keeps the application's
  pending authorization request.
- **OIDC:** the callback `/sso/callback` (a top-level GET, the cookie is sent) finishes at once.
- **SAML:** the response arrives as a cross-site POST, which does not carry the `SameSite=Lax`
  browser cookie. `/sso/saml/acs` therefore only **verifies** the response and stores the
  verified identity on the pending sign-in; it answers with a redirect to `/sso/continue`, a
  top-level GET that carries the cookie and completes the sign-in only for the browser that
  started it. This closes the login CSRF gap ADR-0047 accepts for the console.
- The sign-in pages (`opngw-login`) only forward these three paths to the sign-in API.
- Sessions get the method `sso`. It counts as **multi-factor** for directories that require MFA:
  the organization's provider decides how its people authenticate, and opngw cannot ask it for
  a second factor in a standard way. Applications see `amr: ["fed"]`.

### 4. Accounts: linking and just-in-time provisioning

On every successful answer, in this order:

1. The subject (`NameID` / `sub`) already linked to the connection signs in to its account.
2. Otherwise the address the provider names — SAML: the configured attribute or an e-mail
   `NameID`; OIDC: the `email` claim unless marked unverified — must be in a **verified domain of
   the organization**. Because the organization proved it controls that domain, an existing
   account with that address is **linked** (unlike directory federation, which never links by
   address).
3. Otherwise, with **just-in-time provisioning** switched on, an account is created (address
   confirmed, name from the provider). Without it, the person must exist (SCIM, invitation).

Then the person becomes (or stays) a member of the organization, and the connection's
**mapping** applies:

- **Roles:** `default_roles` (organization roles by name) for every member, plus the roles of
  each mapped group the person has (`group_roles`: group name or id as the provider sends it →
  role names; all matching entries count). If the provider does not send groups, existing roles
  stay; if SCIM provisions groups for the organization, those groups count instead.
- **Attributes:** `attributes` maps directory attribute keys (ADR-0048 profile schema) to provider
  attributes or claims; values are converted to the key's type and written at every sign-in.
  The name is updated as well.

A disabled account (for example deactivated by SCIM) is refused. Every outcome is audited with
the subject `realm_sso:<org>`: `realm_sso.sign_in`, `realm_sso.jit`, `realm_sso.linked`,
`realm_sso.refused` (with the reason), `realm_sso.tested`.

### 5. Enforcement

Per organization: **`fallback`** (default) or **`sso_only`**. Enforcement applies to addresses in
the organization's verified domains — the people the organization owns:

- `sso_only`: discovery sends them to the provider directly; password, passkey, recovery code
  and directory federation sign-ins are refused with `sso_required` (checked at the one place
  every sign-in completes, and for passwords before the password is checked).
- `fallback`: discovery offers the provider, and the page keeps the password and passkey ways
  (for when the provider is down).

Guests of the organization with other addresses are not affected.

### 6. SCIM 2.0 per organization

- A server per organization at `<pki.public_url>/scim/v2/directory/<org>`: Users and Groups with
  the same subset as ADR-0046 (filter `attribute eq "value"`, paging, PUT, PATCH in the shapes
  Entra ID and Okta send, ServiceProviderConfig, ResourceTypes, Schemas), reusing its pure
  functions (`scim.rs`).
- **Tokens** `opngw_dscim_…` (256 bit, SHA-256 stored, 1–365 days, at most 5 per organization,
  shown once) reach this organization's SCIM server and nothing else.
- **Reach:** users are created only with an address in a verified domain of the organization; an
  existing account with such an address is taken over (linked). Addresses change only within
  those domains.
- **Deactivation** (`active: false` or `DELETE`) disables the account, removes the membership's
  roles and ends **all sessions, codes and refresh tokens** of the person at once. Activation
  enables the account and gives the roles again. `DELETE` also forgets the SCIM record; erasing
  the person stays a privacy request of the tenant (ADR-0051).
- **Groups** are stored per organization; their members' roles are recomputed from the
  connection's `group_roles` on every change.

### 7. Setup by the customer's IT

- The tenant admin creates a **setup link** (`<issuer>/sso-setup?token=opngw_ssosetup_…`,
  1 hour to 7 days, default 3 days, at most 5 open per organization, revocable, hash stored).
- With it, the customer's IT can read the service provider settings, save the connection
  (protocol, metadata, secret, attribute names and the attribute mapping), add and verify
  domains, run the test sign-in, enable the connection after a successful test, and create SCIM
  tokens. **Not** with it: enforcement, just-in-time provisioning, role mapping and deleting the
  connection — these decide what the tenant's application grants and stay with the tenant.
- All of it is audited with the actor "setup link" and the link's id.

### 8. Test sign-in

Admins and setup links start a test sign-in; it runs the full protocol check, creates **no
session and no account**, and stores the result on the connection (`last_test`: time, outcome,
subject, address, groups or the error) and in the audit log. The browser lands on
`/sign-in?sso=tested` or `?sso=failed`.

## Alternatives

- *Reusing directory federation per organization:* no domain ownership, no SAML, no SCIM, and an
  installation-wide host allowlist that customers cannot extend.
- *Enforcement by membership:* would lock out guests with other addresses who are legitimately
  members; domains are what an organization can prove to own.
- *Identity-provider-initiated SAML:* no request to bind the answer to; not offered (ADR-0047).

## Verification

- `tests/realms/sso.rs`: SAML and OIDC sign-in against fakes (signed assertions, a mock OIDC
  provider), browser binding of the SAML continuation, linking and just-in-time accounts, group
  and attribute mapping, home realm discovery, enforcement for password and federation, the test
  sign-in, setup links and their limits, SCIM users and groups (create, filter, patch, deactivate
  ends sessions and refresh tokens), and that tokens of one organization do not reach another.

## Consequences

- One connection per organization: an organization with two providers needs two organizations.
- A domain verified by one organization of a directory cannot be used by another one in the same
  directory until it is removed there.
- Deactivation by SCIM disables the whole account in the directory, also its memberships in other
  organizations — the account belongs to the domain's owner.
- Not yet: signed SAML requests, encrypted assertions, single logout, SCIM bulk, a page for the
  setup link in the sign-in application (the API exists).
