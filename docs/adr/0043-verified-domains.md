# ADR-0043: Verified domains and just-in-time members

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §4.5 (just-in-time creation of members for verified domains), M9

## Context

Every member had to be invited by e-mail before signing in with the tenant's identity provider
(ADR-0016). Organizations that manage their people in a directory want them to sign in without an
invitation – but only people of domains the organization really controls.

## Decision

- **Domains** belong to an organization (owners and admins, at most 20). Adding one returns a TXT
  record `_opngw-verification.<domain>` = `opngw-verification=<256-bit token>`; `…/verify` looks it
  up with the system's resolver (hickory-resolver 0.26, pure Rust; 0.25 has
  open advisories). A verified domain belongs to exactly
  one organization (partial unique index); unverified claims do not block others.
- **Home tenant.** A verified domain may name a home tenant of the organization (it needs an
  identity provider) and a role. Only then are members created just-in-time.
- **Sign-in.** On the public console, an unknown address of such a domain is sent to the home
  tenant's IdP; every other unknown address gets the same neutral answer as before. The platform
  console never creates accounts.
- **Creation** on the first successful sign-in, in one transaction: account, organization membership
  (`member`), tenant membership with the configured role, binding to the IdP and link of the IdP
  subject; audited as `user.jit`. Conditions, checked again at the callback:
  - the ID token's `email` claim (not marked unverified) equals the address entered –
    `preferred_username` and `upn` do not count, some IdPs let people choose them;
  - the domain of that address is verified and its home tenant is the tenant of this IdP.
- **Changed addresses.** A subject that is already linked signs in to its existing account, but only
  while that account is bound to the IdP: links outlive the binding, so an account taken off the IdP
  is not reachable through this path.
- Pending sign-ins (`sso_requests`) carry either an account or the address entered.

## Consequences

- Removing a domain or its home tenant stops new members; existing ones stay (deprovisioning
  follows with SCIM).
- Verification is checked when it is requested, not continuously; a domain that changes hands must
  be removed by its organization.
- The address entered decides the IdP, so a sign-in page reveals that a verified domain uses SSO –
  not whether an account exists.
