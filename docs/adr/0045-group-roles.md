# ADR-0045: Roles by group of the identity provider

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §4.5 (group → role mapping), M9; builds on ADR-0016 and ADR-0043

## Context

Organizations manage who may do what in their directory. Assigning the same roles again by hand in the
console is work, and rights are forgotten when people change teams.

## Decision

- **Mapping.** A tenant's identity provider has an ordered list `group → tenant role` (at most 100). It
  can only give roles in **its own tenant** – a tenant admin must not be able to hand out rights
  elsewhere. Organization roles and platform admins are never mapped.
- **First match wins.** Tenant roles are no ladder (an operator deploys but does not edit, an auditor only
  reads audit logs), so the admin's order decides, not a notion of the strongest role. Group names are
  compared exactly.
- **Claim.** `groups_claim` of the OIDC settings (default `groups`): a list of strings or one string. A
  list with other values is not trusted in part.
- **At every SSO sign-in** the membership follows the groups, also for members created just-in-time
  (the mapping replaces the role of the domain's home tenant):
  - mapped group → role set (`member.role_by_group`);
  - no mapped group → membership removed (`member.removed_by_group`) and sign-in refused;
  - no statement about groups (claim missing; Entra ID leaves it out above its limit) → sign-in refused,
    membership unchanged, so a misconfigured claim does not delete rights.
- **No lock-out.** Owners and admins of the organization sign in regardless of the mapping; a mapped group
  still sets their tenant role.
- An empty mapping means roles are managed by hand, as before.

## Consequences

- Rights are evaluated per request, so a changed role applies to all sessions. Between two sign-ins a lost
  group has no effect; SCIM (next item) closes this gap.
- Roles set on the members page are overwritten at the next SSO sign-in while a mapping exists.
- A person bound to this IdP who loses all mapped groups cannot sign in at all, also not to other tenants
  – the IdP of the account no longer lets them in.
