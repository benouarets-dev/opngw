# ADR-0050: Organizations, roles and permissions in user directories

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §5.11, M17; extends ADR-0048 and ADR-0049

## Context

Applications for businesses serve organizations: the tenant's customers, with several people, invitations among
themselves and different rights. Until now a person in a directory had only scopes of the application.

## Decision

- **Organizations** belong to a directory. A person can be a member of several; the account stays one.
- **Roles are names for permissions** (`invoices:read`), defined per directory by the tenant. Roles of the
  kind *organization* are given to members, also by members who may manage the organization; roles of the
  kind *directory* are for the tenant's own staff, count everywhere and are given by tenant admins only. So
  nobody in an organization can give away more than the tenant designed for organizations.
- **A token is for one organization.** An application says whether it uses organizations (never, if there is
  one, required). One membership is taken without asking, with several the person chooses, and an application
  can ask for one (`organization` in the authorization request). Claims: `org_id` (and `org_name` in the ID
  token), `roles`, `permissions`.
- **Always current:** membership and roles are read for every token, also on refresh; access tokens live for
  10 minutes. Leaving an organization, disabling or deleting it ends its refresh tokens.
- **Gateways** can require permissions and an organization per route (`insufficient_permission`,
  `organization_required`). They are read from the token's `permissions` and `org_id`, so other issuers with
  these claims work as well. The identity header carries `organization` and `permissions`.
- **Members manage themselves** on the account pages: invite with roles, change roles, remove, leave.
  Somebody must be able to manage the organization. Invitations are limited (100 open, one per address in five
  minutes), and names that look like links are not put into mails.
- **Existing accounts** accept an invitation signed in with the invited address; the link alone is not enough.

## Alternatives

- *One directory per customer:* people with several customers need several accounts, and every customer a
  domain.
- *Permissions per person:* unmanageable; roles are the unit people understand.
- *All organizations in one token:* tokens grow, and every application must sort out which one counts.

## Consequences

- Roles have the same meaning in all organizations of a directory; own roles per organization are not possible.
- A change of roles takes up to 10 minutes to reach the gateways.
