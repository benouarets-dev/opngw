# ADR-0084: GitHub connections of organizations and persons

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** M18 "Connect GitHub"; supersedes in part ADR-0059 (installations per tenant, app
  under a personal account)

## Context

ADR-0059 bound every installation of the GitHub App to one tenant. An organization with several
tenants had to install and confirm the same GitHub account once per tenant, and only one tenant
could hold it. A developer could not bring their own repositories into the tenants they work in.
The app itself was created under the personal GitHub account of whichever platform administrator
clicked, so it depended on that person staying around.

## Decision

- **The app belongs to a GitHub organization.** `POST /platform/github/manifest` takes
  `{ "organization": "<login>" }` (1–39 letters, digits and single hyphens, neither first nor
  last) and returns the form action `<github>/organizations/<login>/settings/apps/new`. The
  platform console asks for the login as a required field. `slug` and `html_url` are stored as
  the conversion returns them.
- **Installations have an owner:** an organization (`scope = organization`, every tenant of it
  can use the installation) or one person (`scope = user`, usable in the tenants that person
  works in: a tenant membership, or owner/admin of the tenant's organization, and the account is
  not disabled). One installation has exactly one owner; binding it to another answers 409
  `installation_taken`. Migration 0089 rebuilds `github_installations` with `scope`,
  `organization_id` and `user_id` (foreign keys with `ON DELETE CASCADE` to organizations and
  users, a check that the scope names exactly one owner); every installation bound to a tenant
  becomes one of that tenant's organization.
- **API.** Organization: `GET /organizations/{org}/github` (every member of the organization
  reads it, `can_manage` tells whether they may change it), `POST …/installations` and
  `DELETE …/installations/{id}` for owners and admins. Person: `GET /me/github`,
  `POST /me/github/installations`, `DELETE /me/github/installations/{id}` (sessions only, not
  management tokens). Binding keeps ADR-0059's proof: the OAuth code of the installing person is
  exchanged for a user token and GitHub must list the installation among theirs. Audit
  `github.installation.bind` / `.unbind` with the scope (organization events carry the
  organization).
- **A tenant's view.** `GET /tenants/{t}/github` returns whether the app exists and the
  installations the caller can use there; `GET /tenants/{t}/github/repositories` lists the
  repositories of the organization's installations plus the caller's own, each tagged with
  `source` (`organization` / `personal`) and `account`, organization first. A source may read
  through an organization installation of the tenant, or through the caller's own personal one
  (keeping the personal installation a source already uses is allowed for every editor).
- **Install links carry the owner as `state`:** `organization:<uuid>` or `user`. The console's
  setup callback forwards it to the account page, where the person confirms the connection.
- **When a connection goes, its sources stop.** A trigger detaches every source of a deleted
  installation (`installation_id = NULL`, `auto_deploy = 0`), whether it was disconnected,
  uninstalled on GitHub (webhook), its organization or person was deleted, or the app was
  removed. A personal installation whose person no longer works in the tenant stays connected
  but is no longer usable there: pushes no longer deploy, and deploying the source answers 409
  `installation_unavailable` until it is connected again.
- **Disconnecting refuses while sources use the installation** (409 `installation_in_use` with
  the count). `?force=true` disconnects anyway and detaches them. Refusing is the safer default:
  the person disconnecting may not see the tenants whose deployments would silently stop.

## Consequences

- An organization connects GitHub once for all its tenants; people bring their own repositories
  without an administrator.
- A person's departure stops deployments that depend on their GitHub account; teams that need
  continuity connect the repository through the organization.
- Build tokens are still minted for any connected installation of a source; the usability check
  happens when a deployment reads the source (push, deploy, redeploy), before a build exists.
- Tenant exports still drop `installation_id` and automatic deployment of sources; the target
  connects its own installations.
