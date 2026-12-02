# ADR-0017: Separate platform console and platform API

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §3.1, §4.4, ADR-0009, ADR-0016, M9

## Context

Operators of an installation (platform admins) and customers (organizations, tenants) have different
needs and different exposure: the tenant console is public, the platform console controls the whole
installation (nodes, CA, all organizations) and should only be reachable through a private network,
e.g. Netbird. Both must be deployable separately.

## Decision

- **Two API surfaces in opngw-control:**
  - `[listener]` – tenant API for the tenant console (public).
  - `[platform]` – platform API for the platform console; loopback (`127.0.0.1:8081`) by default,
    otherwise TLS is required. Bind it to the VPN address.
- **Platform-only routes exist only on the platform listener:** installation setup, platform admins,
  platform IdP, nodes, sync info, CA setup and offline root, creating organizations, audit
  verification. The internal ACME server is served on the tenant listener only.
- **Sessions are bound to their surface** (`sessions.surface`): a session created on one listener is
  rejected on the other. Platform rights (`Actor::is_platform_admin`) apply only to platform
  sessions – in the tenant console a platform admin is an ordinary member of their organizations.
  Only platform admins can sign in on the platform surface.
- **Two Next.js apps:** `console/` (tenant console) and `platform/` (platform console), duplicated from
  one code base on purpose so they can be built, deployed and exposed independently; each contains
  only its own pages and texts. Session cookies differ (`opngw_session` /
  `opngw_platform_session`, `__Host-` over HTTPS) so both can run on one host.
- **Passkeys work in both consoles** when they share the WebAuthn RP ID: `rp_id` defaults to the
  host of `public_origin`; set the common parent domain when the consoles use different subdomains.
- Invitation links always point to the tenant console (`public_origin`).

## Consequences

- Deployments run two console apps; the platform one behind the VPN together with the platform
  listener.
- Shared UI code is duplicated; a shared package can be extracted later if drift becomes a problem.
- Existing sessions were migrated as tenant sessions; platform admins sign in again in the platform
  console.
