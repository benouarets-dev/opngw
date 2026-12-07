# ADR-0165: Self-service organizations

- **Status:** accepted
- **Date:** 2026-12-07
- **Context:** organizations were created only by platform admins in the platform console
  (`POST /api/v1/organizations` on the platform surface); the tenant surface answered 405. People
  should be able to create their own organizations from the tenant console and the command line
  tool where the operator allows it. Related decisions: ADR-0017 (platform and tenant surfaces),
  ADR-0089 (the command line tool's login), ADR-0163 (operator MFA), ADR-0164 (deleting
  organizations).

## Decision

1. **Switch.** `[organizations]` in `control.toml`:
   - `self_service` (default `false`): signed-in people create organizations on the tenant surface;
   - `max_per_user` (optional): organizations one person may own when creating one there.

   Nothing changes on existing installations: the default is off, and `install.sh`
   (`--org-self-service true|false`, `--org-max-per-user <n>`) keeps the values across updates
   with the precedence of `--mfa-required-for-admins`: flag, environment, `.env`, an existing
   `control.toml`, default.
2. **Tenant surface.** `POST /api/v1/organizations` with `{name, slug}`:
   - only for interactive logins: a console session, the command line tool's login or an app
     session; management tokens and other bearer grants get 403. The MFA rules of ADR-0163 apply
     as to every request (an enrolment-only session gets 403);
   - `self_service = false` answers 403 `self_service_disabled`;
   - a person who already owns `max_per_user` organizations gets 403 `organization_limit`;
   - slugs are validated and unique as before (409 on a conflict); the creator becomes owner;
     the audit entry is `organization.create`.
3. **Platform surface.** Unchanged: platform admins with an interactive login always create
   organizations, whatever the switch says. Marking an organization as a platform organization
   (reserved domains, ADR-0113) stays a platform-console action.
4. **Command line tool.** `opngw org create <name> [--slug <slug>] [--json]` uses the tenant API,
   the only surface its login reaches (ADR-0089). With self-service off it says that platform
   admins create organizations in the platform console.

## Consequences

- Operators who sell to many customers decide whether customers open organizations themselves;
  billing applies to new organizations as to any other (ADR-0110).
- The limit counts owned organizations at the moment of the request; two parallel requests may
  pass it together, which the limit tolerates (it is a guard, not a quota).
