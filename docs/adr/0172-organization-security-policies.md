# ADR-0172: Organization security policies

- **Status:** proposed
- **Date:** 2026-12-08
- **Context:** M34 (v0.2.1). Owners and admins of an organization want to set its sign-in and
  session rules themselves instead of relying only on the installation's
  `[mfa] required_for_admins`. Today the second factor of operators is the app approval of
  ADR-0163 (opngw app or Authenticator, number match), required for platform admins and for
  owners and admins of any organization, optional for everyone else; sessions live 12 hours with
  a 60-minute idle timeout (ADR-0009); step-up confirmations exist for deletions and platform CLI
  logins (ADR-0164, ADR-0089). Related decisions: ADR-0009 (sessions), ADR-0017 (surfaces),
  ADR-0034 (management tokens), ADR-0037 (audit chain), ADR-0071 (export and import), ADR-0089
  (CLI login), ADR-0150 (portable store SQL), ADR-0163 (operator MFA), ADR-0164 (deleting
  organizations), ADR-0165 (self-service organizations).

## Decision

### 1. Principle: tighten only

The installation sets the floor; an organization's policy can only add to it. Every rule is
evaluated as the stricter of the two: an MFA requirement applies if either requires it, a
session limit is the smaller of both, a method counts only if both allow it. "Off" in a policy
means "nothing beyond the installation", never less. The policy never changes what happens
outside the organization: the account's own pages, other organizations and the platform console
keep their rules.

### 2. Data model and versions

One policy per organization, a JSON document with a version number:

```json
{
  "version": 4,
  "mfa": {
    "required_for": "admins",
    "methods": ["app", "authenticator", "passkey"],
    "recovery_codes_required": true,
    "grace_days": 7
  },
  "sessions": {
    "max_lifetime_minutes": 480,
    "idle_timeout_minutes": 30,
    "reapproval": "sensitive"
  },
  "updated_at": "2026-12-08T10:00:00Z",
  "updated_by": { "id": "…", "email": "…" }
}
```

- `mfa.required_for`: `none` (default), `admins` (owners and admins) or `all` (every member,
  `compliance` and `member` included).
- `mfa.methods`: which second factors count for this organization (§3); at least one; default all.
- `mfa.recovery_codes_required`: enrollment counts only once the person has stored recovery codes
  (`false` by default).
- `mfa.grace_days`: 0–30 (default 7), §4.
- `sessions.max_lifetime_minutes`, `sessions.idle_timeout_minutes`: `null` (the installation's)
  or a smaller value; at least 15 and 5 minutes. A larger value than the installation's is
  refused with 422 `policy_weaker_than_installation`, so the document never claims more than
  applies.
- `sessions.reapproval`: `off` or `sensitive` (§5).

Storage (ADR-0150: paired sqlite/postgres migrations, portable SQL, next free numbers at
implementation):

- `org_security_policies (org_id PK → organizations ON DELETE CASCADE, version, document,
  updated_at, updated_by)`: the current policy. No row means the default (all `none`/`null`).
- `org_security_policy_versions (org_id, version, document, changed_at, changed_by, via)`: every
  version, kept with the organization; `via` is `console`, `cli` or `api`.
- `org_policy_grace (org_id, user_id, deadline)`: the grace deadline of members who did not meet
  the policy when it was tightened or when they joined (§4).
- `sessions.mfa_method`, `sessions.mfa_at`: how and when the session got its second factor
  (`app`, `authenticator`, `passkey`, `recovery`, or null), set at sign-in, at approval and at
  step-up; app sessions and CLI logins carry the method of the browser session that approved them.

Changing it: `PUT /api/v1/organizations/{org}/security-policy` with the whole document and
`If-Match: "<version>"`; a stale version answers 409 `policy_conflict`. Only owners and admins,
only with an interactive login (console session or the command line tool's login); management
tokens, app sessions and access grants get 403, so a leaked token can never weaken it. The change
itself is a sensitive action (§5) whenever the new policy is weaker than the old one in any rule.
Audit `organization.policy.update` with the full old and new document in `before`/`after`.
`GET …/security-policy` is open to every member (they must know the rules they are held to);
`GET …/security-policy/versions?page=` lists the history.

Declarative use: `opngw org policy get [--json] > policy.yaml` and
`opngw org policy set -f policy.yaml` (the version is the If-Match; `--force` takes the current
one). The tenant export of ADR-0071 does not carry it: the policy belongs to the organization,
not to a tenant, and the importing organization keeps its own.

Lockout guard: a change that would make the person saving it non-compliant is refused with 409
`policy_would_lock_you_out` (they enroll first). With `required_for: all` the console shows how
many members are not compliant before saving.

### 3. Factors

| Method | What counts | Exists |
| --- | --- | --- |
| `app` | approval in the opngw app (number match or same-device handoff, ADR-0163) | yes |
| `authenticator` | approval in the opngw Authenticator app | yes |
| `passkey` | the session was signed in with a passkey with user verification (ADR-0009), not SSO or a recovery code | yes |
| `totp` | a TOTP code from any authenticator app | no: needs operator TOTP (open decision 1) |

A session satisfies the organization's MFA when its `mfa_method` is in the policy's methods (and
the installation's requirement is met as before). `recovery` satisfies it only within the same
browser session and is audited as `mfa.bypass` with the organization; recovery codes stay the
break-glass path, not a method one can choose.

### 4. Enforcement

**Compliance** of a member is computed, not stored: enrolled with an allowed method (an unexpired
app or Authenticator session registered for `mfa_challenge`, a passkey, or TOTP), and recovery
codes stored if required.

- **When.** Checked on every request that reaches the organization: `/api/v1/organizations/{org}/…`
  and `/api/v1/tenants/{tenant}/…` of its tenants, on the tenant surface, for console sessions,
  CLI logins and app sessions. The membership lookup of `Actor` already loads the organization;
  the policy is cached with it (the cache key includes the policy version, so a change applies
  at once on every control plane instance, ADR-0151).
- **Not compliant, in grace.** Everything works; answers carry `X-Opngw-Policy: grace; until=…`,
  and the console shows a banner with "Set up now".
- **Not compliant, grace over.** 403 `org_policy_unmet` with
  `{organization, reason: "enroll" | "method" | "recovery_codes", grace_ended_at}`. The console
  opens the forced enrollment of ADR-0163 §5 for this organization: connect an app (or register a
  passkey, set up TOTP, store recovery codes, whatever is missing), then one approval upgrades the
  current session (`POST /api/v1/auth/mfa/challenge` with `{organization}`); no new sign-in.
  Other organizations and the account pages keep working.
- **Compliant member, session without the factor** (e.g. signed in with SSO while the policy
  counts only `app`): 403 `org_mfa_required`; one approval with an allowed method upgrades the
  session, as above.
- **CLI logins and app sessions** of a member who is not compliant get the same 403 for this
  organization; the CLI prints the console link to enroll. An app session is itself the `app`
  factor of its person, so an app session is refused only for `method` or `recovery_codes`.
- **Management tokens** (`opngw_pat_`) are not checked against the policy (pipelines have no
  person at hand); the compliance view lists them per owner (§6).
- **Grace.** Tightening the policy writes a deadline (`now + grace_days`) for every member who
  does not comply then; a member who joins later gets one from the join. A deadline is removed
  once the member complies; it is not reset by loosening and tightening again. `grace_days: 0`
  blocks at once (the lockout guard of §2 still protects the person saving).
- **Notifications.** On tightening, members without compliance get an e-mail and, if they have an
  app, a push ("<org> requires a second factor from <date>"); a reminder three days and one day
  before the deadline.

### 5. Session rules

- **Lifetime and idle timeout** apply per organization to the session's use of it: a session older
  than `max_lifetime_minutes`, or unused **in this organization** for longer than
  `idle_timeout_minutes`, gets 401 `org_reauth_required` there. One approval in the app (or a
  passkey) renews the session's access to the organization (`session_org_access (session_id,
  org_id, verified_at, last_used_at)`); without either the person signs in again. The session
  stays valid elsewhere. `last_used_at` is written at most once a minute.
- **Re-approval for sensitive actions** (`reapproval: sensitive`): the step-up of ADR-0164 §4
  (428 `mfa_confirmation_required`, `purpose = org_sensitive`, valid for 10 minutes and this
  browser session or CLI login) before:
  - deleting the organization, a tenant, an application, an environment, a bucket or a database;
  - inviting or removing members, changing roles, transferring ownership;
  - creating management tokens for the organization's tenants;
  - weakening the policy (always, regardless of `reapproval`).

  A member without an app or passkey gets 403 `mfa_enrollment_required`. Management tokens are
  not asked (they cannot do the member and policy actions anyway, ADR-0034).

### 6. Compliance view

`GET /api/v1/organizations/{org}/security-policy/compliance?page=&state=` for owners, admins and
the `compliance` role (read-only):

```json
{
  "members": [{
    "user": {"id": "…", "email": "…"}, "role": "admin",
    "state": "compliant" | "grace" | "blocked",
    "methods": ["app", "passkey"], "recovery_codes": true,
    "grace_until": null,
    "devices": [{"id": "…", "client": "app", "name": "iPhone", "last_used_at": "…"}],
    "tokens": 2
  }],
  "summary": {"compliant": 12, "grace": 3, "blocked": 1},
  "next_page": null
}
```

- `POST …/compliance/{user}/remind`: an e-mail and a push, at most once a day per member (429),
  audit `organization.policy.remind`.
- `DELETE …/members/{user}/app-devices/{id}`: owners and admins remove a lost device of another
  member, never their own (403 `own_device`, as in the ADR-0163 addendum). Scope: open decision 4.
  Audit `app.device.remove` with the organization.

### 7. Interactions

- **Several organizations.** Each organization checks its own policy when it is used; nothing is
  merged into the account. `GET /api/v1/organizations` names per organization `policy_state`
  (`compliant`, `grace`, `blocked`) so the switcher can mark blocked ones.
- **Platform admins.** The platform surface follows the installation only. A platform admin who is
  also a member is held to the policy on the tenant surface like anyone else. Platform-surface
  actions on the organization (ADR-0164 deletion, support) are not blocked by it.
- **CLI and API tokens.** §4: interactive CLI logins are checked, management tokens are listed,
  not checked. Shortening the session lifetime does not shorten existing tokens.
- **Self-service organizations** (ADR-0165): a new organization starts with the default policy
  (open decision 5).
- **Leaving and removal.** Grace rows and session access rows of the member go with the
  membership.
- **Deleting the organization** (ADR-0164): the policy and its versions go with it (cascade); the
  audit entries stay in the installation's audit chain. Scheduling a deletion is a sensitive
  action (§5).

### 8. Surfaces

Console: Settings → Security policy (form, history, compliance view, server components and
actions). API as above; CLI `opngw org policy get|set|compliance|remind`; SDKs in every language
(`organizations.securityPolicy.get/set/compliance`); docs and skills with the code.

## Open decisions

1. **Operator TOTP.** Operators have no TOTP today (only directory users do, ADR-0049). Add it in
   v0.2.1 (secret per account, enrollment in the account page, a TOTP step after sign-in, counts as
   `totp`), or ship M34 with `app`, `authenticator` and `passkey` and add `totp` later.
2. **Does `passkey` count as MFA?** A passkey with user verification is phishing-resistant MFA on
   its own (ADR-0009 said so). Counting it lets members without a phone comply; not counting it
   means every enforced member needs the app.
3. **Lifetime check: per organization or the whole session?** Proposed per organization
   (§5); the alternative is ending the whole session at the strictest limit of the person's
   organizations, which is simpler but lets one organization end sessions for all others.
4. **Removing another member's device.** Devices belong to the account, not the organization: an
   admin of organization A removing the phone of a person who is also in B takes it away in B and
   on the platform. Options: (a) only for members who belong to no other organization, otherwise
   a platform admin does it; (b) always, audited to everyone affected; (c) the device stops
   counting for A only. Proposed (a).
5. **Default policy of new organizations.** `none` (proposed), or an installation-wide
   `[organizations] default_policy` that self-service organizations start with.
6. **Management tokens of non-compliant members.** Proposed: listed only. Alternative: after the
   grace period, tokens whose owner is blocked stop working for the organization.
7. **`compliance` role in `admins`.** Proposed: `required_for: admins` means owner and admin only.
8. **Grace default.** 7 days proposed; 0 would be stricter, 14 kinder to large organizations.

## Consequences

- Organizations get MFA for every member without the installation forcing it on all others.
- One more check on every organization request (cached with the membership), and two small
  writes per session and organization at most once a minute.
- Operators who need a stricter floor for everyone still use `control.toml`; the policy never
  relaxes it.
