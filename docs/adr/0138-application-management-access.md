# ADR-0138: Management access of an application

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** ADR-0034 (management API tokens, service accounts deferred), ADR-0051 (people
  scopes), ADR-0052 (application manifest), ADR-0076 (sign-in resources), ADR-0089 (browser login
  of the command line tool), ADR-0120 (preview user directories); Manduo's worker creates
  organizations in its own user directory

## Context

An application that manages people of its own user directory (Manduo creates an organization per
customer) calls the management API with `people:read`/`people:manage`. The only credential for
that is a personal token (ADR-0034): created in a console session, copied by hand into a secret,
and dead as soon as its owner leaves the tenant. It also reaches every user directory and the
whole configuration its scopes cover, not just the application's own directory.

## Decision

1. **Resource.** `kind: management_access` asks opngw for a token of the application itself:

   ```yaml
   resources:
     auth: { kind: oidc, directory: Manduo }
     mgmt: { kind: management_access, scopes: [people:read, people:manage], directory: auth }
   ```

   `scopes` are `people:read` and `people:manage` (at least one; more scopes may follow when an
   application needs them). `directory` names a `kind: oidc` resource of the same manifest and
   limits the token to that resource's user directory in each environment. The resource provides
   `${mgmt-url}` (the management API's origin, the tenant console; paths start with `/api/v1`),
   `${mgmt-tenant-id}` and the secret `mgmt-token`; the directory's id stays
   `${auth-directory-id}`.

2. **Approval.** A grant is kept per application, environment and resource. A deployment whose
   resource asks for scopes or a directory the grant does not cover yet does not fail like a
   refused one: opngw records a **pending request** with a code (`ABCD-EFGH`, like the device
   login of ADR-0089) and the deployment's input, and answers `422 approval_required` with the
   approval link `https://<console>/grants?code=<code>`. A person of the tenant allows or denies
   it in the console (or with `opngw grants approve`); allowing **resumes the deployment** with
   the stored input (environment, images, the reference of a preview), started by the control
   plane. `opngw deploy` prints link and code, waits for the decision and follows the resumed
   deployment. Narrower or equal scopes in the same directory apply without asking; a denial
   keeps the earlier grant (if any) and the next deployment asks again. Previews (ADR-0100)
   inherit the approval of their base environment, with their own token limited to the
   preview's directory.

3. **Who approves.** A person (browser session, app session or command line login), never a
   token, who holds every requested scope's permission in the tenant — a grant never exceeds
   its approver, as a personal token never exceeds its owner. The approver is recorded, but the
   grant does not act as them: it keeps working when they leave.

4. **Token.** The token `opngw_mgmt_<256 bits>` belongs to the application's environment. opngw
   issues it at the first deployment after the approval and stores it like a generated secret
   (`<resource>-token`); only its SHA-256 is kept with the grant. opngw rotates it when it is 90
   days old (at the environment's next deployment), when the secret was removed, and on request
   (`POST …/grants/{id}/rotate`, which redeploys the environment so the new value is injected);
   the previous token keeps working for 10 minutes so running replicas are not cut off mid-way.
   Removing the resource from the manifest, the environment (or preview) or the application, or
   revoking the grant (`DELETE …/grants/{id}`) deletes the token.

5. **Reach.** Like an ADR-0034 token, but narrower: tenant surface only, only
   `/api/v1/tenants/{tenant}/realms/{directory}/{users,organizations,invitations,groups,roles}…`
   of the granted directory, plus the list of its profile fields (`GET …/attributes`), and only
   the granted scopes (`people:manage` implies reading). Users' attribute values
   (`…/users/{id}/attributes`) are people data; defining or removing a profile field is not,
   and stays with a person (or a later `attributes:` on the sign-in resource).
   The token never reaches tokens, grants, members, configuration or another directory, so it
   cannot create tokens or widen itself; requests act as the grant (actor id = grant id), not
   as a person.

6. **Audit.** Requesting, approving, denying, rotating and revoking are audited under the
   application (`application:<id>`, actions `application.management_access.*`). Every
   state-changing request made with the token is audited as
   `application.management_access.use` with method and path, and the changes themselves carry
   the grant's id as actor; reads only move `last_used_at` (at most once a minute).

7. **API.** `GET /tenants/{t}/grants` (paged, `status=pending|approved|denied`, `application`),
   `GET /tenants/{t}/grants/{id}`, `POST …/{id}/approve`, `POST …/{id}/deny`,
   `POST …/{id}/rotate`, `DELETE …/{id}`, and `GET /grant-codes/{code}` for the approval page.

## Consequences

- Manduo drops `MANAGEMENT_URL`, `MANAGEMENT_TENANT_ID` and the hand-copied
  `opngw-management-token`; its token survives people leaving and cannot touch other
  directories.
- A deployment can wait for a person; push deployments (ADR-0059) resume once someone approves.
- Tables: migration 0152 (`management_grants`). The management API stays outside the SDKs.
- Left for later: more scopes (configuration, email) once an application needs them; showing
  grants on the application's page next to its secrets.
