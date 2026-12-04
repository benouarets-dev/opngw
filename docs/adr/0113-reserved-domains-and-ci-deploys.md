# ADR-0113: Reserved domains and deploys from GitHub Actions without stored secrets

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** opngw.com runs as an installation that other people use (the managed service at
  `app.opngw.com`). Nothing stopped a tenant from routing `www.opngw.com`, ordering a certificate
  for `status.opngw.com`, sending mail as `opngw.com` or naming a user directory
  `login.opngw.com`. Separately, pipelines deploy with management tokens (ADR-0034) or CLI login
  tokens (ADR-0089) stored as repository secrets; GitHub Actions can prove who it is with an OIDC
  ID token instead. Builds on ADR-0017 (surfaces), ADR-0034 (management tokens), ADR-0056
  (platform routes), ADR-0089 (CLI, device login, `opngw deploy`), ADR-0100/0120 (previews).

## Part A: reserved domains

### Decision

- **Reserved suffixes** are a platform setting (table `reserved_domains`, migration 0119; one
  row). Without a stored list the **defaults** apply: the parent domain of the tenant console's
  host, of every `[[platform_route]]` host and of the registry's public host. The parent is the
  host without its first label when it has three or more labels (`app.opngw.com` → `opngw.com`,
  `console.example.co.uk` → `example.co.uk`), else the host. Loopback, IP addresses, single labels
  and `.localhost`/`.local`/`.internal`/`.test` names give none, so development installations
  reserve nothing. A public suffix list was not added: the rule is predictable and the platform
  admin can edit the list. An empty stored list reserves nothing; `null` goes back to the
  defaults.
- A host **falls under** a suffix when it equals it or ends with `.<suffix>`; a wildcard
  `*.<name>` also falls under every suffix that ends with `.<name>` (`*.com` covers `opngw.com`).
  Comparison is case-insensitive, a trailing dot is ignored.
- **Platform organizations** (table `platform_organizations`, migration 0119) may use reserved
  domains. Only platform admins mark or unmark them, in the platform console; it is audited
  (`organization.platform.set`, before/after). Deleting the organization removes the mark.
- **Enforcement** wherever a host is claimed, before anything is stored. The answer is
  `403 {"error": "reserved_domain", "message": "<host> is reserved: <suffix> belongs to this
  installation; only organizations the platform administrators mark as platform organizations may
  use it"}`:
  - routes: `POST|PUT /tenants/{t}/routes[/{id}]`, declarative `PUT /tenants/{t}/config` (also
    with `dry_run`), the OpenAPI import's route;
  - applications: `POST /tenants/{t}/applications`, `PUT …/applications/{id}`, the import from a
    repository, and every deployment start (`start_at`: deploy, redeploy, pushes of the GitHub App,
    previews of pull requests and manual previews). A manifest claims its components' route hosts
    and the `sign_in.domain` of directories it creates. Preview hosts are `pr-<n>-<host>` and fall
    under the same suffix, so checking the manifest covers them;
  - user directories (`POST /tenants/{t}/realms`: the sign-in domain; it cannot change later);
  - public certificates (`POST /tenants/{t}/public-certificates`; the automatic certificates of
    application hosts follow from the checked manifests) and server/client certificates of the
    tenant CA (`POST /tenants/{t}/certificates`, DNS names only);
  - email sending domains (`POST /tenants/{t}/email/domains`; routing domains are sending domains,
    ADR-0111);
  - DNS zones (`POST /tenants/{t}/dns/zones`);
  - verified domains of organizations (`POST /organizations/{org}/domains`; the organization's
    mark counts).
- Not checked: the internal ACME server (ADR-0016) only issues names of the tenant's own targets,
  which are upstream addresses, not claimed hosts; records at a tenant's own DNS provider
  (ADR-0062) need the tenant's provider credentials; Zero Trust routes (ADR-0112) are routes and
  pass the route checks.
- **Existing violations** are reported, never deleted: `GET /platform/reserved-domains` lists
  every host of a non-platform organization under a reserved suffix (route, application manifest,
  user directory, public certificate, tenant CA certificate, email domain, DNS zone, organization
  domain) with its organization, tenant, kind and id.

### API (platform surface)

- `GET /api/v1/platform/reserved-domains` → `{"suffixes": [...], "defaults": [...],
  "customized": bool, "platform_organizations": [{"organization_id", "marked_at"}],
  "violations": [{"organization_id", "tenant_id", "kind", "id", "host", "suffix"}]}`.
- `PUT /api/v1/platform/reserved-domains` `{"suffixes": ["opngw.com"] | null}` → the same view;
  audited `platform.reserved_domains.set`. At most 50 suffixes; each a domain with a dot.
- `PUT /api/v1/platform/organizations/{org}/platform` `{"platform": true|false}` → `204`.

### Consoles

The platform console shows a "Platform" badge in the organizations list, an organization page
with the switch (confirmation dialog) and a settings page for the suffixes with the violations.
The tenant console shows the message of `reserved_domain` (translated) where hosts are entered.

### Marking the installation's own organization

After an update, the platform admin opens Organizations › the organization that runs the
installation's own services (on opngw.com: `opngw`) › "Platform organization" › on. Until then
its new routes and deployments under the installation's domains are refused like everyone
else's; existing ones keep working and show up as violations.

## Part B: deploys from GitHub Actions (OIDC token exchange)

### Decision

- An **application trusts** GitHub Actions' ID tokens by **rules** (table
  `github_deploy_trusts`, migration 0120): a pattern of the `sub` claim and, for push tokens, the
  environments they may deploy. Patterns are `repo:<owner>/<name>:` followed by `ref:refs/…`
  (`ref:refs/heads/main`, `ref:refs/tags/v*`), `environment:<name>` or `pull_request`. The
  repository has no wildcard; `*` matches within one `:`-separated part. At most 20 rules per
  application, unique per subject.
- People create and delete rules (sessions, CLI and app logins; never management, GitHub or other
  tokens) with `config:write` and `config:deploy` rights. The exchanged tokens **act as the
  person who created the rule**, limited to the application, like a management token acts as its
  owner; the rule goes with that person's account. Audited: `application.github_trust.create|
  delete`.
- **Repository pinning:** the first exchange stores the token's `repository_id` and
  `repository_owner_id` in the rule; later tokens must carry the same ids, so a repository that is
  deleted and recreated under the same name (or a taken-over owner name) is not trusted.
- **Exchange checks**, all strict: JWT `alg` `RS256`; signature against the issuer's JWKS (from
  `https://token.actions.githubusercontent.com/.well-known/openid-configuration`, cached an hour,
  reloaded for an unknown `kid` at most once a minute); `iss` exactly
  `https://token.actions.githubusercontent.com`; `aud` exactly the installation's console origin
  (`public_origin` without a trailing slash, e.g. `https://app.opngw.com`); `exp` in the future;
  `iat` and `nbf` at most 60 s ahead; `iat` at most 15 minutes old; `sub`, `jti`, `repository`,
  `repository_id`, `repository_owner_id`, `ref`, `event_name`, `run_id` and `sha` present; the
  repository in `sub` equals `repository`; `event_name` is not `pull_request_target`; a `ref` of
  the form `refs/pull/<n>/merge|head` makes a **pull request token** for `<n>`, any other ref a
  **push token**; `pull_request` runs need such a ref.
- **Replay:** each `jti` is accepted once (table `github_oidc_jtis`, kept until the ID token's
  `exp` + 60 s), in the same transaction that stores the deploy token.
- **Deploy tokens** are `opngw_gh_<random>`, stored as SHA-256 (table `github_deploy_tokens`),
  valid **3600 s**, not renewable (a workflow exchanges a new ID token). Deleting the rule ends
  its tokens at once. Every exchange is audited (`application.github_token.exchange` with the
  rule, scope, pull request and the claims `sub`, `repository`, `repository_id`, `ref`, `sha`,
  `event_name`, `run_id`, `run_attempt`, `workflow_ref`, `actor`, `environment`, `jti`). Actions
  taken with the token are audited as the rule's creator, like with a management token.
- Classic CI tokens keep working: management tokens (`opngw_pat_…`, ADR-0034) and CLI login
  tokens (`opngw_rt_…`, ADR-0089) are the fallback for other CI systems.

### Contract for the GitHub Action (`benouarets-dev/opngw-action`)

All paths below are on the installation's console origin (the same origin as the audience), e.g.
`https://app.opngw.com`. The workflow needs `permissions: id-token: write`. JSON bodies; errors are
`{"error": "<code>", "message": "<text>"}`.

**1. Get the ID token** (`@actions/core`): `core.getIDToken("<origin>")` with the origin exactly,
no trailing slash.

**2. Exchange it** — `POST /api/v1/github/oidc/token`, no `Authorization`, no `Origin`:

```json
{ "id_token": "<GitHub ID token>", "application_id": "<application uuid>" }
```

`200`:

```json
{
  "access_token": "opngw_gh_…",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "deploy",
  "organization_id": "<uuid>",
  "tenant_id": "<uuid>",
  "application_id": "<uuid>",
  "application": "shop",
  "pull_request": null,
  "environments": ["production"],
  "rule": "<uuid>"
}
```

`scope` is `deploy` (push token; `pull_request` is `null`, `environments` lists what it may
deploy, empty = every environment but previews) or `preview` (pull request token; `pull_request`
is the number, `environments` is empty). Errors: `400 bad_request` (no `id_token`), `401
invalid_token` (not a JWT, not RS256, unknown key, bad signature, issuer, audience, lifetime,
age, missing or disagreeing claims, `pull_request_target`; the message says which), `401
token_replayed` (this `jti` was exchanged before), `403 untrusted` (unknown application, no
matching rule, or a pinned rule seeing another repository id), `503 github_unavailable` (GitHub's
keys could not be loaded; retry).

**3. Use it** as `Authorization: Bearer opngw_gh_…` against `/api/v1`. With `T` = `tenant_id`,
`A` = `application_id`, the token reaches exactly:

| Method | Path | Push token | Pull request token |
| --- | --- | --- | --- |
| GET | `/tenants/T/applications/A` | yes | yes |
| GET | `/tenants/T/applications/A/source` | yes | yes |
| GET | `/tenants/T/applications/A/environments` | yes | yes |
| GET | `/tenants/T/applications/A/deployments` | yes | yes |
| GET | `/tenants/T/applications/A/deployments/{id}` | yes | yes |
| GET | `/tenants/T/applications/A/deployments/{id}/events` | yes | yes |
| GET | `/tenants/T/applications/A/logs`, `…/logs/stream` | yes | yes |
| PUT | `/tenants/T/applications/A` `{"manifest": "<opngw.yaml>"}` | yes | no |
| POST | `/tenants/T/applications/A/deployments` | yes, its environments | no |
| PUT | `/tenants/T/applications/A/previews/{n}` | no | `n` = its pull request |
| DELETE | `/tenants/T/applications/A/previews/{n}` | no | `n` = its pull request |

Everything else answers `403 github_scope`; an expired or unknown token `401 unauthorized`.
`POST …/deployments` and `PUT …/previews/{n}` additionally answer `403 github_scope` for an
environment the token may not deploy (a push token: a preview or an environment outside its
rule's list; a pull request token: anything but `<base>-pr-<n>`).

**Deploy (push token)**, what `opngw deploy` does (ADR-0089): if `GET …/source` answers `404`
(no connected repository) and the workflow's `opngw.yaml` differs from `manifest` of `GET
…/applications/A`, `PUT …/applications/A` with `{"manifest": "<text>"}`; then

```json
POST /api/v1/tenants/T/applications/A/deployments
{ "environment": "production", "images": { "web": "registry.example.com/acme/shop@sha256:…" } }
```

(`images` optional: components without an image are built from the connected repository; without
one they need an image). `201` is the deployment view (`id`, `environment`, `status`, `message`,
`builds`, …). Poll `GET …/deployments/{id}` every 2 s until `status` is `succeeded`, `failed` or
`superseded`; `builds[].log` holds the end of each build's output. The addresses are
`urls` of the environment in `GET …/environments`.

**Preview (pull request token)**:

```json
PUT /api/v1/tenants/T/applications/A/previews/{n}
{ "branch": "<github.head_ref>", "base": "<github.base_ref>", "title": "<PR title>",
  "images": { "web": "registry.example.com/acme/shop@sha256:…" } }
```

`201` is the deployment view of the preview environment `<base env>-pr-<n>`; poll it as above.
`422 no_previews` when no environment of the manifest has `pull_requests: true`. The preview's
`urls` are in `GET …/environments` (the entry with `kind: "preview"` and `pull_request.number`
= n). On `closed`, `DELETE …/previews/{n}` (`204`; `404` when there is none).

### Console

Application › Settings › "Deploy from GitHub Actions": the audience and token endpoint to copy, a
workflow snippet, the rules (subject, environments, kind, pinned repository id, last use) with
add and delete. Management API: `GET|POST /tenants/{t}/applications/{id}/github-trust`,
`DELETE …/github-trust/{rule}`; `GET` also answers `audience`, `token_endpoint` and `issuer`.

## Consequences

- An installation's own domains cannot be used by its customers by accident or on purpose; the
  operator's own organization needs one switch after the update.
- Pipelines on GitHub need no stored opngw secret; a leaked deploy token is limited to one
  application for an hour. A workflow of a trusted ref can deploy as the rule's creator, so the
  rule should name protected branches, tags or GitHub environments with required reviewers.
- Forks' pull requests get no ID token from GitHub (`id-token: write` is not granted to them), so
  only branches of the repository itself open previews this way.
