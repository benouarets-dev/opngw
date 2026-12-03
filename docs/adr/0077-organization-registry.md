# ADR-0077: Image registry per organization

- **Status:** accepted (amended by ADR-0089: device logins and their approval page are shared
  with `opngw login`, `registry_logins.api`, the docker credential helper `docker-credential-opngw`)
- **Date:** 2026-12-02
- **Context:** the internal registry (ADR-0057) only serves builds and runners. People want to push
  and pull their own images with the plain docker CLI, limited to their organization, and deploy
  them without a third-party registry.

## Decision

- **The control plane is the public registry.** An optional `[registry]` section starts its own
  listener (registries need the root path `/v2/`), e.g. `0.0.0.0:5080` behind the gateway as the
  platform route `registry.<domain>`. It checks every request and forwards it to the internal
  registry (`upstream`, its CA and htpasswd login from install.sh). Bodies stream in both
  directions; only tag lists and error answers (small) are read to rename repositories. Builds
  and runners keep using the internal registry directly.
- **Namespace.** The public name `<org-slug>/<path>` is `orgs/<org-id>/<path>` inside, so a slug
  never collides with build paths (`<tenant-suffix>/<app>/<component>`) and an organization's
  images stay its own whatever the slug. The proxy rewrites the request path, the `from` of
  cross-repository mounts (dropped with `mount`, so the registry starts a normal upload, when the
  token may not pull the source), `Location` and `Link` headers and the `name` of tag lists.
  `/v2/_catalog` answers 404; the console lists an organization's repositories from the internal
  catalog, starting at its prefix.
- **Token authentication** (distribution token spec and its OAuth2 extension): without a valid
  access token the registry answers 401 with `WWW-Authenticate: Bearer
  realm="https://<public_host>/token",service="<public_host>",scope="repository:<name>:<actions>"`
  (`error="insufficient_scope"` when the token lacks the action).
  - `GET /token` with basic auth; the password is a management token (`opngw_pat_…`, ADR-0034) or
    a refresh token (`opngw_rt_…`); the user name is not checked. `offline_token=true` with a
    management token also returns a refresh token.
  - `POST /token` (form): `grant_type=password` (password = management token;
    `access_type=offline` returns a `refresh_token`, which `docker login` keeps as its identity
    token instead of the password), `refresh_token`, and
    `urn:ietf:params:oauth:grant-type:device_code`. Errors follow RFC 6749 §5.2 and RFC 8628.
  - Access tokens list the granted `repository:<name>` actions with the organization's id, are
    signed with HMAC-SHA256 by a key that lives in memory, and last `token_seconds` (default
    300). After a restart of the control plane the docker CLI simply fetches new ones.
  - Unknown slugs, invalid names and organizations without rights are left out of the grant alike:
    nothing reveals whether an organization exists.
- **Rights per organization** (`Actor::registry_rights`): pull for everyone who sees the
  organization (an org membership or a membership in one of its tenants); push for org owners and
  admins and tenant admins, editors and operators of any of its tenants; deleting for org owners
  and admins. Management tokens get the scopes `registry:pull` and `registry:push` (push includes
  pull and, for owners and admins, delete); a token reaches only its tenant's organization and the
  owner's current rights still apply. Creating such a token needs the right in the organization; a
  token without a registry scope cannot sign in at the token endpoint.
- **Logins** (refresh tokens, migration 0081 `registry_logins`): stored as SHA-256 like management
  tokens, per user, labelled with the client (`docker`, `opngw cli`), 90 days after their last
  use (sliding). A login made with a management token keeps that token's limits and ends with it
  (foreign key with cascade); a device login acts with the person's rights. At most 50 per user:
  a new one replaces the least recently used, since pipelines log in on every run. `POST /revoke`
  (RFC 7009) ends one with its secret; the console lists and ends them under the account.
- **Device authorization** (RFC 8628): `POST /device` returns a `device_code`, a `user_code`
  (`ABCD-EFGH`, 40 bits, no look-alike characters), `verification_uri =
  <public_origin>/device` (ADR-0089; formerly `/registry/device`, which redirects) and `verification_uri_complete` with `?code=`, 10 minutes,
  interval 5 s (polling faster answers `slow_down`). Pending logins live in memory (at most
  1000, shared with the logins of `opngw login`, ADR-0089); a person signed in to the tenant
  console approves or denies them — never a management token. Logins started here reach only the
  registry.
- **Audit:** `registry.login` (password with `offline`, device), `registry.logout`,
  `registry.push` (a tag pushed, with its digest; organization) and `registry.delete` (organization).
- **Command line tool:** `opngw registry login <host>` runs the device flow (prints the address and
  code, opens the browser, polls) and stores the refresh token where the docker CLI looks:
  `docker-credential-<helper> store` with `{"ServerURL", "Username": "<token>", "Secret"}` when
  `credHelpers[host]` or `credsStore` is set, else `auths[host].identitytoken` in `config.json`
  (other content kept, mode 0600). `opngw registry logout <host>` revokes and erases it. With
  ADR-0089, `opngw registry setup <host>` makes `opngw` itself the credential helper
  (`credHelpers[host] = "opngw"`), which signs in through the browser on the first `docker push`.
- **Deployments:** a manifest image or `--image` `<public_host>/<own-org-slug>/<path>@sha256:…`
  is deployed as `<pull_registry>/orgs/<org-id>/<path>@sha256:…`, so runners pull it from the
  internal registry with their existing login; an image of another organization's registry is
  refused (422).
- **Installation:** `REGISTRY_DOMAIN` (default `registry.<domain>`, `--registry-domain`, kept by
  `--update`), a platform route to `control:5080` (10 GiB bodies, 300 s), the `[registry]`
  section, the registry container in the `opngw` network as well (control reaches it; build steps
  still reach nothing but the build network), and control gets the registry's password and CA.

## Consequences

- `docker login registry.example.com -u <email> --password-stdin` with a management token, or
  `opngw registry login registry.example.com`, then `docker push registry.example.com/acme/api:1`.
- Deleting a manifest frees no space until the registry's garbage collection runs
  (`registry garbage-collect`, with the registry stopped or read-only); scheduling it is left for
  later, as are storage quotas per organization and pull access for tenants' runners on other
  hosts.
- The gateway's platform route limits the time to the response head to 300 s: a single layer
  upload must finish within it (about 35 MB/s for 10 GiB). Very large layers on slow links need a
  chunked upload client.
- Access tokens are not revocable before they expire (at most `token_seconds`); ending a login or
  a membership takes effect at the next token request.
