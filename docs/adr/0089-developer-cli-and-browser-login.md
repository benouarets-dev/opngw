# ADR-0089: Developer CLI and browser login

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** `opngw` started as a tool for pipelines: every command except `registry login`
  needs `OPNGW_URL` and a management token (ADR-0034), which people have to create, copy and
  keep. It should grow into one developer CLI in the style of Vercel's (`login`, `switch`,
  `link`, `deploy`, `logs`, `env`), and people should never type a password, user name, API key
  or token. Management tokens stay for CI/CD. The registry already has a browser login for the
  docker CLI (ADR-0077: RFC 8628 device flow, refresh tokens in `registry_logins`), and the
  mobile app already acts as the person with a bearer token (ADR-0078).

## Decision

- **One device login, one kind of login token.** The device authorization of ADR-0077 becomes
  the browser login of every client of the command line:
  - Pending device logins live in memory once per installation (`Apps::devices`). The registry
    listener (`POST /device`) and the management API (`POST /api/v1/cli/device`) start them.
  - Every device login is approved on one console page, `/device` (verification URI
    `<tenant console>/device`; the old `/registry/device` redirects there).
  - An approved login is a row of `registry_logins` with an `opngw_rt_…` token, stored as
    SHA-256 and ending 90 days after its last use (sliding). The client label (`opngw cli`,
    `docker`) is shown in the console.
  - Migration 0095 adds `registry_logins.api`. A login started at the API (`opngw login`) has
    `api = 1` and reaches the management API as the person and the registry. A login started at
    the registry (`opngw registry login`, the docker credential helper) and every login made
    with a management token reach only the registry, so an identity token in
    `~/.docker/config.json` cannot drive the API.
- **The login token is the bearer.**
  - `Authorization: Bearer opngw_rt_…` acts as the person on the tenant surface (an `Actor`
    without a token grant), with the same reach as an app session (ADR-0078): everything except
    the account's credentials (`/me/tokens`, passkeys, recovery codes, sessions, app and
    registry logins, `/account`, `/token`), the data export, deleting the account, tenant
    identity providers and the approval of device logins. Those answer `403 cli_scope`.
  - The platform surface answers `401`.
  - No second short-lived access token is minted, because there is nothing to gain over
    ADR-0078's sessions. The token is revocable at once, its use is recorded, and short-lived
    tokens would need a second key and a refresh round trip on every command. The CLI talks to
    `/api/v1`, which the console passes on to the control plane, so the console's address is
    the only one people need.
- **Endpoints** (tenant surface, no credential and no `Origin`, form-encoded like `OAuth2`):
  - `POST /api/v1/cli/device` (RFC 8628 §3.1; client label `client_id`, default `opngw cli`).
  - `POST /api/v1/cli/token` (`grant_type=urn:ietf:params:oauth:grant-type:device_code`). Answers
    `{"access_token": "opngw_rt_…", "token_type": "Bearer", "expires_in": 7776000}` once. Errors
    follow RFC 8628 §3.5.
  - `POST /api/v1/cli/revoke` (RFC 7009).
  - Browser sessions only: `GET /api/v1/device/{code}` shows the client and what the login will
    reach (`access`: `account` or `registry`). `POST /api/v1/device/{code}/approve|deny` decides.
    The `/registry/device/{code}` paths stay as aliases.
  - Logins are listed and ended under Account › Sessions (`GET`/`DELETE
    /api/v1/me/registry-logins`, now with `access`).
- **Audit:** `cli.login` / `cli.logout` for account logins, `registry.login` / `registry.logout`
  for registry logins, wherever they end (CLI, console, docker logout).
- **Management tokens in pipelines** additionally reach the registry endpoints of their tenant's
  organization (`/organizations/{org}/registry/{repositories,tags,manifests}`; their scopes
  decide). `GET /token` returns `organization_id`.
- **Command line tool** (one binary, `opngw`):
  - `opngw login [--server URL]` runs the device flow (prints code and address, opens the
    browser, polls). It stores the server, the login token, the person and a default
    organization/tenant in `~/.config/opngw/config.json`
    (`$XDG_CONFIG_HOME/opngw`, `%APPDATA%\opngw`, or `OPNGW_CONFIG_DIR`; mode 0600, directory
    0700). The server is remembered; a new login on the same server ends the previous one. The OS
    keychain is not used, to avoid platform dependencies; the file holds a revocable token and
    nothing else secret.
  - `opngw logout` revokes and forgets the login. `opngw whoami` prints the person (or the
    management token), organization and tenant. `opngw switch` chooses the tenant from a list or
    with `--tenant <id|slug|org/tenant>`. The global `--tenant` (`OPNGW_TENANT`) overrides it for
    one command.
  - **Precedence:** `OPNGW_TOKEN` (CI) wins over the stored login. Its server is `OPNGW_URL` or
    else the stored one. Every existing command (`config`, `audit`, `app`) works with either.
  - `opngw registry setup <host>` sets `credHelpers[host] = "opngw"` in `~/.docker/config.json`
    (other content kept). It remembers the registry's address and links
    `docker-credential-opngw` to the binary.
  - `opngw registry login|logout <host>` stay; with `opngw` as helper they store in opngw's
    configuration directly.
  - `opngw registry repos|tags <repo>|delete <repo>@<digest|tag>` use the console's endpoints.
- **Docker credential helper.** The binary called as `docker-credential-opngw` (argv[0]) speaks
  the docker credential-helper protocol:
  - `get` returns `{"ServerURL", "Username": "<token>", "Secret": "opngw_rt_…"}`, which the
    docker CLI uses as its identity token.
  - Without a stored token, `get` runs the registry's device login (client `docker`) and stores
    the result. Its messages go to the terminal (`/dev/tty`), because the docker CLI reads
    standard output and captures standard error. Without a terminal it answers "credentials not
    found", so pipelines never wait for a browser.
  - `store` keeps only identity tokens and refuses passwords. `erase` forgets and revokes.
    `list` lists the hosts.
  - The link is not a second build target. `registry setup` creates it as a symlink (a copy on
    Windows): kept if one on `PATH` already is this binary, else next to `opngw` if that
    directory is writable, else in `~/.local/bin`, with a hint when that directory is not on
    `PATH`.

## Step 2: link, deploy, logs, env

- **`opngw link`** binds a directory to an application in `.opngw/project.json` (server, tenant
  id, organization id, application id and name; unknown keys kept; mode 0600). Without `--app`
  it uses the application named in `./opngw.yaml`, lets the person choose from the tenant's
  applications, or creates it from `./opngw.yaml`. It adds `.opngw/` to `.gitignore` in a git
  repository: the link is per person and machine, like Vercel's `.vercel/`. The starters' local
  gateway (`setup.sh` of the skill `opngw-app`) keeps its files in the same local-only directory;
  `unlink` removes only `project.json` (and `.opngw/` when it is empty then). The link is looked
  up from the working directory (`--cwd`) upwards to the root of the git repository. A linked
  tenant overrides the one chosen with `opngw switch`; a link to another server or (with
  `OPNGW_TOKEN`) another tenant is refused with the next step. `opngw unlink` removes it.
- **`opngw deploy`, `logs` and `env`** act on the linked application, or on `--app <name|id>`
  (pipelines, with `OPNGW_TOKEN`). They use only the endpoints the console uses; no endpoint was
  added:
  - `deploy` compares `./opngw.yaml` with the stored manifest and stores it
    (`PUT …/applications/{id}`) unless the application has a connected repository
    (`GET …/source`), whose `opngw.yaml` the deployment reads. It starts the deployment
    (`POST …/deployments`) and with `--wait` polls `GET …/deployments/{id}` every two seconds:
    status changes, new lines of each build's output tail (the API keeps the end of the output, so
    the tool prints what follows the last line it showed), and container states. When it is live
    it prints the addresses from `GET /tenants/{tenant}/managed-routes`. Exit code 1 when it fails
    or is superseded.
  - `logs` reads `GET …/logs` per component (the runner's recent output; nothing is stored) and
    merges it by time. `--follow` polls and prints only lines not shown before; `--since` filters
    by the lines' times. `--build` prints the build output of the environment's newest
    deployment (`GET …/deployments`, then the single read), following a running build.
    A log stream from the runner would make `--follow` immediate; polling suffices for now.
  - `env ls|add|rm|pull` read `GET …/inputs?environment=` and write
    `PUT|DELETE …/secrets|variables/{environment}/{name}`; the manifest decides whether a name is
    a secret or a variable. `add` takes the value only from standard input or a prompt without
    echo, never from an argument. Secret values are write-only, so `pull` writes only variables
    (value, else default) to `.env.local` and lists the secrets as comments.
- `--json` prints data (`link`, `deploy`, `logs`, `env ls`). Errors name the next step
  (`opngw login`, `opngw link`, `opngw deploy`).

## Step 3: own repository and releases

- The tool moved to its own repository, **benouarets-dev/opngw-cli** (AGPL-3.0-only), so it is
  released on its own, independent of the server's version. It depends on `opngw-core` of this
  repository by a git tag (manifest validation, audit verification), like opngw-agent, and has
  its own version (`opngw --version`, user agent `opngw-cli/<version>`).
- Its tag `v<version>` builds `opngw` for macOS (arm64, x86_64), Linux (arm64, x86_64; static,
  musl) and Windows (x86_64) as `opngw-<version>-<target>.tar.gz` (`.zip` for Windows) with
  SHA-256 files and `checksums.txt`, and updates the Homebrew formula in
  benouarets-dev/homebrew-tap. The formula links `docker-credential-opngw` to `opngw`, so
  `registry setup` finds the helper on `PATH`.
- Install: `curl -fsSL https://<console>/cli/install | sh` (the repository's `install.sh`:
  verifies the SHA-256, installs to `/usr/local/bin` or `~/.local/bin`, links the helper). The server release (`release.yml` here) no longer contains
  the tool.
- Tests: the tool's unit tests and the check that every `opngw` command in the agent skills
  parses live in opngw-cli. opngw-control's end-to-end tests (`config apply|export`,
  `audit verify`, `login|whoami|switch|logout`, `registry login|logout`, the skills'
  configuration examples) run the built binary (`OPNGW_CLI`); `scripts/check.sh` builds it from a
  checkout of opngw-cli next to this one, so an API change that breaks the tool still fails here.

## Amendment: the installer at `<console>/cli/install`

- Every installation serves the tool's `install.sh` without a credential: the control plane at
  `GET /api/v1/cli/install` (tenant surface; next to the device flow, under the prefix the console
  already proxies), the tenant console at `/cli/install` (a route handler that fetches it
  server-side; public in `proxy.ts`). It answers `text/x-shellscript; charset=utf-8`,
  `Cache-Control: no-cache`.
- The script is vendored as `crates/opngw-control/assets/cli-install.sh` (`include_str!`). Its one
  line `DEFAULT_SERVER=''` is replaced with the shell-quoted `public_origin`. The installer stores
  that console in `config.json` (0600) when there is none yet, so `opngw login` needs no
  `--server`; an existing configuration is never touched. Without a filled-in server it behaves as
  before.
- A test compares the vendored copy with `install.sh` of an opngw-cli checkout next to this one
  (or `OPNGW_CLI_DIR`) and fails on drift; it skips without a checkout.
- `curl -fsSL https://opngw.com/cli/install | sh` works when opngw.com runs an opngw console, or
  redirects `/cli/install` to one.

## Consequences

- People sign in once in the browser; `docker push` to a configured registry opens the browser
  on first use, with no `docker login`.
- A stolen `config.json` of opngw works as the person (minus credentials) until it is ended in
  the console or expires, like an app session. Device binding is left for later (ADR-0078).
- At most 50 logins per person cover CLI and docker together (ADR-0077).
- Step 2 builds on the same login: `opngw link` (bind a directory to an application),
  `opngw deploy`, `opngw logs` and `opngw env`, on the existing application endpoints.

## Addendum 2026-12-08: platform scope (`opngw login --platform`)

Platform admins use the command line tool on the platform surface, first for
`opngw platform tenant delete` (ADR-0164 addendum).

1. **Only on request.** `opngw login --platform [--server <platform console>]` starts the same
   device login at the platform surface's `POST /api/v1/cli/device`. Plain `opngw login` never
   gets platform scope, and the two surfaces do not share logins:
   - a platform device code is collected only at the platform's `POST /api/v1/cli/token`;
   - an `opngw_pt_` token works only on the platform surface;
   - an `opngw_rt_` token works only on the tenant surface.

   Management, grant and CI tokens get no platform scope: a change to the whole installation
   needs a person who confirmed it in the app. Automation on the platform needs an ADR of its
   own.
2. **Approval that resists phishing.**
   - **Code typed, no link.** The answer carries `verification_uri` (the platform console's
     `/device`) but no `verification_uri_complete`, so the admin types the code on the page.
   - **The asking device is shown.** The page shows the client, the host name the device sent
     (`device_name`), its address as the proxy in front reports it (`X-Forwarded-For`), and when
     it asked.
   - **Short and one-time.** A device code lasts 10 minutes and is collected once.
   - **Rate limits.** `POST /cli/device` allows 10 per address in 10 minutes on both surfaces,
     `POST /cli/token` 120. Over the limit the answer is 429 `slow_down`.
   - **Who approves.** Only a platform admin in a browser session approves, at
     `POST /api/v1/device/{code}/approve`, with a confirmation in the opngw app (step-up,
     purpose `cli_platform`, as in the ADR-0164 addendum §4). Without a connected app the answer
     is 403 `mfa_enrollment_required`.
   - **Checked again on collect.** When the token is collected, the person must still be a
     platform admin with the app connected.
3. **Short-lived token.**
   - **Format.** `opngw_pt_…`. Only its SHA-256 is kept, in `platform_logins` (migration 0215,
     its own table next to `registry_logins`); the token never appears in the log or the audit
     log.
   - **Lifetime.** A login ends after an hour without use and eight hours after it began
     (`max_expires_at`); there is no refresh token. After that the tool answers with
     401 `platform_login_expired` and the admin logs in again.
   - **Reach.** The token acts as the person on the platform surface (`Actor.platform`), but not
     for the platform admins themselves (`/platform/admins`, `/platform/super-admin`), the
     account's credentials, device approvals or `/platform/cli-logins` (403 `cli_scope`).
   - **Role checked on every request.** Each request checks the platform admin role.
4. **Step-up from the command line.** A platform login may answer a step-up like a browser
   session (bound to its token hash). `opngw platform tenant delete --now` shows the number and
   sends the same request again every 2 seconds until the app approves.
   - A challenge sent again while pending comes back unchanged.
   - A denied one answers 403 `mfa_denied`, an expired one 410 `mfa_expired`. The consoles show
     these too.
   - `--yes` replaces only the interactive question and is refused without `--confirm-name`.
5. **Ending.**
   - `opngw logout --platform` (`POST /api/v1/cli/revoke`) ends a login.
   - The platform console lists the admin's active logins (`GET /api/v1/platform/cli-logins`)
     and revokes one (`DELETE /api/v1/platform/cli-logins/{id}`).
   - Revoking the platform admin role ends every `opngw_pt_` login of the person at once.
   - A login used past its end is removed.
6. **Audit.** Every entry names the admin and the device (client, host, address), never the
   token: `platform_login.approve` when the token is collected, `platform_login.revoke`
   (logout, the console, or a lost role, with the revoking admin) and `platform_login.expire`.
7. **The tool** keeps the platform login in its own `platform` object of `config.json`
   (`server`, `token`, `user`, `expires_at`, `max_expires_at`; mode 0600), apart from the
   tenant login. `OPNGW_TOKEN` never applies to platform commands.
