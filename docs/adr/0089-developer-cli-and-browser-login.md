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
  - The link is not a second build target, so the release archives stay as they are
    (`release.yml` copies `bin/opngw`). `registry setup` creates it as a symlink (a copy on
    Windows): kept if one on `PATH` already is this binary, else next to `opngw` if that
    directory is writable, else in `~/.local/bin`, with a hint when that directory is not on
    `PATH`.

## Consequences

- People sign in once in the browser; `docker push` to a configured registry opens the browser
  on first use, with no `docker login`.
- A stolen `config.json` of opngw works as the person (minus credentials) until it is ended in
  the console or expires, like an app session. Device binding is left for later (ADR-0078).
- At most 50 logins per person cover CLI and docker together (ADR-0077).
- Step 2 builds on the same login: `opngw link` (bind a directory to an application),
  `opngw deploy`, `opngw logs` and `opngw env`.
