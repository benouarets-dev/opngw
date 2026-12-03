# The `opngw` command line tool

`opngw` is one developer CLI for an installation: sign in through the browser, choose a tenant,
manage its configuration, applications and the organization's image registry. People never type
a password, user name, API key or token. Management tokens are only for pipelines (background:
ADR-0089).

## Install

Download the release archive for your platform from the GitHub releases of opngw and put
`bin/opngw` on your `PATH`, or build it with `cargo install --path crates/opngw-cli`.

## Sign in

```sh
opngw login --server https://console.example.com
```

`opngw login` prints a code (`ABCD-EFGH`) and opens the browser on the tenant console's `/device`
page. The page shows the code, the asking client (`opngw cli`) and what it will be able to do: use
the console's functions with your rights, except your account's credentials. Approve it there;
the command finishes on its own. `--no-browser` only prints the address.

The server is remembered, so later logins need no `--server`. The login is kept in
`~/.config/opngw/config.json` (`$XDG_CONFIG_HOME/opngw`, `%APPDATA%\opngw` on Windows, or
`OPNGW_CONFIG_DIR`), readable only by you (mode 0600), together with your default organization and
tenant. It lasts 90 days after its last use. You can end it under Account › Sessions in the
console, or with:

```sh
opngw logout
```

A login cannot create management tokens, passkeys or recovery codes, list or end sessions,
export or delete the account, or approve other logins: those stay with the console.

## Who am I, which tenant?

```sh
opngw whoami                         # person, server, organization and tenant
opngw switch                         # choose the tenant from a list
opngw switch --tenant acme/staging   # or by id, slug or <organization>/<tenant>
opngw --tenant staging config export # another tenant for one command (OPNGW_TENANT)
```

After `opngw login` the tenant is the one chosen before, else the first you can open.

## Commands

| Command | What it does |
|---|---|
| `opngw config export\|apply` | Declarative configuration of the tenant ([guide](declarative-configuration.md)) |
| `opngw audit export\|verify` | The tenant's audit log, verified offline |
| `opngw app validate\|push\|import\|deploy\|secret set` | Applications ([manifest](application-manifest.md), [deployments](deployments.md)) |
| `opngw registry setup <host>` | Makes opngw the docker CLI's credential helper: `docker push` signs in through the browser ([guide](registry.md)) |
| `opngw registry repos\|tags <repo>\|delete <repo>@<digest\|tag>` | Repositories and tags of the organization's registry |
| `opngw registry login\|logout <host>` | Signs the docker CLI in or out without the helper |

## Docker

```sh
opngw registry setup registry.example.com
docker push registry.example.com/acme/shop/api:1.4   # the first push opens the browser
```

`setup` adds `"credHelpers": {"registry.example.com": "opngw"}` to `~/.docker/config.json` and
links `docker-credential-opngw` to the `opngw` binary (next to it, else in `~/.local/bin`; it tells
you when that directory is not on your `PATH`). The docker CLI then calls
`docker-credential-opngw get`. When opngw holds no login for the registry yet, it runs the browser
login on the terminal (`/dev/tty`); without a terminal it reports no credentials instead of
waiting. These logins reach only the registry.

## In pipelines

Pipelines use a management token (Settings › API tokens, with the scopes the job needs and a
short expiry), which always wins over a stored login:

```sh
export OPNGW_URL=https://console.example.com
export OPNGW_TOKEN=opngw_pat_…        # a secret of the pipeline
opngw config apply -f opngw.yaml --deploy
opngw app deploy shop --image "api=${digest}" --wait
```

Without `OPNGW_URL` the stored server is used. A management token works only for its own tenant,
so `--tenant` and `opngw switch` refuse it. `opngw registry repos|tags|delete` reach its
tenant's organization with the `registry:*` scopes.

## Reference

| Setting | Flag | Environment |
|---|---|---|
| Server for pipelines | `--url` | `OPNGW_URL` |
| Management token | `--token` | `OPNGW_TOKEN` |
| Tenant for one command | `--tenant` | `OPNGW_TENANT` |
| Extra CA certificates (PEM) | `--ca-file` | `OPNGW_CA_FILE` |
| Configuration directory | `--config-dir` | `OPNGW_CONFIG_DIR` |

The tool calls the management API under `/api/v1`, which the console passes on to the control
plane, so the console's address is all it needs. Device login endpoints: `POST /api/v1/cli/device`,
`POST /api/v1/cli/token`, `POST /api/v1/cli/revoke` (OpenAPI tag `account`).
