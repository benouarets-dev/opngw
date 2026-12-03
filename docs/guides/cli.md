# The `opngw` command line tool

`opngw` is one developer CLI for an installation: sign in through the browser, choose a tenant,
manage its configuration, applications and the organization's image registry. People never type
a password, user name, API key or token. Management tokens are only for pipelines (background:
ADR-0089).

## Install

The tool is released on its own from [benouarets-dev/opngw-cli](https://github.com/benouarets-dev/opngw-cli):

```sh
curl -fsSL https://<console>/cli/install | sh   # macOS, Linux: checks the SHA-256
```

Every installation serves the install script at `/cli/install` of its tenant console, with that
console filled in: when you have no `config.json` yet, the script stores the console there, so
the next step is just `opngw login`. The generic copy
(`curl -fsSL https://raw.githubusercontent.com/benouarets-dev/opngw-cli/main/install.sh | sh`)
names no console. The script puts `opngw` into `/usr/local/bin` if that is writable, else
`~/.local/bin` (`OPNGW_INSTALL_DIR` chooses another directory, `OPNGW_VERSION` a release,
`OPNGW_SERVER` another console), and links `docker-credential-opngw` to it. Archives for macOS, Linux (static) and Windows are on the
[releases page](https://github.com/benouarets-dev/opngw-cli/releases); the opngw-cli README shows
the PowerShell way for Windows. From source:
`cargo install --locked --git https://github.com/benouarets-dev/opngw-cli`.

## Sign in

```sh
opngw login                                   # the console the install script stored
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

## Projects: link, deploy, logs, env

Inside the directory of an application (the one with `opngw.yaml`), bind it to the application
once; the following commands then need no names:

```sh
opngw link                       # the application of ./opngw.yaml, else chosen from a list
opngw env ls                     # what the first environment needs, and what is set
opngw env add SMTP_PASSWORD -e production   # hidden prompt; or pipe the value
opngw deploy --prod --wait       # stores a changed opngw.yaml, deploys, follows, prints the URLs
opngw logs --follow --since 1h   # output of every component's containers
opngw logs --build               # build output of the newest deployment
opngw env pull                   # variables into .env.local for local development
opngw unlink
```

- **`opngw link [--app <name|id>] [--yes]`** writes `.opngw/project.json` (server, tenant id,
  application id and name) and adds `.opngw/` to `.gitignore` when the directory is in a git
  repository. Without `--app` it takes the application named in `./opngw.yaml` (asking first on
  a terminal), else lets you choose from the tenant's applications; when none has that name it
  offers to create it from `./opngw.yaml` (`--yes` creates it without asking). The link is found
  from subdirectories too, up to the root of the git repository. The linked tenant wins over the
  one chosen with `opngw switch`. `opngw unlink` removes the link.
- **`opngw deploy [--env <name> | --prod] [--image component=ref …] [--wait]`** deploys to the
  environment given, `production` with `--prod`, else the manifest's first. When `./opngw.yaml`
  differs from the stored manifest it is stored first (as `opngw app push` does); an application
  built from a connected repository reads `opngw.yaml` there, so the command only says that the
  local change has to be pushed. With `--wait` it shows the status, new build output and the
  containers until the deployment is live, then prints its public addresses. The exit code is 0
  when it is live and 1 when it fails or is superseded.
- **`opngw logs [--env …] [--component …] [--follow] [--since 1h] [--tail 200]`** shows the
  recent output of the containers (read from the runner on request; nothing is stored), oldest
  first, for all components or one. `--follow` asks again every two seconds and prints only new
  lines; `--since` takes `30s`, `15m`, `1h` or `2d`. `--build` shows the build output of the
  environment's newest deployment instead, and with `--follow` follows a running build to its end.
  Reading logs needs the right to deploy, since output may contain personal data.
- **`opngw env ls|add|rm|pull [--env …]`** works on the secrets and variables the manifest
  declares, per environment. `ls` shows variables with their values and secrets only as set,
  missing, generated or computed. `add NAME` decides from the manifest whether NAME is a variable
  or a secret; it reads the value from standard input (`printf %s "$VALUE" | opngw env add NAME`)
  or a prompt that does not echo, never from an argument, so it stays out of the shell history.
  `rm NAME` removes a secret or a variable's value (its default applies again) and asks first
  (`--yes` does not). `pull [file]` writes the variables to `.env.local` (mode 0600; `--yes`
  replaces an existing file). Secret values are write-only in opngw, so the file lists the secrets
  only as comments to fill in by hand; when there is no variable with a value, nothing is written.

Changes to secrets and variables apply from the next deployment. Every one of these commands takes
`--app <name|id>` instead of the link (the way to use them in pipelines), `--cwd <dir>` instead
of the current directory, and `--json` where the output is data (`link`, `deploy`, `logs`,
`env ls`). Errors name the next step, e.g. "run `opngw login`" or "run `opngw link`".

## Commands

| Command | What it does |
|---|---|
| `opngw config export\|apply` | Declarative configuration of the tenant ([guide](declarative-configuration.md)) |
| `opngw audit export\|verify` | The tenant's audit log, verified offline |
| `opngw link\|unlink` | Binds a directory to an application (`.opngw/project.json`) |
| `opngw deploy` | Deploys the linked application, following it with `--wait` |
| `opngw logs` | Container output or build output of the linked application |
| `opngw env ls\|add\|rm\|pull` | Secrets and variables of the linked application per environment |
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
opngw deploy --app shop --prod --image "api=${digest}" --wait   # exit 1 if it fails
printf %s "$SMTP_PASSWORD" | opngw env add smtp-password --app shop -e production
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
plane, so the console's address is all it needs. `link`, `deploy`, `logs` and `env` use the
console's endpoints of applications (OpenAPI tag `applications`): the application list and
`GET|PUT /tenants/{tenant}/applications/{id}`, `…/source`, `POST …/deployments`,
`GET …/deployments[/{deployment}]` (status, builds with the end of their output, containers),
`GET /tenants/{tenant}/managed-routes` (addresses), `GET …/logs`, `GET …/inputs` and
`PUT|DELETE …/secrets|variables/{environment}/{name}`. Device login endpoints: `POST /api/v1/cli/device`,
`POST /api/v1/cli/token`, `POST /api/v1/cli/revoke` (OpenAPI tag `account`).
