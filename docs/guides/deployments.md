# Deploying hosted applications

A deployment runs the stored `opngw.yaml` of an application in one environment on a runner node
(M18; background: ADR-0054). Images are built outside opngw for now and referenced by digest.

Prerequisites: an application with its manifest ([manifest guide](application-manifest.md)) and
an approved runner ([runner guide](runners.md)) that may pull from your registry.

## 0. Build from a GitHub repository (one step)

With the single-host installation (BuildKit and registry included) opngw builds the components
itself:

```sh
opngw app import https://github.com/acme/shop --branch main --token-file token.txt
opngw app deploy shop --environment production --wait
```

or **Hosting → Applications → Import from GitHub** in the console. opngw reads `opngw.yaml` from
the repository, and every deployment builds the components that have a `build` section (they
need a Dockerfile for now) before it rolls them out. The token (private repositories: read access
to contents) is stored sealed and only handed to the build, as a BuildKit secret. Build status
and the end of the output appear on the application page.

### Connect GitHub (recommended for private repositories)

A platform administrator creates opngw's GitHub App once (**admin console → GitHub → Create on
GitHub**). In the tenant console, **Hosting → GitHub → Install the GitHub App** connects an account
or organization; after GitHub's redirect, confirm with **Connect**. Then **Applications → From a
connected repository** lists its repositories, no token needed, and **Deploy on every push** builds
and deploys each push to the branch. A "Deploy" link for a repository is
`https://app.<domain>/deploy?repository=https://github.com/<owner>/<repo>`.

## 1. Store the manifest

```sh
export OPNGW_URL=https://api.example.com OPNGW_TOKEN=opngw_pat_…
opngw app push -f opngw.yaml      # creates the application or replaces its manifest
```

Or **Hosting → Applications → Import opngw.yaml** in the console. From the application's
directory, `opngw link` once and then `opngw deploy --wait` store a changed `opngw.yaml` and
deploy in one step; `opngw env add` sets secrets and `opngw logs` shows the output
([cli.md](cli.md)).

## 2. Provide what the manifest asks for

opngw generates declared secrets with `generate`, computes those with `value`, and asks for the
rest (see the manifest guide, §4). The application page in the console shows one form with
everything still missing; `GET …/inputs?environment=production` returns the same list. From the
command line:

```sh
printf %s "$DATABASE_URL" | opngw app secret set shop production database-url
opngw app secret set shop production tls-key --from-file key.pem
```

Values are sealed and never shown again; listings show names and dates only. A changed value
reaches the containers with the next deployment.

## 3. Deploy

Build and push the images, then deploy their digests:

```sh
docker buildx build --push -t ghcr.io/acme/shop-api:1.4.0 services/api
DIGEST=$(docker buildx imagetools inspect ghcr.io/acme/shop-api:1.4.0 --format '{{json .Manifest.Digest}}' | tr -d '"')
opngw app deploy shop --environment production \
  --image api=ghcr.io/acme/shop-api@$DIGEST \
  --image web=ghcr.io/acme/shop-web@sha256:… \
  --wait
```

Components with a pinned `image` in the manifest (for example a database) need no `--image`.
`--wait` follows the deployment and exits with status 1 if it fails.

What happens:

1. **Release step** – each `release` command runs once in the new image next to the running
   version (migrations). A non-zero exit fails the deployment.
2. **Rollout** – new containers start next to the old ones. When a new container passes its
   readiness check, the gateway gets it as a target; 30 seconds later the old one is removed.
3. **Live** – when every replica of the new version is ready. Routes from the manifest are served
   by the gateway with their access rules, rate limits, WAF and identity header.

A failed release step, or a new version that is not ready within 15 minutes, fails the deployment
and leaves the previous version running. The console shows the message and the last state of each
container.

## 4. Logs

The application page shows the recent output of a component's running containers (**Logs**:
component, lines per container). The control plane asks the runner on request; it does not
store logs. API: `GET …/applications/{id}/logs?component=api&environment=production&tail=200`
(needs `config:deploy`, since output may contain personal data).

## 5. Roll back

**Deploy again** on an earlier deployment (console, app) or `POST …/deployments/{id}/redeploy`
deploys its images once more. Like every deployment it uses the current `opngw.yaml`: read again
from the connected repository's branch, else the one stored with the application.

## 6. API

| Endpoint (`?api-version=1`) | Purpose |
|---|---|
| `POST /api/tenants/{tenant}/applications/import` | `{ "repository", "branch", "path", "token" }`: application from a GitHub repository |
| `GET/PUT/DELETE /api/tenants/{tenant}/applications/{id}/source` | repository to build from (token write-only) |
| `GET /api/tenants/{tenant}/applications/{id}/inputs?environment=` | declared secrets and variables, what is missing |
| `PUT /api/tenants/{tenant}/applications/{id}/variables/{environment}/{name}` | `{ "value": "…" }` |
| `GET /api/tenants/{tenant}/applications/{id}/secrets` | names, environments and dates |
| `PUT /api/tenants/{tenant}/applications/{id}/secrets/{environment}/{name}` | `{ "value": "…" }` |
| `DELETE /api/tenants/{tenant}/applications/{id}/secrets/{environment}/{name}` | delete |
| `GET /api/tenants/{tenant}/applications/{id}/deployments?offset=&limit=` | history, newest first |
| `POST /api/tenants/{tenant}/applications/{id}/deployments` | `{ "environment", "images": { "<component>": "<ref@sha256:…>" } }` |
| `GET /api/tenants/{tenant}/applications/{id}/deployments/{deployment}` | status and containers |
| `POST /api/tenants/{tenant}/applications/{id}/deployments/{deployment}/redeploy` | rollback |
| `GET /api/tenants/{tenant}/applications/{id}/logs?component=&environment=&tail=` | recent container output |
| `GET /api/tenants/{tenant}/github` | install URL and connected installations |
| `POST /api/tenants/{tenant}/github/installations` | `{ "installation_id", "code" }` after GitHub's redirect |
| `GET /api/tenants/{tenant}/github/repositories` | repositories of the connected installations |

Secrets need `config:write`, deployments `config:deploy`. Errors: `422 invalid_deployment` (one
problem per line: unpinned or missing images, unknown environment, workflows),
`422 missing_inputs` (one missing secret or variable per line),
`409 no_runner`. Audit actions: `application.secret.set`, `application.secret.delete`,
`application.deploy`.

## Limits

- One runner per application environment; all replicas run there.
- Workflow components cannot be deployed yet.
- A route whose host and prefix the tenant configuration already routes is left out.
- Presets without a Dockerfile cannot be built yet; preview environments follow.
