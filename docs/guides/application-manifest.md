# Application manifest `opngw.yaml`

Application hosting (M18, in progress) builds and runs repositories on opngw. The repository
describes the application in `opngw.yaml` at its root. This guide describes format version 1;
background: ADR-0052.

> Applications run on runner nodes ([runners](runners.md)) and are deployed with images built
> outside opngw ([deployments](deployments.md)). Builds from a connected repository follow.

## 1. A monorepo example

```yaml
version: 1
name: shop                      # DNS label
components:
  web:
    kind: application           # api | application | workflow
    preset: nextjs              # generates the Dockerfile, default port 3000
    build:
      context: apps/web
    depends_on: [api]
    env:
      API_URL: http://api       # internal name of the api component
    routes:
      - host: shop.example.com
        access: { public: true }
  api:
    kind: api
    build:
      context: services/api
      dockerfile: Dockerfile    # relative to the context
    port: 8080
    protocol: grpc              # http (default) | http2 | grpc, for internal calls
    replicas: 2
    resources: { cpu: 500m, memory: 512Mi }
    health: { path: /healthz, interval: 10s, timeout: 2s }
    volumes:
      - { name: uploads, path: /data/uploads, size: 10Gi }
    secrets:
      DATABASE_URL: shop-database-url   # the name of a secret, never its value
    routes:
      - host: shop.example.com
        prefix: /api
        access: { api_key: {} }
        rate_limits:
          - { key: ip, requests: 100, window_seconds: 60 }
  nightly:
    kind: workflow
    preset: python
    build:
      context: workflows
    workflow:
      entry: nightly.py
      schedules: ["0 3 * * *"]  # five fields, UTC
      events: [orders.created]
      api: true                 # can be started through the management API
      retries: 2
      timeout: 30m
environments:
  production:                   # the default branch
    components:
      api: { replicas: 3 }
  staging:
    branch: develop
  preview:
    pull_requests: true         # one preview per pull request
    components:
      web:
        env: { NEXT_PUBLIC_BANNER: preview }
```

## 2. Components

| Field | `api` / `application` | `workflow` | Notes |
|---|---|---|---|
| `kind` | required | required | `worker`, `isolate`: see below |
| `preset` | optional | optional | must match the kind; see below |
| `build` | `context` (default `.`), `dockerfile`, `command`, `args` | same | `dockerfile` or a preset is needed |
| `image` | instead of `build` | instead of `build` | no preset with an image |
| `start` | optional | optional | replaces the start command of the image or preset |
| `release` | `command`, `timeout` | – | runs once per rollout before new instances start (migrations); default 10m, at most 1h |
| `port` | required unless the preset has one | – | 1–65535 |
| `protocol` | `http`, `http2`, `grpc`, `tcp` | – | for calls by internal name; `tcp` is never routed and has no HTTP check |
| `replicas` | 1–100, default 1 | – | |
| `resources` | `cpu`, `memory` | same | `"500m"`, `"0.5"`; `"512Mi"`, `"2Gi"` |
| `health` | `path`, `interval`, `timeout` | – | defaults 10s / 2s |
| `volumes` | `name`, `path`, `size` | same | absolute paths, each once |
| `env`, `secrets` | variables | same | `OPNGW_` is reserved |
| `depends_on` | component names | same | no cycles |
| `routes` | `host`, `prefix`, `access`, `rate_limits`, `timeout`, `retries`, `cors`, `max_body`, `websocket` | – | the normal route model; see [Route options](#route-options-and-openapi) |
| `openapi` | `kind: api` only | – | path of the OpenAPI document; see [OpenAPI](#route-options-and-openapi) |
| `scale_to_zero` | `true` / `false` | – | see [Scale to zero](#scale-to-zero) |
| `workflow` | – | `entry`, `schedules`, `events`, `api`, `retries`, `timeout` | at least one trigger |
| `isolate` | – | – | `kind: isolate` only: `main`, `compatibility_date`, `compatibility_flags` |

A `worker` runs continuously without a public route: a queue consumer without a port, or with
`port` and `protocol: tcp` a service only other components reach, such as a database with a
volume. It takes replicas, resources, variables, secrets, volumes, `start` and `release`, and the
API presets (`go`, `fastapi`, `hono`, `express`) but no default port. An HTTP readiness check needs an
HTTP port.

```yaml
  db:
    kind: worker
    image: postgres:18-alpine
    port: 5432
    protocol: tcp
    volumes:
      - { name: data, path: /var/lib/postgresql, size: 20Gi }
    secrets:
      POSTGRES_PASSWORD: shop-db-password
  queue:
    kind: worker
    build: { context: services/api, dockerfile: Dockerfile }
    start: shop worker        # same image as the API, other command
    depends_on: [db]
```

An `isolate` runs JavaScript, TypeScript (compiled) or WebAssembly as a V8 isolate in workerd on
the runner instead of a container (ADR-0086): many isolates share one process per tenant, an idle
one costs about 2 MiB, and it starts in milliseconds. It serves HTTP routes like an `api`, with a
Workers-style module:

```yaml
  edge:
    kind: isolate
    build: { context: apps/edge, dockerfile: Dockerfile }   # the image's /worker holds the bundle
    isolate:
      main: index.js                   # module in /worker, default index.js
      compatibility_date: 2026-11-01   # required: a past date, as in wrangler
      compatibility_flags: [nodejs_compat]
    resources: { memory: 128Mi }       # 16Mi–512Mi, default 128Mi
    env: { GREETING: hello }
    routes:
      - { host: edge.example.com, access: { public: true } }
```

```js
// apps/edge/src/index.js, bundled to /worker/index.js
export default {
  async fetch(request, env) {
    const { results } = await env.cache.prepare("SELECT 1 AS one").all()  // a SQLite binding
    return Response.json({ greeting: env.GREETING, results })
  },
}
```

- The image is only a carrier: the runner copies `/worker` out of it and never runs it. A
  Dockerfile that bundles with esbuild and copies the output into a `scratch` stage is enough:
  `FROM scratch` / `COPY --from=build /src/dist/ /worker/`. Modules by extension: `.js`/`.mjs`
  ES modules, `.cjs` CommonJS, `.wasm`, `.json`, `.txt`/`.html` text, anything else data.
- `env` holds the variables, secrets and bindings: SQLite (`prepare`/`bind`/`all`, like D1) and
  buckets (`get`/`put`/`list`, like R2). PostgreSQL bindings are not available in isolates yet.
- Not allowed: `port`, `protocol`, `start`, `release`, `health`, `volumes`, `preset`, `workflow`
  and `replicas` other than 1. There is no per-request CPU limit; a request that runs away blocks
  the tenant's other isolates on that runner until the runner replaces the process.
- Isolates sleep with their environment like routed APIs ([Scale to zero](#scale-to-zero)); waking
  one takes milliseconds plus the gateway's round trip.
- Runners: an environment with isolates goes to a runner from agent 0.1.5 on that was started
  with `--workerd-image` (and `--bindings-volume` for bindings); otherwise the deployment is
  refused (`no_isolate_runner`) or the isolates report why they can't run. One workerd process
  per tenant and runner; a request that runs away for 10 s gets the process replaced.
- `opngw logs` shows an isolate's `console.log` lines and uncaught exceptions.

Presets and their default ports: `nextjs` 3000, `astro` 4321, `vinext` 3000, `angular` 4000,
`static` 8080 (applications); `go` 8080, `fastapi` 8000, `hono` 3000, `express` 3000 (APIs);
`python`, `typescript` (workflows). With a Dockerfile or an image any stack works.

A route host is fully qualified or one wildcard level under a domain (`*.example.com`, e.g. for
customer portals). opngw requests the certificates of live applications itself: HTTP-01 for a
host, DNS-01 through the tenant's DNS provider for a wildcard. The proven domains of the tenant's
user directories (sign-in pages, issuer of `kind: oidc`) get theirs the same way.

Routes are default-deny like hand-made routes: choose `access: { public: true }` or
`api_key`, `oauth`, `mtls` or `zero_trust`. WAF, rate limits and the identity header apply as usual.
`oauth` and `zero_trust` name the tenant's user directory by name (or id). A route whose
### Route options and OpenAPI

Routes take the options the gateway offers per route (ADR-0082); without them the gateway's
defaults apply:

```yaml
components:
  api:
    kind: api
    openapi: ./openapi.yaml          # or { path: spec/api.json, validation: monitor }
    routes:
      - host: shop.example.com
        prefix: /api
        access: { api_key: {} }
        timeout: 60s                 # 1s–300s, retries included; default: the gateway's limit
        retries: 2                   # 1–5 more attempts, requests without a body only
        max_body: 20Mi               # 1Ki–1Gi, never above the gateway's own limit
        websocket: true              # forward WebSocket upgrades
        cors:
          origins: ["https://shop.example.com"]
          credentials: true          # methods, headers, expose_headers, max_age_seconds as on routes
```

- `openapi` names a YAML or JSON OpenAPI 3 document relative to the component's build context (for
  a component with an `image`: to the directory of `opngw.yaml`). Every deployment reads it from
  the repository at the deployed branch; a missing or invalid document refuses the deployment, and
  so does an application without a connected repository.
- `validation`: `block` (default) answers requests the document does not allow with `400`,
  `monitor` only records them as security events, `off` keeps the document without checking.
- The document as an environment runs it:
  `GET /api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/openapi/{component}`.

directory the tenant does not have stays offline (the control log names it); the other
applications and tenants are not affected.

## 3. Environments

Without an `environments` section the application has `production`, deployed from the default
branch. Each environment deploys either a `branch`, the default branch (one environment without
Replicas can also be changed without a commit, from the console, the app or the API (ADR-0082):
`PUT /api/v1/tenants/{tenant}/applications/{id}/replicas` with
`{ "environment": "production", "component": "api", "replicas": 4 }` changes the live version right
away (a sleeping environment takes it when it wakes) and wins over `opngw.yaml` in later
deployments; `"replicas": null` hands the decision back to the manifest. `GET …/replicas` lists
the manifest's value, the override and what runs, per environment and component. It needs
`config:deploy` and is audited as `application.replicas.set`.

`branch`) or pull request previews (`pull_requests: true`, one environment). `components` changes
`replicas`, `resources`, `env` and `secrets` of single components there.

### Scale to zero

`scale_to_zero` lets an environment stop its containers while nobody calls it (ADR-0085). It is
off unless an environment turns it on:

```yaml
environments:
  preview:
    pull_requests: true
    scale_to_zero: { idle: 15m }   # idle: 1m–24h, default 15m
```

- After `idle` without a request to any of its sleeping components, the environment stops them;
  the next request waits while they start again (a cold start of a few seconds) and then goes
  through. If they aren't ready within 30 s the gateway answers `503` with `Retry-After: 5`.
- Sleeping components: by default every `api`, `application` and `isolate` with routes and
  without volumes.
  `scale_to_zero: true` on a component adds it even with volumes (the volumes are kept) or without
  routes (an internal service that wakes with the environment); `scale_to_zero: false` keeps it
  running. PostgreSQL instances, buckets and SQLite databases never sleep.
- All sleeping components of the environment stop and start together, so they can keep calling
  each other by name. A component with an in-process scheduler or a queue consumer should keep
  `scale_to_zero: false`: nothing runs in a sleeping container.
- A container starts fresh after a sleep: files written inside it (outside volumes) and its earlier
  logs are gone, as after a deployment. Deploying always starts every component.
- An environment with `scale_to_zero` needs at least one routed component that sleeps;
  `scale_to_zero: true` isn't allowed on workflows.
- The state of each environment (`running`, `stopping`, `idle`, `starting`), its last request and
  its cold starts: `GET /api/v1/tenants/{tenant}/applications/{id}/scale`. Gateways count held
  requests in `opngw_cold_start_requests_total` and `opngw_cold_start_wait_seconds`.
- Runners from agent 0.1.5 start a woken container within a fraction of a second of its
  readiness check passing; older runners take 10–20 s longer. Measured on a small host: a
  request to a sleeping Python application was answered after 0.6 s (p95 0.63 s), its own start
  included (ADR-0085).

## 4. Generated secrets and asked settings

The top-level `secrets` and `variables` sections say what opngw creates itself and what it asks for
once per environment (ADR-0055):

```yaml
secrets:
  db-password: { generate: password }              # created once per environment
  session-key: { generate: hex, length: 32 }       # 32 random bytes as hex
  database-url:                                    # computed at every deployment
    value: "postgres://app:${db-password}@db:5432/app?sslmode=disable"
  smtp-password: { description: Password of the SMTP account }   # asked for
variables:
  PUBLIC_URL: { description: Public address, default: "https://app.example.com" }
  SMTP_HOST: { description: SMTP server }          # asked for (no default)
components:
  api:
    env:
      BASE_URL: "${PUBLIC_URL}/api"                # variables in values; $${ is a literal ${
    secrets:
      DATABASE_URL: database-url
      SMTP_PASSWORD: smtp-password
```

opngw also provides `${OPNGW_IDENTITY_AUDIENCE}` (the audience of the identity header the gateway
signs for this component, i.e. its pool), `${OPNGW_APPLICATION}`, `${OPNGW_ENVIRONMENT}` and
`${OPNGW_COMPONENT}` in component variables, e.g.
`IDENTITY_AUDIENCE: "${OPNGW_IDENTITY_AUDIENCE}"` for a service that verifies `X-Opngw-Identity`.

`generate` takes `password` (letters and digits), `hex` or `base64`; `length` is 16–128 (default
32). A `value` template may use declared secrets and variables. A secret without `generate` or
`value`, a referenced secret that is not declared, and a variable without default and value are
asked for before the first deployment (console, `opngw app secret set`, or
`PUT …/variables/{environment}/{name}`).

## 5. Buckets

`resources` declares what opngw provides per environment (M19; background: ADR-0063). A bucket of
opngw's object storage ([guide](storage.md)) comes with an access key that reaches only that bucket:

```yaml
resources:
  files: { kind: bucket }        # lower-case name, at most 32 characters
components:
  api:
    env:
      S3_BUCKET: "${files-bucket}"             # shop-production-files
      S3_ENDPOINT: "${files-endpoint}"         # https://s3.example.com
      AWS_REGION: "${files-region}"            # auto
      AWS_ACCESS_KEY_ID: "${files-access-key-id}"
    secrets:
      AWS_SECRET_ACCESS_KEY: files-secret-access-key
```

The first deployment of an environment creates the bucket (`<application>-<environment>-<name>`,
with a random suffix if the name is taken) and the key; later deployments reuse both. A revoked key
is replaced at the next deployment, a deleted bucket is created again (empty). Removing the
application keeps buckets and keys as resources of the tenant (console → Hosting → Storage), so no
data disappears with it. S3 clients need path-style addressing.

## 6. SQLite databases

A resource of `kind: sqlite` is a SQLite database of opngw ([guide](databases.md); ADR-0066) with a
token for its query API:

```yaml
resources:
  db: { kind: sqlite }
components:
  api:
    env:
      DATABASE_URL: "${db-url}"     # https://db.example.com/v1/databases/<id>/query
    secrets:
      DATABASE_TOKEN: db-token      # Authorization: Bearer <token>
```

`${db-database-id}` is the id alone. Creation, reuse and removal work as for buckets; the database
is named `<application>-<environment>-<name>` and starts with a 1 GiB limit.

## 7. PostgreSQL

A resource of `kind: postgres` runs PostgreSQL for each environment inside its private network
(ADR-0068), with an owner role for migrations and an application role that row-level security
applies to:

```yaml
resources:
  db: { kind: postgres, version: "18" }   # 16, 17 or 18
components:
  api:
    depends_on: [db]
    release: { command: shop migrate }     # runs with MIGRATIONS_URL before new instances
    secrets:
      DATABASE_URL: db-url                 # postgres://<app>_app:…@db:5432/<app>
      MIGRATIONS_URL: db-owner-url         # postgres://<app>_owner:…@db:5432/<app>
```

Variables: `${db-host}`, `${db-port}`, `${db-database}`, `${db-user}`, `${db-owner-user}`. Secrets:
`db-password`, `db-owner-password`, `db-url`, `db-owner-url`. The owner owns the database and the
`public` schema; tables, sequences and functions it creates are usable by the application role
(which has no `BYPASSRLS`). Data lives in a volume of the environment.

With `grants: explicit` (`db: { kind: postgres, grants: explicit }`) the application role gets no
rights on what the owner creates, only the connection and the `public` schema; the migrations
grant each right (`GRANT SELECT, INSERT ON audit_events TO <app>_app`). Use it when tables must be
append-only for the application or functions (`SECURITY DEFINER`) must stay private. It applies
when the instance is created; an existing instance keeps its rights.

With `owner: bypass-rls` the owner role bypasses row-level security, like the superuser an
application uses elsewhere for migrations and administrative commands across tenants (creating a
tenant, `SECURITY DEFINER` functions that insert for another tenant). The application role never
does. It is applied on every start, so it also reaches an existing instance; removing the option
does not take the right back (`ALTER ROLE <app>_owner NOBYPASSRLS` does).

The runner keeps backups in the object storage (ADR-0069): every finished WAL segment (at least
every five minutes when something was written) and a base backup a day, kept for seven days.
Restore an environment's instance to a point in time in the application's settings in the console
or with `POST /api/v1/tenants/{tenant}/applications/{id}/postgres/{environment}/{resource}/restore`
and `{"at": "2026-12-01T10:15:00Z"}` (ADR-0070): the environment is rolled out again, the database
stops, its data is rebuilt from the backups as of that time, and it continues from there. Every
change after that time is lost.

### Sign-in through a user directory

A resource of `kind: oidc` signs people in through a user directory of the tenant (ADR-0076):

```yaml
resources:
  auth:
    kind: oidc
    directory: Shop            # default: the application's name; created if the tenant has none
    domain: id.shop.example    # sign-in pages of a directory opngw creates
    component: web             # default: the only component with a route on a host
    redirect: /auth/callback   # default
    scopes: [shop:api]         # API scopes the client may ask for
components:
  web:
    env:
      OIDC_ISSUER: "${auth-issuer}"
      OIDC_CLIENT_ID: "${auth-client-id}"
    secrets:
      OIDC_CLIENT_SECRET: auth-client-secret
```

At the first deployment opngw takes the tenant's directory of that name or creates it on `domain`
(verified at once when the organization has verified that domain or a parent, otherwise with the
TXT record shown in the console), registers a web client with `https://<host><redirect>` for every
route host of the component (not `*.` hosts) and keeps its secret. Nothing has to be entered. Later
deployments add new hosts and scopes to the client. In the application's settings another directory,
with a new or an existing web client, can be chosen; an existing client then gets a new secret.
`${auth-directory-id}` is the directory's id.

### External resources

A bucket or database elsewhere (Supabase, a self-hosted PostgreSQL or MySQL, any S3) takes
`provider: external` (ADR-0073). opngw creates nothing; the connection details are asked for once
per environment (console form or `opngw app secret set` / the variables API), and the components
get them under the **same names** as with opngw, so switching is one line:

```yaml
resources:
  db: { kind: postgres, provider: external }   # asks for the secret db-url
  legacy: { kind: mysql, provider: external }  # MySQL only as external
  files: { kind: bucket, provider: external }  # asks for files-bucket, -endpoint, -region,
                                               # -access-key-id and files-secret-access-key
```

For a database only the URL is entered (`postgres://user:password@host:5432/database?sslmode=require`
or `mysql://…`); a broken URL is refused when it is set. opngw takes `${db-host}`, `${db-port}`,
`${db-database}`, `${db-user}` and the secret `db-password` from it at every deployment. An
external PostgreSQL database has one role: `db-owner-url`, `db-owner-password` and
`${db-owner-user}` are the same as the application's, and there is no `db-superuser-password`, no
version, no instance to depend on, and no backups or point-in-time restore by opngw. SQLite is
always opngw's. External databases are reached over the internet (ADR-0072 keeps private addresses
closed to applications).

## 8. Check a manifest

```sh
opngw app validate              # reads ./opngw.yaml
opngw app validate -f apps/opngw.yaml
```

The command needs no server. It prints every problem with line, column and path, and exits with
status 1 if there is any:

```text
opngw.yaml:7:11: components.web.port: must be 1–65535
opngw.yaml:9:23: components.web.resources.cpu: cores as "0.5", "2" or "500m" (10m–64 cores)
error: opngw.yaml: 2 problems
```

A file with `format: 1` is a tenant configuration for `opngw config apply`
([guide](declarative-configuration.md)), not an application manifest; the command says so.

## 9. Applications in the console and the API

**Hosting → Applications** lists the tenant's applications (searchable, paged). **New application**
asks for a name, the type (API, application or workflow) and optionally a framework, and creates a
starter manifest with one component; **Import opngw.yaml** takes an existing manifest. The manifest
can be edited on the application's page; every save is checked like `opngw app validate`, and the
name follows the manifest.

An application with a connected repository follows its `opngw.yaml`: every deployment (by hand or
on a push) reads the manifest of the branch again and stores it when it changed (audited as
`application.update`); an unreadable or invalid manifest refuses the deployment. Edits in the
console are replaced by the repository's version at the next deployment. A redeploy of an earlier
deployment (rollback) keeps that deployment's manifest.

| Endpoint (`?api-version=1`) | Purpose |
|---|---|
| `GET /api/tenants/{tenant}/applications?q=&offset=&limit=` | page of applications with components and environments |
| `POST /api/tenants/{tenant}/applications` | `{ "manifest": "…" }` or `{ "starter": { "name", "kind", "preset" } }` |
| `POST /api/tenants/{tenant}/applications/validate` | `{ "manifest": "…" }` → `{ valid, diagnostics: [{ line, column, path, message }] }` |
| `GET /api/tenants/{tenant}/applications/{id}` | one application with its manifest |
| `PUT /api/tenants/{tenant}/applications/{id}` | replace the manifest |
| `DELETE /api/tenants/{tenant}/applications/{id}` | delete |

Reading needs `config:read`, changing `config:write` (editor, operator or admin). An invalid manifest
is refused with `422 invalid_manifest` and one problem per line in the message. Changes are recorded
in the audit log as `application.create`, `application.update` and `application.delete`.
