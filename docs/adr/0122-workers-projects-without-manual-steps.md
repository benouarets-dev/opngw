# ADR-0122: Workers projects run on opngw without manual steps

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** v0.2.0, ROADMAP M18 ("Workers projects deploy without manual steps", user decision
  2026-12-04: "Es soll ohne direkte Schritte laufen. Entweder durch eine Art Übersetzer oder
  dadurch, dass die Sachen direkt funktionieren." and "vinext usw soll auch funktionieren und
  alles andere auch"); ADR-0052 (manifest), ADR-0058 (builds), ADR-0083 (bindings), ADR-0086
  (isolates in workerd), ADR-0087 (cron, workflows, service bindings), ADR-0090 (KV, queues),
  ADR-0091 and ADR-0121 (Durable Objects), ADR-0101 (presets), ADR-0108 and ADR-0111 (email)

## Context

A Cloudflare Workers project is a directory with `wrangler.jsonc`, `wrangler.json` or
`wrangler.toml` and code that reads its bindings from `env`. opngw runs the same code in workerd
isolates (ADR-0086) with bindings that follow Cloudflare's APIs (ADR-0083, -0090, -0091), but a
project needed a hand-written `opngw.yaml`, a Dockerfile that bundles into `/worker`, resource
names that are DNS labels (`env.db`, not `env.DB`) and an SDK workflow handler instead of a
`WorkflowEntrypoint` class. Frameworks (vinext, OpenNext, Astro, SvelteKit, Nuxt, React Router,
TanStack Start, Hono, Qwik, Analog, …) deploy to Workers through their own Cloudflare adapter,
which ends in `wrangler deploy`; none of them knows opngw.

The goal: a repository that deploys to Workers with `wrangler deploy` deploys to opngw as it is,
on every push, with no file to add and no step to run; what opngw cannot run fails the build with
a message that names the key and the reason.

## Decision

### 1. One translator, run implicitly

- **Crate `opngw-wrangler`** in this workspace: reads a Wrangler configuration (JSONC, JSON or
  TOML; comments and trailing commas allowed as in Wrangler), the directory's `package.json`
  (framework detection, §7) and `.dev.vars.example` (secret names only, never values), and
  returns an `opngw.yaml` text, the Dockerfile of its build and diagnostics. The output is
  checked with `opngw_core::manifest::parse`, so a translation is a valid manifest or an error.
  It has no I/O: the control plane, the CLI (`opngw deploy` without `opngw.yaml`, through the
  endpoint below or the crate at the next tag) and tests call the same function.
- **Implicit.** Wherever the control plane reads `opngw.yaml` from a repository (import, the
  deployment's sync, pull request previews, detection), it reads the Wrangler configuration
  when there is no `opngw.yaml`, in Wrangler's order `wrangler.json`, `wrangler.jsonc`,
  `wrangler.toml`. `opngw.yaml` always wins (the escape hatch). The translation runs again on
  every deployment, so the Wrangler file stays the source; the stored manifest carries a header
  comment naming it. Errors refuse the deployment with `422 wrangler_unsupported`: the message
  has every error diagnostic, one per line (`<key path>: <message> (<docs link>)`), and the body
  carries them all under `diagnostics` (the shape of §2) next to `error` and `message`.
- **The host.** Import (`POST …/applications/import`) takes an optional `host`: the route of a
  Worker whose file has no `routes`. Later translations keep the stored manifest's route host
  (no migration: the stored manifest is the memory).
- **Dry run:** `POST /api/v1/tenants/{tenant}/applications/translate` (`config:read`), below.

### 2. The dry-run endpoint

Request (one of `files` or `repository`):

```json
{"files": {"wrangler.jsonc": "…", "package.json": "…", ".dev.vars.example": "…"},
 "repository": "owner/name", "branch": "main", "path": "apps/web",
 "installation_id": 42, "token": "…",
 "host": "web.example.com"}
```

- `files`: paths relative to the project directory (at most 16 files, 1 MiB together); only the
  three names above are read. `repository`/`branch`/`path`/`installation_id`/`token` read them
  from GitHub as detection does (ADR-0101); the token is not stored.
- `host`: the host the worker gets when the configuration has no `routes` (the stand-in for
  `workers.dev`, chosen by the console or the CLI).

Answer `200` (also when the translation has errors; `400` for a malformed request, `502
repository_unreachable`):

```json
{"source": "wrangler.jsonc",
 "framework": {"id": "astro", "name": "Astro", "adapter": "@astrojs/cloudflare"},
 "ok": true,
 "manifest": "# Generated from wrangler.jsonc …\nname: web\n…",
 "dockerfiles": {"worker": "FROM node:22-alpine AS build\n…"},
 "diagnostics": [{"level": "warning", "path": "limits.cpu_ms",
   "code": "not_enforced", "message": "…",
   "docs": "https://developers.opngw.com/reference/wrangler#not_enforced"}]}
```

- `level` is `error`, `warning` or `info`; `path` is the key path in Wrangler's notation
  (`d1_databases[0].binding`, `env.staging.vars.API_URL`, empty for the whole file); `code` is from
  the catalog (§8); `docs` links its entry. `ok` is false when any diagnostic is an error, and
  then `manifest` and `dockerfiles` are null. `source` is null when no Wrangler file was found
  (one error `no_wrangler_config`); `framework` is null for a plain Worker.

### 3. Mapping: Wrangler key → `opngw.yaml`

A Cloudflare Worker is one opngw application with one component `worker` (`kind: isolate`), so a
service binding to another Worker names that application. A monorepo with several Wrangler files
is several applications (each connected with its `path`), as it is several Workers on Cloudflare.

| Wrangler | opngw |
|---|---|
| `name` | application `name` (lower-cased, `[^a-z0-9-]` → `-`, at most 63) |
| `main`, `rules`, `no_bundle`, `find_additional_modules`, `base_dir`, `preserve_file_names`, `minify`, `keep_names`, `define`, `alias`, `tsconfig`, `jsx_*`, `build` | the build (§4): Wrangler itself bundles, so they mean what they mean on Cloudflare |
| `compatibility_date`, `compatibility_flags` | `isolate.compatibility_date`/`compatibility_flags` (§6); a missing date is an error as in Wrangler |
| `vars` (strings) | `components.worker.env` |
| `vars` (numbers, booleans, objects, arrays) | `env` with the JSON text, listed in `OPNGW_JSON_VARS`: the runner gives them as workerd `json` bindings, so `env.X` is the value |
| `secrets.required` | `secrets: {<name>: {source: input}}` and `components.worker.secrets` (asked for per environment) |
| `.dev.vars.example` names | info `secret_names`: listed for `opngw app secret set`; not required |
| `routes`/`route` (`pattern`, `custom_domain`, `zone_name`, `zone_id`) | `routes: [{host, prefix, access: public, websocket: true}]`: `host/path*` → host and prefix; `*.example.com/*` → a wildcard host; any other `*` is an error |
| no routes, `workers_dev`, `preview_urls` | the request's `host` as the only route; none given: warning `no_route` |
| `triggers.crons` | `triggers.cron` (more than 8: error) |
| `d1_databases[]` (`binding`, `database_name`, `migrations_dir`, `migrations_table`) | resource `kind: sqlite` named after `database_name`, `binding: <binding>`; migrations applied (§5) |
| `kv_namespaces[]` (`binding`) | resource `kind: kv`, `binding` |
| `r2_buckets[]` (`binding`, `bucket_name`) | resource `kind: bucket` named after `bucket_name`, `binding`; `jurisdiction` warning |
| `queues.producers[]` (`binding`, `queue`, `delivery_delay`) | resource `kind: queue` named after `queue`, `binding`, `delivery_delay` |
| `queues.consumers[]` (`queue`, `max_batch_size`, `max_batch_timeout`, `max_retries`, `dead_letter_queue`, `retry_delay`, `max_concurrency`) | `triggers.queues` with `batch_size`, `max_wait`, `retries`, `dead_letter`, `retry_delay`, `concurrency` (a queue consumed but not produced here is declared as a resource of this application; `type: http_pull` → pull consumer, no trigger) |
| `durable_objects.bindings[]` (`name`, `class_name`) + `migrations` | resource `kind: durable_object`, `class_name`, `component: worker`, `binding` |
| `workflows[]` (`name`, `binding`, `class_name`) | a component `kind: workflow` (`isolate:` as `worker`, same bundle, `OPNGW_WORKFLOW_CLASS=<class_name>`, `workflow.api: true`) and a resource `kind: workflow`, `binding` |
| `services[]` (`binding`, `service`, `environment`) | resource `kind: service`, `application: <service>`, `component: worker`, `environment` |
| `send_email[]` (`name`, `destination_address`, `allowed_destination_addresses`, `allowed_sender_addresses`) | resource `kind: email` (ADR-0108 addendum 2026-12-05) named after `name`, `binding: <name>`, the address fields one to one; both destination fields together is `binding_conflict`, an address that is not `local@domain` (senders: also a bare domain) or more than 100 per list is `invalid_config` (addendum 2026-12-05: mapped once opngw-core had `kind: email`) |
| `stream` (`binding`) | a `kind: stream` resource named `stream` with the binding's name (ADR-0131 §7): the tenant's Stream videos through the bindings RPC, authenticated with the environment's Stream token |
| `media` (`binding`, `remote` ignored) | a `kind: media` resource named `media` with the binding's name (ADR-0131 §7): Media Transformations run by the transcoder containers on the runners |
| `images` (`binding`) | a `kind: images` resource named `images` with the binding's name (ADR-0131 §8): real transformations through the bindings RPC and `/cdn-cgi/image/` on the application's hosts; until 2026-12-05 a pass-through binding (`OPNGW_IMAGES_BINDING`, warning `images_passthrough`) |
| `hyperdrive[]` (`binding`) | resource `kind: postgres` (an instance of the environment), `binding`: workerd's own `hyperdrive` binding through the proxy's pool (ADR-0121 §11) |
| `assets` (`directory`, `binding`, `html_handling`, `not_found_handling`, `run_worker_first`) | built into the image (§4) and served by the runner (§5) |
| `[env.<name>]` | environment `<name>` (no branch: deployed by the CLI or the API); its `vars` become `environments[].overrides.worker.env`; `routes` and `triggers` of the top level apply (opngw's routes are per component); bindings are the union by binding name (§3 rule below); the build passes `--env <name>` |
| `observability`, `logpush`, `placement`, `usage_model`, `limits.subrequests`, `account_id`, `send_metrics`, `keep_vars`, `upload_source_maps`, `dev`, `$schema`, `workers_dev` with routes, `compliance_region`, `first_party_worker` | no effect (info `no_effect`): logs go to `opngw logs` |
| `limits.cpu_ms` | warning `not_enforced` (workerd has no per-request CPU limit; the watchdog of ADR-0086 replaces a stalled host) |

- **Binding names stay Cloudflare's.** A resource gains `binding:` (a JavaScript identifier,
  unique in the manifest): the name under which isolates see it in `env` (`env.DB`), while the
  resource keeps its DNS-label name for containers and the console. `OPNGW_BINDINGS` describes
  each binding with `"binding"`; the runner names the workerd binding after it.
- **Environments.** A binding name that means different kinds in two environments is an error
  (`binding_conflict`); different ids, names or preview ids are not (every environment has its
  own resources on opngw anyway).

### 4. The build: Wrangler bundles, opngw packs

The component's build uses the preset `wrangler` (newly allowed on `kind: isolate` and
`kind: workflow`), whose generated Dockerfile:

1. installs with the lock file's package manager on `node:22-bookworm` (full Debian: framework
   builds such as Astro's prerendering run workerd, which needs glibc and CA certificates);
2. runs the framework's build (§7), else the `build` script when it does not itself deploy;
3. runs `wrangler deploy --dry-run --outdir /out/worker [--env <name>]` with the project's own
   Wrangler (else `wrangler@4` from npm): every bundling key, module rule, `nodejs_compat`
   polyfill and framework-generated "redirected" configuration (`.wrangler/deploy/config.json`)
   means exactly what it means on Cloudflare;
4. runs the embedded `opngw-pack.mjs`, which reads the configuration Wrangler used (the
   redirected one if there is one), makes the main module `/worker/index.js` (a re-export when
   Wrangler named it otherwise; a module serving only assets when there is no `main`), copies
   `assets.directory` to `/opngw/assets` with a manifest (`/opngw/assets.json`: path, size,
   SHA-256-based ETag, content type, and the `assets` settings), copies D1 migrations to
   `/opngw/d1/<binding>/` and fails with a precise message for what §8 refuses at build time
   (a service-worker format bundle, Workers Sites);
5. copies `/out/worker` to `/worker` and `/out/opngw` to `/opngw` of a `scratch` stage.

The translator's build arguments (`WRANGLER_CONFIG`, `WRANGLER_MAIN`, `WRANGLER_ENVS`,
`WRANGLER_ASSETS`, `WRANGLER_D1`; `OPNGW_` is reserved in manifests) are also the defaults of the
generated Dockerfile's `ARG`s, so it builds on its own (CLI, CI). The control plane passes
`OPNGW_ENVIRONMENT` as a build argument, so step 3 uses `--env` only
for an environment the Wrangler file declares. `build.command` replaces step 2 as for every
preset. A preset build already needs a runner from agent 0.1.6 (`PRESET_RUNNER`, ADR-0101); that
release is the one that copies `/opngw` with `/worker`, so a build never lands on a runner that
would drop the assets.

### 5. Runtime: what the runner adds

- **Static assets.** The runner copies `/opngw/assets` into the isolate host next to the modules
  and serves it through a workerd `disk` service and a generated assets worker per isolate,
  bound as `env.<assets.binding>` (a `Fetcher`) and used by the entry module before the user's
  `fetch`:
  - `html_handling`: `auto-trailing-slash` (default), `force-trailing-slash`,
    `drop-trailing-slash`, `none`, with redirects between `/x`, `/x/`,
    `/x.html` and `/x/index.html` (308 since the addendum of 2026-12-06; Cloudflare answers 307);
  - `not_found_handling`: `none` (default: 404, or the Worker when there is one),
    `404-page` (the nearest `404.html` upwards, status 404), `single-page-application`
    (`/index.html` with 200; with a Worker only for navigation requests, as Cloudflare does);
  - `run_worker_first`: `true`, or patterns with `*` and `!` negation, which send matching
    requests to the Worker first;
  - `_headers` and `_redirects` in the assets directory (static and splat redirects with
    status, header rules with `!` removal), `ETag`/`If-None-Match` → 304, `HEAD`, and
    `Cache-Control: public, max-age=0, must-revalidate` by default.
  At most 20 000 files and 25 MiB per file, as Cloudflare's limits; more fails the build.
- **Workflows.** For a `kind: workflow` component with `OPNGW_WORKFLOW_CLASS`, the entry module
  runs the exported `WorkflowEntrypoint` class with the replay protocol of ADR-0087 §4
  (`step.do` with config, `step.sleep`, `step.sleepUntil`, `step.waitForEvent`,
  `NonRetryableError`), `event = {payload, timestamp, instanceId}`.
- **D1 migrations.** The entry module applies `/opngw/d1/<binding>/*.sql` in name order before
  the first request of each isolate generation is served, each migration in one transaction
  with its row in `d1_migrations` (Wrangler's table and columns, or `migrations_table`), so a
  racing generation fails on the unique name and re-reads; a failing migration answers 500
  with its name and error until fixed. Cloudflare needs `wrangler d1 migrations apply`; opngw
  does it because there is no manual step.
- **JSON vars** (`OPNGW_JSON_VARS`) become `json` bindings; `OPNGW_JSON_VARS`,
  `OPNGW_WORKFLOW_CLASS` are passed like the other `OPNGW_` variables and not visible in `env`.

### 6. Compatibility dates and flags

- A date newer than the runner's workerd is run at workerd's date (warning in the deployment's
  events), as Wrangler's local runtime does; Cloudflare-only behaviour after that date is not
  there. The translator warns (`compatibility_date_clamped`) when the date is newer than the
  workerd release opngw ships.
- Flags pass through unchanged. The translator knows the flags of the shipped workerd (taken from
  its `compatibility-date.capnp`); an unknown flag is an error (`unknown_compatibility_flag`), an
  experimental one too (`experimental_compatibility_flag`: workerd would need `--experimental`).

### 7. Frameworks: detection and adapters

Every framework that deploys to Workers does so through a Cloudflare adapter that produces a
Wrangler configuration and ends in `wrangler deploy`. opngw runs the adapter's build and lets
Wrangler pack its output (§4), so no framework needs code of opngw's. Detection reads
`package.json` (dependencies and devDependencies); the first match wins:

| Framework | Signal | Build step |
|---|---|---|
| vinext | `vinext` | `vinext build` (the `build` script) |
| Next.js (OpenNext) | `@opennextjs/cloudflare` | `opennextjs-cloudflare build` |
| Astro | `astro` + `@astrojs/cloudflare` | `build` script |
| SvelteKit | `@sveltejs/kit` + `@sveltejs/adapter-cloudflare` | `build` script |
| Nuxt | `nuxt` (Nitro preset `cloudflare_module`) | `build` script with `NITRO_PRESET=cloudflare_module` unless set |
| Analog | `@analogjs/platform` (Nitro) | as Nuxt |
| SolidStart | `@solidjs/start` (Nitro) | as Nuxt |
| React Router / Remix | `react-router` or `@remix-run/*` + `@cloudflare/vite-plugin` | `build` script |
| TanStack Start | `@tanstack/react-start` or `@tanstack/solid-start` | `build` script |
| RedwoodSDK | `rwsdk` | `build` script |
| Qwik | `@builder.io/qwik-city` or `@qwik.dev/router` | `build` script |
| Angular | `@angular/ssr` | `build` script |
| Waku | `waku` | `build` script |
| Vike | `vike` | `build` script |
| Hono | `hono` | none (Wrangler bundles `main`) |
| Vite SPA (React, Vue, Svelte, Solid, Preact) | `vite` | `build` script |
| Docusaurus, Gatsby | `@docusaurus/core`, `gatsby` | `build` script |
| any other | — | `build` script if present |

- A framework without a Wrangler file keeps the container presets of ADR-0101 (the fallback);
  with one, the isolate is the target. `POST …/applications/detect` answers preset `wrangler`
  with the framework and the translated starter manifest.
- A `build` script is skipped when it runs `wrangler deploy` itself (the deploy step is ours).

### 8. Error catalog

Errors refuse the translation; warnings and infos are shown. Codes (each with a docs anchor):

| Code | Level | When |
|---|---|---|
| `no_wrangler_config` | error | no `opngw.yaml` and no Wrangler file |
| `cloudflare_config_ts` | error | only `cloudflare.config.ts` (the `cf` CLI's TypeScript configuration, new vinext projects): not evaluated yet |
| `invalid_config` | error | the file does not parse (line and column) |
| `missing_compatibility_date` | error | no `compatibility_date` |
| `unknown_compatibility_flag`, `experimental_compatibility_flag` | error | §6 |
| `unsupported_binding` | error | `ai`, `vectorize`, `browser` (until ADR-0130), `analytics_engine_datasets`, `dispatch_namespaces`, `mtls_certificates`, `pipelines`, `secrets_store_secrets`, `ratelimits`, `containers`, `version_metadata`, `worker_loaders`, `vpc_services`, `media` (until ADR-0131 §8), `tail_consumers`, `unsafe` — each message names what opngw has instead, if anything |
| `service_worker_format` | error | `wasm_modules`, `text_blobs`, `data_blobs`, or a bundle without `export default` |
| `workers_sites` | error | `site` (deprecated on Cloudflare; use `assets`) |
| `python_worker` | error | `main` is a Python module (Python Workers; Python runs as a container with `opngw.yaml`) |
| `node_compat_legacy` | error | `node_compat: true` (use the `nodejs_compat` flag) |
| `cross_script_object` | error | `durable_objects.bindings[].script_name` of another Worker |
| `durable_object_migration` | error | `renamed_classes`, `transferred_classes` (no storage key across a rename yet, ADR-0091) |
| `named_entrypoint` | error | `services[].entrypoint`, `durable_objects…environment` |
| `route_pattern` | error | a route with `*` other than a leading `*.` or a trailing `/*` |
| `binding_conflict` | error | one binding name with two kinds, or a name used twice |
| `too_many` | error | more than 8 crons, 16 Durable Object namespaces or the manifest's limits |
| `not_enforced` | warning | `limits.cpu_ms`, `r2_buckets[].jurisdiction` |
| `no_route` | warning | no `routes` and no `host` |
| `compatibility_date_clamped` | warning | §6 |
| `no_effect` | info | §3's list |
| `secret_names` | info | names of `.dev.vars.example` |
| `unknown_key` | warning | a key Wrangler does not have either (a typo stays visible) |
| `env_key_ignored` | warning | an environment's own `routes`, `triggers`, `name`, build or compatibility keys, queue consumers (addendum 2026-12-07) |

### 9. Binding APIs: exact, and how gaps close

- The isolate bindings follow Cloudflare's types (`@cloudflare/workers-types`): D1
  `prepare/bind/all/first/run/raw({columnNames})/batch/exec/dump/withSession`, KV
  `get` (types, `cacheTtl`, arrays of keys), `getWithMetadata`, `put` (`expiration`,
  `expirationTtl`, `metadata`), `delete`, `list`; R2 `get/put/head/delete/list` with ranges,
  conditionals, `httpMetadata`, `customMetadata`, `checksums`, multipart uploads; Queues `send`,
  `sendBatch` (`delaySeconds`, `contentType`); Durable Objects (workerd's own); Workflows
  `create/createBatch/get` and instances; service bindings `fetch`; Hyperdrive (workerd's own).
- **Gaps close in the runner, not in the SDK**: methods the SDK lacks for Cloudflare exactness
  (`withSession`, `dump`, KV bulk `get`, R2 multipart, …) are added by an internal module
  `opngw:cloudflare` of the runner that wraps the SDK's objects; the SDK's four-language parity
  is not touched for a Cloudflare-only surface. What cannot be done throws `Error` with the
  code `unsupported_in_opngw` naming the method (e.g. service binding RPC to a
  `WorkerEntrypoint`, D1 `dump` of a large database).
- **CI proves it** (§10): the binding examples run unchanged and assert their answers.

### 10. CI: the `workers` step of `scripts/e2e-devhost.sh`

- Inside the step and without edits: Cloudflare's templates from `cloudflare/templates`
  (pinned commit) that together cover every binding kind (D1, KV, R2, Queues, Durable Objects,
  Workflows, service bindings, cron, assets with SPA and 404 handling), and one minimal app per
  framework of §7 created with the framework's own create command
  (`npm create cloudflare@<pinned> -- <name> --framework=<id> --no-deploy --no-git`, or the
  framework's command where C3 has none), with the framework tool's arguments of C3's own e2e
  configuration (`test-config.ts`) and every remaining prompt answered with its default, as C3's
  tests do (`scripts/e2e-devhost/workers/create.sh`). C3's types `hello-world`,
  `hello-world-with-assets`, `hello-world-durable-object`, `hello-world-workflows`, `scheduled`,
  `queues` and `openapi` are Cloudflare's examples per binding kind.
- Each project is translated through the endpoint, built with the generated Dockerfile on the
  dev host (what a runner's BuildKit build runs), pushed to the internal registry and deployed with
  its manifest and the image; the step asserts the HTTP answers through the gateway (status 200
  and, where known, a marker in the body: C3's `expectedText`, the templates' bindings' output).
- Results go to `.e2e/results/workers.json` (project, framework, translate, build, deploy,
  answer, seconds).

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Ask for `opngw.yaml` (`opngw import` writes it) | explicit | a manual step; the file drifts from `wrangler.jsonc` |
| Bundle with our own esbuild | no Wrangler in the build | every rule, alias, polyfill and framework redirect re-implemented, and always behind |
| Cloudflare's internal binding protocols (workerd `d1`, `kvNamespace`, `r2Bucket`, `queue` bindings against a server of ours) | exact objects from workerd | four undocumented wire protocols to follow; the SDK already speaks RPC v1 |
| Run Miniflare | everything local works | development simulator, not a runtime: no tenants, no shared data services |
| Rename bindings to DNS labels (`env.db`) | no manifest change | code would not run unchanged |

## Consequences

- A Workers repository connects and deploys without `opngw.yaml`; the Wrangler file is the
  source on every build, and `opngw.yaml` remains the override.
- New manifest surface: `resources.<r>.binding`, preset `wrangler` on isolates and workflows.
- The agent gains assets, the workflow class runner, D1 migrations, JSON vars and the date
  clamp; images with `/opngw` need that agent release.
- Each Cloudflare product without an opngw equivalent is a named error; closing one is a
  binding of its own (e.g. `send_email` with ADR-0108's binding).

## Addendum (2026-12-05): cf CLI projects, the framework matrix and the runtime gaps

Phase 2 of the decision (session "workers2"). What changed, and what is still refused with the
ROADMAP item that closes it.

### A1. `cloudflare.config.ts`: evaluated by the project's build

A cf CLI project (new vinext projects, `cf init`) has `cloudflare.config.ts` and no Wrangler file.
It is TypeScript that imports `cf/config`, may be a function of the mode and may await helpers
(vinext's cache adapters), so only its own toolchain can evaluate it — Wrangler and vinext do it
by importing the module through the Cloudflare Vite plugin. opngw does the same, in the build:

- The translator returns a **provisional** translation (`Translation.deferred`, info
  `cloudflare_config_ts`): one isolate component `worker` with preset `wrangler` and
  `WRANGLER_CONFIG=cloudflare.config.ts`, the application's name from `package.json`, no
  resources.
- The build runs the framework's build. For a cf CLI project the Cloudflare Vite plugin writes
  the cf CLI's Build Output (`.cloudflare/output/v1/workers/<worker>/`: `worker.config.json`,
  the bundle and the assets); `opngw-pack.mjs` reads it as the Wrangler configuration it stands
  for (bindings by `type`: `d1`, `kv`, `r2`, `queue`, `durableObject`, `workflow`, `worker`,
  `assets`, `images`, `text`, `json`, `secret`, … to Wrangler's keys; scheduled and queue
  triggers; domains as routes) and takes the bundle as it is, without Wrangler. A build that
  writes a Wrangler configuration with `.wrangler/deploy/config.json` instead goes through
  `wrangler deploy --dry-run` as every project does. A build that writes neither fails with
  `cloudflare_config_ts` (a cf project without Vite needs a `wrangler.jsonc`), and a Build
  Output binding type without a Wrangler counterpart with `unsupported_binding`. The
  configuration is kept as `/opngw/wrangler.json`. The next Dockerfile step
  (`--print-config`, never cached: `ARG OPNGW_BUILD` is the deployment) prints it into the build
  output as `opngw:config i/n <base64>` lines and `opngw:config-sha256 <hex>`.
- The control plane, when all builds succeeded and before anything is provisioned
  (`hosting::built`), reads those lines from the build's stored output
  (`opngw_wrangler::built_config`: complete, digest checked), translates the configuration
  (`translate_built`, the application's name kept, the provisional route's host as the host),
  stores the result as the deployment's manifest (`set_deployment_manifest`) and continues with
  it; components the configuration adds (workflows) run the same image. A configuration opngw
  cannot run fails the deployment with the translator's errors, as a Wrangler file would.
- `POST …/applications/translate` takes `build_output` (the build's output, at most 1 MiB) and
  then answers the final translation; the e2e step and the CLI build locally and call it.

The build output is the channel because it already travels from every runner to the control
plane (`BuildReport.log`, 64 KiB tail); a field of its own would need the agent to read the
pushed image back. The configuration is the user's own code's output and goes through the same
translator, so nothing is trusted that a Wrangler file would not be.

A Wrangler file without `main` and `assets` whose framework build writes the rest (SolidStart;
Nitro with `deployConfig`) takes the same path (info `framework_config`, build argument
`WRANGLER_DEFERRED=1`): `wrangler deploy` would use the redirected configuration the build
wrote, so that is what opngw translates.

### A2. Frameworks

- **Nuxt** is created under pnpm (`C3_PM=pnpm` in `create.sh`), as C3's e2e runs it: under npm
  `nuxt init` fails ("Cannot read properties of null (reading 'edgesOut')") and C3 waited at its
  next prompt.
- **Angular**: C3's template constructs `AngularAppEngine({ allowedHosts: ['localhost'] })`.
  `@angular/ssr` (22.x) checks the request URL's hostname and the `Host` and `X-Forwarded-Host`
  headers against that list and answers 400 otherwise. Workers on Cloudflare see their own host
  (`<name>.<subdomain>.workers.dev` or the route's domain) in both, as isolates on opngw see the
  route's host, so the template answers 400 on Cloudflare as well; C3's comment ("Cloudflare
  will ensure that localhost is not the host") covers `wrangler dev` only, and C3's e2e checks
  deploys only where it has an account. opngw does not rewrite the URL or `Host` a Worker sees
  (that would differ from Cloudflare); the application lists its hosts (`security.allowedHosts`
  in `angular.json`). The e2e step records this as the template's own failure.

### A3. Runtime gaps closed

| Gap | How |
|---|---|
| R2 multipart uploads | `createMultipartUpload`, `resumeMultipartUpload`, `uploadPart`, `complete`, `abort` through the bindings RPC (`…/buckets/{name}/uploads/{key}`) as the storage node's S3 multipart calls |
| D1 `dump()` | rejects with `D1_DUMP_ERROR`, exactly as on Cloudflare, where it worked only for the retired alpha databases (workerd's `d1-api.ts`: "dump() is no longer callable") |
| Service binding RPC, named entrypoints | `services[].entrypoint` becomes `resources.<r>.entrypoint`; the proxy sends `x-opngw-entrypoint` from the binding (never from the caller) with `x-opngw-caller`; the target's entry module answers `POST /.opngw/v1/rpc` (`x-opngw-rpc: 1`) by calling the method of the `WorkerEntrypoint` class (named export, else the default export) and sends every other request to that entrypoint's `fetch`. Values are the tagged JSON of ADR-0121 §4 (no functions, `RpcTarget` stubs or streams); exceptions keep name and message. Public requests never carry `x-opngw-` headers (the gateways drop them) |
| Cache API | `caches.default` and `caches.open()` in the isolate host: one cache per environment (the `cacheApiOutbound` service's props), workerd's cache protocol, Miniflare's (http-cache-semantics as a shared cache) rules for what is stored and for how long, `Range`, `If-None-Match`, `If-Modified-Since`, `cf.cacheKey`; in memory, least recently used out (4 MiB per entry, 16 MiB per environment, 32 MiB per host). workerd's own `CacheDirectory` needs `--experimental` and is not used |
| `version_metadata` | `{ id, tag, timestamp }`: the deployment's id and creation time (`OPNGW_VERSION_ID`, `OPNGW_VERSION_TIMESTAMP` set by the control plane), tag empty |
| `ratelimits` | `limit({ key })` → `{ success }`, a fixed window of `simple.period` (10 or 60 s) per namespace and key, counted in the isolate, as Cloudflare counts per location |
| `secrets_store_secrets` | the application secret named `secret_name` (asked for by the deployment as `secrets.required` are); `await env.X.get()` answers it |
| `analytics_engine_datasets` | each dataset is a SQLite resource (`analytics-<dataset>`); `writeDataPoint` appends a row with Analytics Engine's columns (`timestamp`, `index1`, `blob1…20`, `double1…20`, `_sample_interval`) after the response (`waitUntil`), so the dataset is queried with SQL as Cloudflare's SQL API queries it — in the database editor and through the API — replaced by ADR-0140 (2026-12-06): `kind: analytics_engine` resources in the tenant's analytics database, queried with Cloudflare's SQL API |
| `mtls_certificates` | the binding fetches through a workerd network service that presents the certificate: the application secrets `<BINDING>_MTLS_CERT` and `<BINDING>_MTLS_KEY` (PEM), the counterpart of `wrangler mtls-certificate upload`; a certificate from opngw's tenant CA (M4) works the same way for upstreams behind opngw's `access.mtls` |
| Durable Object `renamed_classes` | the namespace's unique key — its objects' ids and directory in ADR-0121's layout — is made of the class the storage was created for (`resources.<r>.storage_class`), followed through every rename in order; a `transferred_classes` entry from the Worker itself is a rename |

Why these were the cheap ones: each is local to the runner or an existing resource kind
(SQLite, secrets, buckets, service bindings) and needs no new service. Analytics Engine maps onto
SQLite rather than the platform's metrics because opngw has no per-application custom metrics
store yet (M18 "request metrics per application" is open), and a table keeps Cloudflare's query
model; mTLS certificates map onto secrets because Cloudflare's binding presents a certificate the
user uploads (usually the upstream's CA), which a certificate issued by opngw's PKI cannot replace.

### A4. Still refused, and where it lands

`vectorize` is no longer refused (2026-12-05): it becomes a `kind: vectorize` resource on pgvector,
stored in the project's PostgreSQL resource or in `vectorize` added for it (ADR-0126 §8).
`browser` is no longer refused (2026-12-05): `browser = { binding }` becomes a `kind: browser`
resource, headless Chromium on the runners (ADR-0130).
`tail_consumers` is no longer refused (2026-12-05): each consumer becomes a `kind: service`
resource `tail-<service>` kept out of `env`, and the runner sends the Worker's trace events to the
consumer's `tail()` (ADR-0134 §1). `worker_loaders` is no longer refused (2026-12-05): workerd's
own Worker Loader binding (ADR-0135 §1). `transferred_classes` from another Worker is no longer
refused (2026-12-05): the class keeps that application's unique key and its objects are copied
once from the source's backup (`resources.<r>.application`, ADR-0134 §2); the diagnostic
`durable_object_migration` is gone, a transfer without `from_script` is `invalid_config`.
`media` is no longer refused (2026-12-05): `media = { binding }` becomes a `kind: media` resource
named `media` (Media Transformations in opngw's transcoder), and `stream = { binding }` a
`kind: stream` resource named `stream` (the tenant's Stream library; ADR-0131 §7, §8).
`dispatch_namespaces` is no longer refused (2026-12-05): each namespace becomes a hidden `kind: kv`
resource `dispatch-<namespace>` holding the user Workers uploaded through the control plane's
dispatch API, run by the runner's Worker Loader behind `env.<binding>.get(name)`, with outbound
Workers (`dispatch-outbound-<service>`) and `limits.subRequests` (ADR-0135 §2 and its addendum).
`pipelines` is no longer refused (2026-12-05): each pipeline becomes a hidden `kind: queue`
resource `pipeline-<pipeline>` consumed by the Worker itself, whose batches the runtime writes as
gzip NDJSON files into a hidden bucket `pipelines` (ADR-0136 §1 and its addendum).
`containers` is no longer refused for images from a registry (2026-12-05): the Durable Object
class gets `ctx.container`, one container per object in the environment's network
(`OPNGW_CONTAINERS`, ADR-0136 §2 addendum). An image built from a Dockerfile is no longer
refused (2026-12-07): each such class becomes a build-only component `container-<class>` built with
the deployment (ADR-0136 addendum 2026-12-07).

| Wrangler key | Diagnostic points to | Release | Owner |
|---|---|---|---|
| `ai` | M30: an `ai` binding with an AI gateway to the tenant's own provider keys (bring your own key, no own GPU inference) | v0.2.3 | opngw-fd |
| `vpc_services` | M29 tunnels and backbone | v0.2.2 | opngw-fd |
| `unsafe` | — (Cloudflare internals) | — | — |

These and Angular's C3 template (`allowedHosts: ['localhost']`, an upstream issue; docs:
developers/applications/workers.md#angular-allow-your-hosts) are the documented exceptions of
ROADMAP M18's "Workers projects deploy without manual steps" (user decision 2026-12-07).

The message of each `unsupported_binding` names the ROADMAP item with a link. §8's catalog
changes: `cloudflare_config_ts` is an info (an error only from the pack, A1);
`named_entrypoint` remains only for `durable_objects.bindings[].environment`;
`durable_object_migration` only for transfers from another Worker; `unsupported_binding` no longer
lists `analytics_engine_datasets`, `mtls_certificates`, `secrets_store_secrets`, `ratelimits` and
`version_metadata`.

## Addendum 2026-12-06: permanent HTML-handling redirects

The assets worker answers the `html_handling` redirects (`/x` ↔ `/x/`, `/x.html` → `/x`) with
`308 Permanent Redirect` instead of Cloudflare's `307`. The canonical form of an HTML path follows
from the deployment's settings and never changes while it serves, so browsers and crawlers may
cache it, and the method and body are kept as with 307. This is a deliberate difference from
Cloudflare; `_redirects` rules keep the status they name.

## Addendum 2026-12-07: populating OpenNext's cache

A Next.js app built with OpenNext expects its deploy to run `opennextjs-cloudflare populateCache`,
which writes the build's prerendered pages and fetch results (`.open-next/cache`) into the
incremental cache before the first request. Without it every prerendered page is rendered again
on its first request, and `fetch` caches start empty. That command cannot run in the pack: it
calls Wrangler through the project's package manager against Cloudflare's KV/R2 API (or local
Miniflare state), neither of which is an opngw environment.

- **The pack** finds the build's compiled configuration (`.open-next/.build/open-next.config.edge.mjs`)
  and, in a child `node` process with a 60-second timeout (a project's configuration cannot hang
  the pack), resolves the configured incremental and tag cache by their names, using the
  project's own `@opennextjs/cloudflare` for the binding names, the cache directory and
  `computeCacheKey`. So the keys are those the app's runtime reads, whatever OpenNext version
  the project pins. A KV or R2 cache's entries go to `/opngw/populate.json`
  (`{"kv"|"r2": {"binding", "entries": [{"key", "file"}]}, "d1"?: {"binding", "sql"}}`) with
  their values in `/opngw/populate/<n>`. The static assets cache is copied into the assets
  (`cdn-cgi/_next_cache`), as `populateCache` does, but only when it is the configured cache. The
  D1 tag cache gets its `revalidations` table. A failed probe logs a line and packs without
  population.
- **A cap of 25 MiB** for the values (the per-asset limit): entries beyond it are left to the
  first requests, which render them as without population; the pack says how many.
- **The runner** archives the values under `p/<worker>` and serves them as a read-only disk bound
  only to the entry module (`OPNGW_POPULATE`, removed from the Worker's `env`); the values never
  enter the module graph or the Worker's memory limit at load.
- **The entry module** writes before the first request of an isolate, once: **missing keys only**
  (KV: one `list` per build prefix; R2: `head` per key). It never overwrites: the keys carry the
  build id, so a new deploy gets keys of its own, and a key already present was written by the
  app itself (a revalidation), which is newer than the build's copy. Writing missing keys again in
  every new isolate is idempotent. A failure is logged, and the request proceeds; the next isolate
  tries again.
- `opngw dev` does the same with its local bindings.

## Addendum 2026-12-07: the import preview and monorepos

The late M18 migration path: before anything is written or deployed, an import shows what each
Wrangler key becomes, and a monorepo with several Wrangler files is imported in one step.

- **`mapping` in the translation** (additive in §2's answer; older clients ignore it): one entry
  per Wrangler key path, ordered by path (`routes[2]` before `routes[10]`),
  `{"wrangler", "opngw", "code", "note", "application"?}`. `opngw` is the `opngw.yaml` path the
  key became (`name`, `components.worker.build.args.WRANGLER_MAIN`,
  `components.worker.env.API_URL`, `secrets.API_KEY`, `components.worker.routes[1]`,
  `components.worker.triggers.cron[0]`, `components.worker.triggers.queues[0]`,
  `resources.<name>` for a binding, `components.<workflow>` for a workflow,
  `environments.<env>` and `environments.<env>.components.worker.env.<var>`), or null when the
  key was not imported; `code` is then the §8 diagnostic on that path. A diagnostic that is not
  an error on a mapped path (`compatibility_date_clamped`) is kept as its `code` beside the
  target. `note` says how in a few words (a label made of the name, a JSON variable, "no DNS
  change" on routes, "the name only" on secrets). `application` is the application a service
  binding or tail consumer reaches (the Worker's `service` as a label, so a sibling Worker of the
  same monorepo is that sibling's application).
- **Coverage.** Every top-level key, every element of a list and every environment has an entry
  at or below its path: keys without an explicit target map to the resource whose `binding` they
  declare, to the runner's variable (`containers` → `OPNGW_CONTAINERS`, `dispatch_namespaces`,
  `pipelines`, `tail_consumers`), to the build (§3's build keys) or to `components.worker`
  ("provided by the runner"). A test asserts this for a configuration with every kind.
- **Environment keys are no longer dropped silently.** Until now an `env.<name>` section's keys
  other than variables and bindings (its own `routes`, `route`, `triggers`, `name`, `main`,
  `compatibility_*`, queue consumers, …) were ignored without a word. They are now warning
  `env_key_ignored` (an opngw environment differs by branch, variables and bindings only; the top
  level's apply), and `ai`, `vpc_services` and `unsafe` in an environment are
  `unsupported_binding` as at the top level; §3's no-effect keys are info `no_effect` there too.
- **Secrets.** Only names are imported: `secrets.required` becomes `secrets.<name>` and
  `.dev.vars.example` contributes names to the `secret_names` info; its values are never read
  into the result, and `.dev.vars` (the real values) is not among the files the translator
  reads (`READ_FILES`). Tests assert that no value of either file appears anywhere in the
  serialized translation.
- **DNS.** The translation and the import write only the application; a route's host is a
  route, not a DNS record (`note`: "no DNS change"). A test imports a project whose route lies in
  one of the tenant's own DNS zones and asserts the zone is unchanged.
- **Monorepos** (`opngw translate --all` in opngw-cli): walks the repository from the current
  directory, honouring `.gitignore` and skipping `node_modules`, `.wrangler`, `.git`, `dist`,
  `build`, `.open-next`, `.svelte-kit`, `.next`, `.output` and `.vercel`, and translates every
  directory with a Wrangler file through the same endpoint. Each directory is one application
  (§3) with its `path` relative to the repository root; two directories whose Workers have the
  same application name are an error naming both paths. A service binding whose `application`
  is a sibling's name is shown as that sibling's path; one that is not is shown as an
  application that must exist in the tenant. `--write` writes each directory's `opngw.yaml`,
  refusing (for all directories, before writing any) when one exists without `--force`.

## Addendum 2026-12-08: an isolate's memory from `wrangler.jsonc`

A Workers project has no `opngw.yaml` (§3), so until now its isolate always ran with the default
budget (128Mi, ADR-0086 addendum 2026-12-08): a project that needs more (a Next.js worker under
load) had to give up the import for a full manifest. Cloudflare's own `limits` is not the place
for it: its keys are Cloudflare's schema and may gain a `memory` of their own with other
semantics.

- **opngw's own section.** A top-level object `"opngw": { "memory": "256Mi" }` (also
  `[opngw] memory = "256Mi"` in TOML) becomes `components.worker.resources.memory`, and the same
  for every workflow component (they run the same isolate). The mapping lists
  `opngw.memory → components.worker.resources.memory`.
- **Checked as the manifest checks it.** The value is a size with a binary unit
  (`opngw_core::manifest::parse_size`) within `ISOLATE_MEMORY` (16Mi–512Mi); anything else, or a
  section that is not an object, is error `invalid_config` on `opngw.memory` / `opngw`. A value
  below 128Mi is accepted and raised to 128Mi at deployment with the warning
  `isolate_memory_raised`, as in a manifest. Other keys of the section are warning `unknown_key`
  on `opngw.<key>` and ignored.
- **Top level only.** In an `env.<name>` section the key is `env_key_ignored`, as every key other
  than variables and bindings: an environment cannot change the isolate's budget.
- **Wrangler** (4.166) warns `Unexpected fields found in top-level field: "opngw"` and ignores the
  section: the same file still deploys to Cloudflare, where the section has no effect.
