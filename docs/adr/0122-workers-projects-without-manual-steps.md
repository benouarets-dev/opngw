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
| `images` (`binding`) | the runner's pass-through Images binding (`OPNGW_IMAGES_BINDING`; addendum 2026-12-05): `info()` reads format and size from the header, `input().transform().output()` returns the image unchanged; warning `images_passthrough` (Next.js/OpenNext and vinext bind it for image optimization) |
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
    `drop-trailing-slash`, `none`, with Cloudflare's 307 redirects between `/x`, `/x/`,
    `/x.html` and `/x/index.html`;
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
| `images_passthrough` | warning | `images`: no transformations |
| `invalid_config` | error | the file does not parse (line and column) |
| `missing_compatibility_date` | error | no `compatibility_date` |
| `unknown_compatibility_flag`, `experimental_compatibility_flag` | error | §6 |
| `unsupported_binding` | error | `ai`, `vectorize`, `browser`, `analytics_engine_datasets`, `dispatch_namespaces`, `mtls_certificates`, `pipelines`, `secrets_store_secrets`, `ratelimits`, `containers`, `version_metadata`, `worker_loaders`, `vpc_services`, `media`, `tail_consumers`, `unsafe` — each message names what opngw has instead, if anything |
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
