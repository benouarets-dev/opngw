# ADR-0135: Worker Loaders and dispatch namespaces (Workers for Platforms)

- **Status:** accepted (§1 and §2 implemented; §2 as built in its addendum)
- **Date:** 2026-12-05
- **Context:** M23 items "Worker Loaders (Wrangler `worker_loaders`)" and "Workers for Platforms
  (Wrangler `dispatch_namespaces`)"; ADR-0086 (isolates on workerd), ADR-0090 (KV), ADR-0122
  (Workers projects, A4: both refused), ADR-0134 (tail consumers); Cloudflare's Worker Loader
  (`developers.cloudflare.com/workers/runtime-apis/bindings/worker-loader`) and Workers for
  Platforms (`developers.cloudflare.com/cloudflare-for-platforms/workers-for-platforms`)

## Context

Both features run code that is not part of the deployment: a Worker Loader runs code the Worker
itself hands over at run time, Workers for Platforms runs Workers the platform's customers upload
into a dispatch namespace and that a dispatch Worker routes to (`env.DISPATCHER.get(name)`).

workerd has the first built in: a `workerLoader` binding (`env.LOADER.get(id, () => code)`)
that starts the code as an isolate of its own in the same process, with only the `env` it is
given and an outbound of its own. Checked against workerd 1.20261113.1: it works, but only when
workerd runs with `--experimental` ("Worker loader bindings are an experimental feature").

## Decision

### 1. Worker Loaders

- **Translation.** `worker_loaders: [{ binding }]` (the top level's and every environment's, a
  union by binding name) is a binding the runner provides itself, like version metadata or rate
  limits (ADR-0122 §9): the component variable `OPNGW_WORKER_LOADERS` (binding names), one more
  translated variable. No resource.
- **Runner.** Each name becomes `(name = <binding>, workerLoader = ())` in the isolate's workerd
  config, without an `id`, so every binding keeps its own cache of loaded Workers and two
  tenants' isolates in one host never share one. A host with a loader runs workerd with
  `--experimental` (the plan's `experimental`); other hosts keep their command, so nothing else
  of the experimental surface is opened for them. `opngw dev` does the same.
- **Isolation.** A loaded Worker is an isolate like the Worker that loaded it: its `env` is what
  the callback gives (bindings the parent passes on stay the parent's), its outbound without
  `globalOutbound` is the parent's (public addresses only, ADR-0086), `globalOutbound: null`
  cuts it off. It shares the host's memory limit (V8's heap limit applies per isolate) and its
  life: a new generation of the host empties the caches, as an eviction on Cloudflare does.
- **Limits.** No CPU limit per loaded Worker (there is none for any isolate on opngw,
  `limits.cpu_ms` is `not_enforced`); code size is what the Worker can hold in memory. When
  workerd drops the experimental gate the flag goes away without a change for applications.

### 2. Dispatch namespaces (Workers for Platforms)

Status: implemented (2026-12-05) with the deviations of the addendum below. Built on §1:

- **Namespace.** `dispatch_namespaces: [{ binding, namespace, outbound? }]` becomes a `kind: kv`
  resource `dispatch-<namespace>` under a hidden binding (`__dispatch_<binding>`, as Analytics
  Engine hides its database) plus `OPNGW_DISPATCH = {"<binding>": {"kv", "namespace"}}` and a
  hidden Worker Loader. The KV namespace holds the user Workers: `scripts/<name>` →
  `{main_module, compatibility_date, compatibility_flags, modules: [{name, type, content}], vars,
  tags, etag}` (KV values up to its limit, ADR-0090).
- **Upload.** The control plane takes Cloudflare's script upload shape (`multipart/form-data`
  with a `metadata` part: `main_module`, `compatibility_date`, `compatibility_flags`, plain-text
  and JSON `bindings`, `tags`; one part per module) at
  `PUT /tenants/{t}/applications/{a}/environments/{e}/dispatch/{namespace}/scripts/{script}`,
  plus `GET` (list, paged), `GET …/{script}` and `DELETE`, permission `config:deploy`, audited;
  it writes the KV value through the KV store, so runners see a new version at once.
- **Runtime.** The entry module gives the Worker `env.<binding>.get(name, args?, options?)`:
  a Fetcher-like stub whose calls read `scripts/<name>` through the hidden KV binding (cached in
  the isolate by `etag`), load it with the hidden loader under `<namespace>/<name>@<etag>` (so an
  upload is picked up and two namespaces never share a cache) and call its entrypoint; an unknown
  name throws `Error("Worker not found.")` as Cloudflare does. User Workers get only their
  `vars`; their outbound is the dispatch Worker's (public addresses).
- **Not in the first version:** `outbound` Workers (a Fetcher `globalOutbound` from a service
  binding needs a real service stub, which wrapped bindings are not) are refused with
  `unsupported_binding` rather than ignored, since they are a security boundary; `limits`
  (`cpuMs`, `subRequests`) are `not_enforced`; user Workers' own bindings other than variables.

## Addendum 2026-12-05: dispatch namespaces as built

§2 is implemented (opngw-agent 0.1.6 for the runtime). Where it differs from the design above:

- **Translation.** `dispatch_namespaces: [{ binding, namespace, outbound? }]` (the top level's and
  every environment's; an environment's entry of a binding the top level has is ignored, at most
  8) becomes the `kind: kv` resource `dispatch-<namespace>` (the namespace as a label, at most 54
  characters) under the hidden binding `__dispatch_<binding>`; two bindings of one namespace share
  it. `outbound: { service, environment?, parameters? }` becomes a `kind: service` resource
  `dispatch-outbound-<service>` (component `worker`, as tail consumers) without a binding of its
  own. `OPNGW_DISPATCH = {"<binding>": {"kv", "namespace", "outbound"?, "parameters"?}}` is one
  more translated variable. The runner adds its own Worker Loader `OPNGW_DISPATCH_LOADER` (the
  host runs with `--experimental`) and `OPNGW_DISPATCH_OUTBOUND`, a service binding of the isolate
  to its own entrypoint `OpngwDispatchOutbound`; the entry module keeps all of them out of `env`.
- **Storage.** A user Worker is two kinds of KV values, not one: the head `scripts/<name>`
  (`id`, `etag`, `main_module`, `compatibility_date`, `compatibility_flags`, `tags`, `size`,
  `parts`, `created_on`, `modified_on`) and its code `code/<name>/<etag>/<i>`, JSON text
  `{modules: [{name, type, content}], vars}` in parts of at most 1 MiB (KV values have at most
  2 MiB and the database node takes 4 MiB per request). The upload writes the parts, then the
  head, then deletes the version before, so a reader sees a whole version. A user Worker has at
  most 10 MiB (modules and variables as JSON), 200 modules, 64 variables, 8 tags.
- **Upload API.** `PUT …/environments/{e}/dispatch/{namespace}/scripts/{script}` (namespace as a
  label, script names of 1 to 63 lowercase letters, digits, `-` and `_` as Cloudflare's), `GET
  …/scripts` (by name, `cursor` = the last name, `limit` 1–1000), `GET`/`DELETE …/scripts/{script}`,
  and `GET …/dispatch` (the environment's namespaces). Audit `application.dispatch.upload` and
  `application.dispatch.delete`. Module parts by content type: `application/javascript+module`
  (ES module), `application/javascript`/`text/javascript` (CommonJS), `text/plain`,
  `application/json`, `application/octet-stream` (data), `application/wasm`; `body_part`
  (service-worker syntax) and Python are refused. Bindings: `plain_text`, `secret_text` and
  `json` become the user Worker's `env` (secrets are stored in the namespace like the code);
  every other type is refused with 400.
- **Runtime.** `env.<binding>.get(name, args?, options?)` returns a stub at once; each call reads
  the head (always from the database, no cache), loads the code under
  `<namespace>/<name>@<etag>` and calls it: `fetch()` and RPC methods of a default
  `WorkerEntrypoint` class. An unknown name fails the call with `Error("Worker not found.")`. The
  loaded Worker's main module is a wrapper: a prelude evaluated before the Worker's own modules
  gives every `fetch()` the call's id (AsyncLocalStorage; the runtime adds `nodejs_als` unless
  `nodejs_compat` is set), the wrapper runs each call within it.
- **Outbound Workers and limits are implemented, not refused.** The user Worker's
  `globalOutbound` is `OPNGW_DISPATCH_OUTBOUND`, a real service stub (a service binding of the
  isolate to itself, not a wrapped binding), so every subrequest reaches the dispatch Worker's
  isolate, which counts it against its call (one that ended more than 30 s ago, or none, is
  refused) and enforces `limits.subRequests` (`Error("Too many subrequests.")`). With an
  outbound Worker the subrequest goes through its service binding with `x-opngw-outbound-url`
  (the original URL) and `x-opngw-outbound-params` (the declared parameters of the call's
  `options.outbound`, base64 JSON); the outbound Worker's entry module accepts both only on
  service calls (`x-opngw-caller`; public requests never carry `x-opngw-` headers), restores the
  URL and adds the parameters to its `env` (a variable of the same name wins). Without one, the
  dispatch Worker's isolate fetches it with its own outbound (public addresses only).
  `limits.cpuMs` is `not_enforced`, as `limits.cpu_ms` for every isolate.
- **Not in this version:** user Workers' bindings other than variables (KV, R2, services, Durable
  Objects…), their named entrypoints, `scheduled`/`queue` events and `connect()` sockets; tag
  filters of the API; Cloudflare's account-level script API itself (`wrangler deploy
  --dispatch-namespace`): opngw's API takes the same multipart body under its own path.

## Consequences

- Worker Loaders need no control plane, proto or SDK change: the translation and the runner
  carry them (opngw-agent 0.1.6).
- Hosts with a loader run with workerd's experimental features enabled; only their config can
  use them, and the config is generated by the runner.
- Dispatch namespaces reuse KV and the loader; their only new surface is the upload API (and the
  isolate's outbound entrypoint, which every isolate's entry module exports and only an isolate
  with a dispatch namespace binds).
