# ADR-0135: Worker Loaders and dispatch namespaces (Workers for Platforms)

- **Status:** accepted (§1 implemented; §2 designed, see its status)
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

Status: designed; not implemented in this change (see the ROADMAP item). Built on §1:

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

## Consequences

- Worker Loaders need no control plane, proto or SDK change: the translation and the runner
  carry them (opngw-agent 0.1.6).
- Hosts with a loader run with workerd's experimental features enabled; only their config can
  use them, and the config is generated by the runner.
- Dispatch namespaces reuse KV and the loader; their only new surface is the upload API.
