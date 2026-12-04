# ADR-0086: Isolate runtime (workerd)

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** M23 (PLATFORM.md §3.6, §5 item 6); ADR-0053 (runners and signed assignments),
  ADR-0058 (builds), ADR-0072 (tenant networks), ADR-0083 (bindings, one bindings proxy per runner),
  ADR-0085 (scale to zero, hold-and-wake)

## Context

Every component runs as a container today. A small JavaScript API costs a container's memory
(a minimal Node.js HTTP server: 28 MiB resident, plus 8 MiB for its `containerd-shim` and 3.5 MiB
per published port and address family for `docker-proxy`) and a cold start of seconds. Cloudflare
Workers run the same kind of code as V8 isolates: many applications in one process, a few MB each,
cold starts in milliseconds. Their runtime, **workerd**, is open source (Apache-2.0) and runs the
`export default { fetch(request, env) }` handler with bindings in `env`.

workerd as published is not Cloudflare's production runtime, and three properties shaped this
decision (checked with workerd 1.20261113.1):

- **No resource limits per isolate.** The config schema has no CPU or memory limit for a worker.
  A request that spins blocks the process's event loop: a 5 s busy loop in one worker delayed a
  request to another worker of the same process by 4–5 s.
- **No timer coarsening.** `Date.now()` advances during execution (the busy loop above ended by
  reading it), so the Spectre mitigation Cloudflare applies in production (time only moves on I/O)
  is not there.
- **Not a hardened sandbox.** The project says so itself: code that might be malicious must run
  inside another sandbox layer.
- **Isolates are created at start.** All workers of a config are instantiated when the process
  starts; the config is fixed for the life of the process (`--watch` exists for development only).

## Decision

### A component kind `isolate`

```yaml
components:
  edge:
    kind: isolate
    build: { context: ., dockerfile: Dockerfile.worker }  # or image: …@sha256:…
    isolate:
      main: index.js                  # module in /worker of the image; default index.js
      compatibility_date: 2026-11-01  # required, as in wrangler
      compatibility_flags: [nodejs_compat]
    resources: { memory: 128Mi, cpu: 250m }  # budget per isolate (defaults 128Mi, 100m)
    env: { GREETING: hello }
    secrets: { API_KEY: api-key }
    routes:
      - { host: edge.example.com, access: public }
```

- `kind: worker` already names a long-running container without a public route, so the new kind
  is `isolate`. It serves HTTP like `api` and `application`: routes, access, rate limits and the
  identity header apply unchanged.
- **Validation:** `isolate` is required with `kind: isolate` and rejected otherwise;
  `compatibility_date` is a date (`YYYY-MM-DD`) not in the future; `main` is a relative path
  without `..` ending in `.js` or `.mjs`; flags are names (`[a-z0-9_]+`, at most 32). Not allowed
  on an isolate: `port`, `protocol: grpc`, `start`, `release`, `health`, `volumes`, `preset`,
  `workflow`, `replicas` other than 1, TCP routes. `resources.memory` 16–512 MiB.
- **No per-request CPU limit in the manifest.** workerd cannot enforce one (above), and a setting
  that does nothing would mislead. CPU is limited per process (below); a later workerd release or
  our own patch can add a per-request limit without changing the manifest's shape.

### Bundles are OCI images

- The bundle is the content of `/worker` in an image pinned by digest: modules by extension
  (`.js`/`.mjs` ES module, `.cjs` CommonJS, `.wasm` WebAssembly, `.json` JSON, `.txt`/`.html`
  text, anything else data), at most 1000 files and 64 MiB. The image is never run.
- It is built from the repository by the existing BuildKit builds (ADR-0058) — a Dockerfile that
  bundles with esbuild or wrangler and copies the output to `/worker` of a `scratch` stage — or
  given as a ready image. Registry, authentication, retention, digests, `opngw deploy` and
  rollbacks work as for containers; a preset that generates the Dockerfile comes with presets.
- The runner pulls the image, copies `/worker` out of a created (never started) container and
  keeps the files by digest in its state directory.
- A separate artifact store was not chosen: it would duplicate the registry's authentication,
  garbage collection and pinning for a few megabytes per bundle.

### The runner hosts workerd: one process per tenant

- **One workerd process per tenant and runner (the isolate host).** It holds every isolate of the
  tenant's environments assigned to that runner: many isolates per process, and never two
  tenants' code in one. With no CPU limits, no timer coarsening and no hardened sandbox inside
  workerd, the process boundary is what separates tenants — a busy loop, an out-of-memory crash
  or a Spectre gadget reaches only the tenant's own code, as with Chrome's site isolation.
- `[isolates] process = "host"` in the runner's settings puts every tenant into one process for
  an installation with one owner (maximal density, no isolation between its tenants).
- **The isolate host is a hardened container** run by the runner from the image
  `opngw-workerd` (a pinned workerd release, below): all capabilities dropped,
  `no-new-privileges`, Docker's default seccomp profile, user `65534`, a PID limit, its own
  network `opngw-isolates` (inter-container traffic off) that reaches the internet but no
  environment network, and cgroup limits: memory = the sum of its isolates' `resources.memory`
  plus 64 MiB, CPU = the sum of their `resources.cpu` (at most the host's).
- **Generations.** Any change to a tenant's isolates on a runner (deployment, secret change,
  sleep, wake) creates a new generation: a new container with the new config, which gets traffic
  once its health socket answers; the previous generation is removed after the runner's drain time
  (30 s), as a replaced container is. The tenant's other isolates restart with it (milliseconds
  each, below); in-flight requests finish in the old generation.
- **Watchdog.** The runner probes each host's health socket every 2 s; a host that does not answer
  for 10 s (an event loop blocked by a runaway request) is replaced by a fresh generation and the
  event is reported. This is the CPU limit per request that workerd lacks, at the tenant's own
  cost.
- **V8 heap per isolate:** the host passes `--max-old-space-size` = the largest
  `resources.memory` of its isolates (V8 applies the flag per isolate heap).

### Config generation

The runner writes one Cap'n Proto text config per generation and copies it with the modules into
the container before it starts (Docker's archive API; root-owned, read-only for the process):

- one `worker` service per isolate component (`compatibilityDate`, `compatibilityFlags`, the
  modules), named after its workload;
- one HTTP socket per isolate component (container port 8100 upwards), published on the runner's
  private address like a container's port; plus a health socket serving a built-in worker;
- `env`: variables and secret values as `text` bindings (the runner fetches secrets as for
  containers; they live only in the container), the `OPNGW_*` variables of ADR-0083, and the
  bindings below;
- `globalOutbound` = a network service that allows only public addresses (workerd's default
  SSRF protection, stated explicitly), with the browser CAs for TLS;
- structured logging to stdout (one JSON line per log), so `opngw logs` reads them from the host
  container.

### Bindings in `env`

- **One socket per environment.** The bindings proxy (ADR-0083) also listens on
  `sockets/<tenant>/<network>.sock` in its directory (the bindings volume) for every environment
  of its binding set, including environments with isolates only; a host mounts only its tenant's
  subdirectory, read-only, at `/run/opngw-bindings`. Sockets are mode 0666 (the hosts run as
  another user); only the SDK endpoint answers on them, not the native protocols. The proxy knows the caller by the socket a connection arrives on, as it
  knows a container by its network. The socket speaks the SDK endpoint (bindings RPC v1).
- In the config, each environment gets an external service `unix:…/<network>.sock`; workers'
  own outbound traffic cannot reach Unix sockets or private addresses, only this service binding.
- **`env.<binding>` is the SDK's object.** A workerd wrapped binding per binding: the internal
  module `opngw:bindings` (the self-contained workerd build of `@opngw/sdk`, which the runner
  carries at a pinned version) gets the environment's service, the binding's name and kind, and
  returns the SDK's binding:
  - SQLite: D1-like `env.db.prepare(sql).bind(…).all() | first() | run() | raw()`, `batch()`;
  - buckets: R2-like `env.files.get | put | head | delete | list`;
  - PostgreSQL: not in the first version. It comes as a per-environment PostgreSQL socket of the
    proxy (with pooling) exposed as a service binding with `connect()`, so `pg` and `postgres.js`
    work over `cloudflare:sockets` as with Hyperdrive. Until then `env.<pg>` throws
    `unsupported_in_isolates`.
  - `OPNGW_BINDINGS` (JSON text) describes the bindings, so `createEnv({ vars: env })` of the SDK
    works too.
- **Service bindings** (later, with `kind: service` bindings in the manifest): to an isolate in
  the same host they are workerd service bindings (in-process); to a container they go through
  the same socket, the proxy forwarding by component name into the environment network.

### Routing

Unchanged for gateways. The runner reports each isolate component as a container of its workload
(replica 0) with the published address of its socket in the serving generation and the
generation's state; the control plane turns ready ones into pool targets as for containers. An
isolate runs once per runner (`replicas: 1`); concurrency comes from the event loop. More runners
per isolate (replicas as placement) come with multi-runner placement.

### Scale to zero

- Isolate components take part in an environment's scale to zero like routed `api` and
  `application` components (ADR-0085): routed isolates are participants by default,
  `scale_to_zero: false` keeps one awake.
- A sleeping environment's isolates leave the assignment; the next generation of the tenant's host
  no longer contains them, and a tenant with no awake isolates on a runner has no process at all.
- **Waking reuses ADR-0085's path unchanged:** the gateway holds the request, sends `Sync.Wake`,
  the control plane assigns the environment again, the runner starts a generation (probed every
  250 ms), reports, and the pool gets its target. The cold start is the control-plane round trips
  plus a process start: 7 ms for a host with up to 10 isolates, 0.3 s with 100.
- Idle isolates are evicted per environment, not per isolate inside a running process (workerd
  cannot unload one worker); finer eviction needs workerd changes and is not planned.

### Runner and control plane versions

- The control plane places environments with isolates only on runners whose reported software
  version is at least the first agent release with isolate hosts (0.1.5) and refuses the
  deployment otherwise; an assignment for an older runner never carries the new field, so its
  strict parsing keeps working. (A feature list in the watch request would be cleaner; the
  agent can send one once it moves to an opngw tag whose protocol has it.)
- The workload carries the isolate's settings as its last field (`isolate`: main module,
  compatibility date and flags); the image is the bundle. Until the agent depends on an opngw
  tag that knows the field, it takes the settings out of the assignment before parsing and
  computes the control plane's fingerprint with them appended.
- A runner hosts isolates only with `--workerd-image` (and `--bindings-volume` for bindings);
  without them it reports the isolates as failed with the reason.

### Logs and metrics

- `console.log` and uncaught errors are JSON lines on the host's stdout (workerd's structured
  logging). workerd does not name the worker in them; a tail worker per host that adds the
  name, so the runner can split the lines per workload for `opngw logs`, is the next step (until
  then the host's log is not attached to the workloads).
- Per isolate, the gateway's metrics apply (requests, status codes, latency per route and pool).
  Per host, the runner reports memory, CPU, generation, restarts and watchdog replacements.

### Resource budget and density

Measured on the development Docker host (Docker 29, x86_64, 2 CPUs, 2 GiB), workerd
1.20261113.1, one minimal `fetch` worker per isolate, each isolate called once:

| | Resident memory | Ready after |
|---|---|---|
| workerd process, 1 isolate | 27.9 MiB | 7 ms |
| workerd process, 10 isolates | 45.3 MiB | 7 ms |
| workerd process, 100 isolates | 222 MiB | 0.33 s |
| workerd process, 500 isolates | 1006 MiB | 2.2 s |
| **per additional isolate** | **≈ 1.9 MiB** | ≈ 4.4 ms |
| `node:22-alpine`, minimal HTTP server | 28.4 MiB (+ 8.2 MiB shim, + 3.5 MiB per `docker-proxy`) | seconds |

- With the runner on the same host (opngw-agent's Docker test): a tenant's first generation —
  bundle copied out of its image, network, container, config, first answer — is ready after
  1.5–1.7 s; the next generation (one variable changed, bundles on disk) serves after 1.0–1.2 s;
  a stalled process is replaced after 10.0–10.5 s; a broken version of one isolate (workerd
  exits) fails only that isolate while the tenant's others keep serving from the running
  generation.
- An idle isolate costs about 2 MiB against about 40 MiB for the smallest Node.js container
  with its shim and port proxy: **about 20 times** as many small JavaScript applications per
  node, and the first isolate of a tenant costs about as much as one container.
- Real applications add their heap (a framework bundle: tens of MB); the budget per isolate is
  `resources.memory` (default 128 MiB) for placement, the process limit is the sum.

### Verified with control plane, gateway and runner

`scripts/e2e-devhost.sh` (2026-12-04; the development Docker host above, installed with
`install.sh --configure-only` and the repository's compose file, the workerd image built from the
agent's Dockerfile, agent built from its main branch and reporting 0.1.5): an application with one
`kind: isolate` component (`fetch` handler, bundle image in the internal registry), a SQLite and a
bucket binding, a public route and `scale_to_zero: { idle: 1m }`.

- **Deploy → gateway → isolate:** the deployment succeeded, the runner started the tenant's isolate
  host (one process, 15 MiB resident with this isolate), and HTTPS requests through the gateway's
  public port reached the worker. Its socket is published on the bridge address only.
- **Bindings in `env`:** `env.db` (`batch` of three statements in one transaction, `first`) and
  `env.files` (`put` with custom metadata, `get().text()`, `list`, `delete`, then `head` → `null`)
  went through the proxy's socket for the environment, the gateway's bindings listener and the
  database and storage nodes; the whole check took 0.23 s.
- **Scale to zero:** ten times asleep and woken by one request (client's wait p50 1050 ms, p95
  1127 ms; control plane's `last_cold_start_ms` p50 1040 ms, p95 1118 ms). Where the time goes:
  `Sync.Wake` to the runner's assignment 8 ms, a new generation (network, config, container
  create and start) 740 ms, then the fast pass's probe, the report and the snapshot about 280 ms.
  The workerd process itself is ready in 7 ms (above); the container around it is the cost.
  The bindings answered again after the wakes.
- Found and fixed on the way: the agent's workload check (its opngw tag) refused a routed isolate,
  which is published without a port, and with it the whole assignment (agent 07c7f34); the pass
  after starting a generation waited a whole tick, so every cold start took 10.8 s (agent
  18e9fa6); an empty `OPNGW_WORKERD_IMAGE` from Compose counted as set (agent c7ca4f1); and the
  compose file mounted the bindings volume read-only into the proxy, which then could not create
  the isolates' sockets (opngw docker-compose.yml, now read-write).

### Shipping workerd

- workerd is Apache-2.0 (compatible with opngw's AGPL-3.0-only distribution; the license and
  NOTICE go into the image).
- The image `opngw-workerd` is built in the agent repository from the release binaries on npm,
  pinned by version and SHA-256 per architecture:
  - `@cloudflare/workerd-linux-64@1.20261113.1`:
    `754d8e9f3e21e0bae048ed8dc2f9fe3f3ea25326ac7d8ab24436319812502f19`;
  - `@cloudflare/workerd-linux-arm64@1.20261113.1`:
    `4abc6ce84f874005b8fb33017b238f90adbc43093ee65879a8f454e31a53aedc`.
- The runner image stays small (the binary is 161 MB); only runners that host isolates pull
  `opngw-workerd`, by the digest the runner release names. Updating workerd is a runner release.

### Out of scope

- Durable Objects (M25), Queues consumers (M24), Workflows and cron on demand (M23, separate
  item), KV (M24), Cache API persistence, Python and Rust workers, WebSocket hibernation.
- Per-request CPU limits and per-isolate eviction inside a process (workerd limitations above).
- Multi-runner placement of one isolate.

## Consequences

- JavaScript, TypeScript and Wasm components written for Workers run with their `fetch` handler
  and D1/R2-like bindings unchanged; other languages stay containers.
- A tenant's isolates on a runner share fate: a runaway request or crash restarts the tenant's
  host (watchdog), and every deployment reloads the tenant's other isolates on that runner.
- Runners need agent support (`isolates`) and pull a second image when they host isolates.
- The bindings proxy gains Unix-socket listeners per environment with isolates.
- Isolates cannot use PostgreSQL bindings until the socket binding exists.
