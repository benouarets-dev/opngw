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
- **Superseded by the addendum "Warm isolate hosts" below:** a sleeping environment's isolates
  stay loaded in the tenant's host, unrouted, and waking needs no new generation; the host stops
  only after all its isolates slept for the runner's host idle time.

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

### Warm isolate hosts (addendum, 2026-12-04)

The end-to-end run above measured an isolate's cold start after scale to zero at p50 1050 ms
against 588 ms for a container (ADR-0085): sleeping took the isolate out of the assignment, so the
tenant's host got a new generation without it (or, with no awake isolate left, was removed), and
waking created one again — about 740 ms of Docker (create, config copy, start) and 280 ms to the
first answer and the report. The workerd process itself is ready in 7 ms. Isolates should wake in
milliseconds, as on Cloudflare.

**Options.** workerd fixes a process's workers at start (no config reload), so the choice is
between changing the process and not changing it:

1. *Evict the isolate (a new generation without it) and load it again on wake.* Every sleep and
   wake is a generation: waking waits for a new process in a new container, and the tenant's
   other isolates restart twice. Reusing the container (a second workerd process via `exec`) would
   save Docker's create but not the probe, report and routing passes, and it breaks the
   one-process-per-container model of the watchdog and the logs.
2. *A pre-warmed standby generation per host* that already contains every isolate: twice the
   memory of every host, and still a switch of generations per wake.
3. *workerd's Worker Loader* (dynamic workers: a supervisor worker loads a worker's modules at
   runtime, workerd caches and evicts them). Checked with workerd 1.20261006.1: a dynamic worker
   loads in 11 ms and is cached afterwards — true per-isolate eviction inside a running process.
   But the binding is experimental (workerd refuses it without `--experimental`), and the loaded
   worker's `env` comes from the supervisor: the per-environment sockets, wrapped bindings,
   secrets and outbound rules of the config generation above would have to be rebuilt in a
   supervisor worker that holds every environment's capabilities. Revisit when the API is stable.
4. **Chosen: a sleeping isolate stays loaded in the host, unrouted.** Its environment sleeps as
   before (ADR-0085: the gateway's pool is empty, requests are held and wake it), but the host's
   config does not change, so neither sleeping nor waking makes a generation.

**Mechanics.**

- **Control plane:** when an environment goes `idle`, its container participants leave the
  runner's assignment as before; its isolate participants stay with `asleep: true` (a new
  workload field, allowed only on isolates, not part of the fingerprint, so the version the
  runner reports does not change). Waking assigns them without it.
- **Runner:** `asleep` is not part of a host's config, so the serving generation stays. While the
  host runs, the runner keeps reporting a sleeping isolate `healthy` with its address; the control
  plane ignores that for routing while the environment is `stopping` or `idle` (the pool stays
  empty). On `Sync.Wake` the control plane moves the environment to `starting` and runs the
  hosting loop's next pass at once: the participants are ready already, so the environment is
  `running` and the pool has its target in the same pass, and the gateway forwards the held
  request. The wake path has no runner round trip and no Docker call.
- **Host idle time:** a host whose isolates have *all* been asleep for the runner's host idle
  time (`--isolate-host-idle` / `OPNGW_ISOLATE_HOST_IDLE`, default `30m`, `0` stops a host as
  soon as all of its isolates sleep) is removed. Its sleeping isolates are then left out of the
  report, like a sleeping container, and a group whose isolates all sleep never gets a new host;
  the next wake starts one (the cold start of before, about 1 s). The time is counted from the
  runner's start after a restart, so a restart never stops a host early.
- **Changes while asleep:** a deployment wakes the environment anyway (ADR-0085). A new secret
  value or another change of a sleeping isolate's config makes a new generation as before, so the
  host stays warm with the new version.
- **Cron, workflows and invocations** (ADR-0087) wake the environment through the control plane
  first, unchanged.

**Trade-offs.**

- A sleeping isolate keeps its memory until the host idle time: about 1.9 MiB for a small worker
  (the table above), plus whatever its heap grew to while it served. Scale to zero of isolates
  therefore frees memory only per tenant and after the host idle time; containers still free it
  at once. An operator who prefers memory over latency sets a short host idle time.
- A warm host costs the workerd process and its loaded isolates (measured below); with the
  default, a tenant whose isolates all sleep keeps one process for 30 minutes.
- Sleeping isolates still restart with their host (a deployment of another isolate of the
  tenant, the watchdog); that costs milliseconds and is invisible while they get no traffic.
- The field ships with agent 0.1.5, the first release with isolate hosts; the agent takes it out
  of the assignment before parsing, like `isolate`, until it depends on an opngw tag that knows it.

**Measured** (`scripts/e2e-devhost.sh`, 2026-12-04, the development Docker host above, opngw
4a415bd and agent c84c081 reporting 0.1.5; same method as before: the environment asleep, one
HTTPS request through the gateway wakes it, ten times):

| Cold start after scale to zero | Client's wait p50 | p95 | Control plane's `last_cold_start_ms` p50 |
|---|---|---|---|
| Isolate, before (a new generation per wake) | 1050 ms | 1127 ms | 1040 ms |
| **Isolate, warm host (default)** | **13 ms** | **16 ms** (range 12–16) | **1 ms** |
| Isolate, host stopped (`OPNGW_ISOLATE_HOST_IDLE=0`, five runs) | 989 ms | 1031 ms | 978 ms |
| Container (`hello`, for comparison, same run) | 614 ms | 694 ms | 603 ms |

- With the warm host the tenant's host container was the same one for the whole run (created
  once, no Docker call on any sleep or wake); the 13 ms are the gateway's hold, `Sync.Wake`, the
  hosting loop's pass and the snapshot, the TLS handshake and the request itself. The bindings
  (`env.db`, `env.files`) answered after the wakes.
- With a host idle time of `0` the runner logged "every isolate of the host sleeps; stopping it"
  at each sleep and started a new host at each wake: the cold path of before, about a second.
- **Memory of an idle warm host** (workerd 1.20261113.1 in the `opngw-workerd` image, a health
  worker plus N minimal `fetch` isolates, each called once, as the runner runs them; cgroup
  memory from `docker stats`, and the process's resident set, which also counts the pages of the
  161 MB binary that every host shares through the page cache):

  | Loaded isolates (awake or asleep) | `docker stats` | Resident set |
  |---|---|---|
  | 0 (the host's own cost) | 10.2 MiB | 29.5 MiB |
  | 1 | 12.1 MiB | 31.3 MiB |
  | 10 | 30.0 MiB | 49.0 MiB |
  | 50 | 109.9 MiB | 127.4 MiB |
  | **per loaded isolate** | **≈ 2.0 MiB** | ≈ 2.0 MiB |

  The end-to-end isolate (its bundle, the SDK's bindings module, the entry module and the tail
  worker) kept its host at 39 MiB (`docker stats`) and 35.6 MiB resident while asleep. So a
  sleeping small isolate costs about 2 MiB and a tenant whose isolates all sleep about 10 MiB
  plus its isolates for the host idle time; a sleeping container costs nothing but wakes in about
  0.6 s.

## Consequences

- JavaScript, TypeScript and Wasm components written for Workers run with their `fetch` handler
  and D1/R2-like bindings unchanged; other languages stay containers.
- A tenant's isolates on a runner share fate: a runaway request or crash restarts the tenant's
  host (watchdog), and every deployment reloads the tenant's other isolates on that runner.
- Runners need agent support (`isolates`) and pull a second image when they host isolates.
- The bindings proxy gains Unix-socket listeners per environment with isolates.
- Isolates cannot use PostgreSQL bindings until the socket binding exists.

## Addendum 2026-12-07: background pulls, bounded drain, implied `nodejs_compat`

Found on TST (2026-12-06), where a slow disk stretched a single image pull to 15 minutes:

- The runner pulls images (isolate bundles and containers) in the background. A reconcile
  pass that meets an image still being pulled leaves that group's generations, or that
  container, as they are and goes on with everything else. The pass after the pull ends runs at
  once, not one tick later. A failed pull is reported once and then tried again.
- The previous generation is removed once its successor has answered for the drain time (30 s),
  as before, or at the latest 2 minutes after the successor first answered while it runs. A
  health check that flaps on a stalling disk no longer keeps two generations running.
- From compatibility date 2026-08-04, workerd enables `nodejs_compat` by default and warns at
  every start when the flag is also set. The runner drops the flag for those dates; Workers
  behave the same.

## Addendum 2026-12-07: generations are created in the background

A deployment on TST (one tenant host, four sites) made a new generation whose archive took 41 s
to write and copy into its container on a stalling disk. The runner's pass waited for it: no
probes, no reports for 41 s. The previous generation kept serving (the handover above), but
nothing watched it meanwhile.

- The runner prepares a generation in its pass (plan, archive contents, Durable Object restores)
  and creates, fills and starts the container in the background. The pass goes on at the fast
  pace, probes every generation and reports; the outcome is taken in a later pass. A failed
  creation is reported for the new versions and tried again after 30 s; a changed plan gives up
  the creation in flight.
- A generation is ready when its health socket answers **and** every isolate's socket accepts
  connections; only then does it take over the isolates, all at once.
- The previous generation drains only once the gateways route away from it. The control plane
  answers every runner report (`RunnerReportResponse.routed`, `routes_known`) with the reported
  addresses that are pool targets of the configuration version every gateway seen in the last two
  minutes activated (unknown while one of them rejected its version). Once none of the previous
  generation's addresses is routed, it drains for 30 s and is stopped (20 s grace period). While
  a generation waits for that, the runner reports every pass. Without a confirmation it stays,
  at most 10 minutes after the new one first answered; then it goes with a warning event
  (`isolate_host_drain_unconfirmed`). A control plane without the answer leaves every handover
  on that safety net.
- When the new generation fails, the previous one keeps running and serving the previous
  versions: the runner reports the failure for the new version (replica 0, no address) and the
  previous version as a second, healthy entry (replica 1) with the previous generation's
  address, so the application stays routed while its deployment fails.
- Regression test (opngw-agent, `a_slow_host_creation_blocks_neither_probes_nor_reports`): a fake
  Docker Engine whose archive copy takes 40 s; during it every pass returns within 2 s, the
  unchanged isolate answers at its address without one error, the changed one keeps its
  previous version, and the new generation then takes over both. Then the routes stay
  unconfirmed for 40 s: the previous generation stays and answers without an error, and goes
  only after the confirmation and its drain.

## Addendum 2026-12-08: restart in place, prepared directories, memory measured

On TST a host with four isolates was killed for its memory under load (4 loops against one
static site, about 65 requests/s): its limit was 384 MiB (64 MiB plus the isolates' budgets)
while workerd ran with `--max-old-space-size=128` for every isolate. The runner then rebuilt it:
78 s of copying its archive into a new container, during which the tenant's sites answered 502
and 404 (about 92 s in all). A stalled host was rebuilt the same way (36 s, 31 s of it the
copy).

**Measured** (copies of that host from its images, limit 1 GiB each, the same load on one
isolate for 300 s, 80,000 requests each, no errors): with a heap limit of 128 MiB the container
grew from 86 MiB (idle, four isolates) to a peak of 428 MiB, fell back to about 354 MiB after a
major collection and stayed there idle; with 32 MiB it levelled off at 219–226 MiB. The growth
stops at the heap limit: no leak, V8 collects late, near its own limit. A busy isolate costs
about 67 MiB + 2.15 × its old-space limit above the idle host at the peak (young generation,
compiled code, native buffers); the Cache API (at most 32 MiB per host) and the assets do not
explain it.

- **Restart in place.** A generation that served and stopped (killed for its memory, or killed
  after it stopped answering, which now kills instead of removing) is started again as it is
  when its spec is the current one (the spec hashes the archive, the memory and the image
  reference) and its image is still the one the reference names locally (by id): nothing is
  packed or copied again. Otherwise, or when the start fails, it is replaced as before.
- **Prepared directories.** With `OPNGW_STATE_VOLUME` (the Docker volume of the runner's state
  directory; set in `docker-compose.yml`) the runner lays a spec's archive out once as
  `isolate-specs/<spec>/` in its state directory, the files hard-linked from the bundles (no
  copy), readable by workerd, built beside it and renamed into place; a host mounts it
  read-only as `/etc/opngw-workerd` (a volume subpath) instead of receiving an archive. A host
  created again for the same spec (after a stall it could not restart, or a lost container)
  starts within seconds. Directories no generation, current spec or creation uses are removed.
  Without the volume the archive is copied as before.
- **Never silent.** An out-of-memory kill is in the runner's report (`isolate host … ran out of
  memory (… MiB) and was started again`) and logged as `isolate_host_oom` with the group, the
  limit and the isolates; a crash as `isolate_host_crashed`, the restart as
  `isolate_host_restarted` with its duration.
- **The memory limit stays the budgets** (64 MiB plus the isolates' budgets): what the control
  plane plans is what the host may use, so a runner is never overbooked by its isolate hosts.
  A host killed for its memory now costs a restart of seconds instead of a rebuild.

- **Routes stay while a host starts again.** On TST the first restart in place still meant
  12.8 s without the sites: 2 s of 502 while the host was dead, then 10 s of 404 because the
  runner reported its isolates as starting, the control plane left their routes out, and they
  came back only with the runner's next regular report. Now a stopped host wakes the runner at
  once (Docker's `die` and `oom` events of the host label), the runner passes at the fast pace
  after a restart until the host answers, and the control plane keeps the routes of an isolate
  reported starting with a restart, its pool empty and marked `restarting`: the gateway answers
  `503` with `Retry-After: 2` (`no_healthy_target`), never `404` for a route that exists. A host
  not back within 60 s (the control plane's clock) is logged once as `isolate_host_not_back` and
  routed as before (left out). Gateways older than the `restarting` field reject a configuration
  that has one, so gateways are updated before the control plane.
- **Routes stay until the host is back.** The third live run on TST (same OOM) was down 1.0 s
  instead of 12.8 s but still answered 404 for 0.55 s: the kernel kills the host about 0.4 s
  before Docker reports `die`, and in between the runner reported the isolates not ready, without
  a restart yet. So the control plane now keeps the routes of every isolate that had a ready
  container at an earlier pass and has none now, whatever the runner reports (unhealthy, exited,
  stalled, starting), for the same 60 s from the first pass without one; a reported restart keeps
  the routes of any component as before. Its routes go away at once when the deployment is no
  longer live (undeployed, the application or the tenant deleted), when its environment sleeps
  (the wake path of ADR-0085 is unchanged) and when its tenant is suspended or waits for its
  deletion; a first start is never held. The memory is the control plane's, so after its own
  restart only reported restarts are held until the isolates were ready once.

- **Heap classes and the smallest budget.** Measured on TST with
  copies of the opngw tenant's host (same image and spec, own names, network and volume, 1 GiB
  each; load of four parallel `curl` loops on one isolate, ~190 requests/s):
  - An isolate under load grows until its V8 heap limit and stays there. Its peak (cgroup
    `memory.current` of the host) above the idle host was 65, 83, 107, 160 and 389 MiB at heaps
    of 16, 20, 24, 32 and 128 MiB, at the same throughput and without errors. The idle host with
    four isolates takes 91–99 MiB, about 64 MiB plus 7 MiB per isolate.
  - With 200 parallel keep-alive connections (~3000 requests/s) the host's peak was 436 MiB at a
    heap of 16 MiB and 797 MiB at 65 MiB, settling after about 40 s: native memory grows with the
    requests in flight, not only with the heap.
  - A smaller young generation (`--max-semi-space-size` of 1, 4 or 16 MiB) changed the peaks by
    less than 10 MiB and is not used.
  - The V8 flag is the process's, so every isolate of a host gets the same heap. Until now that
    was the largest budget: three isolates of 64 MiB and one of 128 MiB had a heap of 128 MiB each
    under a limit of 384 MiB, and one of them under load needs 487 MiB. That was the OOM on TST.
  - An isolate that reaches its heap limit aborts workerd (`V8 fatal error … JavaScript heap out
    of memory`, exit code 1, not killed): the whole host stops. The runner reports it as out of
    memory (`isolate_host_oom` with `cause = "v8_heap"`, restart reason `memory`), not as a crash.

  So isolates go to hosts by **heap class**: the smallest of 128, 256, 512, 1024 MiB and on,
  doubling, that holds the budget (`opngw_core::manifest::isolate_heap_class`). The isolates of
  one tenant and class share a host on a runner, whose limit is 64 MiB
  (`ISOLATE_HOST_BASE_MEMORY`) plus the budgets of its isolates, which is what placement counts
  per occupied class host. The budgets of 128 and 512 MiB in one tenant are two hosts instead of
  one where the small isolates get the large one's heap. The class-128 host keeps the group name
  of the tenant, so hosts of default budgets are not replaced by the update.

  The smallest budget is 128 MiB (`ISOLATE_MIN_MEMORY`, also the default). A manifest's smaller
  `resources.memory` is raised to it, and the deployment carries the warning
  `isolate_memory_raised` (reason `below_minimum`, `entries: ["component:<name>"]`); from v0.3 a
  smaller value is rejected. Release notes of v0.2.0: isolates run with at least 128 MiB; a
  manifest with less still deploys, with a warning, and needs 128Mi or more before v0.3.

- **The heap, the young generation and requests in flight.** Measured further on TST with copies
  of the opngw tenant's host (ui isolate without bindings, peak of the host's cgroup
  `memory.current`, idle about 95 MiB, 90–120 s per run; keep-alive `curl`):

  | Run | Load | CPU | Heap 16 MiB | Heap 65 MiB |
  | --- | --- | --- | --- | --- |
  | r7 | 4 connections, ~2650 req/s | unlimited | 377 MiB | 747 MiB |
  | r7 | 50 connections, ~3100 req/s | unlimited | 400 MiB | 769 MiB |
  | r6 | 200 connections, ~3000 req/s | unlimited | 436 MiB | 797 MiB |
  | r7 | 800 connections, ~2850 req/s | unlimited | 456 MiB | 823 MiB |
  | r8 | 4 connections, 182 req/s | unlimited | 165 MiB | 345 MiB |
  | r8 | 4 connections, 819 req/s | unlimited | 317 MiB | 622 MiB |
  | r9 | 4 connections, ~1300 req/s | 0.4 (as live) | 374 MiB | 674 MiB |
  | r9 | 200 connections, ~1400 req/s | 0.4 | 421 MiB | 657 MiB |
  | r10 | as r9 with `MALLOC_ARENA_MAX=2` | 0.4 | 375 MiB | 675 MiB |

  Requests in flight cost about 0.1 MiB each (4 to 800 connections: about +80 MiB); the request
  rate drives the memory, through V8's young generation, which grows with the allocation rate in
  every isolate of the host. With `--max-semi-space-size=1` at the host's CPU limit (0.4) and
  4 connections, at 2–6 % less throughput and without errors:

  | Run | Heap | Requests/s | Peak | Above idle |
  | --- | --- | --- | --- | --- |
  | r11 | 16 MiB | 1285 | 168 MiB | 73 MiB |
  | r12 | 32 MiB | 1220 | 259 MiB | 160 MiB |
  | r11 | 65 MiB | 1262 | 472 MiB | 377 MiB |
  | r12 | 128 MiB | 1228 | 466 MiB | 375 MiB |

  So every isolate host runs with `--max-semi-space-size=1` next to its heap, and a loaded isolate
  takes at most 6 times its heap above its idle share of about 8 MiB. The heap of a class is
  `max(16, (class − 8 MiB) / 6)` (`opngw_core::manifest::isolate_heap_mib`: 20, 41, 84, 169 MiB
  for 128, 256, 512, 1024), so each isolate under full load fits its own budget. A host's limit
  is `ISOLATE_HOST_BASE_MEMORY` (64 MiB) + `ISOLATE_HOST_NATIVE_MEMORY` (32 MiB, for the requests
  in flight) + the budgets of its isolates, and placement counts base and native share per
  occupied class host. The gateways let at most 256 requests be in flight per isolate host;
  beyond that they answer 503 with `Retry-After: 1` and count and log the refusal, a safety net
  rather than the lever (4 connections already reach the host's CPU limit). The runner reports
  each isolate's host (`Container.isolate_host`, its group), and the control plane names it in the
  pool as `<runner>/<host>` (`PoolConfig.isolate_host`), so the pools of one host share the
  limit. Known limit: a request counts until its response head is back; a long response body
  (server-sent events, a large download) and an upgraded WebSocket connection (its handshake
  counts) go on without counting, which the young generation of 1 MiB keeps affordable. Before a
  rollout: a measurement with a working bindings socket and one with several loaded isolates in
  one host; both follow.

**Several loaded isolates in one host** (copies on TST from the live images, `--cpus 0.4` as live,
`--max-semi-space-size=1`, keep-alive load for 150 s on every loaded isolate at once):

| Run | Class | Isolates (loaded) | Heap each | Host limit | Idle | Peak | req/s | Errors |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| r13 | 128 MiB | 4 (3) | 20 MiB | 608 MiB | 102 MiB | 338 MiB | 1590 | 0 |
| r14 | 256 MiB | 2 (2) | 41 MiB | 608 MiB | 101 MiB | 422 MiB | 1433 | 0 |

Loaded isolates add up, and the host stays well inside its limit (44 % and 31 % headroom); no
abort, no OOM kill.

**With a working bindings socket** (opngw-web, build b729175 with its asset cache, measured
locally on a loaded machine, `--max-semi-space-size=1`):

| Heap | Offered load | Peak | Result |
| --- | --- | --- | --- |
| 20 MiB | 300 req/s | 185 MiB | 0 errors, no abort |
| 20 MiB | 650 req/s (380–480 served, up to 512 in flight) | 298 MiB | no abort |
| 41 MiB | 650 req/s | 391 MiB | no abort |
| 128 MiB, without the flag | | 756 MiB | |
| 128 MiB, with the flag | | 491 MiB (−35 %, more throughput) | |

**Decided (2026-12-08):**

- The default budget stays 128 MiB; overload is caught by the limit of requests in flight per
  isolate host (256, see above), not by a larger default.
- opngw-web's native share is above 32 MiB, so it runs with `resources.memory: 256Mi` as a buffer.
- On TST, opngw-web rolls out only with build b729175 or newer. The older build with the KV cache
  renders on every cache miss and is not covered by these measurements.

**Restart reasons for every container.** Runners report a restart for every container, not
only for isolate hosts (`Container.restarted_at`, `restart_reason`, `restarts`), with the reasons
`memory` (killed for its memory limit), `pids_limit` (hit its process limit), `heap` (an
isolate reached its V8 heap limit and workerd aborted), `crashed` (with `restart_exit_code`) and
`stalled`; an unknown reason is kept as `crashed`. An isolate's heap, as the runner samples it,
comes as `heap_used_peak_bytes` (its peak in the current generation) and `heap_limit_bytes`; 0
when the runner cannot tell, and the control plane then shows none. The control plane keeps them
with the container (`runner_containers`), serves them in `containers[].restart` (`at`, `reason`,
`count`, `exit_code`) and `containers[].heap` (`used_peak_bytes`, `limit_bytes`) of a
deployment, and records restarts as the audit event `application.container.restarted` under
the tenant: at most one per workload and reason in 10 minutes, whose `count` is the number of
restarts of all its containers since the previous one (a crash loop restarts many times a minute). A deployment whose isolate restarted for
`heap` carries the warning `isolate_heap_oom` (reason `heap_exhausted`), which names the next
class to set (`resources.memory: 256Mi` for 128 MiB; also as `suggested_memory`, absent at the largest budget), unlike `memory`, where the whole host
outgrew its limit.

**Raised after a heap abort (option A, decided 2026-12-08).** An update must not leave an
isolate in a restart loop. When a live deployment's isolate restarted for `heap`, the control
plane raises the component's effective budget one class (128 → 256 → 512 MiB), at most two
classes above the manifest and never above 512 MiB (`application_isolate_raises`). The live
version takes it at once (a new host generation), placement and later deployments count the
effective budget, and the deployment carries `isolate_memory_raised` (reason `heap_exhausted`,
"effective budget 256 instead of 128"). The first raise of a component mails the organization's
owners, one mail for all components of the abort; every raise is audited per component
(`application.isolate.memory_raised`). When the raise is not possible (`max_steps`, `max_memory`,
or the runner lacks the memory: `no_capacity`) nothing changes: the old generation keeps running
and the runner restarts it with its backoff, the deployment carries `isolate_memory_raise_failed`,
the refusal is audited once per abort (`application.isolate.memory_raise_failed`) and logged for
the operator. One abort raises a host once, and a host is raised at most once in 10 minutes.
Once billing by budget comes (M21), the effective budget counts. A tenant export carries the
raises: after an import they are history (no raise and no mail until a new abort), and the
effective budget applies to the next deployment.

Known limits (v0.2.0):

- **Every isolate of the host is raised.** workerd's abort names no isolate, and there are no
  heap figures per isolate yet, so all isolates of the aborted host are candidates and all are
  raised. Targeted raises need the inspector's heap figures per isolate (v0.2.1).
- **No memory quota or plan limit.** opngw has no tenant quota or plan limit for memory yet; a
  raise checks the steps, the largest budget and the runner's capacity. With M21 it checks the
  plan's limit too.
- **The 10-minute window per host lives in the control plane's memory**; a restart of the control
  plane forgets it (the abort handled last per component is stored, so the same abort never
  raises twice).

**Open:**

- **One isolate's heap stops its host.** workerd aborts the process at any isolate's heap limit;
  isolation per isolate (a host per isolate, or terminating the isolate instead of the process) is
  ROADMAP M23 for v0.2.1.

- **Placement by memory.** The control plane places environments on the runner with the fewest
  workloads; budgets do not count. Placing by the sum of budgets against the runner's capacity
  minus a reserve (409 `no_runner_capacity` otherwise) is ROADMAP M18, for v0.2.0.
- **Two generations** per tenant and runner (active and warm) that take over on a crash without
  any restart: ROADMAP M23, target v0.2.1.
