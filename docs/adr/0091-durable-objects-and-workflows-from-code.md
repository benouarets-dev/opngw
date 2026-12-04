# ADR-0091: Durable Objects, and workflows started from code

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M25 (PLATFORM.md §3.6, §4); ADR-0083 (bindings, the bindings proxy, RPC v1),
  ADR-0085 (scale to zero, wake), ADR-0086 and its addendum (isolates, warm hosts, generations,
  no CPU limit per isolate, a process per tenant), ADR-0087 (the workflow engine, invocations),
  ADR-0090 (KV and Queues)

## Context

Cloudflare's Durable Objects give a Worker stateful actors: `env.ROOMS.getByName("lobby")`
returns a stub of the one instance of that object anywhere in the world; calls to it (`fetch`,
or JS RPC methods) are serialized by the runtime; the object has its own strongly consistent
storage (a SQLite database per object, with a key-value API on top), alarms that call it later,
and WebSockets it can accept in a way that lets it be evicted from memory while its clients stay
connected (hibernation). Chat rooms, collaborative documents, rate limiters and checkouts are
built this way without an extra database or lock service.

Cloudflare Workflows are started from code through a binding: `env.CHECKOUT.create({ id,
params })`, `get(id)` with `status()`, `pause()`, `resume()`, `terminate()`, `restart()` and
`sendEvent({ type, payload })`.

What opngw has:

- **Isolates in workerd** (ADR-0086): JavaScript components run in one workerd process per tenant
  and runner (the isolate host), each environment on one runner, with warm hosts that keep
  sleeping isolates loaded. A change to a tenant's isolates makes a new generation (a new
  container) that serves alongside the old one for the drain time.
- **The workflow engine** (ADR-0087) in the control plane, with the management API to start
  instances; ADR-0087 left starting instances from inside an application to M25.
- **The bindings proxy** (ADR-0083) with its RPC endpoint and its mutual-TLS path through the
  gateways' bindings listener.

**What open-source workerd does** (checked with workerd 1.20261113.1, the release the
`opngw-workerd` image pins, using its darwin build and a config like the runner's):

- `durableObjectNamespaces` (`className`, `uniqueKey`, `enableSql`) with
  `durableObjectStorage = (localDisk = "<disk service>")`: one directory per namespace (named
  after its `uniqueKey`), **one SQLite file per object** (`<id>.sqlite` with WAL), and
  `metadata.sqlite` for the namespace's alarms. No `--experimental` flag is needed.
- `idFromName`, `newUniqueId`, `idFromString`, `get`, `getByName`; `stub.fetch()` and **JS RPC**
  methods on stubs; `ctx.storage.sql` and the key-value storage API; a namespace of another
  worker in the same process through `durableObjectNamespace = (className, serviceName)`.
- **Alarms**: `ctx.storage.setAlarm()` is persisted in `metadata.sqlite` (`_cf_ALARM`: object
  id, time in nanoseconds); the process fires it, retries a throwing `alarm()` with growing
  delays (2.4 s, 4 s, …, `retryCount` and `isRetry` as on Cloudflare), and **fires overdue alarms
  when it starts** (an alarm due while the process was stopped ran 1 s after the restart).
- **Eviction and hibernation**: an object without requests is evicted after 10 s (70 s after its
  last client disconnected) and constructed again from storage on its next request. With
  `ctx.acceptWebSocket()` the object was evicted while a client's WebSocket stayed open, and
  constructed again for the next message (`webSocketMessage`), so the Hibernatable WebSocket API
  works as on Cloudflare.
- A process exits within 60 ms of `SIGTERM` when idle.
- **Cluster mode** (`Config.cluster`): instances share a bucket (S3-compatible) holding leases
  and object ownership, route requests to an object's owner, hand objects over when an instance
  stops and adopt a dead instance's alarms. It needs `--experimental` in this release.
- What workerd does **not** have: a limit per object (storage, memory or CPU), point-in-time
  recovery, or any coordination between two processes on the same `localDisk` without cluster
  mode: two processes serving one directory would each run their own instance of an object and
  fire its alarms twice.

## Decision

### 1. Durable Objects run in workerd, in a host of their environment

- Durable Objects are **classes of `kind: isolate` components**, run by workerd's own
  implementation with SQLite storage on the runner's disk. Not containers: a container per
  object costs about 40 MiB and a start of seconds against an object's share of an isolate,
  and an implementation of our own would have to rebuild the input and output gates, storage
  caching and hibernation that workerd has.
- **An environment with Durable Objects gets an isolate host of its own** (the *object host*):
  every isolate of that environment runs in it, and no other environment's. It is hardened like
  every isolate host (ADR-0086: no capabilities, user 65534, its own network, the tenant's
  binding sockets) and stays a process of the tenant. Reasons:
  - a generation switch restarts every object of the process (and closes their WebSockets); a
    deployment of another application of the tenant must not do that;
  - the switch of an object host cannot overlap (below), which would interrupt every isolate of a
    shared host for a moment.
  Environments without Durable Objects keep sharing the tenant's host.
- **Generations of an object host switch without overlap.** workerd's `localDisk` has no
  ownership between processes, so two generations must never run at once: the runner creates the
  new container (config and modules copied in), stops the old one (`SIGTERM`, at most 10 s; then
  it is killed) and starts the new one. Requests that arrive in between fail for that moment and
  open WebSockets close; clients reconnect as they do after a deployment on Cloudflare. The
  watchdog (ADR-0086) replaces a stalled object host the same way. With
  `[isolates] process = "host"` an environment with Durable Objects still gets a host of its own.

### 2. The manifest

```yaml
resources:
  rooms:
    kind: durable_object
    class_name: ChatRoom      # exported by the component's main module
    component: chat           # a kind: isolate component of this manifest
components:
  chat:
    kind: isolate
    build: { context: ., dockerfile: Dockerfile.worker }
    isolate: { main: index.js, compatibility_date: 2026-11-01 }
    routes:
      - { host: chat.example.com, access: public }
```

- A `kind: durable_object` resource is a namespace: `class_name` (a JavaScript identifier, at
  most 128 characters) exported by the main module of `component` (an isolate component of the
  same manifest). Two resources may not name the same class of the same component; at most 16
  namespaces per manifest; `provider: external` and the other resource settings are refused.
  A class the module does not export fails the isolate's generation with workerd's message.
- **Every isolate component of the environment gets `env.<resource>`** (except `kind: workflow`
  components: they run on demand, and each run would change the object host, which restarts
  its objects), the workerd namespace
  binding (`idFromName`, `newUniqueId`, `idFromString`, `get`, `getByName`, stubs with `fetch` and
  RPC methods). The binding is described in `OPNGW_BINDINGS` as `{"kind": "durable_object",
  "class_name", "component"}`, so the runner builds the namespace from the workloads it already
  receives (no new workload field) and a change to it is a change of the isolates' fingerprints.
- **Storage key.** A namespace's `uniqueKey` is `<application id>-<environment>-<class_name>`:
  stable across deployments, unique in the process, and one path component. Renaming the class
  starts an empty namespace (the old directory stays on disk); a `storage_key` to keep data
  across a rename (Cloudflare's `renamed_classes` migration) comes when it is asked for.
- **SQLite-backed** (`enableSql`), like Cloudflare's `new_sqlite_classes`; the key-value storage
  API works on the same database.
- **Containers** see the entry in `OPNGW_BINDINGS` but get no client in this version (the SDKs
  throw `unsupported_in_containers`); objects are reached through the environment's isolates,
  which can be called from containers over their routes or a service binding.

### 3. Placement and routing

- **One runner per environment**, as for every isolate (ADR-0086): all objects of an
  environment's namespaces live in its object host on that runner, and workerd keeps one
  instance per object id inside the process. That is the single-instance guarantee.
- **Routing:** requests reach an object through the environment's Worker, as on Cloudflare: the
  gateway routes to the isolate component (unchanged), whose code calls `env.rooms.getByName(…)`
  in the same process. No routing by object id is needed in the gateway.
- **The environment stays on the runner that holds its objects.** The control plane records the
  runner of an environment's object storage at its first deployment with a `durable_object`
  resource (`object_storage`: application, environment, runner; migration 0097) and places every
  later deployment of that environment there, even without a live deployment. A runner that is
  gone fails the deployment with `409 object_storage_unavailable`; moving the storage is an
  explicit restore onto another runner (ADR-0092).
- **Several runners and failover are not part of this version.** workerd's cluster mode is the
  way there (leases and ownership in a bucket on the storage nodes, handoff when a host stops,
  alarms adopted by a peer); it is experimental in the pinned release and is revisited when it
  is not.

### 4. Storage, durability and backups

- **Local SQLite on the runner**, as workerd and Cloudflare store objects: the runner's volume
  `objects` holds `<tenant>/<application>/<environment>/<uniqueKey>/`, and only that environment's
  object host mounts its directory (read-write, owned by user 65534, or writable for everyone
  when the runner has no `CAP_CHOWN`, as in the Compose file), at `/var/lib/opngw-objects`. A storage operation is a local SQLite call (microseconds); writes are
  committed before the object's response leaves it (workerd's output gate).
- **Not a database node:** every storage call would cross the network (about 1 ms through proxy
  and gateway, ADR-0090), and workerd's storage needs local files; serving objects from a
  database node would mean an actor runtime of our own.
- **Durability is the runner's disk**, as for an application's own PostgreSQL instance
  (ADR-0068). Backups are ADR-0092: the runner copies changed objects online (read-only, never
  a write lock) every 15 minutes into the runners' backup bucket of ADR-0069; a restore through
  the API puts a backup back onto the environment's runner or, when that runner is gone, onto
  another one (the manual failover).
- The data of an environment stays on the runner when the environment is removed; deleting it is
  explicit (with the application, like its databases, ADR-0066).

### 5. Eviction, hibernation and wake

- **Objects are workerd's to evict:** 10 s after their last request, 70 s after their last client
  disconnected, constructed again on demand. An object's memory is part of its isolate's heap:
  `resources.memory` of the hosting component budgets the Worker and all its live objects.
- **WebSocket hibernation** works as on Cloudflare (`ctx.acceptWebSocket`,
  `webSocketMessage`/`webSocketClose`/`webSocketError`, `getWebSockets`, auto-responses): the
  object leaves memory, the socket stays with workerd. The gateway counts open WebSockets as
  activity (ADR-0085), so an environment with connected clients does not sleep.
- **Scale to zero:** the object host is a warm host (ADR-0086 addendum): asleep, the environment's
  isolates stay loaded and unrouted; after the runner's host idle time the host stops and the next
  wake starts one (about a second). Objects come back from disk on their next request.

### 6. Alarms

- **workerd runs them:** stored in `metadata.sqlite` of the namespace, fired by the object host,
  retried with backoff when `alarm()` throws, and fired late (when the host starts) when the
  host was down.
- **The runner keeps them firing while the environment sleeps.** It reads the earliest alarm of
  each object host's namespaces (`MIN(scheduled_time)` of `_cf_ALARM`, read-only); a host with an
  alarm due within the host idle time is not stopped, and a group whose isolates all sleep gets a
  host again 5 s before its earliest alarm. The alarm then runs with the environment asleep (no
  route needed; the environment's bindings stay in the runner's binding set while it sleeps).
- **Not through ADR-0087's scheduler:** the alarm's state lives in workerd's storage and
  `setAlarm` cannot be intercepted; a second scheduler would fire alarms twice or miss the ones
  set while the control plane was not asked.

### 7. Limits and isolation

- At most 16 namespaces per manifest; no limit on the number of objects. No limit per object
  (workerd has none): an environment's objects share the component's memory budget, the host's
  CPU share and the runner's disk; the runner reports the size of each environment's object
  directory with its isolates (metering, M21).
- CPU: no limit per request (ADR-0086); a runaway object blocks its environment's host and the
  watchdog replaces it.
- **Isolation:** an object host runs one environment's code; its storage directory is mounted into
  no other container; object ids are derived from a key that includes the application and the
  environment, and a namespace binding exists only inside the environment's process.

### 8. Workflows started from code

```yaml
resources:
  checkout-flow:
    kind: workflow
    workflow: checkout        # a kind: workflow component of this manifest
```

- A **`kind: workflow` resource** binds a workflow of the same application and environment
  (another application's workflow is reached through its service); `workflow` is required (a
  binding's name may not be a component's). It is described as `{"kind": "workflow",
  "workflow"}`, works in containers and isolates, and counts as the workflow's trigger (a
  workflow needs `triggers.cron`, `workflow.api: true` or a binding).
- **Bindings RPC (v1 addition)**, below `/v1/workflow/{name}`:
  - `POST …/instances` `{"id"?, "params"?}` → `201 {"id", "status"}`; `409 instance_exists` for a
    taken id;
  - `GET …/instances/{id}` → `{"id", "status", "output"?, "error"?: {"name", "message"}}`;
  - `POST …/instances/{id}/pause`, `…/resume`, `…/terminate`, `…/restart` → `200 {"id",
    "status"}`; `POST …/instances/{id}/events` `{"type", "payload"?}` → `204`;
  - errors as ADR-0083, plus `404 instance_not_found`, `409 instance_exists`,
    `409 instance_finished` (pause or resume after the end), `409 busy` (restart while a call
    holds the instance), `404 workflow_not_found` (no live deployment has the workflow).
- **Instance ids** are Cloudflare's: 1–100 characters of `[A-Za-z0-9_-]`, not starting with
  `-`, unique per workflow and environment; without one the engine's UUID is the id. The engine
  keeps its UUID as the key and the id as `workflow_instances.name` (migration 0096; existing
  instances get their UUID); the management API accepts either in `{instance}` and shows both.
- **Status** in Cloudflare's words: `queued`; `running` (also while retrying); `waiting`
  (sleeping or waiting for an event); `paused`; `waitingForPause` (paused while a call is in
  flight); `complete`; `errored`; `terminated`.
- **Engine additions:** `pause` sets `paused_at` (migration 0096); the engine does not call a
  paused instance, and a call in flight finishes and records its steps first. `resume` clears it;
  a sleep or retry whose time has passed runs at once. `restart` (refused with `409 busy` while a
  call holds the instance) drops the steps and events and queues the instance again with its
  params; it works on finished instances too. The management API gains the same actions.
- **Transport:** the bindings proxy sends the call over its mutual-TLS connection to the gateways'
  bindings listener (SNI `<name>.binding.opngw`, as every binding), which passes it to the control
  plane's **bindings API**: a listener of its own inside the installation
  (`[hosting.bindings] control_listen`, e.g. `0.0.0.0:8447`, plain HTTP, never published), which
  the gateways reach at `[hosting.bindings] control` (e.g. `control:8447`). The listener serves
  nothing but these calls.
- **Authentication:** as for SQLite and KV, the binding is the route and a credential is the
  second line: each environment with a workflow binding has the secret `opngw-workflows-token`
  (generated, sealed, never given to components), which the proxy sends as a bearer token with
  the environment in the path (`/v1/environments/{application}/{environment}/workflows/{name}/…`);
  the control plane compares it in constant time and resolves the binding to its workflow.
- Creating through the binding needs no `workflow.api: true` (that setting is for the management
  API) and is not audited per call (the instance's `created_by` stays empty).
- **SDKs:** TypeScript follows Cloudflare (`create`, `createBatch`, `get` returning an instance
  with `id`, `status()`, `pause()`, `resume()`, `terminate()`, `restart()`, `sendEvent()`); Go has
  `Env.Workflow(name)` with the same calls. The isolates' bindings module gains the entrypoint
  `workflow`.

### 9. Out of scope

- Durable Objects on several runners, automatic failover, location hints and jurisdictions
  (accepted by the SDK typings, ignored).
- Clients for Durable Objects in containers; namespaces of another application (`script_name`).
- Point-in-time recovery of objects (`getBookmarkForTime`), storage limits per object,
  `renamed_classes` and `deleted_classes` migrations, containers attached to objects
  (`ctx.container`).
- Workflows of another application through a workflow binding; workerd's own Workflows engine
  (ADR-0087's engine in the control plane stays the one engine).

### Verified on a real Docker host

`scripts/e2e-devhost.sh` step `objects` (2026-12-04; the development Docker host of ADR-0083:
Docker 29, x86_64, 2 CPUs, 2 GB; agent reporting 0.1.5; workerd 1.20261113.1): the isolate app
`rooms` with a `Counter` namespace and a workflow binding `flow` to its workflow `checkout`
(an isolate as well), behind the gateway with scale to zero (idle 1 m).

- **Object host:** the environment got a workerd container of its own (group
  `objects-<network>`) next to the tenant's host, with `<tenant>/<application>/<environment>` of the
  `opngw_objects` volume mounted (created by the runner as user 65532, mode 0777 without
  `CAP_CHOWN`; workerd writes as 65534).
- **Storage and single instance:** two counters through the gateway counted 1, 2, 3 and 1 in
  their SQLite storage; a request with an RPC call to an object took 4 ms (p50, ten requests).
- **Alarms:** an alarm 2 s ahead fired after 2.1 s. An alarm set while awake and due after the
  environment had gone to sleep fired 3 ms late in the warm object host, with the environment
  `idle` and no request.
- **A new version** (another variable of the isolate): the old object host stopped before the
  new one started, the deployment succeeded and the counter went on at 4 from the storage.
- **Workflow from code:** the isolate created `order-<n>` through `env.flow` (`queued`), a second
  create with the same id threw `InstanceExistsError`; the engine ran `checkout` (an on-demand
  isolate in the tenant's host) to `waiting`; `pause()` → `paused`, `resume()` → `waiting`;
  `sendEvent({ type: "approved" })` → `complete` with the approver in the output 0.05 s later;
  `get("nope")` threw `InstanceNotFoundError`; the management API showed the instance by its id
  with the steps `reserve` and `approval`. The calls went isolate → bindings proxy socket →
  gateway (SNI `flow.binding.opngw`) → the control plane's bindings API on `control:8447`.
- **Memory** after the run (`docker stats`): the object host of `rooms` 16.9 MiB, the tenant's
  host with its other isolates 18.3 MiB, the runner 15.6 MiB, the bindings proxy 6.8 MiB; the
  whole run (all steps of the script, three cold starts per application) stayed green.
- Found and fixed on the way: a redeployment of an environment with an on-demand workflow
  hung in `rolling_out`, because the live version's demand rows kept the workflow out of the
  runner's assignment (ADR-0087; active rollouts now clear them); a workflow without a
  `workflow:` block (started by a binding or cron) failed with "the workflow is no longer
  deployed" (it now gets the defaults); the runner image needed `/var/lib/opngw-objects` owned by
  its user for the named volume to be writable.

### API for the console (addendum, 2026-12-04)

The console found three gaps in the management API; closed without a migration:

- **Object storage:** each entry of `GET …/applications/{id}/environments` has `object_storage`
  (`null` until the environment's first deployment with a `durable_object` resource):
  `{"runner", "runner_name", "available", "directory"}`, the runner recorded in
  `object_storage`, its name (`null` when the node is gone), whether it is still an approved
  runner (otherwise deployments fail with `409 object_storage_unavailable`), and the
  environment's directory in the runner's `objects` volume (`<tenant>/<application>/<environment>`,
  as the runner lays it out).
- **Resource details:** the application view's resources carry `class_name` and `component`
  (`kind: durable_object`) and `workflow` (`kind: workflow`); absent for other kinds.
- **Who reaches a resource:** bindings are not per component. Every component of an environment
  gets every binding (`OPNGW_BINDINGS`, ADR-0083: buckets, SQLite, KV, queues, workflows,
  services, PostgreSQL run by opngw or bound), Durable Object namespaces go to every
  `kind: isolate` component (§2), and the rest (external databases, MySQL, sign-in clients) only
  through variables and secrets. A resource says so in `reach` (`environment`, `isolates` or
  `variables`) and lists the components in `reachable_by`; a component lists what it can reach in
  `reaches`. `used_by` and a component's `bindings` keep their meaning (references through
  variables or secrets).

### Every language and runtime (addendum, 2026-12-04)

ADR-0121 supersedes §2's "Containers … get no client in this version" and §9's "Clients for
Durable Objects in containers": a namespace's `component` may be a container component
(`kind: api`, `application` or `worker`), whose classes run in a class host of the environment
(the component's image, one container, pinned to the environment's runner like this ADR's object
host, routed per object by the bindings proxy), and every runtime reaches every namespace through
the proxy's `/v1/objects/…` routes. Storage layout, ids, alarms and backups stay this ADR's and
ADR-0092's.

## Consequences

- Stateful code written for Durable Objects (SQLite storage, RPC, alarms, hibernating
  WebSockets) runs unchanged in isolates; an environment that uses them costs one more workerd
  process (about 10 MiB) and is restarted, briefly, on its own deployments only.
- An object's data is as durable as its runner's disk plus its backups (ADR-0092); an environment
  with Durable Objects moves to another runner only through a restore.
- Runners need the `objects` volume and an agent with object hosts; older runners keep running
  everything else (the control plane places Durable Objects only where isolates may run).
- Workflows can be started, inspected and steered from code in every language with an SDK; the
  control plane gains a small internal listener for it.
