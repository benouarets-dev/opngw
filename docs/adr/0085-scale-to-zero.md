# ADR-0085: Scale to zero for containers

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** M23 (PLATFORM.md §3.6, §5 item 4); ADR-0029 (pools, circuit breaker), ADR-0053
  (runners and signed assignments), ADR-0054 (deployments and rollouts), ADR-0083 (bindings,
  one bindings proxy per runner)

## Context

Every component of every application environment runs all the time. A preview or a rarely used
application holds its memory (at least the runner's default of 1 GiB reserved as a limit, tens to
hundreds of MiB resident) although it serves a few requests a day. Workers avoid this because idle
code costs nothing; containers can get most of the way there if they stop while nobody calls them
and start again on the next request.

What exists today:

- The control plane assigns each runner a signed, complete list of workloads (ADR-0053); the
  runner removes containers of workloads that are no longer listed, creates missing ones and
  reports their state (`starting`, `running`, `healthy`, …) with their published address.
- The control plane turns ready containers into the targets of one gateway pool per routed
  component (`hosting::routing`); a pool without targets is left out of the snapshot together
  with its routes.
- Gateways count requests per route and send usage, traffic and events to the control plane over
  the sync API.
- The runner reconciles, probes readiness and reports every 10 s (and at once on a new
  assignment); a container counts as `healthy` after its first passing check.

## Decision

### Opt-in per environment

```yaml
environments:
  preview:
    pull_requests: true
    scale_to_zero:
      idle: 15m          # optional: 1m – 24h, default 15m
components:
  web:   { kind: application, port: 3000, routes: [...] }  # sleeps with the environment
  api:   { kind: api, port: 8080 }                            # no route: keeps running
  cron:  { kind: worker, scale_to_zero: false }               # never sleeps
```

- **Off by default.** Existing manifests keep running as they do: a cold start adds seconds to
  the first request, in-process schedulers and queue consumers stop while asleep, and in-memory
  state (sessions, caches) is lost. An owner turns it on where it saves the most: previews,
  staging, internal tools and rarely used applications.
- **The environment is the unit.** Idle detection, stopping and waking happen per environment:
  the environment sleeps when none of its sleeping components' routes got a request for `idle`,
  and the first request to any of them wakes all of them. Components call each other by name
  inside the environment's network without passing the gateway; waking them together keeps those
  calls working.
- **Which components sleep** (the participants):
  - by default every `api` or `application` component with HTTP routes, no volumes and not
    generated from a resource;
  - `scale_to_zero: true` on a component adds it even with volumes (an explicit choice for
    stateful services; volumes are kept) or without routes (an internal API woken with the
    environment);
  - `scale_to_zero: false` keeps a component running (latency-critical services, WebSockets that
    must not wait, in-process cron).
  - Never: PostgreSQL instances and other components generated from resources, workflows, TCP
    routes (the gateway cannot hold them).
- **Validation:** `idle` within 1 min – 24 h; `scale_to_zero: true` is rejected on workflows; an
  environment with `scale_to_zero` needs at least one routed
  participant (otherwise nothing can wake it); `scale_to_zero` on a component without any
  environment that enables it is allowed (it has no effect).

15 minutes is the default because it is long enough that a person working with an application
does not see a cold start between two clicks, and short enough that a preview opened once a day
costs memory for a quarter of an hour.

### State model

The control plane keeps one row per environment that has scale to zero (`environment_scale`,
migration 0090): `state`, `last_activity_at`, `changed_at`, `woken_at`, `cold_starts`,
`last_cold_start_ms`.

```
running ──idle elapsed──▶ stopping ──10 s──▶ idle ──wake──▶ starting ──participants ready──▶ running
   ▲                         │ wake                                    (cold start recorded)
   └─────────────────────────┘
```

- **running:** participants are assigned and in the gateway's pools.
- **stopping:** the participants' pools are published empty (the gateway holds new requests),
  their containers still run for 10 s so requests in flight finish. A wake in this state goes
  straight back to `running` without touching the runner.
- **idle:** the participants are left out of the runner's assignment, so the runner removes their
  containers. Volumes and the environment's network stay (below).
- **starting:** the participants are assigned again; the environment is `running` once every
  participant has a ready container, and the time since the wake is the cold-start latency.

Only one control-plane instance needs to act: the state lives in the database and every transition
is a conditional update from the expected state.

### Who decides and who stops

- **Gateways measure, the control plane decides.** A gateway only sees its own traffic, and an
  installation can have several. Each gateway marks the pools of participants as `wake` pools
  (from the snapshot), records the last request and the requests in flight per such pool, and
  reports them to the control plane every 30 s (`Sync.Activity`). A pool with a request waiting
  for its answer or an open WebSocket counts as active at every report, so an open WebSocket keeps
  the environment awake (a response body still streaming after its head does not).
- The control plane's hosting loop (every 2 s) moves `running` environments whose newest activity
  (or whose last state change, after a wake or deployment) is older than `idle` to `stopping`, and
  `stopping` ones after 10 s to `idle`.
- **The runner stops by reconciling.** Sleeping reuses the existing assignment: the participants'
  workloads are left out of the environment's workloads, waking puts them back. No new runner
  RPC, and runners of every version can run sleeping environments. Removed instead of stopped:
  the next start is a fresh container of the same image (already on the host), so nothing written
  inside a container survives sleep, as with a new deployment; the runner's logs of the previous
  run are gone with it.
- The environment's network and its bindings stay while it sleeps: the control plane keeps a
  sleeping environment in the runner's bindings set, and the runner does not remove networks of
  environments in that set. The bindings proxy stays attached, so bindings resolve the moment a
  woken container starts (ADR-0083).

### The gateway holds requests during a cold start

- A route of a participant keeps its pool in the snapshot with `wake: true`; such a pool may have
  no targets (otherwise a pool needs at least one).
- A request that passed the route's checks (firewall, authentication, rate limits) and finds its
  wake pool empty is held:
  - the gateway asks the control plane to start the environment (`Sync.Wake` with the pool name),
    once per pool while a wake is pending, again after 5 s if nothing changed;
  - it waits for a snapshot in which the pool has targets, then sends the request to the new pool;
  - at most 64 requests per pool and 1024 per gateway wait; the request is not read while it
    waits;
  - after 30 s, or when the queue is full, the gateway answers `503` with `Retry-After: 5` and the
    code `cold_start_timeout` or `cold_start_full`.
- Blocked or unauthenticated requests never wake an environment; a request that can't reach any
  route answers as before.

### Wake path

1. Gateway → control plane: `Sync.Wake(pool)` (authenticated node). The control plane resolves
   the pool name to its application environment among live deployments and accepts only pools of
   participants.
2. Control plane: `idle → starting` (or `stopping → running`), records `woken_at`, assigns the
   environment's full workloads to its runner and notifies the runner hub; the runner's watch
   stream delivers the new assignment at once.
3. Runner: creates the containers (image cached), probes a starting container's readiness every
   250 ms instead of waiting for the next 10 s pass, and reports as soon as one passes.
4. Control plane: a runner report wakes the hosting loop, which publishes the pool with its new
   targets; the gateway's subscription delivers the snapshot and the held requests go out.

Expected latency with images on the host: container start 0.3–1 s plus the application's own
start, plus well under a second for the control-plane round trips. Runners before agent 0.1.5
probe and report only every 10 s, so their cold starts take 10–20 s longer.

### Health checks, deployments, bindings, schedules

- **Health checks:** the runner's readiness check decides when a woken container gets traffic,
  as for a rollout. A participant that never becomes ready keeps the environment `starting`;
  held requests time out with `503`, and the console shows the failing container as for a
  deployment. Gateway pools of applications have no health check of their own (unchanged).
- **Deployments:** a rollout always runs every component (it must prove the new version
  starts). While a deployment of the environment is active the environment counts as `running`;
  when it is live the idle period starts again. Deploying a sleeping environment therefore wakes
  it, and a failed rollout restores the previous version awake.
- **Bindings:** data services do not sleep: SQLite databases and buckets live on their nodes,
  PostgreSQL instances of the environment keep running (they are never participants), and the
  bindings proxy stays attached to the sleeping environment's network.
- **Cron and workflows:** a sleeping environment runs nothing on a schedule. Workflow components
  cannot be deployed yet; when they can (M23, workflows and cron on demand), a schedule starts
  its own run and needs no environment to be awake. Until then, a component with an in-process
  scheduler or a queue consumer keeps `scale_to_zero: false` or stays out by having no routes.
  Waking an environment on a schedule is left for later.

### Metrics and visibility

- Gateway (Prometheus): `opngw_cold_start_requests_total{pool,outcome}` with `ready`, `timeout`,
  `full`, and `opngw_cold_start_wait_seconds{pool}` (how long held requests waited).
- Control plane: `cold_starts` and `last_cold_start_ms` per environment, with the state and the
  last activity, in `GET /api/v1/tenants/{tenant}/applications/{id}/scale` (for the console).
- The control plane logs every transition (`environment asleep`, `environment woken`, `cold start
  finished in … ms`).

### Measured on a real runner

`scripts/e2e-devhost.sh` (2026-12-03; Docker 29 on Debian 13, x86_64, 2 CPUs, 2 GB, inside an LXC
container; control, gateway, runner and bindings proxy from the repository's compose file): an
application (Python HTTP server, image already on the host, readiness check `GET /`) with
`scale_to_zero: { idle: 1m }`, put to sleep and woken by one HTTPS request through the gateway's
public port, ten times in a row.

| | p50 | p95 | range |
|---|---|---|---|
| Client's wait for the held request (gateway hold, wake, start, answer) | 588 ms | 632 ms | 529–632 ms |
| Control plane's `last_cold_start_ms` (wake to all participants ready) | 579 ms | 624 ms | 521–624 ms |

- Every held request was answered `200`; none waited for the 30 s limit.
- Where the time goes (one run, from the logs): `Sync.Wake` to the runner's new assignment 8 ms,
  container create and start 240 ms, the next fast pass with a passing readiness check, the report
  and the hosting loop about 300 ms, the gateway's snapshot and the request about 10 ms.
- The environment was `idle` 72 s after its last request every time: 60 s of idle period, 10 s
  in `stopping`, and the hosting loop's tick.
- Before agent fa1b151 every cold start took 10.3 s: the pass that created the woken container
  saw no starting container yet and the runner waited a whole tick (10 s) before probing it. The
  pass after creating containers now follows after 250 ms.
- **Isolates** (ADR-0086, a `kind: isolate` component in a workerd host, same host and method,
  2026-12-04): p50 1050 ms, p95 1127 ms for the client; a new generation of the tenant's host
  takes about 0.74 s of it (10.8 s before agent 18e9fa6, which made the pass after starting a
  generation fast as well). ADR-0086's addendum "Warm isolate hosts" keeps sleeping isolates
  loaded in their tenant's host, unrouted, so waking one needs neither Docker nor a runner round
  trip; the host stops after all its isolates slept for the runner's host idle time. Measured
  the same way (2026-12-04): **isolate p50 13 ms, p95 16 ms** (control plane 1 ms) on a warm host,
  989 ms once the host has stopped; containers in the same run p50 614 ms, p95 694 ms.
- **Bindings across sleep and wake:** an environment with SQLite, a bucket and a standalone
  PostgreSQL database slept, the bindings proxy container was recreated meanwhile (the runner
  attached it again to the sleeping environment's network at once), and after the wake every
  binding answered (SDK RPC, 20 pooled PostgreSQL sessions on 10 server connections).

## Consequences

- Idle previews and rarely used applications cost no container memory; their PostgreSQL
  instances and bindings still do.
- The first request after a sleep waits for a cold start (seconds); clients see `503` with
  `Retry-After` only when the application doesn't become ready within 30 s.
- Snapshots change on every sleep and wake; many sleeping environments mean more configuration
  versions (deltas keep them small).
- Gateways and control plane must be of the same version: an older gateway rejects a snapshot with
  an empty pool. Runners of any version work, fast cold starts need agent 0.1.5.
- Not covered: scaling between 1 and `replicas` by load, waking on a schedule, holding TCP
  connections.
- Isolates (workerd) sleep with their environment like containers, but stay loaded in a warm
  host while it sleeps (ADR-0086, addendum "Warm isolate hosts"); their wake still goes through
  the hold, which is then short.
