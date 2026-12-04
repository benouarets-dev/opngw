# ADR-0087: Workflows and cron on demand, service bindings

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M23 (PLATFORM.md §3.6, §5 item 7); ADR-0052 (manifest, `kind: workflow`),
  ADR-0053 (runners and signed assignments), ADR-0083 (bindings, the bindings proxy, the runner's
  `Queries` stream), ADR-0085 (scale to zero, wake path), ADR-0086 (isolates)

## Context

Cloudflare runs scheduled work and durable workflows without a process waiting for them: a cron
trigger calls the Worker's `scheduled()` handler, and a Workflow's engine keeps every step's
result, retry and sleep, invoking the code only when there is something to do. Workers call each
other through service bindings (`env.API.fetch()`), without a public route.

What opngw has today:

- **`kind: workflow` components** (ADR-0052) with `workflow: { entry, schedules, events, api,
  retries, timeout }`. The manifest parses and validates them, the starters create one (`jobs`),
  but the control plane refuses to deploy them ("workflows cannot be deployed yet"), the
  `python`/`typescript` workflow presets build no image, and nothing schedules, starts or records
  a run. There is no run history.
- **No scheduler.** Applications that need cron run their own in-process scheduler in a `worker`
  component that never sleeps (ADR-0085: such components keep `scale_to_zero: false`).
- **Calls between applications** go through public routes. Components of one environment reach
  each other by name in its network; there is no `kind: service` binding.
- **The building blocks for on-demand work exist:** the wake path of ADR-0085 (an environment
  wakes in about 0.6 s with the image on the host), isolates with millisecond starts (ADR-0086),
  the runner's control stream pattern (`Queries`, ADR-0083), and the bindings proxy with its
  mutual-TLS path through the gateways (ADR-0083).

## Decision

### 1. Invocations: the control plane calls the component through its runner

Cron triggers and workflow steps reach code the same way, for containers and isolates:

- **Runner stream `Invocations`** (like `Queries`): the runner keeps it open; the control plane
  sends `Invocation { id, workload, kind, body, timeout_ms, token }` and the runner answers with
  the call `InvocationResult { id, status, body, error }`. Runners without the stream (agents
  released before it) cannot take invocations: a trigger or workflow on such a runner fails with
  `runner_unsupported` and the deployment says so.
- **The runner sends an HTTP request to the workload's ready instance**, the way the gateway
  would, but never through a route: `POST /.opngw/v1/<kind>` on the container's published
  address, or on the isolate's socket. `kind` is `scheduled` or `workflow`. The body is JSON
  (below), at most 1 MiB in each direction; the answer's status and body go back unchanged.
- **Authentication:** every component with a trigger and every workflow component gets the
  secret variable `OPNGW_INVOCATION_TOKEN` (a generated secret of the environment,
  `opngw-invocation-token`, sealed like any other). The runner sends it as
  `authorization: Bearer <token>`; the SDK's handler compares it in constant time and answers
  `401` otherwise. A request through a public route never carries it, so `/.opngw/` paths stay
  closed to the internet without a gateway rule.
- **Isolates:** the runner adds an entry module in front of the isolate's main module (like the
  bindings module of ADR-0086): `POST /.opngw/v1/scheduled` with the token calls the module's
  `scheduled(controller, env, ctx)` (`controller.cron`, `controller.scheduledTime`), `POST
  /.opngw/v1/workflow` calls its workflow class (below); everything else goes to `fetch`. Code
  written for Workers needs no change for `scheduled`.
- **Containers** answer the same paths; `@opngw/sdk` provides the handler
  (`opngw.handle(request, { scheduled, workflows })` for fetch-style servers, a middleware for
  Express/Hono, and the Go SDK's `http.Handler`).

### 2. Cron triggers

```yaml
components:
  api:
    kind: api
    port: 8080
    triggers:
      cron: ["*/15 * * * *", "0 3 * * *"]  # five fields, UTC
```

- `triggers.cron` on `api`, `application`, `isolate`, `workflow` and `worker` components with an
  HTTP port; at most 8 expressions per component, five fields (minute hour day-of-month month
  day-of-week, with `*`, numbers, lists, ranges and steps; day of week 0 and 7 are Sunday; when
  both day fields are restricted, either matches), evaluated in UTC; one minute is the
  finest schedule. Not on components generated from resources.
- `workflow.schedules` of ADR-0052 is the same thing under its old name and keeps working; a
  component may not use both.
- **Scheduler in the control plane.** The hosting loop (every 2 s) looks at the triggers of every
  live deployment. A fire is due at the start of its minute; it is recorded once in `cron_runs`
  (unique by application, environment, component, expression and minute), so several control
  planes never fire it twice. A fire missed while the control plane was down is caught up only if
  it is less than 5 minutes old (Cloudflare does not catch up either); otherwise the next one
  runs.
- **Delivery:** the scheduler makes the target run (below), sends `POST /.opngw/v1/scheduled`
  with `{"cron": "<expression>", "scheduled_time": <ms since epoch>}`, records the status, the
  duration and up to 4 KiB of the error, and lets the target sleep again. A failed fire is not
  retried; the next fire is the next attempt. The longest run is the component's
  `workflow.timeout` for workflows and 15 minutes otherwise.
- **History:** the 100 newest fires per trigger are kept (`GET …/applications/{id}/triggers`).

### 3. Waking the target and letting it sleep again

Whatever needs a component (a fire or a workflow step) asks for **demand** on it:

- **An awake component** (no scale to zero, or its environment is running) gets the invocation at
  once.
- **A participant of a sleeping environment** wakes the environment through ADR-0085's path
  (`idle → starting`, same assignment). The environment records that the wake was for an
  invocation; when the invocations are done and no gateway request arrived since the wake, it
  goes back to `stopping` after 30 s instead of waiting for its `idle` period. A request in the
  meantime makes it an ordinary wake.
- **`kind: workflow` components never run permanently.** They are part of the deployment (built,
  pinned, checked by the rollout like any component), but the runner's assignment holds them only
  while they have demand: the control plane keeps `component_demand` (application, environment,
  component, until) and adds the workload to the environment's assignment while `until` lies
  ahead. Each invocation extends `until` to its timeout; when it ends, `until` becomes 30 s ahead,
  so the steps of a busy workflow reuse the running container. A workflow with `isolate:` runs in
  the tenant's isolate host and starts in milliseconds; a container workflow costs one cold start
  (about 0.6 s with the image on the host) per burst of work.
- The control plane waits for a ready instance (the runner's report, as for a wake) for up to
  2 minutes before it counts the invocation as failed (`not_ready`).

### 4. Durable workflows

```yaml
components:
  checkout:
    kind: workflow
    build: { context: ., dockerfile: Dockerfile }
    port: 8080                       # or isolate: { main: index.js, compatibility_date: … }
    workflow:
      retries: 3                     # default retry limit of a step (0–10)
      timeout: 10m                   # longest invocation
      api: true                      # instances may be started through the management API
```

A workflow is a `kind: workflow` component; its name is the workflow's name. The engine is in the
control plane and keeps all state; the component is called for each piece of work and holds
nothing between calls, as in Cloudflare Workflows.

- **Instances:** `workflow_instances` (id, application, environment, workflow, status, params,
  output, error, attempt, next_at, waiting_for, lease) with the states `queued`, `running`,
  `sleeping`, `waiting`, `retrying`, `complete`, `errored` and `terminated`;
  `workflow_steps` (instance, sequence, name, status, output, error, attempts, times) and
  `workflow_events` (instance, type, payload, times).
- **One call = replay plus new work.** The engine sends `POST /.opngw/v1/workflow`:

  ```json
  {"version": 1, "workflow": "checkout",
   "instance": {"id": "…", "params": {…}, "created_at": "…"},
   "steps": {"reserve": {"output": {…}}, "pay": {"error": "card declined", "attempts": 2}}}
  ```

  The SDK runs the workflow's `run(event, step)` from the start: `step.do(name, fn)` returns the
  recorded output of a finished step without calling `fn`, and runs `fn` for the first step that
  has none. The component answers with the steps it finished and what comes next:

  ```json
  {"steps": [{"name": "reserve", "output": {…}}],
   "next": {"kind": "sleep", "name": "cool-off", "until": "2026-12-05T10:00:00Z"}}
  ```

  `next.kind` is `continue` (call again at once), `sleep` (`step.sleep`/`sleepUntil`; until at
  most 365 days ahead), `wait` (`step.waitForEvent(name, { type, timeout })`, default timeout
  24 h), `retry` (the step `name` threw: `error`, and the step's own `retries: { limit, delay,
  backoff }` if it set one), `complete` (`output`) or `fail` (a `NonRetryableError`: `error`).
- **Retries and backoff.** A failed step is retried up to its limit (the step's own, else
  `workflow.retries`, default 3) after `delay` (default 10 s, at least 1 s, §8) growing by
  `backoff`: `constant`, `linear` or `exponential` (default; capped at 1 hour). The attempt
  count is the engine's, so a crash in the middle of a step counts as well. A failed call
  (timeout, unreachable runner, status other than 200, an answer that does not parse) is retried
  the same way for the instance; after the limit the instance is `errored`.
- **Sleeps and events cost nothing:** while an instance sleeps or waits, nothing of it runs; the
  engine wakes it at `next_at` or when its event arrives (`steps[name].output` is the event's
  payload; a timeout is `steps[name].error = "timeout"`, which the SDK throws).
- **Concurrency:** one call per instance at a time (a lease of the call's timeout), at most 8
  calls per environment at once; the rest wait in order of `next_at`.
- **Limits:** params, outputs and payloads at most 1 MiB each, at most 1024 steps per instance,
  step names at most 256 characters, unique per instance.
- **API** (below `/api/v1/tenants/{tenant}/applications/{id}/environments/{env}/workflows/{name}`;
  reading needs `config:read`, the rest `config:deploy`; create and terminate are audited):
  `POST …/instances` `{"params"}` → `201` with the instance (only with `workflow.api: true`),
  `GET …/instances?status=&offset=&limit=`, `GET …/instances/{instance}` (with its steps),
  `POST …/instances/{instance}/events` `{"type", "payload"}`, `POST …/instances/{instance}/terminate`.
  Cron fires of a workflow component start an instance with
  `{"cron", "scheduled_time"}` as params instead of calling `scheduled`.
- **History:** finished instances and their steps are kept for 30 days.
- Later (M25): starting instances from inside an application (`env.<workflow>.create()` through
  the bindings RPC), events from queues, the console's run history.

### 5. Service bindings between applications

```yaml
resources:
  payments:
    kind: service
    application: billing      # another application of the same tenant
    component: api            # its component with an HTTP port
    environment: production   # optional; default: the caller's environment name
```

- **Reached like the other bindings** (ADR-0083): `http://payments/…` in the environment's
  network resolves to the bindings proxy, and the SDK's `env.payments.fetch(request)` uses the
  RPC endpoint `/v1/service/{name}/{path}` (method, headers and body passed on and streamed; the
  answer comes back unchanged). New RPC kind within v1: `GET /v1/bindings` lists the binding with
  `{"kind": "service"}`.
- **No public hop:** the proxy sends the request over the binding's mutual-TLS connection to the
  gateways' bindings listener (SNI `<name>.binding.opngw`), which passes it to a ready instance of
  the target component (its published address on the runner), as it does for a standalone
  PostgreSQL database. The proxy sets `host: <component>` and `x-opngw-caller: <application
  id>/<environment>` (replacing any such header of the caller), so the target knows who calls.
- **Permission model per tenant:**
  - a service binding names an application **of the same tenant**; the control plane refuses
    anything else at deployment (`422`), and the gateway accepts the binding only for an
    environment identity of that tenant;
  - the target may limit its callers with `components.<c>.callers: [<application>, …]` (default:
    every application of the tenant); a caller not in the list is refused at its deployment;
  - creating or changing the binding needs `config:deploy` on the tenant, as every deployment does;
  - the binding is recorded per environment like the others (`environment_bindings`, kind
    `service`, target `<application id>/<environment>/<component>`).
- **A sleeping target** has no instance: the gateway holds the binding connection as it holds a
  request for a wake pool (ADR-0085, `Sync.Wake` with the target's pool) and passes it on once the
  target is ready, or closes it after 30 s; the proxy answers `503 unavailable` then.
- Isolates get `env.<service>` as a workerd service binding through the environment's socket
  (ADR-0086); service bindings between isolates of one host stay in the socket path for now.

### 6. Migration of what exists

- `kind: workflow` keeps its name and its `workflow:` block. `schedules` means `triggers.cron`;
  `retries` and `timeout` keep their meaning (step retries, longest call); `api` decides whether
  the management API may start instances; `entry` and `events` are accepted and ignored
  (`events` comes with Queues, M24). Stored manifests stay valid.
- Deploying a workflow component now needs a port or `isolate:` (the invocation protocol needs a
  listener); the deployment check says so instead of "cannot be deployed yet". The workflow
  starter gets a Dockerfile build with `port: 8080`.
- The struck M18 item (workflow components as permanent containers) stays struck: there is no
  permanently running workflow container.

### 7. History, retry and the list of cron triggers (addendum, 2026-12-04)

The console's run views needed more than the instance's current state and the fires recorded so
far; added without changing the engine's model:

- **History per instance:** `workflow_history` (migration 0098: instance, `seq`, time, `type`,
  step, JSON `detail`) records what happened, in order: `created` (`by`), every `call`
  (`duration_ms`, `http_status`, `error`), every recorded `step` (`status`, `attempts`, `error`),
  the states a call ends in — `sleeping`, `waiting` (with the step, `next_at`, `event`),
  `retrying` (`next_at`, `attempt`, `error`), `complete`, `errored` (`error`) — and the outside
  actions `event` (`type`), `terminated`, `paused`, `resumed`, `restarted`, `retried`. The store
  writes the entries with the change they describe (the call entry comes from the engine), so
  every path (API, bindings, engine) is covered. The newest 2000 entries per instance are kept;
  they go with the instance (30 days after it ended). `GET …/instances/{instance}/history?limit=
  &cursor=` pages them oldest first (`limit` 1–500, default 100).
- **Retry of an errored instance** (`POST …/instances/{instance}/retry`, audited
  `application.workflow.retry`): the engine's model allows it cleanly because every call replays
  the recorded steps. A retry keeps the finished steps, drops the steps that failed for good
  after the last finished one (the failure that ended the run), clears the error and queues the
  instance with a fresh call budget; the dropped steps run again with fresh attempts, the
  finished ones are not repeated. Steps that failed for good *before* a finished step stay: the
  workflow caught them and went on, and running them again could change the path its later
  steps took. A run that ended with `fail` (the workflow gave up on its own) runs from its
  replayed steps again and decides anew. Only `errored` instances are retried (`409
  not_errored` otherwise); `restart` (ADR-0091) starts any instance over, `terminated` ones
  included. There is no separate "retry one step": the failed step is what a retry runs again.
- **Cron triggers of an environment:** `GET …/environments/{env}/cron` lists the triggers of the
  live version (component, expression, whether the component is a workflow), the next minute
  each fires (computed from the expression, UTC, up to eight years ahead; `null` for an
  expression that never fires such as `0 0 30 2 *`) and its newest recorded fire. The
  application-wide `GET …/applications/{id}/triggers` stays the list of fires.

### 8. Limits the engine enforces (addendum, 2026-12-04)

Found on the dev host: a component that answered `retry` again for a step whose retries were used
up (instead of throwing the recorded error) was queued again at once, each time: 5,628 calls in
4 minutes, and the instance never ended. The engine trusted the component to stop. Now the control
plane is the authority on retries and calls; a component — or an SDK with a bug — can never make it
loop:

- **The engine counts the attempts.** `workflow_steps.attempts` is the engine's count; an answer
  only says that the step threw and what its `retries` are. The limit is the step's own
  `retries.limit`, else `workflow.retries` (default 3, 0–10), and never more than **100**
  (`MAX_STEP_RETRIES`), whatever the step asks for: a step has at most 1 + limit attempts.
- **A failed step after its last attempt** is recorded as failed for good with its error, and the
  next call follows at once so that the SDK throws the error at the step's place (unchanged: the
  workflow may catch it and go on, or the run ends with `fail`). That call is the only thing that
  follows a failed step at once.
- **`retry` for a step that failed for good ends the instance**: `errored` with the error
  `retries_exhausted: step "<name>" failed for good after <n> attempts and was answered with retry
  again: <error>`, whatever limit the answer carries. The retry of an errored instance (§7) runs
  the step again with fresh attempts. A `retry` for a step that finished is a protocol error and
  ends the instance as well.
- **A retry is never immediate.** The delay is the step's `delay_ms` (default 10 s) grown by its
  `backoff`, at least **1 s** (`MIN_RETRY_DELAY`; a delay of 0, or below a second, becomes 1 s, and
  backoffs grow from there: exponential 1 s, 2 s, 4 s, …) and at most 1 hour. Failed calls keep
  their 10 s exponential backoff. A `continue` that finished no step made no progress: the next
  call waits 1 s instead of following at once (the SDKs never answer it, they always finish a
  step before they answer `continue`).
- **At most 10,000 calls per instance** (`MAX_INSTANCE_CALLS`): `workflow_instances.calls`
  (migration 0131) counts every call; an instance that was called 10,000 times ends `errored` with
  `invocation_limit: the instance was called 10000 times, …` instead of an 10,001st call. Ordinary
  workflows stay far below it (1024 steps that all use up the default 3 retries need about
  5,100 calls, plus one per sleep or wait). Restart and retry start the count again (the "fresh call budget"
  of §7). The instance API shows `calls`.
- **History** (§7): a `retrying` entry names the step and carries `attempts`, `limit` and the
  chosen `delay_ms` next to `next_at` and `error`; the `errored` entry of a limit carries `code`
  (`retries_exhausted` with the step and `attempts`, `invocation_limit` with `calls` and `limit`).
- The limits are constants, not settings: they bound mistakes, not workloads. Should a real
  workflow need more calls, the limit becomes a `workflow:` setting with this as its ceiling.

The TypeScript and Go SDKs (`@opngw/sdk` `runWorkflow`, Go `RunWorkflow`) answer `retry` only for
a step that threw in the same call; a recorded error is thrown at the step's place
(`WorkflowStepError` / `*StepError`) and never retried, and an error out of `run` answers `fail`.
Their local test engines follow the same limits.

## Consequences

- Scheduled and durable work runs without a process waiting for it; an environment with scale to
  zero wakes for a fire and sleeps again after it.
- Applications must use the SDK's handler (or answer `/.opngw/v1/…` themselves with the token
  check) to receive fires and workflow calls; isolates' `scheduled` works unchanged.
- The control plane carries the workflow state: its database grows with instances and steps
  (bounded by the limits and the 30-day history).
- Runners need the `Invocations` stream (the next agent release); older runners keep running
  everything else.
- Applications of one tenant can call each other without a public route; across tenants they
  still need routes.
