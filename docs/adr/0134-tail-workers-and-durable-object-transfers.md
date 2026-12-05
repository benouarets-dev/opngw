# ADR-0134: Tail Workers and Durable Object classes moved between applications

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M23 items "Tail Workers (Wrangler `tail_consumers`)" and "Durable Object classes
  moved between applications (Wrangler `transferred_classes` from another Worker)"; ADR-0086
  (isolates on workerd), ADR-0087 (service bindings, invocations), ADR-0091 (Durable Objects),
  ADR-0121 (object storage layout, unique keys), ADR-0122 (Workers projects, A4: both refused);
  Cloudflare's Tail Workers (`developers.cloudflare.com/workers/observability/logs/tail-workers`,
  the `TraceItem` type of `@cloudflare/workers-types`) and Durable Object migrations
  (`transferred_classes`)

## Context

Two Wrangler keys still fail a Workers project with `unsupported_binding` and
`durable_object_migration` (ADR-0122 A4): `tail_consumers`, which names Workers whose `tail()`
handler receives the producer's trace events after every invocation, and a `transferred_classes`
migration whose `from_script` is another Worker, which moves a Durable Object class with its
objects into this Worker.

workerd already runs tail workers itself: a worker's `tails` list names services whose `tail()`
receives `TraceItem`s (checked against workerd 1.20261113.1: logs with level and message,
exceptions with name, message and stack, the outcome, the request and response of a fetch). Every
isolate already has one, `opngw-tail`, which prints logs for the runner (ADR-0086). A tail
consumer, though, is another application, usually in another isolate host and often on another
runner.

## Decision

### 1. Tail Workers

- **Translation.** Each `tail_consumers[]` entry (`service`, optional `environment`; the top
  level's and every environment's, each pair once, at most 8) becomes a `kind: service` resource
  `tail-<service>` targeting the application `service`, component `worker` — an ordinary service
  binding (ADR-0087), so the consumer's `callers` apply and the gateways carry the calls between
  runners. The Worker component gets `OPNGW_TAIL_CONSUMERS` (the resources, comma-separated) and
  `OPNGW_SCRIPT_NAME` (its `name`), two more translated variables. A Worker naming itself, or an
  entry without `service`, is `invalid_config`. `opngw.yaml` authors set the same variables.
- **Runner.** An isolate with tail consumers gets a second tail next to `opngw-tail`: the service
  `opngw-tails-<workload>`, a small worker whose bindings are the consumers' service bindings
  (wrapped like every other binding, through the environment's bindings socket) and whose props
  name the consumers and the script. The consumers' bindings are not in the isolate's `env`, as
  on Cloudflare.
- **Events.** The tail turns workerd's `TraceItem`s into Cloudflare's shape (`scriptName` from
  `OPNGW_SCRIPT_NAME`) and sends them as one JSON array per batch: `POST /.opngw/v1/tail` through
  each consumer's binding. What opngw adds to a request stays out: `x-opngw-` headers are dropped;
  the runner's invocations carry `x-opngw-event` (the runner builds it from the invocation:
  `{cron, scheduledTime}`, `{queue, batchSize}`, `{mailFrom, rcptTo, rawSize}`, `{}`), which
  becomes the event instead of the internal request. `authorization`, `cookie`,
  `proxy-authorization`, `set-cookie` and `x-api-key` read `REDACTED`, as Cloudflare redacts them.
- **Consumer.** The entry module answers `POST /.opngw/v1/tail` from a service call (the proxy's
  `x-opngw-caller`, which public requests never carry) by calling the default export's
  `tail(events, env, ctx)`; 204, or 501 without a `tail` handler.
- **Limits.** Best effort, as on Cloudflare: nothing is queued or retried, a consumer that is down
  loses the batch. A batch over 1 MiB of JSON keeps everything but the logs and diagnostics
  channel events (`truncated: true`). The events of a tail invocation itself are not passed on, so
  two Workers that tail each other cannot loop. RPC calls through a service binding arrive as
  their request (`POST /.opngw/v1/rpc`), not as `{rpcMethod}`; `cpuTime` and `wallTime` are 0 (as
  workerd reports them). `streaming_tail_consumers` keeps `no_effect`.

### 2. Durable Object classes moved between applications

See below (added with the implementation).

## Consequences

- Workers projects with `tail_consumers` deploy unchanged; their consumers see Cloudflare's event
  shapes, including the scheduled, queue and email invocations the runner makes.
- Tail delivery adds one service call per invocation and consumer; it runs after the response,
  inside the isolate host, and never delays the producer.
- No control plane, proto or SDK change: the translation, the runner's isolate config, the entry
  module and the runner's invocation header carry the feature (opngw-agent 0.1.6).
