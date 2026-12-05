# ADR-0136: Pipelines and Containers for Workers projects

- **Status:** proposed (designed; not implemented)
- **Date:** 2026-12-05
- **Context:** M23 items "Pipelines (Wrangler `pipelines`, Basin-like)" and "Cloudflare
  Containers (Wrangler `containers`)"; ADR-0090 (queues: batches, retries, `max_wait`), ADR-0091
  and ADR-0121 (Durable Objects, class hosts of container components), ADR-0085 (scale to zero),
  ADR-0122 (Workers projects, A4: both refused), ADR-0135 (runtime bindings the runner provides);
  Cloudflare Pipelines (streams, sinks into R2 as JSON, Parquet or Iceberg tables) and Cloudflare
  Containers (`@cloudflare/containers`, `ctx.container`, `containers[]` in Wrangler)

## Context

Both are still refused with `unsupported_binding`. Neither needs a new kind of service: opngw
already has durable queues with batching (ADR-0090), buckets, Durable Objects and class hosts
that run a container per Durable Object class (ADR-0121). What is missing is the mapping.

## Decision

### 1. Pipelines: a queue that writes its batches into a bucket

- **Translation.** `pipelines: [{ binding, pipeline }]` becomes, per pipeline, a `kind: queue`
  resource `pipeline-<pipeline>` (hidden binding `__pipeline_<binding>`) consumed by the Worker
  itself (`triggers.queues`: `batch_size` 100, `max_wait` 30 s, `retries` 5), and one `kind:
  bucket` resource `pipelines` shared by every pipeline of the project (hidden binding
  `__pipelines`). `OPNGW_PIPELINES = {"<binding>": {"queue", "pipeline"}}`.
- **Write path.** The entry module gives the Worker `env.<binding>.send(records)` (an array of
  JSON-serialisable objects, at most 1 MiB per call as Cloudflare's stream limit), which sends
  them as one queue message per record (`sendBatch`), so a returned promise means durable, as on
  Cloudflare.
- **Sink.** The entry module intercepts queue batches of `pipeline-*` queues before the Worker's
  own `queue()` handler and writes each batch as one object
  `<pipeline>/dt=YYYY-MM-DD/hr=HH/<first message time>-<batch id>.json.gz` (newline-delimited
  JSON, gzip by `CompressionStream`) into the `pipelines` bucket; a failed write retries the
  batch (the queue's retries, then its dead-letter queue). Hive-style partitions make the files
  readable by DuckDB, Spark or Trino as they are.
- **Scope kept sane.** No Iceberg catalog and no Parquet in the first version (Cloudflare's JSON
  sink is the model); no SQL transformations; no HTTP ingest endpoint (a Worker route does it in
  a few lines). Parquet and an Iceberg REST catalog on top of the same layout are the follow-up
  (the files and partitions stay).

### 2. Containers: Durable Object classes whose instances are containers

- **Translation.** `containers: [{ class_name, image, max_instances, instance_type, … }]` plus
  the Durable Object binding of `class_name` become a container component `container-<class>`
  (image: the Dockerfile Wrangler names, built by opngw's build like any component; the port
  from the class's `defaultPort`, read at run time) whose Durable Object namespace is the class
  (ADR-0121: the class runs in the Worker's workerd, its container is the instance).
  `instance_type` maps to `resources` (lite: 256 MiB, 1/16 vCPU; basic, standard-1…4 as
  Cloudflare sizes them); `max_instances` caps the instances.
- **Runtime.** `@cloudflare/containers` calls `ctx.container` (`start`, `monitor`, `destroy`,
  `signal`, `getTcpPort(port).fetch()`). workerd implements it against a Docker API
  (`containerEngine`), which a runner must never hand to an isolate host. Instead the runner
  serves a filtered container API per object host on a Unix socket: it creates only containers
  of the environment's declared images, with the component's limits, on the environment's
  network, labelled to the object (`com.opngw.container=<unique key>/<id>`), and refuses every
  other call. One instance per object id; `sleepAfter` stops it (ADR-0085's idle stop), the next
  request starts it again.
- **Placement.** Instances run on the runner that holds the environment's objects (they are
  pinned there, ADR-0091); `max_instances` and the runner's capacity bound them.

## Consequences

- Pipelines reuse queues and buckets: no new service, at-least-once delivery, a file per batch.
- Containers need the filtered container API in opngw-agent and workerd's container support in
  the pinned workerd; until both exist the key stays refused (ROADMAP M23).
- Neither is implemented by this ADR; the ROADMAP items stay open.
