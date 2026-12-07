# ADR-0136: Pipelines and Containers for Workers projects

- **Status:** accepted (§1 implemented; §2 implemented in part, with registry images only; both as built in their addenda)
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

## Addendum 2026-12-05: pipelines as built

§1 is implemented (opngw-agent 0.1.6 for the runtime), as designed, with these details:

- **Translation.** `pipelines: [{ binding, pipeline }]` (the top level's and every
  environment's; an environment's entry of a binding the top level has is ignored; at most 8):
  the queue resource is `pipeline-<pipeline>` (the pipeline's name or id as a label, at most 54
  characters), its hidden binding `__pipeline_<binding>`; two bindings of one pipeline share it.
  The bucket is `pipelines`, or `pipelines-2`… when the project has a resource of that name. The
  Worker consumes each pipeline queue with `batch_size` 100, `max_wait` 30 s, `retries` 5 and no
  dead-letter queue. `OPNGW_PIPELINES = {"<binding>": {"queue", "resource", "pipeline",
  "bucket"}}` is one more translated variable.
- **Write path.** `send(records)` takes an array of JSON objects (not arrays or other values),
  each at most 128 KiB as JSON (a queue message's limit), at most 1 MiB per call; it sends them
  with `sendBatch` in batches of at most 100 records and 192 KiB, so a call over that is several
  batches: when one fails, the earlier ones stay sent.
- **Sink.** The key is `<pipeline>/dt=YYYY-MM-DD/hr=HH/<first message time ms>-<first message
  id>.json.gz` (UTC), content type `application/gzip`: a retried batch writes the same object
  again, so a failed acknowledgement does not leave a second file. Delivery is at least once
  (a record can be in two files when a batch's messages come back in another batch). Records
  are newline-delimited JSON as sent. The Worker's own `queue()` never sees a pipeline's batch.
- **Not in this version:** Parquet, an Iceberg catalog, SQL (R2 SQL) and transformations;
  Cloudflare's HTTP ingest endpoint and the stream/sink/pipeline objects of the Pipelines API;
  schemas (records are not validated beyond being JSON objects); a dead-letter queue. The files
  are read with the bucket's S3 API (DuckDB, Spark, Trino read the Hive-style partitions).

## Addendum 2026-12-05: containers as built (a part of §2)

§2 is implemented for images from a registry; building an image from the Dockerfile Wrangler
names is not (it needs a second image per Workers project in the build and the deployment).
Where it differs from the design above:

- **Translation.** `containers: [{ class_name, image, instance_type?, max_instances? }]` (the
  top level's and every environment's, a union by class, at most 8) needs `class_name` to be a
  Durable Object class the Worker binds, and `image` to be an image reference
  (`[registry/]name[:tag][@digest]`): a Dockerfile, a build directory, `image_build_context` or
  `image_vars` is `unsupported_binding` (ROADMAP M23). `instance_type` maps to Cloudflare's sizes
  (`lite`/`dev` 256 MiB and 1/16 vCPU, `basic` 1 GiB and 1/4, `standard-1`/`standard` 4 GiB and
  1/2, `standard-2` 6 GiB and 1, `standard-3` 8 GiB and 2, `standard-4` 12 GiB and 4; or
  `{ vcpu, memory_mib }` within those bounds; disk is not limited); `max_instances` is 1–20,
  default 10. No component and no resource: `OPNGW_CONTAINERS = {"<class>": {"image",
  "instance_type", "memory_mib", "cpu_millis", "max_instances"}}` is one more translated
  variable. Rollout, scheduling and observability settings have no effect.
- **Runtime instead of a filtered Docker API.** workerd's own container client is not used (it
  talks to a Docker socket and reaches the containers on published loopback ports, which an
  isolate host in a container cannot). The entry module exports each class as a subclass whose
  objects get `ctx.container` (`running`, `start({env, entrypoint, enableInternet})`,
  `monitor()`, `destroy()`, `signal()`, `getTcpPort(port).fetch()`), so `@cloudflare/containers`
  runs unchanged. Its calls go through a service binding of the isolate to its bindings proxy
  (`OPNGW_CONTAINERS_RPC`, kept out of `env`) as `/v1/containers/{class}/{id}/…`; the proxy
  passes lifecycle calls with the environment to the runner over `containers.sock` in their
  shared directory, and carries port requests itself to the container's address in the
  environment's network (it is attached to every environment network; the runner tells it the
  address).
- **Runner.** One container per object (`opngw-ct-<hash>`, labelled
  `com.opngw.container-instance`), created in the environment's network with the class's memory
  and CPU (capped at 12 GiB and 4 vCPUs), 1024 PIDs, `no-new-privileges`, no restart, pulled
  when missing (public images or registries the runner's Docker is logged in to). More than
  `max_instances` running objects of a class are refused with Cloudflare's "there is no container
  instance that can be provided to this durable object". `monitor()` resolves when the container
  exits with 0 and rejects with "container exited with unexpected exit code: N" otherwise.
  Instances of an environment that left the runner are removed within a minute, all of them when
  the runner starts. `sleepAfter` is the class's (its alarm calls `destroy()`).
- **Trust.** The class's settings travel with the isolate's call: tenant code could ask for
  other images and sizes, which the manifest lets it do anyway; the runner applies its caps.
- **Not in this version:** images built from a Dockerfile; `enableInternet: false` (refused, a
  container reaches what its environment's network reaches); outbound interception
  (`interceptOutboundHttp…`, `ContainerProxy`); `connect()` to a port; WebSocket upgrades to a
  port; disk limits; placement other than the runner of the environment's objects; container
  metrics and logs in the console.

## Addendum 2026-12-07: container images built from a Dockerfile

The addendum above refused an `image` that is a Dockerfile or a build directory. It is now built
from the repository like the Worker itself, as one more component of the translated manifest:

- **Translation.** An `image` that starts with `.` or `/`, ends with `/`, names a file containing
  `dockerfile` (any case), or comes with `image_build_context` is a build. Paths are relative to
  the Wrangler configuration and stay inside the project (`/…` and `..` are `invalid_config`). A
  file is the Dockerfile; a directory holds a `Dockerfile`. The context is `image_build_context`,
  else the Dockerfile's directory, and the Dockerfile has to lie inside it. `image_vars` become
  build arguments (strings, numbers and booleans); on an image reference they are
  `invalid_config`. Each such class becomes a component `container-<class>` (the class as a
  label, at most 40 characters) of `kind: worker` with `replicas: 0` and
  `build: { context, dockerfile, args }`; its `OPNGW_CONTAINERS` entry has the image
  `${OPNGW_IMAGE_container-<class>}`. A component of that name already in the translation is
  `invalid_config`. The generated Dockerfiles stay the Worker's and its workflows' only.
- **Manifest.** Two general additions carry it. A `kind: worker` may have `replicas: 0`: it is
  built (or pulled) with the deployment but never started; any other kind still needs 1–100
  replicas, and an environment's override cannot set 0. `${OPNGW_IMAGE_<component>}` in a
  variable is the image the deployment runs for that component of the application, pinned by
  digest as the runner pulls it; a name that is not a component of the manifest is an error.
- **Deployment.** Nothing new: every `build:` component without an image is built from the
  application's repository and branch, and the workloads expand the placeholder with the built
  image (`<pull registry>/…@sha256:…`). A worker without replicas gets no workload.
- **Runner (opngw-agent).** The container runner pulls with the runner's registry logins
  (`--registry-auth`), as workloads do: a built image lies in opngw's private registry.
- **Not covered.** A configuration a cf CLI project's build writes (`cloudflare.config.ts`) is
  only known after the builds: a container built from a Dockerfile there fails the deployment
  with a message asking for an image reference. Wrangler's `image` as a bare directory name
  without `./` reads as an image reference.

## Consequences

- Pipelines reuse queues and buckets: no new service, at-least-once delivery, a file per batch.
- Containers need the filtered container API in opngw-agent and workerd's container support in
  the pinned workerd; until both exist the key stays refused (ROADMAP M23).
- Pipelines are implemented (addendum); containers run from registry images (addendum) and from
  images built from a Dockerfile (addendum 2026-12-07).
