# ADR-0090: KV and Queues

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M24 (PLATFORM.md §4, §4.2: pgmq is Queues); ADR-0064–0067 (SQLite databases,
  database nodes, continuous backups), ADR-0083 (bindings, the bindings proxy, RPC v1),
  ADR-0085 (scale to zero, wake path), ADR-0086 (isolates), ADR-0087 (invocations, cron, the
  `Invocations` stream)

## Context

Workers KV and Cloudflare Queues give a Worker configuration, sessions and background jobs
without running an extra service: `env.CACHE.get/put/delete/list` and `env.JOBS.send()`, with a
`queue(batch, env, ctx)` handler that the platform calls when messages are there. opngw has the
pieces underneath:

- **Database nodes** (ADR-0065) hold SQLite files with a query API; a database costs a file, not
  a process; every database has continuous backups and point-in-time restore (ADR-0067), a size
  limit and its own tokens; the control plane can query every database with its own editor token
  (ADR-0083).
- **The bindings proxy** (ADR-0083) already translates the SDK's RPC into the database node's
  query API for SQLite bindings, over mutual TLS through the gateways' bindings listener.
- **Invocations** (ADR-0087) let the control plane call a component through its runner, waking a
  sleeping environment or an on-demand component first and letting it sleep again afterwards.

Applications that need a key-value store or a job queue today run Redis, a worker that polls a
table, or both.

## Decision

### 1. Storage: SQLite on the database nodes

Both products are SQLite databases on the database nodes, created and tokened like a manifest's
`kind: sqlite` resource (ADR-0066), but reachable only through their binding's RPC (no native
protocol, no provided variables):

- **A KV namespace is one database** (`<application>-<environment>-<resource>`, kind `kv`,
  1 GiB like SQLite resources). Its own file gives each namespace its own size limit, backup,
  restore and token, and keeps a busy namespace from slowing another one.
- **The queues of an environment share one database** (`<application>-<environment>-queues`,
  kind `queues`, 1 GiB). Queues of one environment belong to one application; one database lets
  the control plane read the state of every queue of an environment in one request, and moves a
  dead message to its dead-letter queue in one transaction.
- **Why not the storage nodes:** objects have no atomic read-modify-write besides conditional
  puts, no listing order beyond keys and no cheap leases; a queue on them would need its own
  index. **Why not the control plane's database:** messages and values are application data; they
  would load the control plane, its backups and its exports with every write of every
  application. SQLite on a database node has single-writer transactions (leases and acks are
  atomic), ordered indexes (list by prefix, delivery order), backups, and the isolation of
  ADR-0083's §"Isolation of databases" at no extra cost per namespace or queue.
- The databases are tenant databases like any other: `databases.kind` (`sqlite`, `kv`,
  `queues`; migration 0093) tells them apart, the database editor can read them, and deleting the
  application keeps them (ADR-0066). The token is the environment's secret `opngw-kv-<resource>-token`
  (KV) or `opngw-queues-token` (queues); it is never provided to components: only the bindings
  proxy uses it.
- **Schema:** the proxy and the control plane create it on first use
  (`CREATE TABLE IF NOT EXISTS`, once per database and process); a table `opngw_meta` records
  its version (1), since the query API allows no `PRAGMA user_version`.

### 2. KV namespaces

```yaml
resources:
  config: { kind: kv }        # env.config in the SDK
```

- **Table** `kv (key TEXT PRIMARY KEY, value BLOB, metadata TEXT, expiration INTEGER,
  updated_at INTEGER)` with a partial index on `expiration`.
- **Consistency: strong within the installation, eventual only on request.** Every read and
  write goes to the namespace's single database (one writer, WAL): a read after a write sees it,
  on every runner, and `list` sees every key written before it. Workers KV is eventually
  consistent (up to 60 s) because it replicates every namespace to hundreds of locations; opngw
  serves a region from one database node, where a read is one round trip on the private network
  (about 1 ms through the proxy and gateway), so stale reads would buy nothing. Code written for
  Workers KV works unchanged, because strong consistency is a valid behaviour of an eventually
  consistent store.
- **`cacheTtl`** (Workers' option, ≥ 30 s) is honoured as written: the bindings proxy of the
  runner keeps the value (or its absence) for that many seconds. A write through the same proxy
  drops its entry; writes through other runners become visible there after at most `cacheTtl`.
  The cache holds at most 64 MiB per proxy and no value larger than 1 MiB. Without `cacheTtl`
  nothing is cached.
- **Edges and other regions** (M29): reads far away from the database node will come from a
  cache on the edge filled over the sync stream, eventually consistent with `cacheTtl` as the
  bound, like Workers KV. Not before there are such locations.
- **Keys** are 1–512 bytes of UTF-8 (Workers KV's limit), ordered by their bytes in `list`.
  **Values** are bytes, at most **2 MiB** (the database node's 4 MiB request limit with base64;
  Workers KV allows 25 MiB, larger values belong in a bucket). **Metadata** is any JSON value of at
  most 1024 bytes serialized.
- **Expiration:** `expiration` (seconds since the epoch) or `expirationTtl` (seconds), at least
  60 s ahead (Workers KV's rule). Expired keys are invisible to `get` and `list` at once; writes
  delete up to 100 expired keys each, so the file does not keep them.
- **Writes** are last-write-wins per key; there is no rate limit per key (Workers KV allows one
  write per second per key; opngw does not need that rule, but code should not rely on more).
- **Quota:** the namespace's database size (1 GiB by default, `507 full` when reached); the
  number of namespaces is bounded by the manifest's resources. Usage metering comes with M21.

### 3. Queues

```yaml
resources:
  jobs:     { kind: queue, delivery_delay: 0s, retention: 4d }   # both optional
  jobs-dlq: { kind: queue }
components:
  worker:
    kind: worker
    port: 8080                 # or an isolate
    triggers:
      queues:
        - queue: jobs
          batch_size: 10       # 1–100, default 10
          max_wait: 5s         # 0–60 s, default 5 s
          retries: 3           # 0–100, default 3
          retry_delay: 0s      # 0–12 h, default 0
          dead_letter: jobs-dlq
          concurrency: 1       # 1–10, default 1
```

- **Producers** are the components of the environment: a `kind: queue` resource is a binding
  (`env.jobs.send(body)`). A queue has at most one consumer (Cloudflare's rule), a component of
  the same manifest (`triggers.queues`, also written `triggers.queues: [jobs]` with the
  defaults); `dead_letter` names another queue of the manifest, not the queue itself.
- **Table** `messages (seq INTEGER PRIMARY KEY, queue TEXT, id TEXT UNIQUE, body
  BLOB, content_type TEXT, attempts INTEGER, enqueued_at INTEGER, visible_at INTEGER, lease TEXT,
  lease_until INTEGER, dead INTEGER)` and `queues (name TEXT PRIMARY KEY, retries, retry_delay_ms,
  delivery_delay_ms, retention_ms, dead_letter)`, which the control plane writes from the live
  deployment, so the proxy knows a queue's settings without asking anyone.
- **Messages** are JSON values, text or bytes (`content_type` `json`, `text`, `bytes`; Workers'
  `v8` structured clone does not exist outside V8 and is refused), at most **128 KiB** each;
  `sendBatch` takes at most 100 messages and 256 KiB together (Cloudflare's limits). A send may
  delay a message (`delaySeconds`, at most 12 h); the queue's `delivery_delay` applies otherwise.
  A send is durable when it returns: it is committed on the database node (and in its backups).
- **Retention:** messages older than `retention` (default 4 days, at most 14 days) are deleted
  whether delivered or not.

#### Delivery to the consumer (push)

The **dispatcher** in the control plane's hosting loop (every 2 s) looks at every environment of
a live deployment that has queues:

1. One request to the environment's queue database: write the settings when the deployment
   changed, delete messages past their retention, mark messages `dead` whose lease ran out after
   their last allowed attempt, move dead messages to their dead-letter queue (or delete them
   without one), and read per queue the visible backlog, the time the oldest visible message
   became visible, and the open leases.
2. A queue with a consumer is **due** when its visible backlog reaches `batch_size`, or when its
   oldest visible message has waited `max_wait`; it gets a batch only while it has fewer open
   leases than `concurrency`.
3. **Lease** a batch in one statement: up to `batch_size` visible messages in order of `seq`, at
   most 640 KiB of bodies (at least one message), with a random lease, `attempts + 1` and
   `lease_until` = now + the call's limit (15 minutes, plus the 2 minutes a call may wait for a
   ready instance, plus 30 s). The concurrency check is part of the same statement, so several
   control planes never exceed it.
4. **Call** the consumer through ADR-0087's invocation path (`invoke::call`: demand for an
   on-demand component, a wake for a sleeping environment, the ready wait, the runner's
   `Invocations` stream): `POST /.opngw/v1/queue`

   ```json
   {"version": 1, "queue": "jobs",
    "messages": [{"id": "…", "timestamp": 1764842400000, "attempts": 1,
                  "content_type": "json", "body": {…}}]}
   ```

   (`body`: the JSON value, the text, or base64 for `bytes`). The consumer answers `200
   {"ack": ["<id>", …], "retry": [{"id", "delay_seconds"}]}`; ids in neither list are
   acknowledged (Cloudflare's rule: a handler that returns acknowledges what it did not retry).
   Any other answer — an error status, a timeout, no ready instance — retries the whole batch.
5. **Settle:** acknowledged messages are deleted; retried ones lose their lease and become
   visible after their delay (`delay_seconds`, else `retry_delay`). A message retried after
   `retries + 1` attempts is dead: it moves to the dead-letter queue (`attempts` reset, the same
   id) or is deleted. Every batch is recorded in the control plane (`queue_deliveries`,
   migration 0094: queue, time, messages, acked, retried, dead, status, duration, error ≤ 4 KiB;
   the 100 newest per queue).

- **Busy queues:** a delivery task keeps leasing and delivering while batches are due (for up
  to 5 minutes), so a busy queue is not paced by the 2 s pass; the next pass starts a new task.
- **At least once.** A message is deleted only after its consumer acknowledged it. A control
  plane that stops during a call leaves the lease to run out; the message is delivered again and
  the interrupted attempt counts.
- **Ordering:** messages are leased in the order they were sent among those visible, so with
  `concurrency: 1` and no retries or delays a consumer sees them in order. With retries, delays or
  concurrency there is no ordering guarantee (as on Cloudflare).
- **On demand.** A consumer in an environment with scale to zero wakes for a batch and sleeps 30 s
  after the last one (ADR-0087 §3); an isolate consumer runs in its tenant's isolate host and
  starts in milliseconds. Nothing waits for messages while a queue is empty.
- **Cost of the dispatcher:** one request to the database node per environment with queues every
  2 s, plus one per batch. A send also pushes a signal (addendum "Queue sends push").
- **Isolates and containers:** the isolate entry module (ADR-0087) calls the main module's
  `queue(batch, env, ctx)`; containers use the SDK's handler (`opngw.handle(request, { queue })`,
  the Go SDK's `http.Handler`), which checks `OPNGW_INVOCATION_TOKEN` like the other invocations.
  Components with `triggers.queues` receive that token.

#### Pull consumers

A component may instead pull from a queue it binds, for long-running workers (Cloudflare's HTTP
pull consumers): `pull` leases up to 100 visible messages for a visibility timeout (default 30 s,
at most 12 h) and returns each with a `lease_id`; `ack` deletes, `retry` makes visible again
(with a delay), and the queue's `retries` and dead-letter queue apply as for pushed batches. A
queue with a push consumer can still be pulled; both lease from the same messages.

### 4. Bindings RPC (v1 additions)

New kinds of ADR-0083's endpoint, additions within v1. `GET /v1/bindings` and
`OPNGW_BINDINGS` list them as `{"kind": "kv"}` and `{"kind": "queue"}`.

- **KV** (`{name}` the binding; `{key}` the rest of the path, percent-encoded, the whole rest
  decoded):
  - `GET /v1/kv/{name}/values/{key}?cache_ttl=` → `200` with the value as the body
    (`application/octet-stream`), `x-opngw-kv-metadata` (the metadata's JSON, percent-encoded as
    UTF-8) and `x-opngw-kv-expiration` (seconds) when set; `404 key_not_found`.
  - `PUT /v1/kv/{name}/values/{key}?expiration=&expiration_ttl=` with the value as the body and
    optional `x-opngw-kv-metadata` → `204`.
  - `DELETE /v1/kv/{name}/values/{key}` → `204`, also for a missing key.
  - `GET /v1/kv/{name}/keys?prefix=&cursor=&limit=` (limit 1–1000, default 1000) →
    `{"keys": [{"name", "expiration"?, "metadata"?}], "list_complete", "cursor"}`; `cursor` is
    `null` when the list is complete.
- **Queues:**
  - `POST /v1/queue/{name}/messages` with `{"messages": [{"body", "content_type",
    "delay_seconds"?}]}` (1–100) → `200 {"ids": ["…"]}`.
  - `POST /v1/queue/{name}/pull` with `{"batch_size"?, "visibility_timeout_ms"?}` →
    `{"messages": [{"id", "lease_id", "timestamp", "attempts", "content_type", "body"}]}`.
  - `POST /v1/queue/{name}/ack` with `{"acks": ["<lease_id>"], "retries": [{"lease_id",
    "delay_seconds"?}]}` → `{"acked", "retried"}`; a lease that ran out is skipped.
- **Errors:** as ADR-0083, plus `404 key_not_found`, `413 too_large` (key, value, metadata,
  message or batch beyond its limit), `400 invalid` (an expiration less than 60 s ahead, an
  unknown content type), and the database node's `507 full`.

### 5. SDKs

- **TypeScript** follows Workers: `env.config.get(key, "text" | "json" | "arrayBuffer" |
  "stream" | { type, cacheTtl })`, `getWithMetadata`, `put(key, value, { expiration,
  expirationTtl, metadata })`, `delete`, `list({ prefix, limit, cursor })`;
  `env.jobs.send(body, { contentType, delaySeconds })`, `sendBatch([{ body, contentType,
  delaySeconds }], { delaySeconds })`, `pull()`/`ack()`; the consumer `queue(batch, env, ctx)` gets
  a `MessageBatch` (`queue`, `messages` with `id`, `timestamp`, `body`, `attempts`, `ack()`,
  `retry({ delaySeconds })`, and `ackAll()`, `retryAll()`).
- **Go:** `Env.KV(name)` with `Get`, `GetWithMetadata`, `Put` (`PutOptions`), `Delete`, `List`;
  `Env.Queue(name)` with `Send`, `SendBatch`, `Pull`, `Ack`; the invocation handler takes
  `Queue func(context.Context, *MessageBatch) error`.
- The isolates' bindings module gains the entrypoints `kv` and `queue`.

### 6. Control plane API and console

Below `/api/v1/tenants/{tenant}/applications/{id}/environments/{env}`; reading needs
`config:read`, writing `config:deploy`, writes are audited:

- `GET …/kv` → the namespaces with their database; `GET …/kv/{name}/keys?prefix=&cursor=&limit=`,
  `GET|PUT|DELETE …/kv/{name}/values/{key}` (value as UTF-8 text or base64, metadata,
  expiration) — the console's KV browser.
- `GET …/queues` → per queue: consumer settings, backlog, delayed, in flight, dead-lettered
  totals, age of the oldest message, bytes; `GET …/queues/{name}` (one queue);
  `GET …/queues/{name}/deliveries?limit=&cursor=`; `GET …/queues/{name}/messages?limit=&cursor=`
  (peek without a lease); `POST …/queues/{name}/messages` (send from the console),
  `POST …/queues/{name}/purge`, `POST …/queues/{name}/redrive` (see the addendum below).
- The console pages (KV browser, queue list with depth and failures) are built on these by the
  console work; the API is enough to use them from the CLI.

### 7. Migrations

- **0093:** `databases.kind`; `environment_bindings.kind` takes `kv` and `queue` (rebuilt as in
  0092).
- **0094:** `queue_deliveries`.

### Verified on a real Docker host

`scripts/e2e-devhost.sh` step `kvq` (2026-12-04; the dev host of ADR-0083: Docker 29 on Debian
13, x86_64, 2 CPUs, 2 GB; control 370f5a2, agent 22efbb9 reporting 0.1.5):

- **Container, bindings RPC in a real environment network** (`sdk`, Python standard library):
  KV put with metadata and expiration, get, list by prefix, delete, then `404 key_not_found`;
  queue send of two messages (JSON and text), pull, ack (`{"acked": 2}`).
- **Isolate `jobs`** (workerd, the SDK's bindings module): `env.config` put/getWithMetadata/
  list/delete; `env.jobs.sendBatch` of three messages from its fetch handler; its own `queue()`
  handler consumed them and wrote them to KV: all three seen **3.0 s** after the send (the 2 s
  pass plus `max_wait: 1s`).
- **Consumer woken on demand:** after the environment had slept (scale to zero, idle 1 m), three
  messages sent through the management API woke it (`cold_starts` 0 → 1, 3 ms with the warm
  isolate host) and were delivered and acknowledged **3.0 s** after the send; the queue was empty
  afterwards and both batches were recorded (3 messages, 3 acknowledged, status 200, 12–23 ms).
- The whole run (with the earlier steps and the cold starts) stayed green; the host used 363 MiB
  of 2 GiB afterwards, the bindings proxy 7 MiB, the control plane 41 MiB.

### API gaps closed (addendum, 2026-12-04)

The console work found gaps in §6; closed without a migration:

- **One queue:** `GET …/queues/{name}` answers the same view as an entry of `GET …/queues`.
- **Paging:** `GET …/queues/{name}/messages` and `…/deliveries` take `limit` (1–100, default 50)
  and `cursor`, and answer `cursor` (`null` on the last page), as the KV key list does. The cursor
  is opaque (base64url of the message's `seq`, or of the delivery's id); messages page in the
  order they were sent, deliveries newest first. The control plane still keeps the 100 newest
  deliveries per queue.
- **Redrive:** `POST …/queues/{name}/redrive` with `{"ids"?: […]}` (1–1000 message ids) moves
  messages of the dead-letter queue of `{name}`'s consumer back to `{name}`, in one statement:
  visible at once, `attempts` 0, lease cleared; messages the dead-letter queue's own consumer has
  in flight stay. Without `ids` every message moves. A message does not record the queue it came
  from, so when several queues share a dead-letter queue, a redrive without `ids` is refused
  (`409 shared_dead_letter`); a queue whose consumer has no dead-letter queue answers
  `409 no_dead_letter`. A redriven message keeps its id and its send time, so the queue's
  retention counts from the original send. Audited as `application.queue.redrive`.
- **KV expiration:** a put through the API takes `expiration` (seconds since the epoch) as well as
  `expiration_ttl`, with the bindings RPC's rules (at least 60 s ahead, not both); a read answers
  `expiration`. The bindings RPC and both SDKs had it already; their contract tests now cover it.
- **Push instead of waiting for the pass:** see "Queue sends push" below.
- **OpenAPI:** the KV key page is the schema `KvKeyPage`; it had the same name as the storage
  access keys' `KeyPage`, and the generated document kept only one of them.

### Queue sends push (addendum, 2026-12-04)

The 2 s pass put up to 2 s (plus `max_wait`) between a send and its delivery, and polled every
environment with queues even when nothing was sent. A send now tells the dispatcher:

- **From the bindings proxy:** after a successful `POST /v1/queue/{name}/messages`, the proxy
  sends a datagram `{"environment": "<application>/<environment>", "queue"}` to
  `queue-signal.sock` in the directory it shares with its runner (`--bindings-dir`, where the
  isolates' sockets already are). The runner gathers what arrives within 10 ms and passes it on
  per environment with the new unary `Runner/QueueSent {application, environment, queues}` over
  its authenticated connection. The proxy never waits for this: a missing socket (an older
  runner) or a lost datagram only costs latency.
- **From the control plane itself:** the API's send and redrive signal in the process.
- **Dispatcher:** signals collect per control plane (`RunnerHub.queues`); a listener (started by
  the first pass) runs the same per-environment pass at once — upkeep, state, delivery tasks for
  due batches — one at a time per environment (a signal during a pass runs it once more). A
  runner's signal counts only for an environment whose live deployment is on that runner. A
  queue with messages that waits for `max_wait` gets a wake-up for the moment its oldest message
  has waited long enough, so a batch goes out when it is due, not at the next pass.
- **Fallback:** the 2 s pass stays as it was (delays, retries with a delay, lost signals, older
  runners and proxies). An older control plane answers `Unimplemented`; the runner then drops
  signals for 5 minutes.
- **Not pushed:** messages that become visible later (a send's delay, a retry's delay) and pull
  consumers' retries are found by the pass.
- **Measured** (`scripts/e2e-devhost.sh` step `kvq` on the same dev host, 2026-12-04; control
  93417a7, agent 22d9620 reporting 0.1.5; the driver now looks every 0.1 s instead of 0.5 s):
  three messages from the isolate's `sendBatch` (`max_wait: 1s`) were consumed **1.04 s** after
  the send (before: 3.0 s); three messages sent through the API to the sleeping environment woke
  it (cold start 2 ms) and were consumed **1.04 s** after the send (before: 3.0 s). With
  `max_wait: 1s` that is the wait itself plus the call: a batch now goes out when it is due. The
  awake case does not prove the proxy's signal on its own (a pass that falls into the first
  second also sets the wake-up); the gateway test covers the runner's `QueueSent` path.

## Consequences

- Configuration, sessions and background jobs need no extra service: a namespace or a queue costs
  a database file, and consumers run only when there is work.
- KV is stronger than Workers KV (read-your-writes everywhere) until a second region exists;
  applications that pass `cacheTtl` get Workers' trade-off on purpose.
- Values above 2 MiB and messages above 128 KiB do not fit; buckets carry large data.
- Queues add one request per environment with queues every 2 s to the database node and the
  control plane; sends push (addendum above), so the pass could become rarer when that grows.
- Older agents (before this ADR's proxy) answer `404 unknown_call` for the new kinds; consumers
  need the `Invocations` stream (ADR-0087) like cron triggers.
