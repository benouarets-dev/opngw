# ADR-0121: Durable Objects in every language, and every binding in every runtime

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** v0.2.0; ADR-0083 (bindings proxy, RPC v1), ADR-0086 (isolates in workerd),
  ADR-0087 (invocations, service bindings, workflows), ADR-0090 (KV and queues), ADR-0091
  (Durable Objects in workerd, object hosts, an environment pinned to its runner), ADR-0092
  (backups and restore of Durable Objects), ADR-0111 §6 (`email()`); opngw-sdk `parity.toml`

## Context

The SDKs follow one rule: everything one SDK can do, every other language can do as well, always
in the same piece of work (`parity.toml`, checked by the SDK's gate and fatal in its release).
Durable Objects break that rule twice (ADR-0091 §2, §9):

- **Classes** can only be written in JavaScript: they run in workerd. Go, Python, Rust and
  TypeScript on Node in a container cannot define one.
- **Clients** exist only in isolates: a container sees the namespace in `OPNGW_BINDINGS`, and
  every SDK throws `unsupported_in_containers`.

And one binding works only in containers: **PostgreSQL**. An isolate gets the connection values
(`env.db`), but workerd has no route into the environment's network, so no driver can connect.

Requirements (the project owner, verbatim in German, translated): the SDK must work in containers
as well; everything in one SDK is in every other, always; Durable Objects are possible in every
language and every SDK, with the same functions everywhere. Concretely, for TypeScript, Go,
Python and Rust, in both runtimes:

1. a Durable Object **client** everywhere (`idFromName`/`getByName`/`get`, `fetch`, RPC);
2. Durable Object **classes** in every language with the same functions: SQLite-backed storage
   (key-value and `sql.exec`, transactions), alarms, WebSockets with hibernation, RPC and
   `fetch`, `blockConcurrencyWhile` and the input/output gate semantics, one instance per id,
   backups and restore;
3. **PostgreSQL from isolates** through the bindings proxy's pool, with a normal driver over
   workerd's sockets API, like Hyperdrive;
4. a **binding matrix** (binding × runtime × language) without gaps, tested end to end.

What was checked before deciding (workerd 1.20261006.1, darwin, a config like the runner's):

- **Object ids** are reproducible outside workerd: for a namespace with `uniqueKey` *k*,
  `key = SHA-256(k)`, `idFromName(n) = HMAC-SHA-256(key, n)[0..16] ‖
  HMAC-SHA-256(key, HMAC-SHA-256(key, n)[0..16])[0..16]`, as 64 lowercase hex digits
  (`app1-production-C`, `"lobby"` → `4dd2a4f6…4644db`, equal to workerd's). `newUniqueId` is
  16 random bytes with the same second half; `idFromString` checks it.
- **Storage layout** of a SQLite-backed namespace: `<uniqueKey>/<id>.sqlite` (WAL) with the
  key-value API in `_cf_KV (key TEXT PRIMARY KEY, value BLOB) WITHOUT ROWID` (values in V8's
  serialization format) and the object's own tables next to it; alarms in
  `<uniqueKey>/metadata.sqlite`, `_cf_ALARM (actor_id TEXT PRIMARY KEY, scheduled_time INTEGER,
  actor_name TEXT) WITHOUT ROWID`.
- **Hyperdrive in open-source workerd:** a binding `hyperdrive = (designator = <service>,
  database, user, password, scheme = "postgresql")` whose service is `external = (address =
  "unix:<path>", tcp = ())` gives `env.X.connectionString`
  (`postgresql://user:password@<random>.hyperdrive.local:5432/db?sslmode=disable`), `host`,
  `port`, `user`, `password`, `database` and `connect()`; both `connect()` and
  `cloudflare:sockets`' `connect({ hostname: <that host>, port: 5432 })` reached the Unix socket
  (an echo server answered through both). Socket paths must be shorter than `SUN_LEN` (104 bytes
  on macOS, 108 on Linux): the runner's sockets (`/run/opngw-bindings/<tenant>/<network>.sock`)
  are.

## Decision

### 1. Two kinds of object host

A Durable Object namespace is a class of a component. The component's kind decides where its
objects live; nothing else changes for the caller.

- **`kind: isolate`** (JavaScript, TypeScript, Wasm): workerd's object host of ADR-0091,
  unchanged (`runtime: isolate`).
- **`kind: api`, `application` or `worker`** (any language with an opngw SDK): a **class host**
  (`runtime: container`), a container of the component's own image run as the environment's
  host of that component's classes. `kind: workflow` components cannot host classes (they run on
  demand, ADR-0087).

```yaml
resources:
  rooms:
    kind: durable_object
    class_name: ChatRoom
    component: chat          # kind: isolate → workerd; kind: api/application/worker → class host
  counters:
    kind: durable_object
    class_name: Counter
    component: api           # a Go service
components:
  api:
    kind: api
    port: 8080
    build: { context: ., dockerfile: Dockerfile }
```

- `class_name` is a class name of the component's language as the SDK registers it (letters,
  digits, `_` and `$`, at most 128, not starting with a digit: unchanged).
- A component that hosts classes needs a `port` (`worker` has none by default): the class host
  answers on it.
- The rest of ADR-0091 §2 holds for both kinds: at most 16 namespaces per manifest, one namespace
  per class and component, the storage key `<application id>-<environment>-<class_name>`.

### 2. The class host

**One class host per environment and component**, not one per environment and not one per
namespace:

- a container image is one program in one language, so a component is the smallest unit that
  can run its classes, and its namespaces share one process like workerd's do;
- one per environment for every language would need one image holding all of them;
- one per namespace would cost a process per class and split classes that call each other into
  processes.

The class host is the component's workload run once more by the runner, next to its serving
replicas:

- same image, command, variables and secrets, plus `OPNGW_OBJECT_HOST=1`; **exactly one
  container** (never scaled, never more than one: §3), named after the workload with the suffix
  `-objects`; no route and no published port (the gateway never sends it requests);
- **user 65534:65534** (as workerd), read-only root file system with a tmpfs `/tmp`, no
  capabilities, the component's `resources` (memory, CPU, PIDs) as its limits; an out-of-memory
  kill restarts it, the objects come back from disk on their next event;
- the environment's directory of the `objects` volume at `/var/lib/opngw-objects` (read-write),
  as in workerd's object host, and in no other container (ADR-0091 §7 holds);
- in the environment's network, so it reaches the bindings proxy and its environment's other
  components like every replica.

**The SDK runtime** in the class host: the application registers its classes where it already
answers invocations (the `Invocations` handler of every SDK: cron, queues, workflows, email), and
the same program serves the object protocol (§4) on its port. The class host's program is the
application's normal one; only `OPNGW_OBJECT_HOST` tells the SDK that it hosts objects (and lets
an application skip work a class host does not need).

- **Registry:** `GET /.opngw/v1/objects` → `{"sdk": {"language", "version"}, "classes":
  ["Counter", …]}`. The runner asks once the class host answers; a class of the environment's
  namespaces that is not registered fails the host with `class Counter is not registered
  (registered: …)`, as workerd fails a class that is not exported.
- **Instances:** at most one instance per object id in the process (a map from id to instance).
  An instance is constructed on its first event (constructor with `ctx` and `env`, where `ctx`
  has `id`, `storage`, `blockConcurrencyWhile`, `waitUntil` and the WebSocket calls of §7) and
  **evicted 10 s after its last event**, as workerd does; eviction closes its SQLite connection.
  Held WebSockets do not keep it (they live in the proxy, §7). The memory of all live instances
  is the class host's memory budget.
- **Languages:** TypeScript on Node (`node:sqlite`, Node ≥ 22.13), Go (pure-Go SQLite in the
  separate package `opngw-sdk/objects`, so the main module stays without dependencies), Python
  (`sqlite3` of the standard library), Rust (`rusqlite` with bundled SQLite behind the feature
  `objects`). Each implements the same storage format (§5) and the same object protocol (§4),
  checked by shared contract tests.

**Lifecycle (runner):** the class host runs while its component's workload is assigned to the
runner, and its generations **never overlap**: on a new fingerprint the old one is stopped
(`SIGTERM`, at most 20 s, then killed) before the new one starts (ADR-0091 §1), and before
workerd's object host of the environment starts, so a restore of ADR-0092 finds every host of the
environment stopped; the first host that starts applies the restore, once.

**While the environment sleeps** (ADR-0085), a participating component that hosts classes stays
in the assignment marked `asleep` (as isolates do, ADR-0086; not part of the fingerprint): the
runner runs none of its replicas, and its class host only while it is needed, as workerd's object
hosts:

- it keeps running for the runner's **class host idle time** (`OPNGW_CLASS_HOST_IDLE`, default
  30 min, at least 10 s after it started) after its last activity: the environment fell asleep,
  it started, or the proxy delivered an event to it; then the runner stops it (reported `asleep`,
  with the language and classes it had registered);
- it **starts again** 15 s before an alarm of its objects is due (the runner reads
  `<uniqueKey>/metadata.sqlite`, §5, §8), and when the proxy has an event for one of its objects
  (a call from a component that does not sleep, a held WebSocket's message): the proxy holds the
  event (at most 30 s) and asks the runner over a datagram socket in their shared directory
  (`object-wake.sock`, like the queue signal of ADR-0090), the runner passes at once and starts
  it; events for a running class host of a sleeping environment tell the runner too (at most
  every 5 s), so it is not stopped while used;
- a request through the gateway wakes the environment as before (ADR-0085): the workload is
  assigned awake, the replicas and, if it was stopped, the class host start side by side; the
  proxy holds object events until the class host has registered its classes (the runner passes
  at its fast pace meanwhile).

The proxy's configuration lists a sleeping or starting class host without an address
(`asleep` for the former), so it knows to wait. Runners before agent 0.1.6 never get a sleeping
container: deployments with class hosts are refused on them (422).

### 3. Routing and the single-instance guarantee

**The bindings proxy routes every call to an object** (`/v1/objects/…`, §6), for both host kinds;
the application never routes by id.

- **Container hosts:** the runner writes the class host's address in the environment's network
  into the proxy's configuration (`object_hosts`: namespace unique keys → `ip:port` of the class
  host, and the invocation token it checks). The proxy keeps **one queue per object** and
  delivers **one event at a time** to the class host (`fetch`, RPC call, alarm, WebSocket event),
  in arrival order. With one class host per component and environment, one queue per object in
  the one proxy of the environment's runner, and one instance per id in the class host, an object
  has exactly one instance and one event in flight.
- **Re-entry:** every event carries the object chain that led to it (`x-opngw-object-chain`:
  the unique keys and ids of the objects whose events are waiting for it). The SDK sends it on
  the calls an event makes; a call that arrives for an object already in its own chain is
  delivered at once (the earlier event waits for it), so A → B → A does not deadlock. workerd
  admits such calls because its input gate is open while A awaits B.
- **Overload:** at most 1,000 events wait per object; more are refused with `503 overloaded`
  (Cloudflare's "Durable Object is overloaded"). A class host that does not answer an event
  within the caller's patience is the caller's timeout; the queue moves on when the event ends.
- **Isolate hosts:** workerd keeps its own single instance (ADR-0091 §3). A call from a
  container goes from the proxy over its mutual-TLS connection to the gateways' bindings listener
  (SNI `<namespace>.binding.opngw`, the environment's identity) and from there, like a service
  binding (ADR-0087), to the isolate component that exports the class, as
  `POST /.opngw/v1/objects/…` with the environment's invocation token. The entry module (§4) calls
  the object through the component's own namespace binding.
- **Another runner:** every caller of a namespace is a component of its environment, and an
  environment runs on one runner (ADR-0091 §3), so a class host is always local to the proxy that
  serves its callers. Should an environment span runners later, the proxy sends a call for a host
  on another runner the same way as for isolates: mutual TLS to the gateways' bindings listener,
  which passes it to the published object port of the host's runner (gateway node identity;
  nothing in a tenant network reaches it).

### 4. The object protocol (proxy → host)

Requests from the proxy to a class host, and from the gateway to an isolate's entry module, with
`authorization: Bearer <OPNGW_INVOCATION_TOKEN>` (compared in constant time; without it the path
is the application's like any other):

- `ANY /.opngw/v1/objects/{class}/{id}/fetch` — the caller's request with its method, headers
  and body; its URL in `x-opngw-object-url`. The answer is the object's response.
- `POST /.opngw/v1/objects/{class}/{id}/rpc/{method}` — `{"args": [...]}` → `200 {"result":
  …}`, or `200 {"exception": {"name", "message"}}` when the method threw.
- `POST /.opngw/v1/objects/{class}/{id}/alarm` — `{"retry_count", "is_retry"}` → `204`, or
  `500 {"exception": …}` (retried, §8).
- `POST /.opngw/v1/objects/{class}/{id}/websocket/{message|close|error}` —
  `{"websocket": {"id", "tags", "attachment"}, …}` (§7).
- Headers of every event: `x-opngw-object-namespace` (the unique key), `x-opngw-object-name`
  (the name of an id made by name, so `ctx.id.name` works), `x-opngw-object-chain`. Every answer
  of a class host carries `x-opngw-alarm`: the object's alarm after the event (unix
  milliseconds) or `none`.
- `GET /.opngw/v1/objects` (registry, §2) and `GET /.opngw/v1/objects/alarms` →
  `{"alarms": [{"namespace", "id", "name", "time"}]}` (the proxy loads them when a class host
  comes up).

**RPC wire format across languages: JSON with tagged values**, a subset of structured clone that
every language can represent:

- JSON's own values as themselves; integers outside ±(2^53 − 1) and every JavaScript `bigint`
  as `{"$opngw": "bigint", "v": "<decimal>"}`;
- `{"$opngw": "bytes", "v": "<base64>"}` (`Uint8Array`/`ArrayBuffer`, Go `[]byte`, Python
  `bytes`, Rust `Vec<u8>`), `{"$opngw": "date", "v": <unix ms>}`, `{"$opngw": "undefined"}`,
  `{"$opngw": "map", "v": [[k, v], …]}`, `{"$opngw": "set", "v": […]}`, `{"$opngw": "error",
  "name", "message"}`;
- an object that has a `$opngw` key itself as `{"$opngw": "object", "v": {…}}`;
- functions, stubs, `RpcTarget`s and streams are refused with `unsupported_value` before
  sending. Between isolates of one environment workerd's own RPC keeps full structured clone.
- **Method names** are the class's as written in its language (`increment`, `get_count`); Go
  registers its exported methods with the first letter lowercased (`Increment` → `increment`),
  so a JavaScript caller writes `stub.increment()`. `fetch`, `alarm`, `constructor` and the
  `webSocket…` handlers are not RPC methods.

### 5. Storage

**One SQLite file per object, in workerd's layout**, so backups, restores, the guarded directories
and the runner's alarm reading of ADR-0092 apply unchanged:

- `/var/lib/opngw-objects/<uniqueKey>/<id>.sqlite` in WAL mode (`synchronous = NORMAL`,
  `busy_timeout` 5 s so the runner's read-only backups never fail an object call); the key-value
  API in `_cf_KV` as workerd; the object's own tables next to it; alarms in
  `<uniqueKey>/metadata.sqlite`, `_cf_ALARM` as workerd, `scheduled_time` in nanoseconds.
- The runner prepares the namespace directories before a class host starts (owner 65534, or
  mode 0577 without `CAP_CHOWN`: ADR-0092 addendum), exactly as for workerd.
- Key-value values are stored as the UTF-8 JSON of §4 (workerd stores V8's serialization). A
  namespace keeps its key-value data within its runtime; moving a class between JavaScript in
  an isolate and another runtime keeps its SQL tables, and a value written by the other runtime
  reads as `unsupported_value`.
- **The API, the same in every language** (each in its own spelling):
  - key-value: `get(key)`, `get(keys)` (map of found keys), `put(key, value)`, `put(entries)`,
    `delete(key)` (→ existed), `delete(keys)` (→ count), `deleteAll()`, `list({start,
    startAfter, end, prefix, reverse, limit})` (ordered); keys at most 2 KiB, values at most 2 MiB;
  - SQL: `sql.exec(query, ...bindings)` → a cursor with `toArray()`, `one()`, `raw()`,
    `columnNames`, `rowsRead`, `rowsWritten`, iteration; `sql.databaseSize`; one statement per
    call; `_cf_` tables are refused (`SQLITE_AUTH`, as workerd);
  - transactions: `transactionSync(fn)` (Go `Transaction(func) error`, Python `transaction()`
    context manager, Rust `transaction(|tx| …)`) and TypeScript's `transaction(async fn)`,
    rolled back when the function throws;
  - alarms: `getAlarm()`, `setAlarm(time)`, `deleteAlarm()`; and `sync()` (resolves at once:
    writes are committed when they return).
- **Output gate:** every write is committed before its call returns (each statement in its own
  transaction unless inside one), so an answer, a WebSocket message or an outgoing call never
  leaves before the writes before it. **Input gate:** storage calls are synchronous in every SDK
  (TypeScript included: `node:sqlite` is synchronous, as workerd's SQLite API is), and the proxy
  delivers no other event while one runs (§3).

### 6. The client, and the proxy's routes (bindings RPC v1 additions)

`OPNGW_BINDINGS` describes a namespace as `{"kind": "durable_object", "class_name", "component",
"runtime": "isolate" | "container", "unique_key"}` (the last two are new); the SDK computes ids
itself from `unique_key` (§ Context), so `idFromName` is synchronous everywhere.

Routes of `http://opngw-bindings` (containers over the environment's network, isolates over their
socket), `{id}` being 64 lowercase hex digits:

- `ANY /v1/objects/{namespace}/{id}/fetch/{rest}` — the object's `fetch` with the path
  `/{rest}` and the query; `x-opngw-object-name` passes the name of an id made by name. A request
  with `Upgrade: websocket` is answered `101` when the object accepts it (§7).
- `POST /v1/objects/{namespace}/{id}/rpc/{method}` — `{"args": […]}` → `{"result"}` or
  `{"exception"}` as §4; the SDK throws the exception as an error with the remote `name` and
  `message`.
- Errors as RPC v1, plus `400 invalid` (an id that is not 64 hex digits or fails its check),
  `404 binding_not_found`, `409 wrong_kind`, `502 unavailable` (the host is not running),
  `503 overloaded`, `504 timeout`, `400 unsupported_value`.

**The client, the same in every language and runtime:** `idFromName(name)`, `newUniqueId()`,
`idFromString(hex)`, `get(id)`, `getByName(name)`; a stub has `id`, `name`, `fetch(request)` and
RPC calls (TypeScript `stub.method(...args)`; Go `stub.Call(ctx, "method", args...)`; Python
`stub.call("method", …)` and `stub.method(…)`; Rust `stub.call("method", args)`). Location hints
and jurisdictions are accepted and ignored (ADR-0091 §9).

- **Isolates** keep workerd's binding for namespaces of `runtime: isolate`; a namespace of
  `runtime: container` is a wrapped binding (`opngw:bindings`, entrypoint `durable_object`) with
  the same shape, calling the routes above over the environment's socket.
- **Containers** use the routes for both runtimes.

### 7. WebSockets and hibernation

- In workerd nothing changes.
- **Container hosts:** the proxy holds the sockets. A `fetch` with `Upgrade: websocket` is
  delivered to the object as a normal `fetch` event; the class accepts it with
  `ctx.acceptWebSocket(ws, tags)` (TypeScript keeps `new WebSocketPair()`) and answers `101`; the
  SDK tells the proxy (`x-opngw-websocket: {"id", "tags"}` on the answer), the proxy completes the
  upgrade towards the caller and keeps the socket. The instance may be evicted; the socket stays.
- **Events:** each message (`webSocketMessage(ws, message)`), close (`webSocketClose(ws, code,
  reason, wasClean)`) and error (`webSocketError(ws, error)`) is an event of the object, in its
  queue. `ws` is a handle with `send()`, `close(code, reason)`, `serializeAttachment(value)` /
  `deserializeAttachment()` (≤ 2 KiB, JSON of §4) and its tags.
- **Calls of the class host to the proxy** (over the environment's network, for its own
  objects): `GET /v1/objects/{namespace}/{id}/websockets?tag=` (`ctx.getWebSockets(tag)`),
  `POST …/websockets/{ws}/send` (text or binary body), `POST …/websockets/{ws}/close`,
  `PUT …/websockets/{ws}/attachment`, `PUT|DELETE /v1/objects/{namespace}/{id}/auto-response`
  (`ctx.setWebSocketAutoResponse(request, response)`, answered by the proxy without waking the
  object) and `GET …/websockets/{ws}/auto-response-timestamp`.
- **Through the application:** a container that hands a client's WebSocket to an object
  (`stub.fetch(request)` with the upgrade) passes the upgraded connection through; every SDK has
  the helper for its server stack (Node's `upgrade` event, Go's `http.Handler`, Rust's hyper
  upgrade, Python ASGI).
- Limits as Cloudflare: 32,768 sockets per object, messages up to 1 MiB, tags at most 10 per
  socket of 256 characters. Open sockets count as activity of the environment (ADR-0085). A
  restart of the proxy closes the held sockets (code 1012), as a new generation of workerd's
  object host does.

### 8. Alarms

**The agent drives them for both kinds:** workerd fires its own; for container hosts the proxy
keeps a timer per object from `x-opngw-alarm` and the host's alarm list, and delivers `alarm` as
an event of the object's queue when it is due. A throwing `alarm()` is retried as workerd does
(2 s, 4 s, 8 s, … at most 6 times, `retryCount` and `isRetry`); a delivered alarm is cleared by
the SDK before `alarm()` runs, unless the handler sets a new one. The runner keeps a host up (or
starts it early: workerd's 5 s, a class host's 15 s, §2) for an alarm due within its idle time,
reading `metadata.sqlite` for both kinds (ADR-0091 §6). An alarm due while no host ran fires
when it comes up.

### 9. `blockConcurrencyWhile`

`ctx.blockConcurrencyWhile(fn)` runs `fn` and delivers no other event to the object until it
ends, including re-entrant calls of §3 (they wait); in the constructor it holds the object's first
event. After 30 s the object is reset (its instance dropped, the error thrown to `fn`'s caller),
as on Cloudflare. In the class host the proxy already delivers one event at a time, so the SDK
holds only re-entrant events.

### 10. A mixed environment

An environment may have namespaces of both kinds. Its isolates run in workerd's object host, each
container component with classes has its class host, all of them on the environment's runner and
under its directory of the `objects` volume (one namespace directory each); backups take all
namespaces of the environment together and a restore stops every host of the environment first.
Calls between them go through the proxy: isolate → container class over the socket, container →
isolate class through the gateway (§3), container → container class directly.

### 11. PostgreSQL from isolates

- Each PostgreSQL binding of an isolate (standalone databases and the environment's own
  instances) gets, in its wrapped binding, workerd **`hyperdrive`** inner bindings for the
  application and owner roles, whose service is the environment's socket with `tcp = ()`. The
  SDK's `env.db` keeps `info()` and gains Hyperdrive's `connectionString`, `host`, `port`,
  `user`, `password`, `database` and `connect()` (the application role; `owner()` gives the same
  for the owner). Drivers that use `cloudflare:sockets` (`pg`, `postgres`) work with the
  connection string.
- **The proxy recognises a PostgreSQL startup message on an isolate's socket** (the first eight
  bytes: a length and protocol 3.0, or an `SSLRequest`, answered `N`) and serves it as on its
  `:5432` listener: standalone databases with SCRAM and the transaction pool of ADR-0083, the
  environment's own instance passed through to `<instance>:5432` in the environment's network
  (not pooled, as for containers). HTTP stays as before.

### 12. Security

- Tenant isolation is unchanged: a class host is a container of the tenant in its environment's
  network, hardened like every replica (and as user 65534); its storage directory is mounted
  nowhere else; the proxy serves a caller only the namespaces of its environment (by network or
  socket) and routes them only to that environment's hosts.
- Events reach a class host only with the environment's invocation token (another container of
  the environment could reach its address, but not forge an event); the gateway passes calls to
  isolate classes only for an identity and SNI that name a namespace of that environment.
- Traffic that leaves the runner (isolate classes through the gateway, hosts on another runner)
  is mutual TLS with the environment's or the gateway's node identity, as every binding.

### 13. What stays different

The aim is nothing; what remains, and why:

- **Interleaving:** workerd delivers another event to an object while it awaits something other
  than storage (its input gate opens); a class host delivers one event at a time (plus re-entry,
  §3). Code correct under workerd's gates is correct here; an object that waits long for
  outgoing calls serves fewer requests at once. A Go or Rust class cannot be entered by two
  threads at once.
- **Re-entry through an isolate:** a chain that passes a JavaScript class (container → isolate
  class → the first container class) is not seen by the proxy and waits for the event's timeout.
- **Values across runtimes:** RPC between runtimes carries §4's values, not functions, stubs or
  streams; key-value data does not move between workerd and the class host (§5).
- **WebSockets in container classes** use the hibernation API only (`acceptWebSocket`); the
  standard `ws.accept()` of a held socket is workerd's.

### 14. The binding matrix

Every binding in every runtime and language (TS = TypeScript; isolates run JavaScript, TypeScript
and Wasm in workerd; containers run the SDK of their language). ✓ = before this ADR, ★ = closed
by it.

| Binding | Isolate (TS) | Container TS (Node) | Container Go | Container Python | Container Rust |
|---|---|---|---|---|---|
| SQLite (D1-like) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Bucket (R2-like) | ✓ | ✓ | ✓ | ✓ | ✓ |
| KV | ✓ | ✓ | ✓ | ✓ | ✓ |
| Queue send / pull / consumer | ✓ | ✓ | ✓ | ✓ | ✓ |
| Workflow binding / definition | ✓ | ✓ | ✓ | ✓ | ✓ |
| Service binding | ✓ | ✓ | ✓ | ✓ | ✓ |
| Cron, `email()` | ✓ | ✓ | ✓ | ✓ | ✓ |
| PostgreSQL connection values | ✓ | ✓ | ✓ | ✓ | ✓ |
| PostgreSQL connection (driver) | ★ (§11) | ✓ | ✓ | ✓ | ✓ |
| Durable Object client → isolate class | ✓ | ★ | ★ | ★ | ★ |
| Durable Object client → container class | ★ | ★ | ★ | ★ | ★ |
| Durable Object class (storage, SQL, alarms, hibernation, RPC) | ✓ | ★ | ★ | ★ | ★ |
| Durable Object backups and restore | ✓ | ★ | ★ | ★ | ★ |

The SDK's `parity.toml` drops the known gap `durable-objects-in-containers` and gets the features
`durable-object-client`, `durable-object-class`, `durable-object-storage`,
`durable-object-alarms`, `durable-object-websockets` and `durable-object-ids` in every language;
`scripts/e2e-devhost.sh` runs the matrix (§15).

### 15. Verification

`scripts/e2e-devhost.sh` step `matrix`: an isolate application and container applications in
Go, Python, Rust and TypeScript on Node, each defining a class (`Counter`) and calling the others'
(by name, RPC and `fetch`), using key-value and SQL storage, an alarm, a hibernating WebSocket
(evicted while connected, woken by the next message) and PostgreSQL from the isolate through the
pool; a backup and a restore of an environment with a class host. The classes are `GoCounter`,
`PyCounter`, `RsCounter`, `TsCounter` and `JsCounter` (a class name is a namespace's storage key,
so one manifest cannot define one name twice).

**Verified on a real Docker host** (2026-12-04; opngw-dev, Docker 29, x86_64, 2 CPUs; agent
0.1.6-dev at opngw-agent 1513ed9, opngw-sdk 7768437): the five object hosts of `matrix` reported
`running` with their languages about 1.5 s after the class hosts started; all 25 caller → class
cells answered RPC (1, 2), `whoami` and `fetch` (RPC through the gateway p50 5.5 ms); one object
counted the calls of all five runtimes (1…5 in every namespace); class-to-class calls across
languages (go → python → rust → typescript → javascript → go) returned 1; key-value and SQL
storage agreed; an alarm 2 s ahead fired once in every runtime; WebSockets through the Go, Python
and TypeScript class hosts and workerd answered before and after 15 s without events (the
instance evicted, the socket held); the isolate queried PostgreSQL with the `postgres` driver over
`env.db.connectionString` through the pool (42); a backup on request (105 files) was restored over
a later write (`applied`, counters back at 3 and 1, first answer 40–48 s after the request). Found
and fixed on the way: containers never got `OPNGW_INVOCATION_TOKEN`; routes need
`websocket: true`; uvicorn needs `websockets`; Rust's `forward_upgrade` needed a port for
`http://opngw-bindings` (opngw-sdk 11bea2f).

**Re-run 2026-12-05** (opngw-dev, now 6 CPUs; agent 0.1.6-dev at opngw-agent f39b1a0, opngw-sdk
06ce8a6; the binaries built on the host with devbuild, `scripts/e2e-devhost.sh`), twice on one
installation: **all 25 cells green in both runs, the Rust WebSocket cell included** (`rust:hi`,
`rust:again` across the eviction); RPC through the gateway p50 5.1 ms and 4.5 ms; one object
counted 1…5 in every namespace; relays, key-value and SQL storage, one alarm per runtime and
PostgreSQL from the isolate (42) as before; the restore applied (57 and 109 files, counters back
at 3 and 1, first answer 50 s and 68 s after the request).

**Sleeping class hosts (§2),** `matrix-sleep` (a Go class host in an environment with
`scale_to_zero: { idle: 1m }`, the runner's `OPNGW_CLASS_HOST_IDLE=10s`): the class host stopped
11–25 s after the environment fell asleep (idle time plus the runner's pass); it started for an
alarm due 97 s later while the environment still slept (running 4.7–9.6 s before the alarm), the
alarm fired once, and it stopped again 10 s later; a request through the gateway woke the
environment (3.6 s to the answer, replica and class host started side by side) and the object's
storage was what it was (counter 3, one alarm). **Cold start of a class host** (container created
→ classes registered, Go): 335–374 ms, logged by the runner as `cold_start_ms`. The first run
found a race: an idle stop followed within a second by a wake left the proxy's configuration
naming the stopped host's address (it reloads every 2 s), and the first event failed with 500;
since opngw-agent f39b1a0 an event that reaches nothing at the configured address follows the next
configuration (asking for a sleeping host) within 30 s.

### 16. API for the console

- **Application view, resources of `kind: durable_object`:** besides `class_name` and
  `component`, `runtime` (`"isolate"` or `"container"`, from the component's kind) and
  `language` (`"javascript"` for isolates; for class hosts what the SDK reported: `"typescript"`,
  `"go"`, `"python"` or `"rust"`; `null` until it has).
- **`GET /api/v1/tenants/{t}/applications/{id}/environments/{env}/objects/hosts`** (`config:read`)
  → `{"hosts": [{"runtime", "component", "language", "sdk_version", "classes", "state",
  "message", "runner": {"id", "name", "available"}, "updated_at"}]}`: one entry per object host of
  the environment (workerd's with `component: null`), `state` one of `starting`, `running`,
  `asleep`, `stopped`, `failed` (`message` says why), `classes` the namespaces' classes it serves
  (for a class host: the classes its SDK registered).
- The runner reports its object hosts with `RunnerReport.object_hosts` (`ObjectHostReport`,
  appended); the control plane keeps the last report per host (migration in the 0130–0159 block)
  and drops it with the environment.

### 17. Names in the SDKs (settled 2026-12-04, for the console and the docs)

- **Registering classes** where the application answers invocations:
  - TypeScript on Node: classes extend `DurableObject` from **`@opngw/sdk/objects`** (Node only,
    `node:sqlite`; `@opngw/sdk/workers` imports `cloudflare:workers` and stays for isolates) and
    are registered with `opngwMiddleware({ objects: { Counter } })` or
    `handleOpngw(request, { objects: { Counter } })`;
  - Go: package `opngw-sdk/objects`: `objects.New(env).Register("Counter", NewCounter)` with
    `NewCounter(state *objects.State, env *opngw.Env) objects.DurableObject`, handed to
    `opngw.Invocations{Objects: classes}`;
  - Python: classes extend `opngw.objects.DurableObject`, `Invocations(objects=[Counter])`
    (registered under the class's `__name__`);
  - Rust: trait `opngw::objects::DurableObject` (`fetch`, `rpc(method, args)`, `alarm`,
    `web_socket_message`, `web_socket_close`, `web_socket_error`), registered with
    `Invocations::new().object::<Counter>("Counter")` (feature `objects`).
- **Storage in TypeScript on Node** is workerd's shape: the key-value calls (`get`, `put`,
  `delete`, `deleteAll`, `list`, `getAlarm`, `setAlarm`, `deleteAlarm`) return promises that are
  already settled when they return (the work is done synchronously, so the input gate of §5
  holds), `sql.exec` and `transactionSync` are synchronous, `transaction(async fn)` is async. Go,
  Python and Rust call storage synchronously (Rust's `ctx.storage()` methods are not `async`).
- **Accepting a WebSocket** takes the request in every language: TypeScript
  `this.ctx.acceptWebSocket(request, tags)`, Go `state.AcceptWebSocket(w, r, tags...)`, Python
  `self.ctx.accept_web_socket(request, tags=[…])`, Rust `ctx.accept_web_socket(&request, tags)`;
  each returns the socket's handle, and the `fetch` event then answers `101` (what `fetch`
  returns afterwards is ignored; Go's call writes the `101`). In isolates `new WebSocketPair()`
  with `ctx.acceptWebSocket(server, tags)` stays workerd's.
- **RPC results:** TypeScript `await stub.method(…)` (the decoded value); Go
  `stub.Call(ctx, "method", args...)` → `(*opngw.RPCResult, error)` with `Decode(&v)` and
  `Raw()`; Python `stub.call("method", …)` / `stub.method(…)` → the decoded value; Rust
  `stub.call("method", args)` → `serde_json::Value` (and `call_as::<T>`). A thrown exception
  comes back as the language's error with the remote `name` and `message` (Go
  `*opngw.ObjectError`, Python `opngw.ObjectError`, Rust `ErrorKind::Object`, TypeScript an
  `Error` with that `name`).
- **Hosts API:** for workerd's host `language` is `"javascript"`, `sdk_version` and `component`
  are `null`; `message` is `null` unless the host failed; `language` and `sdk_version` of a class
  host are `null` until its SDK answered; `runner.name` is `null` when the runner is gone.
- **Constructors and errors:** Go's constructor returns no error
  (`func(*objects.State, *opngw.Env) objects.DurableObject`); a failing `blockConcurrencyWhile`
  (any language) resets the object and fails the event it ran in (in the constructor: the
  object's first event). `objects.New(env).Register(…)` returns the registry, so registrations
  chain. Rust's trait has `fn new(ctx: State, env: Env) -> Self` (`opngw::objects::State`), and
  `fetch` returns `opngw::objects::Response` (`Response::empty()`, `Response::text(…)`,
  `Response::json(…)`, `Response::new(status, body)`), which after an accepted WebSocket is
  ignored (`Ok(Response::empty())`). A remote exception's fields: Go `ObjectError.Name` and
  `.Message`, Python `.name` and `.message`, Rust `Error::object_name()` and
  `Error::object_message()` (`Option<&str>`, also in `Display` as `name: message`), TypeScript
  the error's `name` and `message`.
- **`reach`** of a `durable_object` resource is `environment` (every component but workflows,
  ADR-0091's `isolates` is no longer answered); `reachable_by` lists the components.

### 18. Wire details (the contract between the proxy and the SDKs)

- **Ids** (test vectors): unique key `app1-production-C`: `idFromName("lobby")` =
  `4dd2a4f679bb2f3737da497b001bd923f5daf66bd8e387fcb2f1fcd4344644db`, `idFromName("")` =
  `aed86df77dd95849edc8b86303119dcb3f9114ab4c2114945a7ad55c25e1184f` (workerd 1.20261006.1).
- **Names in headers:** `x-opngw-object-name` carries the name percent-encoded as UTF-8 (every
  byte outside RFC 3986's unreserved characters); absent for ids not made by name.
- **Namespaces in paths:** `{namespace}` of the proxy's routes is the binding's name (the
  resource), for clients and for a class host's callbacks; the proxy maps it to the unique key.
  `{class}` of the object protocol is the class name; `x-opngw-object-namespace` the unique key.
- **Chain:** `x-opngw-object-chain` is a comma-separated list of `<unique key>/<id>`, outermost
  first; the proxy appends the object an event is delivered to, the SDK passes the value of its
  current event on every call to `/v1/objects/…` it makes during that event.
- **WebSocket upgrade:** the proxy delivers an upgrade as a `fetch` event (no upgrade on that
  hop) with the client's `upgrade`/`sec-websocket-*` headers and `x-opngw-websocket-id: <id>`
  (assigned by the proxy, 32 hex digits). A class that accepts answers `200` with
  `x-opngw-websocket-accept: {"tags": […], "attachment": <value or null>}`; the proxy then
  answers `101` towards the caller. Any other answer is passed on and no socket is opened.
- **Callbacks** answer `204` (`send`, `close`, `attachment`, `auto-response`), `GET
  …/websockets?tag=` answers `{"websockets": [{"id", "tags", "attachment"}]}`, `GET
  …/websockets/{ws}/auto-response-timestamp` answers `{"time": <unix ms> | null}`; `send` takes
  `content-type: text/plain; charset=utf-8` (text) or `application/octet-stream` (binary);
  `PUT …/auto-response` takes `{"request": "<text>", "response": "<text>"}`.
- **Alarms in the class host:** `metadata.sqlite`'s `scheduled_time` is unix **nanoseconds**
  (workerd: `setAlarm(1800000000000)` stored `1800000000000000000`), `actor_name` the name or
  `NULL`. For an `alarm` event the SDK calls `alarm()` and, when it succeeds, deletes the row
  unless the handler set a new time; when it throws, the row stays and the proxy retries.
- **The caller's `authorization`:** the object protocol's own `authorization` carries the
  token, so the proxy moves the caller's `authorization` header of a `fetch` to
  `x-opngw-object-authorization`, and the SDK (and the entry module) gives it back to the request
  the object's `fetch` sees as `authorization`. The other `x-opngw-*` headers of an event are not
  part of that request.
- **Class host errors:** an unknown class `404 {"error": {"code": "class_not_found"}}`, a bad id
  `400 invalid`, a missing or wrong token: not an invocation (the application's own answer).
- **Objects directory:** `/var/lib/opngw-objects`, or `OPNGW_OBJECTS_DIR` (tests and local
  development). The SDK finds a class's unique key in `OPNGW_BINDINGS` (the entries with
  `runtime: container` whose `component` is `OPNGW_COMPONENT`).

## Consequences

- A Durable Object class can be written in every SDK language with the same storage, alarms,
  WebSockets, RPC and guarantees, and every runtime can call every class; PostgreSQL works from
  isolates through the pool.
- An environment with classes in a container component costs one more container of that
  component (its memory budget) and pins the environment to its runner, as workerd's objects do.
- Storage calls in a class host are local SQLite calls (microseconds); every event takes one hop
  more than in workerd (proxy → class host in the environment's network).
- Runners need an agent with class hosts and the proxy's object routes (agent 0.1.6); the control plane
  refuses a namespace whose component is a container while the environment's runner reports an
  older agent (`422`, naming the version).
