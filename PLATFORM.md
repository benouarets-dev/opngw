# opngw as an application platform

> How opngw runs applications and their data, compared with Cloudflare Workers, and the model opngw
> adopts from it. Decisions live in the ADRs this document links; this is the map that ties them
> together. As of 2026-12-03.

## 1. Cloudflare Workers in one page

| Building block | What it is | How code reaches it |
|---|---|---|
| **Worker** | Code in a V8 isolate (workerd); many isolates share a process, none shares memory. | Public routes or custom domains; otherwise not addressable. |
| **Bindings** | Capabilities in the Worker's `env` (`env.DB`, `env.BUCKET`, `env.API`), declared in `wrangler.toml`. | In-process objects. The runtime forwards calls to the service over its internal RPC (Cap'n Proto). A binding has **no network address**, so code can't reach what it wasn't given. |
| **D1** | SQLite as a service, one database per Durable Object, with point-in-time recovery (Time Travel). | `env.DB.prepare(sql).bind(...).all()`, batches, sessions with read replicas. |
| **R2** | Object storage. | `env.BUCKET.get/put/list/delete`. The S3 API and public buckets are optional, extra doors. |
| Drizzle / D1 client | **Strata** ORM for SQLite and PostgreSQL | `@opngw/strata` over `env.cache` / `env.db` | bindings, SDK | M23 |
| **KV** | Eventually consistent key-value store. | `env.KV.get/put`. |
| **Hyperdrive** | Connection pooling and caching in front of an existing PostgreSQL/MySQL. | `env.HYPERDRIVE.connectionString` for the native driver (node-postgres, postgres.js). |
| **Queues** | Message queues with consumers. | `env.QUEUE.send()`, consumer handler. |
| **Workflows** | Durable multi-step runs with retries and sleeps. | `env.WORKFLOW.create()`, steps via `step.do()`. |
| **Durable Objects** | Single-instance actors with their own storage. | `env.OBJ.get(id)` and RPC. |
| **Service bindings** | Worker-to-Worker calls. | `env.API.fetch()` or typed RPC methods (`WorkerEntrypoint`), with no public route. |
| **Containers** | Container instances managed through a Durable Object. | Reached from a Worker, not from the internet. |
| **Secrets / vars** | Encrypted secrets and plain variables. | In `env`. |
| **Versions / gradual deployments** | Every deploy is a version; traffic is split between versions. | Dashboard and Wrangler. |

The core idea: **data and services are capabilities, not addresses.** Isolation comes from the
runtime handing a Worker only what it declared. Nothing data-related listens on the internet unless
the owner explicitly opens a door (public R2 bucket, S3 API).

## 2. opngw today

| Cloudflare | opngw | Where |
|---|---|---|
| Worker | **Component** of an application (`api`, `application`, `worker`, `workflow`), one container per replica on a runner. | ADR-0052, 0053, 0054 |
| `wrangler.toml` | **`opngw.yaml`**: components, routes, environments, `resources`, inputs and secrets. | ADR-0052, 0055, 0063 |
| Routes / custom domains | **Gateway** routes with WAF, auth, rate limits and an identity header. Applications are the only way to expose a service. | ADR-0007…, 0082 |
| D1 | **SQLite databases** on database nodes, HTTP/JSON query API, continuous backups, point-in-time restore. | ADR-0064–0067 |
| R2 | **Buckets** on storage nodes (S3 API). | ADR-0060–0063 |
| Hyperdrive + managed Postgres | **Managed PostgreSQL** per application environment or standalone, with backups, point-in-time restore, export and import. | ADR-0068–0070, 0080, 0081 |
| Workflows | `workflow` components with cron, events and API triggers. | ADR-0052 |
| Service bindings | Components of one environment call each other by name on its private network. | ADR-0052, 0072 |
| Secrets / vars | Sealed secrets and generated values per environment. | ADR-0055 |
| Versions / gradual deployments | Deployments with staged rollout. | ADR-0027, 0054 |
| Isolation | Runners run containers unprivileged. Each environment has its own private network, and the host firewall drops new connections to private addresses. | ADR-0053, 0072 |

**Where opngw differs today, and where it falls short of the Workers model:**

- **Data services have addresses on the internet.** Applications reach SQLite and buckets through
  the installation's public domain (gateway on 443). ADR-0081 added a public PostgreSQL listener on
  5432. Credentials protect them, but the doors exist.
- **Bindings are values, not capabilities.** A component gets URLs and passwords as variables and
  secrets. Whoever holds them can use them from anywhere they can reach.
- **No common client.** Every application wires its own drivers and endpoints.

## 3. Target model

### 3.1 Bindings, not addresses (ADR-0083)

- **Declared in `opngw.yaml`.** A binding has a name (`db`, `files`, `cache`) and points at a
  resource the application owns or references:
  - `kind: postgres` (its own instance, or `database: <name>` for a standalone database);
  - `kind: sqlite`;
  - `kind: bucket`;
  - later `kind: queue`, `kind: workflow`, and `kind: service` for another application's component.
- **A bindings proxy per runner** plays the role of workerd's binding layer: one multi-tenant
  process serves every environment on the host and knows the caller by the network the
  connection arrives on.
  - It answers to each binding's name on each environment's private network, so `db`, `files` and `cache`
    resolve to it, and it speaks the **native protocols**: the PostgreSQL wire protocol, the S3
    API and the SQLite query API. Existing drivers keep working, as in Manduo (pgx, the AWS SDK).
  - It offers **one uniform RPC endpoint** (`OPNGW_BINDINGS_URL`, HTTP/2 + JSON, streamed object
    bodies) for `@opngw/sdk`.
  - It forwards to the data services over **mTLS**. The environment's client certificate comes
    from the internal PKI (ADR-0012), and the data service authorizes **environment → bound
    resource**. A container that wasn't given a binding has no route to the service.
- **Nothing data-related is reachable from outside:**
  - ADR-0081's public PostgreSQL listener goes away.
  - SQLite and buckets are no longer used through the public domain.
  - The only public doors are an application's routes and the consoles.
- **Transport:** HTTP/2 inside the environment network and mTLS between hosts. Cloudflare doesn't
  use WebRTC for bindings, and opngw doesn't either: WebRTC solves browser-to-browser NAT
  traversal, which server-side bindings don't need.

### 3.2 `@opngw/sdk`

The client for the bindings, with one surface across languages, modelled on Workers' `env`:

```ts
import { env } from "@opngw/sdk"

const rows = await env.cache.prepare("select * from carts where id = ?").bind(id).all() // SQLite, like D1
await env.files.put(`receipts/${id}.pdf`, body)                                   // bucket, like R2
const pool = new pg.Pool({ connectionString: env.db.connectionString })           // Postgres, like Hyperdrive
```

- **Zero configuration.** The runner injects `OPNGW_BINDINGS_URL` and a description of the
  environment's bindings, and the SDK builds `env` from them. Outside opngw (local development),
  the same names fall back to explicit URLs.
- **Languages:** TypeScript/JavaScript first (Node, Next.js, Hono, Astro), then Go (Manduo's API),
  then Python, Rust, .NET and Java, organized like the existing `manduo-sdk` repository. Framework
  helpers stay thin: one `env` per process, with request-scoped access for Next.js route handlers.
- **Versioned contract.** The SDKs follow the RPC contract written down in ADR-0083.
- **Own repository and release.** The SDKs live in `opngw-sdk` (`@opngw/sdk` on npm, released on
  its own tags), not in this repository.

### 3.3 Strata, the opngw ORM

**Strata** (`@opngw/strata`) is opngw's own ORM for SQLite and PostgreSQL. The name comes from the
layers it ties together: schema, queries and migrations over the same bindings. It plays the part
Drizzle plays for D1, built for opngw's bindings.

- **Schema as code, SQL first.** Tables, columns, indexes, relations and (on PostgreSQL)
  row-level security policies are declared in TypeScript. Queries are a typed builder that reads
  like SQL, plus relational queries (`db.query.orders.findMany({ with: { lines: true } })`), with
  no hidden lazy loading and a raw `sql` escape hatch.
- **Two dialects from one schema.**
  - Portable column types map to both SQLite and PostgreSQL.
  - Dialect features are opt-in and typed: `jsonb`, arrays, RLS and enums on PostgreSQL; `STRICT`
    tables on SQLite.
  - An application starts on SQLite (the default database) and can move to PostgreSQL without
    rewriting its queries.
- **Drivers:**
  - the bindings: `env.cache`, with D1-style batches, because every SQLite request is one
    transaction (ADR-0064);
  - `env.db`: pooled PostgreSQL with interactive transactions;
  - node-postgres, and a local SQLite file for development and tests.
  - No native dependencies, so Strata runs in workerd isolates and in Durable Objects' SQLite
    storage as well.
- **Migrations:**
  - `strata generate` diffs the schema and writes plain SQL files. Destructive steps are marked
    and need confirmation.
  - `strata migrate` runs in the manifest's `release` step, as the owner role on PostgreSQL.
  - The history is stored in the database, and the console's database editor shows it.
- **Tenancy built in.** `db.withTenant(id, tx => …)` sets the tenant context per transaction
  (`SET LOCAL` for RLS policies on PostgreSQL, a scoped filter on SQLite), the pattern Manduo uses
  with explicit grants and RLS.
- **Own repository and release.** Strata lives in `opngw-strata` (`@opngw/strata` on npm,
  released on its own tags), next to `opngw-sdk`.
- **Other languages.** The schema is the source of truth. A generator emits typed models and
  queries for Go first (Manduo's API), then the other SDK languages, using the same migrations.

### 3.4 Isolation of data

Cloudflare isolates each D1 database as its own Durable Object. opngw gets as close as containers
allow:

- **PostgreSQL** (only when an application chooses it explicitly, and then dedicated):
  - One container and one volume per instance, in an **internal network of its own** that only
    the bindings path and the runner reach.
  - No network is shared between instances or tenants.
  - CPU, memory and process limits; read-only root file system where possible; `no-new-privileges`;
    capabilities dropped; the default seccomp profile; user namespaces where the host supports
    them; a size limit on the data.
- **SQLite:** a file per database, strict per-tenant separation on the database node, limits per
  database (size, time, rows), and every request authorized for one database.
- **Buckets:** an access key per bucket. The storage node authorizes environment → bucket.
- **Backups:** per instance or database, sealed with platform keys that runners and database nodes
  can't swap (ADR-0067, 0069).

ADR-0083 records what is enforced and what remains for later.

### 3.5 Working with data from opngw

Like the D1 console and the R2 object browser, the console has a **database editor**:

- browse tables, columns and rows;
- run SQL, read-only by default, writes only explicitly and with deploy rights;
- every statement is audited;
- PostgreSQL runs as the application role, or the owner role on request, never the superuser.

There is no port to open: the control plane asks the database node (SQLite) or the runner (PostgreSQL).

### 3.6 Density: more load per node

Workers fit thousands of applications on one machine because idle code costs nothing and active
code shares a process. opngw adopts the parts that save the most memory and CPU per node (decided
2026-12-03):

- **One bindings proxy per runner, not per environment.** Like workerd's binding layer, a single
  multi-tenant process serves every environment on the host. It knows the caller by the network
  the connection arrives on. An extra environment costs close to nothing.
- **Connection pooling for PostgreSQL in that proxy (like Hyperdrive).** Many replicas share a
  small number of server connections per instance, so replicas don't multiply Postgres backends,
  which is where Postgres spends its memory.
- **Scale to zero.**
  - An environment turns it on (`scale_to_zero: { idle: 15m }`, ADR-0085). Its containers
    without traffic stop after the idle period; the gateway holds the next request while the
    runner starts them again (cold start of 1–3 s for containers).
  - Previews and rarely used applications then cost no memory.
  - Opt out per component (`scale_to_zero: false`) for latency-critical services.
- **An isolate runtime for JavaScript, TypeScript and WebAssembly.**
  - Components of a new kind (`kind: isolate`, ADR-0086) run in **workerd**, Cloudflare's
    open-source runtime (Apache-2.0): many isolates in one process per tenant and runner, about
    2 MiB each, cold starts in milliseconds.
  - Code written for Workers (`export default { fetch(request, env) }`, bindings in `env`) runs
    with little or no change.
  - Other languages (Go such as Manduo's API, Python, Rust, …) stay containers.
- **Workflows and cron on demand.** Workflow and cron components don't run permanently. They start
  for a run, as an isolate or a short-lived container, and stop afterwards; durable steps and
  retries keep their state in the control plane.
- **SQLite is the default database (like D1).**
  - A new application gets SQLite. A database costs a file and no process.
  - PostgreSQL is chosen explicitly when an application needs it (`kind: postgres`). It then runs
    as a dedicated, isolated instance (§3.4), as Manduo's does.

### 3.7 What opngw keeps differently on purpose

- **Containers next to isolates.** Not every component can be an isolate. Components in any
  language stay images on a runner, with scale to zero to keep idle ones cheap.
- **Native protocols stay first-class.** The SDK is a convenience. Applications like Manduo keep
  pgx and the AWS SDK and only point them at their binding names.
- **Self-hosted.** Every building block runs on one host and scales out to more nodes (edge,
  gateway, runner, storage and database nodes). mTLS matters across hosts, while on one host the
  environment network already contains a binding.

## 4. The developer platform, product by product

opngw grows into the full set of Cloudflare's developer platform and network. Each product becomes
a binding, or a service next to the bindings, so applications reach it the same way and the
network carries it the same way. Milestones are in [ROADMAP.md](ROADMAP.md) (M23–M30).

| Cloudflare | opngw building block | Binding / access | Builds on | Milestone |
|---|---|---|---|---|
| Workers | Components as containers, and isolates in workerd | Routes; service bindings | ADR-0052–0054, ADR-0086 | M23 |
| D1 | SQLite databases | `kind: sqlite`, `env.cache.prepare()` | ADR-0064–0067 | done, M23 (editor, bindings) |
| R2 | Buckets | `kind: bucket`, `env.files.get/put()` | ADR-0060–0063 | done, M23 (bindings) |
| Hyperdrive | Pooling in the bindings proxy, managed and external PostgreSQL | `kind: postgres`, `env.db.connectionString` | ADR-0068–0070, 0073, 0083 | M23 |
| **KV** | Key-value namespaces, one SQLite database each on a database node: reads go to it (strongly consistent in a region), `cacheTtl` caches values on the runner; edges in other locations cache over the sync stream later (M29, eventually consistent like Workers KV). | `kind: kv`, `env.config.get/put/list()` | Database nodes, the bindings proxy (ADR-0090) | M24 |
| **Queues** | Durable queues on database nodes, at-least-once, batches, retries with delays, dead-letter queues, pull consumers; consumers are components or isolates called on demand through the runner. | `kind: queue`, `env.jobs.send()`, `queue()` handler | Database nodes, invocations (ADR-0087, ADR-0090) | M24 |
| **Durable Objects** | Single-instance actors per id with their own SQLite storage, run by workerd in an isolate host of their environment on one runner; requests reach them through the environment's Worker (`env.rooms.getByName()`, RPC stubs); WebSockets with hibernation; alarms fired by workerd. Storage is local SQLite on the runner (backups to the storage nodes; several runners later with workerd's cluster mode). | `kind: durable_object`, `env.rooms.getByName(name)` | Isolate runtime, placement on runners (ADR-0091) | M25 |
| **Workflows** | Durable multi-step runs (`step.do`, `step.sleep`, `waitForEvent`), with their state in the control plane's engine; started and steered from code through a binding (create, status, pause, resume, terminate, restart, events). | `kind: workflow`, `env.checkout.create()` | ADR-0087 engine, the bindings proxy (ADR-0091) | M23, M25 |
| **Email Service** | Both halves of Cloudflare's Email Service. **Email Sending:** the M22 send API, SMTP submission and an `email` binding (allowed senders and destinations), DKIM/SPF/DMARC through one domain onboarding, a suppression list for bounces and complaints, delivery events, metrics and webhooks. **Email Routing:** inbound MX on the edge, custom addresses, catch-all and subaddressing, forward (verified destinations, SRS), drop or an `email()` handler (`forward`, `reply`, `setReject`), with an activity log. | `kind: email`, `env.mail.send()`, `email()` handler | M22, edge tier, DNS (M14) | M22, M26 |
| **Realtime SFU / RealtimeKit** | A WebRTC SFU on media nodes (sessions, tracks, simulcast, recording to buckets), plus RealtimeKit-style meetings: rooms, participants, roles, and UI kits for web and mobile. | `kind: realtime`, tokens issued through the binding | TURN, buckets, the node roles of ADR-0022 | M27 |
| **TURN** | TURN/STUN on edge nodes (UDP, TCP and TLS 443), short-lived credentials issued per application, usage metering. | `kind: turn`, `env.turn.credentials()` | Edge tier, usage metering (M13) | M27 |
| **Browser Rendering (Browser Run)** | A pool of headless Chromium on runners, a container per session, the CDP WebSocket for Puppeteer and Playwright, and REST quick actions (screenshot, PDF, content, scrape). | `kind: browser`, `env.browser` | Runners, scale to zero | M28 |
| Network | Anycast edge PoPs, a backbone between PoPs, tunnels for origins behind NAT, TCP/UDP proxying (Spectrum), DNS | edge nodes, the console | M13, M14, ADR-0022/0024 | M29 |
| Later | Images, Stream, Workers AI, Analytics Engine, Turnstile-like challenges, Pub/Sub (vector search is pgvector, M31) | bindings | the above | M30 |

**WebRTC has its place here:** Realtime and TURN are media between browsers and apps, which is
what WebRTC is for. Bindings between servers stay on HTTP/2 and mTLS.

### 4.1 A network like Cloudflare's

- **Edge PoPs:**
  - `opngw-edge` nodes in many locations announce the same addresses by **anycast**: BGP through
    BIRD or the provider's anycast, with a DNS-based geo fallback where BGP isn't possible.
  - Each PoP terminates TLS, HTTP/3, TURN and WAF, holds the cache, and serves KV reads.
- **Backbone:** PoPs reach gateways and runners over an mTLS mesh (WireGuard underneath where
  useful). Routing between PoPs follows the measured latency, building on the steering of M13,
  like Argo Smart Routing.
- **Tunnels:** a connector (`opngw-agent tunnel`) lets origins and runners behind NAT dial out to
  the nearest PoP (like Cloudflare Tunnel). Nothing at the origin is opened inbound.
- **Spectrum-style proxying** of arbitrary TCP and UDP through the PoPs, with DDoS protection
  (M12).
- **Placement:** applications, Durable Objects and data choose a region (ADR-0042), or run near
  their users or their data (Smart Placement).
- **Growing it:** a new location is a VM with `install.sh --role edge` and a setup key (ADR-0023).
  The control plane adds it to anycast, DNS and the steering tables.

### 4.2 Database features after Supabase

Supabase's features, compared with what opngw already has or plans, so nothing is built twice.
Only the rows marked **new** are milestone M31.

| Supabase | opngw | Where |
|---|---|---|
| **Branching** | **New.** Every preview environment (pull request, ADR-0054) gets its own database branch: SQLite as a copy of the parent file; PostgreSQL from the parent's newest base backup plus WAL (the ADR-0070 machinery) or a schema dump, with optional seed data. The branch runs its migrations in its `release` step; merging deploys them to the parent. Branches expire with their environment; manual branches from the console. | M31 |
| **pgvector** | **New.** Vector columns and indexes (HNSW, IVFFlat) on PostgreSQL, typed in Strata (`vector(1536)`, distance operators). It is opngw's vector search, so there is no separate Vectorize product. | M31 |
| Other extensions (PostGIS, pg_trgm, …) | **New.** An allow-list of extensions per instance, enabled through the manifest. | M31 |
| Studio (table and SQL editor) | The database editor (M23). **New:** a table editor with typed forms, a schema and relation view, and an RLS policy editor. | M23, M31 |
| Realtime: Postgres changes | **New:** change streams from PostgreSQL (logical replication) and SQLite (update hooks) to WebSockets, with RLS checks. | M31 |
| Realtime: broadcast and presence | Channels on Durable Objects. | M25 |
| Edge Functions | Workflows (`kind: workflow`, durable steps, triggers by HTTP, cron and events). | M23, M25 |
| Database webhooks | **New:** triggers that call a workflow or put a message in Queues. | M31 |
| pg_cron, pgmq | Cron on demand and Queues; no second scheduler or queue in the database. | M23, M24 |
| Storage | Buckets and the `files` binding. **New:** bucket policies by user and path, and signed URLs through the gateway. Image transforms come with Images. | M31, M30 |
| Auth | User directories, realms, SSO and passkeys (ADR-0048, 0076). **New:** claims for RLS policies (`auth.uid()`-like helpers). | done, M31 |
| PITR, backups | Done (ADR-0067, 0069, 0070). | done |
| Read replicas | **New:** streaming replicas of a PostgreSQL instance in another region (ADR-0042). | M31 |
| Supavisor | Pooling in the bindings proxy (ADR-0083). | M23 |
| Vault | Sealed secrets (ADR-0055). | done |
| Type generation, migrations CLI | Strata (generators, `strata generate` and `strata migrate`). | M23 |
| Advisors and logs | **New:** security and performance checks (missing RLS, unused or missing indexes, slow queries from `pg_stat_statements`) and query logs. | M31 |
| PostgREST, pg_graphql | Not adopted: applications define their own API, and the SDK and Strata cover direct access. | – |

## 5. Order of work

1. ADR-0083:
   - the shared bindings proxy with PostgreSQL pooling;
   - the internal-only data path;
   - standalone PostgreSQL by reference;
   - removing the public PostgreSQL listener;
   - isolation hardening of PostgreSQL instances and SQLite databases.
2. Database editor: the API, then the console page.
3. `@opngw/sdk`: TypeScript, then Go, against the RPC contract; the Strata ORM on top of it
   (TypeScript SDK and Strata done, in the repositories `opngw-sdk` and `opngw-strata`).
4. Scale to zero for containers: an idle stop, and a gateway that holds the request until the
   container is up (done, ADR-0085: opt-in per environment).
5. SQLite as the default database in the starter manifests and the creation wizard (done,
   ADR-0083 addendum: starters declare a SQLite `db`, `postgres` or `none` on request).
6. Isolate runtime (ADR-0086): workerd on runners, a component kind for JS/TS/Wasm, and bindings
   in `env`.
7. Workflows and cron on demand; service bindings between applications (ADR-0087: control
   plane and agent done; SDK helpers and a run on a real Docker host open).
8. KV and Queues (M24, ADR-0090: platform, agent and SDKs done; console pages open), Durable
   Objects and Workflows (M25).
9. Email routing (M26, after M22's sending), Realtime with TURN and the SFU (M27), Browser Run (M28).
10. Database branching and the other Supabase-style features (M31), branching first.
11. The network: anycast PoPs, backbone, tunnels, Spectrum (M29); later products (M30).
