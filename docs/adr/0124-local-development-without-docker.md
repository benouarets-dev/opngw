# ADR-0124: `opngw dev`: local development without Docker

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** v0.2.0, ROADMAP M23 (user decision 2026-12-05: "opngw dev so aufbauen wie
  wrangler. da kommt es auch ohne Docker aus"); ADR-0086 (isolates in workerd), ADR-0087
  (cron, workflows, service bindings), ADR-0090 (KV, queues), ADR-0091 and ADR-0121 (Durable
  Objects, class hosts), ADR-0101 (presets), ADR-0108 (email bindings), ADR-0122 (Workers
  projects), opngw-sdk's dev runtimes (bindings RPC v1)

## Context

`wrangler dev` runs a Worker locally on workerd with simulated bindings, without Docker. An
opngw application has more parts: isolates, container components in any language, Durable
Objects in workerd and in class hosts, workflows, cron, queues and email. Deployments build
images with BuildKit, so the only local way so far was the developer's own Docker setup, or
none. Every SDK already ships a dev runtime (a bindings RPC v1 server on SQLite, opngw-sdk
06ce8a6), and the runners' workerd configuration lives in opngw-agent.

## Decision

### 1. The command

`opngw dev` in opngw-cli (module `src/dev/`, self-contained; the CLI's structure, release and
docs stay with their owners) runs the application of the current directory (`--cwd`) on the
developer's machine in one supervising process, without Docker or any container runtime:

- the manifest is `opngw.yaml`; without it a `wrangler.json`, `wrangler.jsonc` or
  `wrangler.toml` is translated **locally** with `opngw-wrangler` (ADR-0122, the crate the control
  plane uses; no server call). Warnings are printed like `opngw translate`, errors stop the
  command;
- `--env <name>` applies that environment's `overrides` (variables and secrets) as a deployment
  would; without it the components run as written. `OPNGW_ENVIRONMENT` is the name, else `dev`.
  Secret values come from `.dev.vars` (Wrangler's file, dotenv syntax) and `--var KEY=VALUE`
  (which also set variables); a secret without a value is left out with a warning, as Wrangler
  leaves it `undefined`;
- defaults like Wrangler: the gateway on **`127.0.0.1:8787`** (`--ip`, `--port`), state in
  **`.opngw/dev/`** (`--persist-to`); Ctrl-C (or SIGTERM) stops everything (children get SIGTERM,
  then SIGKILL after 5 s);
- **exit codes:** `0` after a clean stop, `1` when the project cannot run (invalid manifest,
  translation errors, workerd unavailable, a port taken, a build that fails before anything ran),
  `2` for usage errors (clap). A component that crashes later is restarted on the next file
  change and does not end the command (Wrangler keeps running too);
- **output:** human lines prefixed with the component (`[api] …`), or with `--json` one JSON
  object per line (`{"event": "ready" | "reload" | "build" | "log" | "request" | "error" |
  "stopped", …}`) like the other commands' `--json`; the `ready` event lists the gateway's URL,
  the bindings endpoint and every component's local address.

### 2. Isolates: workerd with the runners' configuration

- **Shared crate `opngw-workerd`** (opngw-agent workspace, `crates/opngw-workerd`): the isolate
  settings, the modules of a bundle, the Cap'n Proto rendering of a host and the generated
  modules (entry, assets, Cloudflare APIs, the vendored SDK bindings module). The agent and the
  CLI both render from it; nothing is copied. Where they differ is a **`Layout`**: the agent's
  container paths (assets under `/etc/opngw-workerd/a`, bindings over the per-environment Unix
  socket, objects in `/var/lib/opngw-objects`, sockets on `*`, only public addresses outbound) or
  the developer's (paths under `--persist-to`, the bindings endpoint on a loopback TCP port,
  sockets on `127.0.0.1`, outbound to public, private and local addresses so an isolate reaches
  services on the developer's machine as under Wrangler, no health socket).
- One workerd process serves every isolate component (one host, as one tenant's host on a
  runner), each on its own loopback port. workerd cannot reload its configuration: a change
  rewrites `config.capnp` and restarts the process (about 100 ms); the gateway holds requests
  meanwhile (at most 10 s).
- **Bundles** are built as the deployment builds them: a `wrangler` preset component runs the
  same install step, framework build and pack script (`wrangler deploy --dry-run` and the packer
  of ADR-0122 §4, its output directory now configurable with `OPNGW_PACK_OUT`) into
  `.opngw/dev/build/<component>`; an isolate with a `dev` command runs it with `OPNGW_DEV_OUT`
  (the directory to write the bundle to); an isolate with neither uses its build context as the
  bundle (plain JavaScript, no build). Assets and D1 migrations of the pack output work as on a
  runner.
- Durable Object classes of isolates live in workerd's own namespaces with SQLite storage in
  `.opngw/dev/objects/<unique key>/`, unique key `dev-<environment>-<class>`.

### 3. The workerd binary

Resolution in this order:

1. `--workerd <path>` or `OPNGW_WORKERD`: used as it is (a different version than the pinned one
   runs with a warning);
2. the cache: `<cache>/workerd/<version>/workerd` where `<cache>` is `--workerd-cache`,
   `OPNGW_WORKERD_CACHE`, else `$XDG_CACHE_HOME/opngw`, `~/Library/Caches/opngw` (macOS),
   `%LOCALAPPDATA%\opngw` (Windows) or `~/.cache/opngw`;
3. a download like Wrangler's and Miniflare's: the npm package
   `@cloudflare/workerd-<platform>` (linux-64, linux-arm64, darwin-64, darwin-arm64, windows-64)
   at the **pinned version 1.20261113.1** (the runners' image, whose compatibility date the
   translator and the crate pin) from the npm registry (`--npm-registry`,
   `OPNGW_NPM_REGISTRY`, `npm_config_registry`, default `https://registry.npmjs.org`), checked
   against SHA-256 sums compiled into the CLI (the agent's Dockerfile pins the same Linux sums),
   unpacked (`package/bin/workerd`) and renamed into the cache atomically.

`--offline` (or `OPNGW_OFFLINE=1`) never downloads: a missing binary is an error that names the
path to fill, so lab and test hosts without npm or GitHub use a pre-filled cache directory
(copied from any machine, or a mirror registry) or `--workerd`. The Linux binaries need glibc
(not Alpine/musl hosts).

### 4. Bindings: the Rust dev runtime in the CLI

The bindings come from **opngw-sdk's Rust dev runtime** (`opngw::dev`, feature `dev`) linked
into the CLI, not from `@opngw/sdk/dev` in Node:

- a Go, Python or Rust application needs no Node at all; Node is only needed by components that
  are JavaScript themselves (their own toolchain);
- it is the same bindings RPC v1 implementation the SDK contract tests check, with the same
  SQLite state schema as every SDK's dev runtime, so state written by `@opngw/sdk/dev` tests and
  `opngw dev` is interchangeable;
- one implementation to keep in step with the platform instead of a second one in the CLI.

Around it, the CLI's **dev bindings endpoint** (one loopback port: `OPNGW_BINDINGS_URL` of the
processes and the `rpc` service of the isolates) adds what the runtime lacks and passes
everything else on: Durable Object routes (§5), and the discovery answer of the manifest's
namespaces. Coverage:

| Binding | In `opngw dev` |
|---|---|
| bucket | objects, metadata, conditions, ranges, multipart; **versions** when the manifest enables versioning |
| sqlite (D1) | one file per binding, `.opngw/dev/<name>.sqlite`; D1 migrations of a Workers bundle applied by the entry module as on runners |
| kv | expiration, metadata, listing |
| queue | send, batches, pull; **consumers** from `triggers.queues` (batch size, retries, retry delay, dead-letter queue, delivery delay) |
| workflow | the runtime's engine (steps, sleeps, retries, events); calls go to the component that runs the workflow |
| cron | `triggers.cron` fires on schedule (UTC); `/__scheduled` fires at once |
| email | checked against the binding's policy, **never sent**: kept as `.opngw/dev/email/<binding>/<id>.eml`, listed at `/__email` |
| service | a component of the application by name; another application's service only with `--remote` |
| durable_object | isolate classes in workerd; class hosts of Go, Python, Rust and TypeScript components (§5) |
| postgres | the connection string of `--var <BINDING>_DATABASE_URL=…` (the developer's own PostgreSQL); without it `unavailable` |

### 5. Durable Objects in class hosts

A container component that defines classes (ADR-0121) runs **a second time** as its class host,
like on a runner: the same command with `OPNGW_OBJECT_HOST=1`, its own port and
`OPNGW_OBJECTS_DIR=.opngw/dev/objects`. The dev bindings endpoint routes
`/v1/objects/{namespace}/{id}/{fetch|rpc}/…` to it as
`/.opngw/v1/objects/{class}/{id}/…` with the invocation token, **one event at a time per
object** (calls whose object chain already holds the object are delivered at once, as on the
proxy), and fires the alarm each answer reports in `x-opngw-alarm` (the host's alarm list is
loaded when it starts). Calls to isolate classes go to the defining isolate's entry module as
`/.opngw/v1/objects/…`. Hibernatable WebSockets of class hosts are not proxied in dev (an
upgrade to a class-host object answers `501 not_supported`); isolate classes keep workerd's own
WebSockets.

### 6. Container components as processes

Each `api`, `application`, `worker` and `workflow` component runs as a plain process with the
command that matches what its deployment runs:

- **`dev`** (new optional component key, a shell command, or `{command, watch}`) wins; deployments
  ignore it. `watch: false` means the command reloads by itself (`next dev`, `air`, `uvicorn
  --reload`) and is not restarted on changes;
- else the **preset's local steps** from `opngw-core` (`Preset::local`), the same install, build and
  start steps its generated Dockerfile runs, from the same code so they cannot drift: Node
  presets install with the lock file's package manager when `node_modules` is missing, run the
  `build` script and `npm start`; `go` builds into `.opngw/dev/bin/<component>` and runs it;
  `fastapi` runs uvicorn; `static` builds and the CLI serves the output directory itself (no
  BusyBox); `build.command` and `start` replace the steps as in the Dockerfile;
- a component with only a Dockerfile or an image cannot run without Docker: it is listed as
  skipped with the hint to add `dev`.

Every process gets the component's variables (expanded with the built-ins), `PORT` set to a free
loopback port (several components may all listen on 8080 in production), `HOST=127.0.0.1`, and
`OPNGW_BINDINGS_URL`, `OPNGW_BINDINGS`, `OPNGW_INVOCATION_TOKEN`, `OPNGW_APPLICATION`,
`OPNGW_ENVIRONMENT`, `OPNGW_COMPONENT`. Internal DNS names (`http://api:8080`) do not exist
locally; service bindings do.

### 7. The local gateway

`127.0.0.1:8787` routes like the gateway: the manifest's routes by host and longest path prefix,
over every component; a `Host` that names no route host uses the routes of the first host, and
`<component>.localhost:8787` reaches a component directly (also one without routes). WebSocket
upgrades are passed on. Not enforced locally: WAF, rate limits, CORS answers, sign-in
(`access`), the identity header.

Reserved paths (only on the dev gateway):

- `GET|POST /__scheduled?cron=<expression>[&component=<name>]`: fires cron now (Wrangler's
  `/__scheduled`); without `cron` the first expression of every component;
- `POST /__queues/<queue>`: the body becomes one message (its content type kept);
- `GET /__email` (the captured messages), `GET /__email/<binding>/<id>` (the `.eml`);
- `GET /__opngw` (the components, their addresses and states, as JSON).

### 8. Invocations

The runtime's invocation target is the CLI: `/.opngw/v1/scheduled` goes to every component whose
`cron` has the expression, `/.opngw/v1/queue` to the queue's consumer, `/.opngw/v1/workflow` to
the component of the workflow, each with the invocation token, to its process or to its
isolate's socket.

### 9. Live reload

The project directory is watched (debounced 300 ms; `.opngw/`, `.git/`, `node_modules/`,
`target/`, `.wrangler/` and isolate build outputs ignored):

- a change in an isolate component's build context rebuilds its bundle and restarts workerd;
- a change in a process component's context restarts it (and its class host), unless its `dev`
  has `watch: false`;
- a change of `opngw.yaml`, the Wrangler file or `.dev.vars` reloads the whole project.

`--no-watch` turns it off. A failed build keeps the last good bundle running and prints the error.

### 10. `--remote`

`--remote` uses the bindings of a real environment instead of local ones: the dev bindings
endpoint forwards every binding call (except Durable Objects, which stay local) to
`ANY /api/v1/tenants/{tenant}/applications/{id}/environments/{env}/bindings/v1/{rest}` on the
installation with the CLI's login or `OPNGW_TOKEN` (the linked application; the environment is
`--remote-env`, else `--env`, else the manifest's first environment other than `production`).
The control plane checks that the caller may deploy the application and relays the call over a
new runner stream (`BindingCalls`, like `Invocations`) to the runner of the environment, which
sends it to its bindings proxy on the environment's socket; the proxy holds the credentials as
for every binding call. Bodies are limited to 4 MiB each way; `production` is used only when
`--remote-env production` names it explicitly.

As built (addendum 2026-12-06):

- **CLI.** `--remote-env production` sends `x-opngw-allow-production: 1` (a component's own header
  of that name is dropped); production reached through `--env` or a default is refused before
  anything is sent.
- **Control plane.** The route takes every method (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`,
  `DELETE`) and needs the deploy permission on the tenant; `production` without the header is
  `403 production_not_named`. `/v1/objects/…` and `/v1/containers/…` (Durable Objects stay local)
  and `/v1/postgres/…` (the accessor answers with the environment's own connection values) are
  `501 not_supported`. `api-version` is dropped from the query; the caller's credentials, cookies,
  `origin`, `x-forwarded-*` and hop-by-hop headers stay behind (at most 64 headers of 8 KiB). The
  call goes to the runner of the environment's live deployment (`409 not_deployed` without one)
  with a timeout of 120 s, and the control plane waits 10 s longer for the answer. Errors are the
  bindings RPC's `{"error": {"code", "message"}}` with the code in `x-opngw-error`, so a client
  tells them from an installation without the route: `runner_unavailable` (503: no
  `BindingCalls` stream, i.e. the runner is not connected or its agent is older),
  `not_bound` (409: the environment has no bindings on its runner yet), `timeout` (504),
  `too_large` (413 for the request, 502 for an answer over 4 MiB), `unavailable` (502). Every call
  is audited `application.binding_call` on `application:<id>/<env>/bindings/<kind>/<name>` with
  method, path, status, error code and duration (never the body or the query).
- **Runner.** `BindingCalls`/`BindingCallResult` (`opngw.runner.v1`, opngw-proto
  `proto-v0.2.0-dev.2`) run next to the bindings sync when the host has a bindings proxy: each call
  goes to the socket the proxy's configuration names for the environment (`not_bound` when it
  names none), as `Host: opngw-bindings` over HTTP/1.1, at most 16 at once; the path must be a
  bindings RPC path other than the local ones above. Answers over 4 MiB are `too_large`, never cut.
  A control plane without the stream answers `UNIMPLEMENTED` and is asked again after 5 minutes.

**Status (2026-12-06):** the control plane's relay and the `BindingCalls` stream are in place.
Runners take binding calls from the opngw-agent release that depends on `opngw-proto`
`proto-v0.2.0-dev.2`; until a runner has it, the relay answers `503 runner_unavailable`. An
installation without the relay still answers `404` without a code, which `opngw dev` reports as
`501 not_supported`.

## Consequences

- opngw-cli depends on `opngw-core`, `opngw-wrangler` (opngw), `opngw-workerd` (opngw-agent) and
  `opngw-sdk` (feature `dev`). Until opngw and opngw-agent are tagged with these crates the CLI
  builds against sibling checkouts (`../opngw`, `../opngw-agent`); the release switches them to
  git tags.
- The agent renders its isolate hosts through `opngw-workerd`; a change of the configuration
  shows in both places by construction.
- A preset's Dockerfile and its local steps share code in `opngw-core`.
- Not like the platform locally: no WAF, rate limits, sign-in or identity header; no internal DNS
  names; hibernatable WebSockets of class hosts; images and Dockerfile-only components; one
  machine only (no scale, no scale to zero).

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Docker Compose of the real images | identical images | needs Docker (what the user ruled out), slow rebuilds |
| `@opngw/sdk/dev` in Node as the bindings server | already the reference | Node for every application, also Go/Python/Rust ones |
| Miniflare for isolates | Wrangler's own simulator | a second configuration path next to the runners'; no class hosts, no opngw bindings |
| Copy the workerd config generation into the CLI | no cross-repository dependency | two copies drift; refused by the user |
| Reload workerd per isolate (one process each) | restarts only the changed isolate | Durable Object bindings between isolates need one process, as on runners |
