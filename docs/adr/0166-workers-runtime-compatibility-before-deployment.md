# ADR-0166: Workers runtime compatibility, checked before deployment

- Status: accepted
- Date: 2026-12-07
- Deciders: opngw-cto
- Related: ADR-0122 (Workers projects without manual steps), ADR-0086 (isolate runtime),
  ADR-0083 (bindings), ROADMAP M18, M19

## Context

ADR-0122 checks the **Wrangler configuration**: every key, binding and compatibility flag gets a
mapping or a diagnostic before anything is built. Two things were only found at run time:

1. **What the code uses.** A Worker that imports a module the shipped workerd does not have
   (`cloudflare:` modules opngw does not offer, `node:` modules without `nodejs_compat`) built,
   deployed and then failed at its first request.
2. **What the installation offers.** A binding whose backend the installation lacks (a bucket
   without a storage node, a D1 database without a database node, KV without the bindings proxy)
   was refused or left unserved part-way through provisioning, one problem per attempt.

## Decision

### 1. Two reports

The configuration report stays as it is (ADR-0122 §2, §8). The runtime report is new and uses the
same diagnostic shape: `{level, path, code, message, docs}`. Every message names the exact import
or binding and a concrete fix.

### 2. The runtime catalog, generated

`scripts/workers-runtime.py --generate` reads workerd's source of the shipped release
(`WORKERD_VERSION` in `opngw_core::workers_runtime`, the tag `v<version>` on GitHub) and writes:

- `crates/opngw-wrangler/src/flags.txt`: the compatibility flags (`name -`, experimental
  `name x`) from `compatibility-date.capnp`;
- `crates/opngw-core/src/workers_runtime/modules.txt`: the importable modules,
  `cloudflare:<m>` and `node:<m>` from `src/cloudflare` and `src/node` (without `internal/`);
- `crates/opngw-core/src/workers_runtime/workerd.lock`: version, date and the SHA-256 of both.

The output is sorted and depends only on the tag. `scripts/check.sh` runs
`scripts/workers-runtime.py --check`, which fails when:

- the files do not match the lock, or the lock does not match `WORKERD_VERSION`/`WORKERD_DATE`;
- `../opngw-agent/Dockerfile` (when checked out) pins another workerd;
- a cached source tarball (`~/.cache/opngw-workerd-src`) regenerates to something else.

A workerd upgrade is therefore one change: bump `WORKERD_VERSION`/`WORKERD_DATE`, regenerate,
commit.

opngw's own status overlays the module list: `cloudflare:ai` is unsupported until M30 (v0.2.3);
every other module workerd has is supported.

### 3. The build checks the imports

The `wrangler` preset's pack (ADR-0122 §4) runs Wrangler's dry run with
`--metafile` and reads the bundle's external imports from esbuild's metafile, each with the
input that imports it: exact, no source scanning. A framework build that Wrangler does not
bundle (the cf Build Output, ADR-0122 A1) has no metafile; its modules' static and dynamic
import specifiers are read instead. For each import:

| Code | Level | When | Fix in the message |
|---|---|---|---|
| `unsupported_runtime_module` | error | a `cloudflare:` module workerd does not have, or `cloudflare:ai` | remove the import, or the opngw equivalent / ROADMAP item |
| `node_module_without_compat` | error | a `node:` module (or a bare Node built-in) without `nodejs_compat` (`node:async_hooks` also with `nodejs_als`) | `set compatibility_flags = ["nodejs_compat"]` |
| `unsupported_node_module` | error | a `node:` module workerd does not have | remove it or use a package that does not need it |

Errors fail the build as ADR-0122's do: one line per diagnostic,
`opngw: <code>: module:<specifier>: imported by <file>; <message> (<docs>)`. The report goes to
`/opngw/runtime.json` (`workerd`, `imports`, `diagnostics`) in the image.

### 4. The control plane checks the installation

Before a **new** deployment is stored (`POST …/deployments`, the deployments that pushes,
previews and imports start), the preflight compares every resource of the manifest with what the
installation has:

| Resource kinds | Needs |
|---|---|
| `bucket` (provider `opngw`) | an approved storage node, `[hosting.bindings]` or `[hosting] storage_endpoint`, the vault |
| `sqlite` (D1) | an approved database node, `[hosting.bindings]` or `[hosting] database_endpoint`, the vault |
| `kv`, `queue`, `analytics_engine` | `[hosting.bindings]`, the vault |
| `workflow`, `images`, `realtime`, `stream`, `media` | `[hosting.bindings] control`, the vault |
| `email` | `[email]` and `[hosting.bindings] control` |
| a standalone PostgreSQL database (`database: <name>`) | `[hosting.bindings]` |

Anything missing is a `binding_unavailable` error on `resources.<r>`, whose message names what
is missing and how to add it (for example "this installation has no approved storage node; add
one (self-hosting/data-nodes#a-storage-node-on-another-host) and approve it"). All of them come
in one answer: `422 runtime_incompatible` with `diagnostics[]`, the shape of
`422 wrangler_unsupported`. The translate endpoint (`POST …/applications/translate`, and with it
`opngw translate` and the console's import) adds the same diagnostics to its report, on the
Wrangler key path the resource came from.

The preflight runs only where a new deployment starts. It never stops, scales down or fails a
running deployment, and the deployment loop, restarts, scaling and the routing sync do not call
it: an installation that loses a capability keeps serving what runs and refuses only new
deployments.

### 5. Not checked

- Single methods of a binding: what the runner cannot do still throws `unsupported_in_opngw` at
  run time (ADR-0122 §9), e.g. service binding RPC with streams.
- Behaviour behind compatibility dates newer than workerd's (`compatibility_date_clamped`,
  ADR-0122 §6).
- A local check (`opngw translate --bundle <dir>`) comes later (ROADMAP M18).

## Consequences

- A Worker that cannot run on opngw fails its build with the import that causes it, and a
  deployment that the installation cannot serve is refused before anything is provisioned, with
  every missing capability at once.
- A workerd upgrade cannot leave the flag and module lists behind: the gate fails until they are
  regenerated.
- The pack needs Wrangler with `--metafile` (Wrangler 3 and 4); an older project Wrangler is
  read like a framework build.
