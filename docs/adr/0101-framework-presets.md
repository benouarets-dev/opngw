# ADR-0101: Framework presets build and are detected

- **Status:** accepted
- **Date:** 2026-12-04
- **Refs:** PLAN.md §6.9, ADR-0052 (manifest), ADR-0057 and ADR-0058 (builds), ADR-0084 (GitHub)

## Context

`opngw.yaml` accepts presets (`nextjs`, `astro`, `vinext`, `angular`, `static`, `go`, `fastapi`,
`hono`, `express`; `python` and `typescript` for workflows) and the creation wizard writes them,
but a deployment refused every component without `build.dockerfile`. Importing a repository
without `opngw.yaml` failed with `no_manifest` instead of suggesting what the repository needs.

## Decision

The control plane generates the Dockerfile of a preset and sends it with the build; repository
detection suggests a preset when there is no `opngw.yaml`.

- **Dockerfile.** `Preset::dockerfile(build, start)` in `opngw-core` writes it: Node presets on
  `node:22-alpine` install with the lock file's package manager (pnpm, yarn, npm) and run the
  `build` script if there is one, Astro starts `dist/server/entry.mjs`, Angular the SSR
  `server.mjs`, `static` copies `dist`, `build`, `out` or `public` into a BusyBox `httpd` on 8080,
  `go` builds a static binary into distroless, `fastapi` installs `requirements.txt` or
  `pyproject.toml` and starts `uvicorn main:app`. `build.command` replaces the build step and
  `start` the start command; `build.dockerfile` or `image` stay the escape hatches and win.
  Workflow presets are not built as images (workflows run on demand, M23).
- **Transport.** `BuildSpec`/`BuildJob` get `dockerfile_text` (proto field 9); `dockerfile` is empty
  then. The agent writes it into a local directory and passes it as BuildKit's `dockerfile` input
  (it already supports this internally). Older runners ignore the field, so a preset build is only
  given to a runner from agent 0.1.6 on; otherwise the deployment is refused with a clear message.
- **Detection.** `POST /tenants/{tenant}/applications/detect` reads, at the given branch and path,
  `opngw.yaml` (which wins) and else `package.json`, `go.mod`, `requirements.txt`,
  `pyproject.toml` and `index.html` through the tenant's GitHub installation or a token that is
  not stored. Dependencies decide (`vinext` before `next`, then `astro`, `@angular/core`, `hono`,
  `express`, `vite` → static), then `go.mod`, FastAPI in the Python files, then `index.html`. The
  answer carries the preset, its kind and port and a starter manifest; the console creates the
  application from it and connects the repository.

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Buildpacks / Nixpacks | many languages | another builder image and supply chain; larger images |
| Commit the generated Dockerfile to the repository | visible | writes to repositories; needs write permission |

## Consequences

- The agent must read `dockerfile_text` from the job once its `opngw-proto` dependency includes
  field 9 (agent release 0.1.6); until then preset deployments are refused on every runner.
- Base images are referenced by tag in the generated Dockerfile; the built image is pinned by
  digest as before.
