# ADR-0052: Application manifest `opngw.yaml`

- **Status:** accepted
- **Date:** 2026-11-30
- **Context:** PLAN §6.9, M18; builds on ADR-0033 (document style), ADR-0015 (rate limits) and the
  route access model (PLAN §5.4)

## Context

Application hosting (M18) builds and runs repositories. The repository has to say what to build,
how to run it and where it is reachable. One repository is often a monorepo with a frontend, an API
and background jobs that belong together and deploy together. The file is untrusted input: anyone
who can push to the repository writes it.

## Decision

- **One manifest per application**, `opngw.yaml` at the repository root, with `version: 1`. A newer
  version is refused with a clear message instead of being read partially.
- **Components** are a map by name, so the name is unique and doubles as the internal DNS name
  (a DNS label starting with a letter). Each has a `kind`:
  - `api` and `application` listen on a port, have replicas, an optional readiness check and
    optional public routes;
  - `workflow` has no port, replicas, readiness check or route; it declares an entry point and at
    least one trigger (cron schedules, event names, or `api: true`), retries and a timeout;
  - `worker` runs continuously without a route: a queue consumer without a port, or with
    `protocol: tcp` a service only other components reach (a database with a volume until M19).
- **One image, several commands:** `start` replaces the start command of any image, so one build
  serves an API and its worker; `release` runs once per rollout in the new image before new
  instances start (migrations) and stops the rollout on failure.
- **Source:** either a ready `image`, or a `build` with a context and a Dockerfile, or a `preset`
  (Next.js, Astro, vinext, Angular, static; Go, FastAPI, Hono, Express; Python, TypeScript) that
  generates the Dockerfile. A preset must match the kind (workers take the API presets) and
  supplies the default port; `build.command` only replaces a preset's build command. Paths are relative and may not leave the repository.
- **Routes use the normal route model**: host, prefix, `access` (`RouteAccess`, default-deny) and
  `rate_limits` (`RateLimit`), so WAF, authentication and the identity header apply unchanged.
  Hosts are fully qualified; one wildcard level under a domain (`*.example.com`) is allowed (since
  2026-12-01, for customer portals). A host and prefix may be routed to one component only.
- **Secrets by reference only:** `secrets` maps a variable to the name of a secret sealed in the
  control plane. Names allow only letters, digits, `-` and `_`, so a pasted connection string is
  rejected. A variable comes from `env` or from a secret, never both; `OPNGW_` is reserved.
- **Environments:** without a section, `production` deploys the default branch. Otherwise each
  environment deploys a `branch`, the default branch (at most one) or pull request previews
  (`pull_requests: true`, at most one). Per environment and component, replicas, resources,
  variables and secret references can differ.
- **Dependencies** (`depends_on`) must name other components and may not form a cycle.
- **Validation collects every problem** with line, column and document path
  (`components.web.port`) instead of stopping at the first. The schema is checked by
  `opngw_core::manifest::parse`, shared by the CLI (`opngw app validate`, offline) and the control
  plane. Unknown fields are errors. Files over 256 KiB are refused before parsing. A file starting
  with `format:` is recognized as a tenant configuration (ADR-0033) and named as such.
- **Units are explicit strings**: CPU `"500m"`/`"0.5"`, sizes with binary units (`Mi`, `Gi`),
  durations `"30s"`/`"5m"`/`"1h"`. Limits: 32 components, 100 replicas, 10 retries, one day per
  workflow run.
- **Applications are stored per tenant with the manifest as submitted** (table `applications`,
  name unique per tenant and taken from the manifest), so positions in problems match the file.
  Every write validates it; reading `config:read`, writing `config:write`. A starter generator
  (`opngw_core::manifest::starter`) backs the creation wizard (API, application or workflow, with an
  optional preset).

## Consequences

- The control plane can turn a validated manifest into builds, deployments and managed routes without
  reading YAML again; `Manifest` is plain data.
- Tenant configuration (`opngw config`) and application manifests are different documents; the
  `format`/`version` key and the hint above keep them apart even though both are YAML.
- Fields for later items (service identities, mTLS, Kubernetes specifics, Wrangler import) are added
  in a compatible way or with `version: 2`.
