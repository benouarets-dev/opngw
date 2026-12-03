# ADR-0054: Deployments, secrets and routing of hosted applications

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** PLAN §6.9, M18; builds on ADR-0052 (manifest) and ADR-0053 (runner nodes)

## Context

A stored manifest and a connected runner do not run anything yet. A deployment has to turn the
manifest, the images and the environment's secrets into workloads, run the release step before
the new version, keep the old version serving until the new one is ready, give the gateway the
new targets, and fall back cleanly when anything fails. The first production application
(Manduo) builds its images outside opngw, so deployments take image digests.

## Decision

- **Deployment = stored manifest + one image per component + environment.** Images must be
  pinned by digest; components built from source need one in the request, components with a
  pinned `image` in the manifest may omit it. Workflows cannot be deployed yet and are refused.
  The deployment stores the manifest as deployed, the images and the workloads built from them
  (`application_deployments`), so a rollback is a new deployment of an earlier one's images
  (`…/deployments/{id}/redeploy`). Every deployment — new, redeploy, rollback, push, PostgreSQL
  restore — uses the current `opngw.yaml`: read again from the connected repository (a changed one
  is stored and audited first), else the stored one. Starting a deployment supersedes an unfinished one of the
  same environment. Creating needs `config:deploy`; audit action `application.deploy`.
- **Workloads from the manifest:** one service per component (replicas, resources, variables and
  secret references with the environment's overrides; `start` split at spaces, no shell), a
  release workload per `release`, one network per application environment, volumes named per
  application environment. Routed HTTP components are published; `tcp` components and workers
  never are. The readiness check applies to published components.
- **Runner choice:** the runner of the environment's live deployment, else the approved runner
  with the fewest workloads; none is a `409 no_runner`.
- **Driver** in the control plane (every 2 s): `pending` → `releasing` (previous services plus the
  release workloads) → `rolling_out` (new services; the runner replaces containers after the new
  ones are ready) → `succeeded` when every replica of the new version runs and passes its check.
  A failed release step (non-zero exit), a release step that exceeds its timeout plus 10 minutes
  for the pull, or a rollout that is not ready within 15 minutes fails the deployment and assigns
  the previous live services again. Runner assignments are per application environment.
- **Secrets per application and environment**, write-only (`PUT/DELETE
  …/secrets/{environment}/{name}`, names only in listings; audit `application.secret.set` /
  `.delete` without values), sealed with the vault in the context
  `application-secret:<app>:<environment>:<name>`. Every referenced secret must exist when a
  deployment starts. Workloads carry only the names and a revision derived from the secrets'
  last change, so a changed value replaces the containers on the next deployment. The runner
  fetches values with `Runner.Secrets` for a workload assigned to it, when it creates a
  container, and keeps them only in the container's environment.
- **Routing:** for each live deployment, every routed component becomes a pool (no gateway health
  check: readiness is the runner's, any 2xx/3xx) whose targets are the reported addresses of its
  ready containers (of any version, so the gateway reaches old
  containers until the new ones are in), and the manifest's routes become routes of the normal
  route model (access, rate limits, WAF and identity header unchanged) owned by the tenant. The
  driver rebuilds this every tick, stores it (`application_routing`) and publishes a new
  snapshot when it changed. A host and prefix that the tenant configuration already routes stays
  theirs: the application's routing is left out (and logged) instead of failing the snapshot.
- **Certificates:** every host of a live application that no certificate covers gets one requested
  for the tenant: HTTP-01 for a host, DNS-01 with the tenant's DNS provider for a wildcard (only
  when the tenant has exactly one; otherwise it is requested by hand).
- **Drain:** the runner removes a replaced container only after its replacement has been ready
  for 30 seconds, long enough for the next report and the snapshot that points the gateway at it.
- **CLI** for builds outside opngw: `opngw app push`, `opngw app secret set` (value from standard
  input or a file) and `opngw app deploy --image component=ref --wait`.

## Consequences

- A push-to-deploy pipeline (builders, Git connection) only has to produce digests and call the
  same deployment API.
- Routing changes create configuration versions without a tenant revision, like other live
  changes; tenants do not see application routes in their drafts.
- One runner per application environment; spreading replicas over several runners is additive.
