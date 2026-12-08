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
  is stored and audited first), else the stored one. (Changed by the addendum 2026-12-08: every
  deployment reads one commit, and a rollback deploys the earlier deployment's snapshot.) Starting a deployment supersedes an unfinished one of the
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

## Addendum (2026-12-08): deployments pinned to a commit, rollback to the deployed snapshot

The manifest, the OpenAPI documents (ADR-0082) and the builds (ADR-0058) were each read from the
connected branch at a different moment, and a rollback took the current `opngw.yaml`. A branch
that moved in between mixed two commits in one deployment, and a rollback could go out with newer
OpenAPI documents or configuration than the images it restored.

- **One commit per deployment.** When a deployment starts, the branch is resolved to a commit
  once, and the manifest, the OpenAPI documents and the builds (`BuildKit` Git context
  `<repository>#<sha>`) all read that commit. A push deployment takes the webhook's `after` commit,
  even when the branch has moved on since. A manual or API deployment resolves the branch: GitHub
  repositories through `GET /repos/{owner}/{repo}/commits/{branch}` (`Accept:
  application/vnd.github.sha`, with the source's installation or stored token), other Git hosts
  through Git's smart HTTP reference advertisement (`GET <url>/info/refs?service=git-upload-pack`,
  pkt-lines parsed by the control plane, which has no `git` binary; the token as HTTP basic
  authentication `x-access-token`, never logged). A full commit id (a preview's head, ADR-0100)
  is used as it is. Other Git hosts keep the stored manifest (their files cannot be read
  directly), and their builds and documents read the resolved commit.
- **Reaching other Git hosts:** the control plane fetches a tenant-supplied URL, so every hop
  (redirects included) must be a public address, as for Stream webhooks;
  `[hosting] allow_private_repositories = true` allows private ones (labs, an internal GitLab).
  TLS trusts the web PKI plus, for repository access only, the CA certificates in
  `[hosting] repository_ca_file` (an installation's own CA), read at every resolution.
  Builds of such a repository need the CA too, and `BuildKit` has no per-build CA for Git
  contexts (trusting it in the daemon would trust it for every build): the control plane sends
  the CA with the build job (`BuildJob.git_ca`, repositories outside GitHub only), and the runner
  then fetches the pinned commit itself with a pinned `git` in its image (the commit by id;
  servers that refuse unadvertised commits get the branches, then their history), the CA and the
  token in `git`'s environment for that call only, within a size and time limit, and hands
  `BuildKit` the files without `.git` as a local context. Its working directory is removed
  afterwards in every case.
- **Stored per deployment:** `commit_sha` (`application_deployments.commit_sha`, migration 0222;
  `null` without a connected repository and for earlier deployments) next to the manifest as
  deployed and the OpenAPI documents (`application_openapi`), which were already stored. The
  deployment JSON (single and list) shows `commit_sha`; the audit action `application.deploy`
  records it.
- **Rollback is the deployed snapshot (behaviour change).** `POST …/deployments/{id}/redeploy`
  deploys the earlier deployment's images, manifest, OpenAPI documents and commit again; the
  repository is not read (a build that the earlier deployment lacked reads its commit). The
  optional body `{"source": "current"}` keeps the former behaviour: the earlier images with the
  current `opngw.yaml`, read again from the repository at the commit its branch points at now.
  A rollback resets code and configuration only: database schemas and data, buckets, secrets and
  variables stay as they are.
- A redeployment by the control plane (PostgreSQL minor upgrade, ACME key or management token
  rotation) reads the commit of the deployment it repeats; applying realtime changes (ADR-0170
  §6) redeploys the live deployment's snapshot. PostgreSQL point-in-time and Durable Object
  restores keep their behaviour (current `opngw.yaml`), pinned to the commit the branch points at.
- A reference that cannot be resolved refuses a deployment that reads the repository (builds or
  OpenAPI documents) with `502 repository_unreachable` or `422 reference_not_found`; one that
  reads nothing goes ahead without a commit.
