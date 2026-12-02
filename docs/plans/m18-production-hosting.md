# Plan: M18 application hosting to production (first application: Manduo)

Status: draft, 2026-11-30. Scope: the smallest complete path from today's state (manifest schema,
stored applications, console page) to running Manduo in production on opngw-managed hosting.
Everything else in M18 (Kubernetes, Wrangler import, gVisor, preview environments, multi-runner
scheduling) follows after the go-live.

## 1. What Manduo needs

| Part | Today in Manduo | Needs from hosting |
|---|---|---|
| `api` (Go, `manduo serve`) | binary, no Dockerfile | image build, port 8080, health check, secrets, route `/v1` with OAuth |
| `worker` (Go, `manduo worker`) | same binary | long-running process **without port or route** |
| migrations (`manduo migrate`) | command | **release step** that runs once per rollout, before new instances start |
| `web` (Next.js 16) | `next build` / `next start` | image build (preset `nextjs`), port 3000, public route, secrets |
| PostgreSQL 18 | dev compose only | **stateful TCP service** with a managed volume, backups, never public |
| sign-in | opngw user directory (M17) | unchanged |
| mail | Mailpit in development | production SMTP provider (open decision) |

## 2. Gaps

1. **Manifest v1** has no worker kind, no TCP protocol for internal services and no release
   command. → manifest additions (backward compatible within `version: 1`).
2. **No runner.** `opngw-agent` validates workloads and enrolls hosts but does not run anything on
   behalf of the control plane.
3. **No deployments of applications**: no desired state, no rollout, no rollback, no history.
4. **No application secrets** per application and environment.
5. **No link to the gateway**: routes and pools from the manifest are not created.
6. **No builds and no Git connection**; Manduo has no Git remote yet.
7. **No logs** of hosted components in the console.
8. **Production basics outside M18**: server, public DNS for `manduo.app` (no NS records as of
   2026-11-30), SMTP provider, backups of opngw and Manduo data.

## 3. Phases

### Phase 1 – Manifest additions — done

- `kind: worker`: replicas, resources, env, secrets, volumes; no port, no route, no health path
  (liveness = process running).
- `protocol: tcp` for components that only other components reach (PostgreSQL); never routable.
- `release: { command, timeout }` on a component: runs once per rollout in a fresh container of the
  new image, before any new instance starts; failure stops the rollout.
- `image` components with volumes become the way to run a database until M19 data services exist.

### Phase 2 – Runner on a single host (Docker Engine) — done (ADR-0053)

- New node role `runner`, joined with a setup key like gateways; `opngw-agent run` keeps an
  outbound mTLS gRPC stream to the control plane (same pattern as the gateway sync API).
- Backend: Docker Engine API over the local socket (single-host installations, ADR to follow);
  containerd stays the hardened backend for later.
- Restricted operations only: pull by digest from the allowlisted registry, create/start/stop/remove
  containers labelled with tenant, application, environment and component; no privileged
  containers, no host networking, no host mounts except managed volumes, read-only root file
  system where possible, dropped capabilities, resource limits from the manifest.
- One private bridge network per application environment; components resolve each other by
  component name. The gateway reaches public components through a published port bound to the
  runner's private address only.
- Reports container state, health check results and exit codes; streams logs on request.

### Phase 3 – Deployments, secrets, gateway — done (ADR-0054)

- **Secrets** per application and environment: write-only values sealed with the vault (as platform
  secrets), names referenced by the manifest; injected as environment variables at container
  creation; never in logs, audit entries or API responses.
- **Deployment** = manifest revision + image digest per component + environment. API:
  `POST …/applications/{id}/environments/{env}/deployments` with image references, list, rollback to
  an earlier deployment. Audit log entries for every step.
- **Rollout** per component: release step → start new instances → wait for health → switch gateway
  targets → stop old instances. Failure keeps the old instances and marks the deployment failed.
- **Gateway**: each routed component gets a managed pool (targets = runner address and published
  port) and its routes in the normal route model, marked as managed by the application, so WAF,
  OAuth and the identity header apply unchanged. Deploys go through the existing deployment and
  sync path.

### Phase 4 – Images without a builder (go-live path) — opngw side done (`opngw app deploy`)

- Images are built outside opngw (`docker build` on a workstation or a script) and pushed to an
  OCI registry; deployments reference them by digest.
- Manduo gets Dockerfiles for `api` (one image for serve, worker and migrate) and `web`, plus its
  `opngw.yaml`.

### Phase 5 – Console and operations

- Application page: environments, deployments with status, rollback, secrets (write-only), recent
  logs per component.
- Backups: scheduled `pg_dump` of the database component through a release-like job, plus the
  existing control-plane backup; restore runbook.
- Go-live runbook for Manduo: server, DNS, certificates, directory domain, OIDC client, secrets,
  first deployment, verification checklist from `docs/guides/manduo.md` §4.

### After the go-live

Builder nodes with rootless BuildKit and the Git connection (GitHub App or deploy key), push-to-deploy,
preview environments per pull request, containerd backend, Kubernetes runtime, Wrangler import.

## 4. Open decisions

1. Server for production (provider, CPU architecture, size) and whether one host runs both opngw and
   the runner at first.
2. OCI registry for images (for example GitHub Container Registry or a self-hosted registry).
3. Git hosting for Manduo (needed only for builds after the go-live).
4. SMTP provider for production mail.
5. Domain `manduo.app`: registration and delegation.
