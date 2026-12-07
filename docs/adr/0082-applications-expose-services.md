# ADR-0082: Applications are the only way to expose a service

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** ADR-0007 (pools, targets, routes), ADR-0028/0032/0035 (APIs, versions, OpenAPI,
  usage), ADR-0052 (manifest), ADR-0054 (application routing)

## Context

The tenant console offered two ways to put a service behind the gateway: hosted applications,
whose `opngw.yaml` declares components (`api`, `app`, `worker`) with routes, replicas and health
checks, and five pages of gateway building blocks (APIs, Routes, Targets, Target pools, Rollout)
for services running elsewhere. Applications build their pools and routes themselves
(ADR-0054) and none of that shows on those pages, so a tenant that hosts its services saw five
pages without its own routes on them. An API in opngw is a component of an application; scaling
(replicas), health and routing belong to it.

## Decision

- **The console offers applications only.** The APIs, Routes, Targets, Target pools and Rollout
  pages and the gateway setup guide are removed. Routes of applications are shown with their
  application and component, as before.
- **No drafts outside applications.** Firewall rules, lists and the managed WAF go live on every
  change (`config:write` deploys the tenant's draft right away, audit `firewall.apply`); a change
  the gateways would reject answers `422` and is reported where it was made. The console drops
  the deploy banner, the draft/deploy/discard actions and the revision history. Applications keep
  their own deployments, rollbacks and history (ADR-0054). The management API keeps
  `/deployments`, `/changes` and rollback for automation.
- **The management API keeps the building blocks** (`/tenants/{t}/apis`, `/pools`, `/routes`,
  `/deployments`, OpenAPI import, the declarative configuration of ADR-0033), so the Terraform
  provider and existing automation keep working. They are not extended; removing them later
  needs its own announcement and migration path to applications.
- **What only the building blocks offered moves into the manifest** (follow-up, same ADR):
  - an `api` component may name an OpenAPI document (`openapi: ./openapi.yaml`): request
    validation, API versions with lifecycle and the developer portal entry come from it;
  - routes of a component may set `timeout`, `retries`, `cors`, `max_body` and `websocket`;
  - replicas per component and environment are shown and can be changed as an environment
    override from the console and the app, without a commit.

## Consequences

- One mental model: a service is a component of an application; its routes, replicas, health and
  API contract live in `opngw.yaml`.
- Services that run outside opngw can be put behind the gateway only through the API, Terraform
  or the declarative configuration until applications can describe an external upstream.
- Upstream TLS, HTTP/2 upstreams, circuit breakers and slow start stay reachable through the API
  only; applications get them when a component needs them.

## Addendum (2026-12-03): the manifest part

- `openapi:` on an `api` component is a path relative to its build context (or to the directory of
  `opngw.yaml` for an image), as a string or `{ path, validation }` with `block` (default),
  `monitor` or `off`. Each deployment reads the document from the repository at the deployed
  reference, checks it like an uploaded one (it compiles, has operations, at most 2 MiB) and stores
  its JSON with the deployment (`application_openapi`); the routing of the environment carries one
  schema per component (the pool name as id) that its routes reference. The management API serves
  it per environment. API versions with a lifecycle and developer portal entries from it are not
  part of this step.
- Routes take `timeout` (1s–300s), `retries` (1–5 additional attempts; the gateway's default
  statuses 502/503/504), `cors` (the route model's CORS settings), `max_body` (1Ki–1Gi) and
  `websocket`. They map one to one onto the gateway route; nothing else of the route model is
  added.
- Replica overrides without a commit are stored per application, environment and component
  (`application_replicas`, exported with the tenant). Setting one rewrites the replicas of the live
  version's services and assigns them to its runner, unless the environment sleeps; every later
  deployment applies the overrides after building its workloads. Removing one restores the live
  manifest's value.

## Addendum (2026-12-06): API versions and developer-portal entries

The building blocks' API versions carry a lifecycle the gateway enforces (ADR-0028); an `api`
component's contract lives in its repository instead, so its versions are read from the
documents that went live, not declared a second time.

- **A version is the document's `info.version`** (`unversioned` without one). When a deployment
  goes live, every OpenAPI document it carries is recorded as a version of its environment
  (`application_api_versions`, migration 0186): title, SHA-256 of the document, the newest
  deployment that carried it (its stored document is the version's reference), first and last
  time it went live, and the number of different documents deployed under the same version
  (`revisions`; more than one means the contract changed without a new version). Recording a
  deployment twice changes nothing; deployments that went live before this step are recorded the
  first time the portal listing reads their environment. Rows go with the application and its
  deployments; they are not exported (deployments are not).
- **Developer-portal entry per application:** `GET …/applications/{id}/apis` lists every `api`
  component with an `openapi:` document: title and description of the newest live document, the
  document's path and validation mode, per environment the live version, deployment, URLs (the
  hosts and prefixes the gateways serve for the component) and the number of operations, and the
  20 newest versions with the environments that run them. `GET …/apis/versions` pages through all
  of them (`environment`, `component`, `offset`, `limit` up to 200) with `live` per version.
  `GET …/environments/{env}/openapi/{component}?version=` serves the document of a version that
  went live there.
- **Console:** an **APIs** tab on applications with an `api` component: the listing, the
  reference of the chosen environment or version rendered on the server (operations by tag with
  parameters, request body and responses) and the version history of an environment, paged by URL
  parameters. Lifecycle states (deprecation, sunset headers) and the tenant-wide portal stay with
  the building blocks; replica overrides in the mobile app are a later step.
