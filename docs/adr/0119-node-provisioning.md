# ADR-0119: Node provisioning through infrastructure providers

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M15 items "Docker provider via local socket (containers on the control plane
  host)", "Provisioning jobs: single-use setup keys, cloud-init, state machine, cleanup on
  failure", "Reconciliation desired vs. actual, scale down with drain, audit of provider calls"
  and "Console: deploy gateways/edges per click"; the provider contract in
  `crates/opngw-control/src/providers.rs` (Hetzner Cloud adapter, Proxmox catalog), setup keys and
  node enrollment (PLAN §6.5, M6), runner nodes (ADR-0053)

## Context

The platform stores infrastructure providers with sealed, write-only credentials and has a
provider-neutral Rust contract (`InfrastructureProvider`: machines, networks, firewalls, placement
groups, floating IPs, load balancers) with a Hetzner Cloud adapter. Nothing uses it yet: operators
still start gateways, edges and runners by hand, create a setup key, copy its secret and the sync
CA onto the machine and wait for the node to join. Nothing removes a node again, nothing notices a
machine that was deleted at the provider, and nothing cleans up after a half-finished setup.

Labs and small installations have one host. They need more gateways or a second edge on the same
host, without a cloud account.

## Decision

### 1. Docker provider over the local socket

`kind: docker` creates nodes as containers on the Docker Engine of the control plane host, over
its Unix socket (`settings.socket_path`, default `/var/run/docker.sock`; HTTP/1.1, Engine API
v1.43). It has no credentials. It is single-host and meant for labs and small installations.

- Each machine is one container `opngw-node-<name>` plus one named volume `opngw-node-<name>`
  mounted at the node's state directory. Both carry the labels `com.opngw.resource=<resource id>`
  and `com.opngw.role=<role>`; list and delete only touch containers with the label, and delete
  checks that the label matches the resource ID before it removes container and volume.
- Containers run like the compose services: read-only root file system, all capabilities dropped,
  `no-new-privileges`, restart `unless-stopped`, attached to `settings.network` (default
  `opngw_opngw`, the compose network, where `https://control:8444` reaches the sync API). Runner
  containers additionally get the host's Docker socket and `settings.docker_gid`, as the compose
  runner does; runners are refused unless `settings.allow_runner` is `true`.
- Configuration files are uploaded into the volume (Engine archive API, which is allowed on a
  volume of a container with a read-only root file system) before the container starts, owned by
  uid/gid 65532 (the images' non-root user) with mode `0600`.
- Sizes are presets (`small` 512 MiB / 0.5 CPU, `medium` 1 GiB / 1 CPU, `large` 2 GiB / 2 CPU);
  the only location is `local`. Network, firewall, placement-group, floating-IP and load-balancer
  operations answer "not supported by the Docker provider".
- The control plane needs the socket: an operator mounts it into the `control` service
  (`docker-compose.docker-provider.yml`). Access to the socket is root on the host; the provider is
  opt-in and documented as such.

### 2. Node bootstrap, provider-neutral

`MachineSpec` gains two optional fields:

- `bootstrap: NodeBootstrap` — role, container image of the node software, state directory,
  environment, command and files (relative to the state directory). The setup-key secret is in
  the environment; `Debug` redacts every environment value.
- `user_data` — cloud-init for VM providers, rendered from the bootstrap (§4). The Hetzner adapter
  passes it as `user_data`.

The control plane builds the bootstrap per role from the provider's settings:

| Setting | Meaning | Default |
| --- | --- | --- |
| `sync_endpoint` | sync API URL the node connects to | `https://control:8444` |
| `sync_server_name` | name expected in the sync certificate | host of `sync_endpoint` |
| `sync_ca_pem` | CA that signed the sync certificate | the installation's infrastructure CA |
| `images.gateway` / `images.edge` / `images.runner` | container images of the node software | `ghcr.io/benouarets-dev/opngw/{gateway,edge,agent}:<control plane version>` (a lab sets e.g. `opngw/gateway:local`) |

Gateways and edges get a generated `node.toml` (listener, admin, `[sync]` with `state_dir`,
`node_name` and the CA file) and `OPNGW_SETUP_KEY`; runners get the `opngw-agent run` environment
(`OPNGW_ENDPOINT`, `OPNGW_CA`, `OPNGW_SETUP_KEY`, `OPNGW_NODE_NAME`).

### 3. Provisioning jobs

A provisioning job (`provisioning_jobs`, platform-only) creates exactly one node:

```
requested → creating → enrolling → ready
    │           │           │          └→ draining → cleaned   (scale down, §5)
    └───────────┴───────────┴→ failed → cleaned                (cleanup on failure)
```

- **requested → creating:** a single-use setup key is created for the job (`max_uses = 1`, valid
  for one hour, role and region of the job, no approval). Its secret only lives in memory, inside
  the bootstrap of the provider call that follows in the same step; the job stores the key's ID.
- **creating → enrolling:** `create_machine` with the job ID as resource ID; the job stores the
  provider's machine ID. A job found in `creating` after a restart lists the provider's machines
  for its resource ID and continues, or fails.
- **enrolling → ready:** the node that joined with the job's setup key (`nodes.setup_key_id`) is
  recorded and has reported once (`last_seen_at`). After 15 minutes without that the job fails
  (`enroll_timeout`).
- **failed → cleaned:** cleanup revokes the setup key, deletes the machine (by stored ID, or every
  machine carrying the job's resource ID) and the joined node. A cleanup step that fails keeps the
  job in `failed` with the error and is retried on the next pass; `cleaned` is final.
- The worker runs every 10 seconds in the control plane, one job step at a time per job.

Jobs are created through `POST /api/v1/platform/infrastructure/provisioning-jobs` (provider, role
`gateway`/`edge`/`runner`, region, location, size, count 1–20) and listed newest first with
`page`/`per_page`. `DELETE …/provisioning-jobs/{id}` decommissions a node: a ready job drains, any
other active job fails and is cleaned up.

### 4. cloud-init

For VM providers the bootstrap is rendered as `#cloud-config`: `write_files` places the files
under `/etc/opngw/<role>/` and the environment in `/etc/opngw/<role>/node.env`, all mode `0600`;
`runcmd` starts the node image with Docker (`--network host`, restart `unless-stopped`, the state
directory as a host directory). The OS image must provide Docker (e.g. Hetzner's `docker-ce`).
User data is readable through the provider's metadata service on that machine; the setup key in
it is single-use and expires after an hour, and is already spent once the node joined.

### 5. Node pools and reconciliation

A node pool (`node_pools`) is desired state: provider, role, region, location, size and
`desired_count` (0–50), and `drain_seconds` (default 300). The reconciler (same 10-second loop):

- **desired vs. jobs:** fewer active jobs (`requested` … `ready`) than desired → new jobs; more →
  the newest jobs are scaled down, jobs that are not ready yet first, ready ones drain.
- **drain:** a draining node is set unapproved, so the next published configuration leaves it out
  of the edges' gateway list and it receives no new configuration, and keeps serving what is in
  flight; after `drain_seconds` the job is cleaned up (machine and node deleted) and ends `cleaned`.
- **actual vs. desired:** each provider's machines are listed (`list_machines`, opngw-labelled
  only). A machine whose resource ID is a job of this installation that already ended `cleaned`
  is an orphan and is deleted; a machine with an unknown resource ID may belong to another
  installation sharing the provider account and is only reported (`provider.orphan` in the audit
  log), never deleted. A ready job whose machine is gone fails (`machine_missing`) and is
  replaced on the next pass.
- A pool can be deleted only at `desired_count = 0` with no active jobs.

### 6. Audit

Every provider call made for a job, a pool or reconciliation is written to the audit log as
`provider.<operation>` (`create_machine`, `list_machines`, `delete_machine`, `orphan`) on
`provisioning_job:<id>` or `infrastructure_provider:<id>`, with provider, kind, machine ID,
outcome and duration, never credentials or user data. State changes are audited as
`provisioning_job.<state>`, pool changes as `node_pool.create|update|delete`.

### 7. Visibility

Jobs, pools, machine IDs and node details are platform-only (`PlatformManage` on the platform
surface). The tenant console keeps showing only summarized configuration activation.

## Consequences

- Operators can add and remove gateways, edges and runners per click on one host (Docker) or on
  Hetzner Cloud; the same job model will serve Proxmox VE once its machine adapter exists
  (cloud-init clone), which stays open.
- Mounting the Docker socket into the control plane is a privilege the operator opts into.
- Draining relies on edges following the published configuration; a Hetzner load balancer in front
  of gateways is not yet updated by pools.
- Migrations 0142 (`provisioning_jobs`) and 0143 (`node_pools`).
