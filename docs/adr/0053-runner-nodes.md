# ADR-0053: Runner nodes for hosted applications

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** PLAN §6.9, M18; builds on ADR-0052 (manifest), the sync API (PLAN §3.5) and setup
  keys (PLAN §6.5)

## Context

Hosted applications (M18) need hosts that run their containers. The first production target is a
single host that runs opngw and the application side by side; hardened multi-tenant runners
(containerd, gVisor, Kubernetes) follow. The control plane must stay the only place that decides
what runs, and a compromised control-plane connection must not turn a runner into a root shell.

## Decision

- **Role `runner`** next to `edge` and `gateway`. Runners join with a setup key of that role through
  the sync API (`Join`, then `Certify` for the node identity and `Rotate` for token rotation) — the
  same enrollment as gateways (`opngw-agent enroll`). They cannot call the data-plane methods of the
  sync API (snapshots, listener keys, introspection secrets, events, traffic, log queries, usage)
  and get no client certificate for targets; they are not listed in the snapshot's node trust.
- **Runner API** `opngw.runner.v1.Runner` on the sync listener: `Watch` streams the runner's
  **assignment**, `Report` records the state of its containers. Only runner nodes may call it.
- **An assignment is the complete desired state** of one runner: a version and a list of workloads
  (`opngw_core::workload`), one per component of an application environment — image pinned by
  digest, optional command, variables, port and whether it is published, replicas, resources,
  volumes, readiness check, private network. The control plane signs the JSON with its snapshot key
  (Ed25519); the runner verifies it with the key it received when it joined and checks every
  workload again (`Workload::check`). Kinds: `service` (restarted, replicas) and `release` (runs
  once, never restarted, for the manifest's release step).
- **Desired state is stored per runner** (`runner_workloads`, version in `nodes.assignment_version`);
  every change increases the version, and the runner hub wakes connected runners. Without a
  notification a runner's assignment is re-read every 30 s. Deleting an application removes its
  workloads; removing a node removes its rows.
- **`opngw-agent run`** keeps the stream open and reconciles the Docker Engine through its local
  socket (Docker for single hosts first; containerd stays the hardened backend):
  - Only objects labelled `com.opngw.managed=true` (or `io.opngw.managed=true`, from before the move to opngw.com) are listed, changed or removed.
  - Default-deny for images: only repositories passed with `--allow-registry` are pulled; a
    workload with any other image is reported and left alone (neither created nor removed).
  - Containers run without privileges, host network, host paths or added capabilities; `NET_RAW`,
    `MKNOD`, `AUDIT_WRITE`, `SETFCAP` and `SYS_CHROOT` are dropped, `no-new-privileges` is set, the
    number of processes is limited, logs are bounded and an init process reaps children. Memory
    and CPU limits come from the manifest. Volumes are Docker volumes the runner creates; it never
    removes them.
  - One bridge network per application environment; components reach each other by component
    name. A published port is bound only to `--publish-address` (a private address; an unspecified
    address is refused), with a host port Docker picks and the runner reports.
  - A changed workload (fingerprint over everything but the number of replicas) gets a new
    container next to the old one; the old one is removed once the new one runs and passes its
    readiness check. Scaling adds or removes replicas only.
  - Readiness checks are HTTP GETs through the published port at the workload's interval.
  - The last verified assignment is stored in the state directory, so a restarted runner keeps its
    containers while the control plane is unreachable; nothing is changed before a verified
    assignment exists.
- **Reports** list every managed container with workload, replica, fingerprint, state (`pulling`,
  `starting`, `running`, `healthy`, `unhealthy`, `exited`, `failed`), published address and exit
  code, plus replicas that could not be created; never container output or variables.

- **Logs** (added 2026-12-01): `Runner.Logs` is a stream the runner opens; the control plane sends
  log queries (workload, lines) and the runner answers each by id with the timestamped output of
  the workload's containers from the Docker Engine. Logs stay on the runner.

## Consequences

- Deployments (next step) turn a manifest revision and image digests into workloads and assign
  them to runners; the gateway's pools point at the reported addresses.
- Variables in an assignment are visible to the runner host. Secret values therefore come later
  through a separate call at container creation, not inside the signed assignment.
- A single runner per installation is enough for the first production setup; scheduling over
  several runners, containerd, gVisor and Kubernetes are additive.
