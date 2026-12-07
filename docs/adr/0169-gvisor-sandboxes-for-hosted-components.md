# ADR-0169: gVisor sandboxes for hosted components

- Status: accepted (stage A)
- Date: 2026-12-07
- Deciders: opngw-cto
- Related: ADR-0072 (tenant network isolation), ADR-0086 (isolate runtime), ADR-0121 (Durable
  Object class hosts), ADR-0166 (runtime compatibility before deployment), ROADMAP M18

## Context

Runners start hosted containers with the Docker Engine's default runtime, `runc`: hardened
(`CapDrop ALL`, `no-new-privileges`, read-only roots where possible, ADR-0072 networks), but every
container shares the host's kernel. A kernel bug reachable from a container is a way out of the
tenant. gVisor (`runsc`) puts a user-space kernel between the workload and the host. It costs some
system-call and I/O performance, so it is a choice per component and per installation, not a
global switch.

## Decision

### 1. Stages

- **A (this ADR):** gVisor through the Docker Engine (`HostConfig.Runtime = "runsc"`), runner
  reporting, runner selection, the probe, `install.sh --sandbox gvisor`.
- **B (later):** the runner on containerd directly, with `runsc` as a runtime class.
- **C (later):** WebAssembly workloads through runwasi.

### 2. The manifest and the workloads

A component sets `isolation: standard | sandboxed` (default `standard`). The control plane marks
the workloads of a sandboxed component (services, release steps) with `runtime_class: "runsc"`.
The field is not part of the workload fingerprint. Runners whose `opngw-core` predates it take it
out of the signed assignment before parsing (like `asleep`, ADR-0121 §2). The agent runs such a
workload with `HostConfig.Runtime = "runsc"` and labels the container `com.opngw.runtime=runsc`.
A container whose label differs from its workload's class is replaced. This also holds for
the class host of a sandboxed component (ADR-0121).

**A sandboxed workload never runs with `runc`.** While the runner's probe has not verified
gVisor, the agent refuses to create the container and reports why. It does not fall back.

### 3. Reporting

`RunnerReport.runtime` (proto field 5, `RuntimeInfo`) carries the following fields:

- `engine` (`docker`).
- `sandboxes`: `runc`, plus `runsc` once the probe passed.
- The installed gVisor release.
- The time of the last probe and its error.

The control plane keeps the last report per runner in `runner_runtimes` (migration 0209). A
runner is *verified* while its last report lists `runsc`.

### 4. Policy

`[hosting] sandbox` (`install.sh --sandbox-policy`) takes one of three values:

- `available` (default): a component runs under gVisor when its manifest asks. A deployment that
  asks without a verified runner is refused. Nothing changes for existing applications.
- `required`: every container component runs under gVisor. The deployment is refused without a
  verified runner.
- `preferred`: like `available`, but without a verified runner the component runs on the default
  runtime and the control plane logs a warning.

### 5. The probe

The agent runs its own image under `runsc` with `opngw-agent sandbox-probe`. The container has no
network, no capabilities and a read-only root. The probe passes only when the kernel the
container sees is gVisor's (`/proc/version`). It runs:

- at start, so also after every agent update;
- every 6 hours.

Whatever it finds goes into the next report. When a verified runner stops passing, three things
happen:

- the control plane records `runner.sandbox_unverified` in the audit log;
- new sandboxed deployments avoid the runner;
- the agent creates no new sandboxed containers there.

Running sandboxed containers keep running under `runsc`. When the probe passes again,
`runner.sandbox_verified` is recorded.

### 6. Runner selection and preflight

A deployment with sandboxed components goes only to an approved, verified runner. That applies to
the live deployment's runner and to the runner holding its Durable Objects as well. Without one,
the API answers 409 `no_sandboxed_runner`.

The ADR-0166 preflight adds the diagnostic `sandbox_unavailable` on
`components.<name>.isolation`. It names the component and the fix (`./install.sh --sandbox gvisor`
on a runner, or remove `isolation: sandboxed`). The diagnostic is an error, except under
`preferred`, where it is a warning and does not refuse. When the runner loses its verification
between start and build, the deployment fails with the same message. It is never started
unsandboxed.

### 7. Compatibility and limits

Each workload type was tested under gVisor `20261130.0` (systrap platform):

- **PostgreSQL 18:** `initdb`, 100k inserts and an index work.
- **Container components (Node, Python, Go images):** standard Linux syscalls; no known gaps.
- **workerd 1.20261113.1:** it serves under `runsc`. Isolate components still do not run under
  gVisor in stage A. Their hosts are shared per tenant (ADR-0086) and already run V8 isolates in a
  hardened container. `isolation: sandboxed` on an isolate component is the preflight error
  `sandbox_unsupported`. `required` leaves isolate components on the default runtime.
- **Explicit limits:** no GPU, no `io_uring`, no host networking (opngw offers none of them to
  hosted components). System-call-heavy and I/O-heavy workloads are noticeably slower.

### 8. Installation

`install.sh --sandbox gvisor` (kept in `.env`) installs gVisor:

- It downloads the pinned gVisor release for the host's architecture and checks its SHA-256.
- It unpacks it to `/usr/local/lib/opngw/gvisor/<release>`.
- It registers `runsc` with the Docker Engine (`runsc install`) and reloads the Engine.

`install.sh` is the one place where the release and the SHA-256 values for x86_64 and aarch64 are
pinned. `scripts/gvisor-bump.sh <release>` renews them: it checks the published SHA-512 first.
The runner gets `OPNGW_SANDBOX=gvisor` and the release, and reports both.

## Consequences

- Operators can sandbox individual components, or all of them, without changing applications.
- A sandbox nobody verified is never trusted. A deployment that needs one fails early, with the
  fix in the message.
- Stage B (containerd) and stage C (runwasi) remain open.
