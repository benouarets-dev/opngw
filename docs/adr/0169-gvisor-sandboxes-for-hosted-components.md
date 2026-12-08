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

## Addendum 2026-12-08: stage B (containerd) and stage C (runwasi)

Status: accepted 2026-12-08 (opngw-cto). Scope: v0.2.0, ROADMAP M15 "`opngw-agent` for remote container hosts: containerd … runwasi
option" and the open M18 runtime item.

### B1. One engine interface in the agent

A `ContainerEngine` trait in `opngw-agent` covers everything the runner does with containers today:

- images: present, pull with the allowlist and registry login;
- containers: create from a hardened spec, start, stop and remove, list by label, status, exit
  code, logs, inspect, exec, copy a tar archive in and out;
- networks: ensure, connect, disconnect and remove an environment network; attach the resolver;
- volumes: ensure, list and remove.

The spec the runner builds (`reconcile::container_config`, class hosts, isolate hosts, jobs, the
PostgreSQL restore helper, browser sessions, the sandbox probe) is checked into an engine-neutral
`ContainerSpec` before every create, with the following fields:

- image, entrypoint, command, environment, working directory and labels;
- user, read-only root, `CapDrop`/`CapAdd`, `no-new-privileges`, privileged, init;
- CPU, memory, swap, PIDs and shared-memory limits;
- volume and bind mounts (with a volume subpath), tmpfs mounts;
- network, aliases and fixed addresses, DNS servers, published ports;
- restart policy, log driver and rotation, runtime class.

The spec rejects any setting it does not cover (`deny_unknown_fields`), so no engine drops a
hardening setting silently. `DockerEngine` maps it to the Engine API's create body one to one: a
parity test asserts for every container the runner builds that `ContainerSpec → Docker config`
yields exactly the configuration the runner sent before (requirement 8). The engine reports its
name in `RuntimeInfo.engine`. `--engine docker|containerd` (`OPNGW_ENGINE`, default `docker`)
comes with B2, together with the engine recorded in the state directory (requirement 10).

### B2. The containerd engine: application containers first

`ContainerdEngine` uses containerd's gRPC API (`containerd-client`, already a dependency of the
agent's M15 commands). Everything lives in the namespace `opngw`.

- **Images** are pulled through the transfer service with the runner's registry login. The image
  allowlist is checked before the pull, as with Docker.
- **Containers** get an OCI runtime spec built from `ContainerSpec`, with these properties:
  - the default seccomp profile;
  - no added capabilities;
  - no host namespaces;
  - masked and read-only `/proc` paths;
  - cgroup v2 limits.

  The runtime comes from the runtime class:
  - `io.containerd.runc.v2`;
  - `io.containerd.runc.v2` with `runsc` as its binary for `runsc` (stage A's workloads; see
    B2b, gVisor's own shim is not used);
  - later `io.containerd.wasmtime.v1` (stage C).
- **Networks**: CNI `bridge` and `host-local` per environment network, from the same subnet pool
  (`--tenant-subnets`), plus `portmap` for ports published on the private address and `firewall`.
  `opngw-firewall` (ADR-0072) keeps isolating the pool. Network aliases and internal DNS
  (ADR-0118) come from the agent's resolver, through a generated `resolv.conf` and the resolver's
  zone file, so they do not depend on Docker's embedded DNS.
- **Volumes** are directories under the runner's state directory (`volumes/<name>`), bind-mounted
  with the same names as the Docker volumes.
- **Logs**: the task's stdio goes to files under the state directory, read like Docker's logs.
- The containerd agent runs as a **systemd service on the host** (root, for CNI and namespaces).
  It does not run as a container next to Docker. A new `deploy/host/install-runner.sh --engine containerd` installs
  containerd, the CNI plugins and, with `--sandbox gvisor`, `runsc` with opngw's wrapper
  `opngw-runsc` (B2b), all pinned and with checked hashes.

Order of the merges:

1. Application containers: services, release steps, health checks, publishing.
2. Class hosts and container jobs.
3. PostgreSQL (volumes, exec for backups and restores, `pgquery`).
4. Isolate hosts (workerd).
5. Browser sessions.

Until a kind of workload is supported, the containerd runner reports it as an error in
`RunnerReport.error`. The control plane then only places workloads that the runner reports
support for: `RuntimeInfo.workloads` lists the kinds its engine runs (`applications`,
`class-hosts` for class and object hosts, `container-jobs`, `postgres`, `isolates`, `browser`,
`durable-containers`, `builds`), so a half-ready containerd runner is never chosen for the rest.
A Docker runner lists all of them; an agent from before the field sends none and counts as a
Docker runner with all of them. `RuntimeInfo.sandboxes` stays the list of verified OCI
runtimes.

### B2a. Operating requirements of the containerd engine

1. **Least privilege.** The agent runs as user 65532. Only the steps that need root run in a
   small privileged helper, `opngw-agent-netns`, which takes narrow, validated requests from the
   agent over a local socket: create or delete a container's network namespace and CNI
   attachment, and prepare volume directories. The systemd units are hardened:
   - a minimal `CapabilityBoundingSet` (the helper: `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`; the agent:
     none);
   - `ProtectSystem=strict` with explicit `ReadWritePaths`;
   - `ProtectHome`, `PrivateTmp`, `NoNewPrivileges`.

   If containerd's socket permissions rule out a non-root agent, the ADR records the deviation
   before stage B ends.
2. **Parity tests.** One test spec runs against both engines and compares capabilities, the
   seccomp profile, the read-only root, `no-new-privileges`, CPU, memory and PIDs limits, and the
   egress firewall (ADR-0072).
3. **Logs and disk.** Container logs rotate at a size limit (default 10 MiB × 3 per container).
   The agent watches the free space of its state directory and reports low space as a runner
   error. An optional per-volume quota (`--volume-quota`, XFS project quotas or a loop-mounted
   file) caps volume directories.
4. **Images and credentials.** Images are pulled and run by digest. Registry credentials go only
   to the transfer service's credential callback, never into a spec, an argument or a log line.
5. **No silent engine fallback.** If containerd is unreachable, the runner reports itself
   unhealthy with the error, and the control plane records `runner.engine_unavailable`. The agent
   never switches to Docker.
6. The privileged e2e runs only in the dev-host gate.
7. In the fast gate the privileged containerd e2e runs only when a trigger path changed, and
   otherwise in the nightly run, like ACME. The trigger paths cover the agent's runtime and engine
   code, `install-runner.sh` and the ADR-0169 code, and are listed in one file of the agent
   repository (`scripts/e2e-containerd.paths`).
8. B1, the refactoring behind the trait, is its own merge and comes first. A test proves that
   Docker is unchanged: each `ContainerSpec` maps to exactly the Docker configuration the runner
   built before.
9. WASI components get no host file system and no network beyond what the manifest declares:
   preopened directories and sockets are listed explicitly, and a test checks that nothing else
   is reachable.
10. A runner changes its engine only by being drained and enrolled again, never while it runs.
    The agent refuses to start with another engine than the one recorded in its state directory,
    and the documentation describes the drain-and-re-enroll path.

### B2b. Notes from the implementation (2026-12-08)

What the containerd engine does where B2 and B2a left a choice, as merged in the agent:

- **No CNI `firewall` plugin.** Its accept rules in `FORWARD` would come before
  `opngw-firewall`'s. Isolation stays with `opngw-firewall`, which hangs its rules on `FORWARD`
  for containerd runners (`OPNGW_FIREWALL_HOOK=FORWARD`; `DOCKER-USER` stays the default). The
  `bridge` plugin's `ipMasq` only adds NAT rules; an e2e case checks that no `ACCEPT` rule comes
  before the firewall.
- **Networks** come in three kinds, as the runner uses Docker's: environment networks (pool,
  masquerade, default route), isolated networks (bridge port isolation) and internal networks
  (their own pool `10.235.0.0/16`, no masquerade, no routes; the host's gateway address is up
  before the first container joins). A container's `resolv.conf` and `hosts` are generated; the
  agent's resolver joins a network at a fixed address.
- **Cgroups**: every container's cgroup is `/opngw/<id>`.
- **Logs** go through the agent itself as containerd's log driver (`opngw-agent log-driver`, a
  `binary://` URI): JSON lines with time, stream and text, rotated at 10 MiB × 3.
- **Restart policies** are carried out by the agent, which containerd does not do: a task per
  started container restarts it by its policy with the Docker Engine's back-off (100 ms, doubled
  up to one minute, reset after a run of 10 s). A new agent takes over the started containers.
- **Volumes** are directories below the engine's root. An empty volume gets the content, owner and
  mode of the image's directory at its mount target (Docker's copy-up).
- **Disk** (requirement 3): every pass checks the free space of the state directory and the
  engine's data (under 5 %, or under 1 GiB, is a runner error). Every five minutes the runner
  measures its file systems and the space of each volume and sends them in `RunnerReport.disk`;
  the control plane keeps the last measurement (`runner_disks`, migration 0215) and shows it on
  the node list. This replaces the "no new table" expectation under "Migrations and control
  plane".
- **Users and groups** (a deliberate difference from Docker): a numeric user without an entry
  in the image's `/etc/passwd` and without a group runs with its uid as its group, never with
  group 0 as Docker gives it (the root group owns files a hardened container must not reach).
  Named users resolve from the image's `/etc/passwd` and `/etc/group` with their supplementary
  groups, at create and for `exec`. Every container the runner builds sets an explicit numeric
  `uid:gid` without group 0, or leaves the user to its image for a stated reason (the tenant's
  application images, PostgreSQL's entrypoint); a test of every builder
  (`engine::assert_group`) enforces this. Container jobs and browser sessions run as
  `65534:65534` (nobody), as isolate and class hosts do, whatever user their image names: jobs
  mount nothing and write their results over the job API, Chromium needs only `/tmp` and
  `/dev/shm`. An e2e case checks the main process's uid and gid of both under containerd.
- **One host uid for every tenant (a known limit).** Every isolate host, class host, container
  job and browser session of every tenant runs as the same host uid 65534. A process that breaks
  out of its container (or of gVisor) is that uid on the host and reaches the other tenants'
  processes of that uid (signals, `ptrace` where the host allows it, `/proc`). Container
  isolation, seccomp, no capabilities and, where configured, gVisor stay the boundary; the uid is
  not one. Because `RLIMIT_NPROC` counts per host uid, a runner configuration under runc never
  sets `nproc` for these workloads (only `pids.max`); `sandbox::apply` sets it under gVisor,
  where it counts inside the sandbox. A later step gives each tenant its own uid range: user
  namespaces (containerd's `UidMappings`, Docker's `userns-remap`) or a host uid per tenant from
  a range the runner manages. It is not built yet.
- **Archives and `exec`** reach a container's files through `/proc/<pid>/root` of its task, or
  its snapshot mounted when it has none, and open every path with `openat2(RESOLVE_IN_ROOT |
  RESOLVE_NO_MAGICLINKS)`, so a link the container made resolves inside the container and never
  on the host.
- **gVisor behind runc's shim**, as the Docker Engine runs it (stage A), not behind gVisor's own
  shim. `containerd-shim-runsc-v1` of gVisor `20261130.0` closes its end of a task's output
  pipes: under containerd 2.x every write of the task fails with `EPIPE` (seen with `runsc
  --strace`), with the agent's log driver, with containerd's own FIFOs (`ctr run`) and with a
  plain file alike, and it takes no `binary://` URI. With `io.containerd.runc.v2` and the runc
  option `BinaryName` the output, exec, the cgroup and the exit reason work as under runc, and
  the agent's log driver stays the shim's. The binary is `/usr/local/bin/opngw-runsc`
  (`scripts/opngw-runsc`), next to the pinned `runsc`; it sets stage A's flags explicitly
  (`--platform=systrap --network=sandbox --overlay2=root:self`, runsc's defaults in stage A), so
  a new gVisor release cannot change them unnoticed. install.sh (stage A) registers `runsc`
  with the Docker Engine, which also runs it behind runc's shim; it does not need gVisor's shim
  either.
- **Under gVisor** the limits bind the sandbox: gVisor's kernel runs in the container's cgroup
  `/opngw/<id>`, so `memory.max`, `cpu.max` and `pids.max` apply to it and a memory kill shows
  in the cgroup's `memory.events` (the exit reason `memory`).
- **Processes under gVisor.** gVisor's own threads (Go's and systrap's stub threads, by the
  host's CPUs) count against the cgroup's `pids.max`, and each process of the workload is two
  host tasks (a stub process and its thread), up to three while many contend for the CPUs; its
  threads are gVisor's and cost almost nothing.
  Measured with 20261130.0: about 20 + CPUs / 2 idle; 81 under load on 20 CPUs; 50 processes
  139 instead of 51; 1000 threads 40 instead of 1001; a fork bomb held at 64 processes took up
  to 160, 217, 260, 262 and 260 host tasks on 2, 4, 8, 16 and 20 CPUs (30 runs). Reaching
  the cgroup's limit ends the whole sandbox (its kernel cannot clone), not one fork. So a
  workload under gVisor with a process limit `L` (the same for both engines, from
  `sandbox::apply`):
  - gets the cgroup limit `3 × L + min(64 + 8 × CPUs, 1024)` (`sandbox::gvisor_pids_limit`);
  - keeps `L` inside the sandbox as `RLIMIT_NPROC` (Docker's `Ulimits` `nproc`, OCI `rlimits`):
    a fork beyond it fails there as under runc, the sandbox runs on (e2e cases: 60 of 64
    start, 61 of 192, a fork bomb stays below the cgroup's limit on 2 to 20 CPUs).

  gVisor's kernel holds `RLIMIT_NPROC` for uid 0 too (Linux exempts it), as long as the
  process has neither `CAP_SYS_RESOURCE` nor `CAP_SYS_ADMIN`; no container of the runner gets
  either, nor runs privileged (`engine::assert_parity` checks every builder's configuration
  for both engines). An e2e case runs the fork bomb as root with an application's capabilities.

  `RLIMIT_NPROC` is set **only under gVisor**, where gVisor's kernel counts it inside the
  sandbox. Under runc the kernel counts it per real user over the whole host, so containers of
  different tenants that run as the same uid (65534 for class hosts, isolates, jobs and
  browser sessions) would share one count, and one at its limit would stop the others' forks.
  Under runc the cgroup's `pids.max` alone limits a container. `engine::assert_parity` fails
  any configuration with `nproc` outside gVisor; a parity test checks that a runc workload gets
  neither a `Ulimits` entry nor an OCI rlimit; an e2e case runs two runc containers as
  65534:65534, one held at its limit, while the other starts all of its processes.

  Known differences from runc: inside the sandbox the cgroup's `pids.max` reads `max`, and the
  limit counts per user (`RLIMIT_NPROC`), so a workload that runs processes as several users
  can pass `L` up to the cgroup's limit, which then ends the sandbox. Only that workload ends:
  the containerd engine records the exit reason `pids_limit` (from the cgroup's
  `pids.events`, like `memory` from `memory.events`; `inspect` shows `PidsLimited`) and
  restarts it by its policy with Docker's back-off (an e2e case: 7 restarts in 20 s, reason
  `pids_limit`). Under the Docker Engine (stage A) the Engine restarts it and gives no reason. The manifest's meaning
  (the workload's processes) does not change. The probe runs with 32 like any workload, raised
  by the same rule (with 32 as the cgroup's limit it failed on a host with 20 CPUs).
  The probe and the e2e cases set no swap (`MemorySwap` = `Memory`), as the runner's builders
  do: with swap a sandbox at its limit pages out instead of being killed. Archives reach a
  running gVisor container through the task's bundle root and its volumes' sources, since the
  task's process is the sandbox; gVisor revalidates its root (`cache=remote_revalidating`), so a
  renewed component identity in `/etc/opngw-identity` is read anew (an e2e case).
- **Seccomp**: the containerd engine puts Docker's default profile into every container's
  spec: `seccomp/default.json` of `github.com/moby/profiles` at `seccomp/v0.2.3`, the release
  Docker Engine 29.7 builds in, vendored unchanged into the agent with its SHA-256 checked by a
  test. The agent chooses its rules as Docker's `setupSeccomp` does: the host architecture's
  entry of `archMap`, and each rule by its `includes` and `excludes` against the host
  architecture, the container's bounding capabilities and the running kernel. So a container
  without `CAP_SYS_ADMIN` cannot `mount`, `unshare` or `setns`, and `clone3` fails with
  `ENOSYS`. `exec`'d processes get the same filter. A bump of the profile follows Docker's. The
  engine refuses `seccomp=unconfined` and any other profile, as it refuses `Privileged`. Under
  gVisor the filter is in the spec as under Docker, but runsc does not load it without
  `--oci-seccomp`, so the tenant profile has no effect there. That is deliberate, not a gap:
  the Sentry protects the host with its own host seccomp filter. opngw does not set
  `--oci-seccomp` (neither engine): it would filter twice and risk compatibility. An e2e case shows
  `Seccomp: 2` with one filter for the task and its execs, and `unshare -U` refused; it
  succeeds in the same container under Docker with `seccomp=unconfined`.
- **`--volume-quota`** stays optional, containerd only: a loop-mounted file per volume (sparse,
  `nodev,nosuid,noexec`, loop devices from `/dev/loop-control`, `e2fsck -p` before mounting,
  unmounted and deleted with the volume, grown only while its containers are stopped), or XFS
  project quotas where the volumes directory is on XFS with `prjquota`.
- **The e2e** pulls nothing from the internet: its test image comes from the local Docker cache
  by digest and seeds an open and a login registry in the test container.

### B3. Builds

Builds stay on BuildKit (ADR-0058), whatever the engine. BuildKit reaches the registry and runs as
it does today. A containerd runner without `--buildkit-addr` takes no builds, like a Docker runner
without one.

### C. runwasi as an option

A component may set `runtime: wasi` (default `linux`). Its image is an OCI image whose entry point
is a WASI module. Such a component runs only on a runner that reports `wasmtime`:

- the containerd engine, with `containerd-shim-wasmtime-v1` installed by
  `install-runner.sh --wasm`;
- the shim's own probe passed (a pinned hello-world module).

Placement and the preflight work like gVisor:

- 409 `no_wasm_runner`;
- the ADR-0166 diagnostic `wasm_unavailable` on `components.<name>.runtime`.

`runtime: wasi` excludes the following:

- volumes;
- `postgres: true`;
- class hosts;
- `isolation: sandboxed`.

The manifest check refuses each of these combinations with its path.

### Migrations and control plane

No new table is expected: the engine and the runner's features travel in `RuntimeInfo` and are
kept in `runner_runtimes` (migration 0209). If a column is needed after all, it takes the next
free number, which is re-checked at merge time.

### Tests

- Unit tests: `ContainerSpec` maps to the same Docker configuration as before (the existing
  reconcile tests), and to an OCI spec with the hardening above.
- A new `scripts/e2e-containerd.sh` runs containerd, the CNI plugins and `runsc` in a privileged
  test container. It runs the agent with `--engine containerd` against a control plane from the
  test harness, and it checks the following:
  - an application deploys, answers through its published port and is isolated from another
    environment;
  - a sandboxed component runs under gVisor: the probe passes under containerd with runc's shim
    and `runsc` as its binary;
  - a WASI component answers.

  The same script without `runsc` checks that the probe fails and that sandboxed placement is
  refused.
- The agent gate (`scripts/check.sh` in opngw-agent) runs the e2e only when the engine code changed
  (path rule), plus once per release.
