# ADR-0171: Placement by memory budget

- **Status:** accepted
- **Date:** 2026-12-08
- **Context:**
  - M18 item "Placement by memory budget: the sum of budgets ≤ the runner's reported capacity
    minus a reserve, otherwise 409 no_runner_capacity and a preflight diagnosis".
  - Related decisions: ADR-0086 (isolate hosts, warm hosts), ADR-0091/0121 (object hosts),
    ADR-0082 (replica overrides), ADR-0169 addendum (runners report their disk; the memory report
    follows that pattern), ADR-0150 (paired store migrations).

## Context

The control plane put a new environment on the approved runner with the fewest workloads and
never looked at memory. A runner could be handed more containers and isolates than it has memory
for. The kernel's OOM killer then decided, not opngw. Each workload already has a memory budget:
the container's limit or the isolate's heap budget.

## Decision

### 1. Runners report their memory

`RunnerReport.memory` (opngw-proto 0.2.0-dev.11) carries `total_bytes`, `available_bytes` and
`measured_at`. The agent measures it every five minutes, with its disk. The total is `MemTotal` of
`/proc/meminfo`, or the limit of the runner's cgroup v2 (`memory.max`) when that is lower (an LXC
container, a systemd slice). Available is `MemAvailable`, capped by the cgroup's limit minus its
usage. The control plane keeps the last report per runner (`runner_memory`, migration 0217).

### 2. Demand

The demand of a runner is the sum of the budgets of its assigned workloads:

- **Container:** `memory_bytes` × replicas. Without a budget it is 1 GiB, the agent's default
  limit. A sleeping container that only hosts Durable Object classes counts 0.
- **Isolate:** its budget, at least 128 MiB (a smaller one is raised, with a warning of the
  manifest), 128 MiB by default.
- **Isolate host:** 96 MiB for each workerd process: `ISOLATE_HOST_BASE_MEMORY` (64 MiB, the
  process and its runtime) plus `ISOLATE_HOST_NATIVE_MEMORY` (32 MiB, native memory outside the
  V8 heap), both from opngw-core. The runner groups isolates into hosts by
  tenant, or by environment for environments with Durable Objects. Within a group it splits them
  by heap class: up to 128, 256, 512, 1024 MiB, and every step above that is its own class. The
  classes come from the shared function in opngw-core that the agent uses as well. Control counts
  one host per tenant and heap class, so a runner that shares one host between tenants needs less than counted.

### 3. Capacity

- **Budget.** A runner's budget is its total minus a reserve. The reserve is the larger of
  512 MiB and a tenth of the total, unless `[hosting] memory_reserve_bytes` sets it.
- **Stale reports.** A report older than 15 minutes, or a runner that never reported (an older
  agent), means the capacity is unknown.

### 4. Where it is checked

- **Deploying an environment whose live deployment (or Durable Object storage) is on a runner.**
  The runner stays. The check counts the stationary demand: every other workload of the runner
  plus the new version of the environment, without the old one.
  - If that exceeds the budget, the deployment is refused, unless the environment needs no more
    than it takes now. That exception keeps a new, lower report or other workloads from blocking a
    hotfix. Such a deployment runs with the warning `runner_memory`/`over_budget`.
- **A new environment** goes to the approved runner with the most budget left after it (spread).
  - If no reporting runner has room, it goes to a runner without a report, the one with the fewest
    workloads, with the warning `runner_memory`/`memory_unknown`.
  - Otherwise it is refused, and the refusal names the runner with the most room.
- **Replicas set without a commit** (`PUT …/replicas`) are refused when more of them would exceed
  the budget. Fewer are never refused.
- **What the check reads.** It reads the demand from the manifest and the replica overrides, so it
  works before the images are built. An environment with a deployment in progress on the runner
  counts as that deployment asks, not as its old assignment. Two deployments started one after
  the other therefore cannot overcommit a runner between them. The reconciler never evicts a workload when a runner later
  reports less. The runner then shows `over: true` on the node list.

### 5. Refusal and diagnosis

`409 no_runner_capacity` names the runner, what the deployment needs, and what is free. It names
the budget as total minus reserve, then what to do: lower the components' memory budgets
(`resources.memory`), reduce replicas, or add a runner. Its `diagnostics` carry the numbers:

- `runner`, `runner_name`;
- `total_bytes`, `reserve_bytes`, `budget_bytes`;
- `assigned_bytes` (everything else on the runner);
- `needed_bytes`, `free_bytes`;
- `peak_bytes`;
- `components` (the budget per component);
- `isolate_hosts`.

### 6. Rolling updates

While a rollout runs, the old and the new version run side by side. The check counts only the
stationary demand. The peak (stationary plus the old version) shows as a hint: the warning
`runner_memory`/`rollout_peak` on a deployment that is not live yet, and `peak_bytes` in the
diagnosis. The reserve is there to absorb such peaks.

### 7. The node list

`GET /api/v1/nodes` shows a `memory` object for every runner:

- `assigned_bytes`;
- `total_bytes`, `available_bytes`, `measured_at`;
- `stale`;
- `reserve_bytes`, `budget_bytes`, `free_bytes`;
- `over`.

The fields that need a fresh report are `null` without one.

## Consequences

- A deployment that would overcommit a runner fails early, with numbers and a way out, instead
  of OOM kills at run time.
- A hotfix is never blocked by the budget as long as it needs no more memory.
- Runners on older agents keep working: placement then warns instead of checking.
- Isolate host sharing between tenants (`--isolate-sharing host`) is counted conservatively, one
  host per tenant. Reporting the sharing mode can refine that later.
- Moving an environment to another runner when its runner is full stays manual (Durable Objects
  and volumes are bound to the runner).
