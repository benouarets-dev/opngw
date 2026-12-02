# ADR-0027: Staged rollout by region

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §3.5, §6.4, ADR-0010 (sync API), ADR-0025 (regions), M6

## Context

Until now, every configuration version reached all nodes at once. A version that a node rejects
(NACK) or that breaks traffic in a way only production shows would hit every region at the same
time.

## Decision

- **Policy in `control.toml`:**

  ```toml
  [rollout]
  canary_regions = ["eu"]
  bake_seconds = 60
  ```

  Without this section nothing changes.
- **Two channels in the sync hub.** A new version is published to the canary channel only. Nodes
  whose region is a canary region subscribe to that channel; all other nodes subscribe to the
  stable channel.
- **Promotion.** Every 2 s the control plane checks the reports of the canary nodes that are
  currently connected. Once all of them have activated the version (ACK) and the bake time has
  passed, the version is promoted to the stable channel and so reaches everyone.
  - Canary nodes that are not connected do not block the rollout.
  - If no canary node is connected, the version is promoted after the bake time and a warning is
    logged.
- **Halt.** When a canary node rejects the candidate, the rollout halts. Other regions keep the
  last stable version. The rollout continues with the next version (for example the tenant's
  rollback) or with a manual promotion (`POST /api/v1/rollout/promote`, recorded in the audit
  log).
- `GET /api/v1/rollout` shows the stable version, the candidate, how long the candidate has been
  running, and whether the rollout is halted.

## Consequences

- During a stage, nodes in other regions report an older version, so the console shows them as
  behind. That is intended.
- Versions are global, so a candidate of one tenant also delays the promotion of later versions:
  every new version replaces the candidate and starts a new bake time.
- Rollout across several control plane instances needs a shared database and is deferred with
  PostgreSQL.
