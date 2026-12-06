# ADR-0153: Sync API with several control plane instances

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** ADR-0150 (PostgreSQL store), ADR-0151 (highly available control plane, `jobs`
  lease), ADR-0027 (staged rollout), the sync API's `SyncHub`, `RunnerHub`, `StorageHub`,
  `DatabaseHub` and the e-mail wake-up; ROADMAP M6 ("Sync API with multiple control plane
  instances", deferred until PostgreSQL)

## Context

Gateways, runners, storage and database nodes hold a long-lived stream to one control plane
instance. Each instance keeps in memory what it pushes on those streams: the newest signed
snapshot and its delta history (`SyncHub`), the canary candidate of a staged rollout, the set of
connected nodes, and `watch`/`Notify` channels the API handlers poke after a change
(`RunnerHub`, `StorageHub`, `DatabaseHub`, e-mail). With two instances, a deployment made through
instance A wakes only A's streams; nodes connected to B would see it only after a restart.

## Decision

### 1. Change notifications between instances

After a committed write that today pokes a hub, the instance also publishes a notification:

- PostgreSQL: `NOTIFY opngw_hub, '<hub>:<value>'` inside the same transaction (delivered only on
  commit), hubs `sync` (snapshot version), `runner`, `storage`, `database`, `email`, `rollout`.
- Each instance runs one `PgListener` on `opngw_hub` and pokes its local hub as if the write had
  happened locally; for `sync` it loads the snapshot of that version from the store into
  `SyncHub` (history and deltas are rebuilt locally from stored snapshots).
- Missed notifications (listener reconnect) are covered by a 5 s reconciliation tick that compares
  the newest stored snapshot version and the hubs' change counters (`hub_versions`, migration
  0176: `hub TEXT PRIMARY KEY, version INTEGER NOT NULL`, bumped in the same write transaction)
  with what the instance has seen.
- SQLite (one instance) keeps the in-process path only; the publisher is a no-op.

### 2. Staged rollout state

The canary candidate (`Candidate`: version, started, halted) moves from memory into the store
(`rollout_candidates`, migration 0176). Only the `jobs` lease holder evaluates and promotes
(ADR-0151); every instance serves canary nodes the candidate and the rest the promoted version, by
reading the state on change notifications (`rollout`). Node reports (ACK/NACK, activated version)
are already stored per node, so the evaluator sees reports that arrived on any instance.

### 3. Connected nodes

`connected` (subscriptions per node) is per instance. The cluster-wide view used by rollouts and
the console is the node's `last_seen`/`connected_instance` in the store, updated on connect, on
each report and on disconnect; a node counts as connected when `last_seen` is younger than 30 s.
Live metrics (ADR-0041) stay per instance and are merged by the console through the store's
traffic records as today; regional log queries (ADR-0042) are routed to the instance holding the
node's stream via `connected_instance` (the receiving instance forwards the query over the
internal API with the installation's service token).

### 4. Instances table

`control_instances` (migration 0176: `id`, `name`, `started_at`, `last_seen`, `version`, `address`)
is written by each instance every 5 s; the platform console lists it with the `jobs` holder
(ADR-0151 §4). `address` is the internal API address used for the forwarding in §3.

### 5. Failure of an instance

Nodes connected to a failed instance reconnect (existing back-off), resolve the shared name again
and land on a live instance, which serves them from the store. A node's `connected_instance` is
overwritten by the new connection; stale entries expire with `last_seen`.

## Consequences

- Any instance can take any write; every node converges within one notification (milliseconds) or
  at worst one reconciliation tick (5 s).
- Two new tables and one channel; no external message broker.
- The rollout evaluator depends on stored reports instead of the local `connected` map, which also
  fixes the single-instance edge case of a canary node that is connected but has not reported yet.

## Implementation notes

- Migration 0176 (pair) holds the three tables: `control_instances` (as in §4),
  `hub_versions (hub, version)` and `rollout_candidates`, a single row (`id = 1`: `version`,
  `started_at`, `halted`) since there is one candidate per installation. The store has
  `heartbeat_instance`/`control_instances`, `bump_hub` (inside a write transaction) /
  `hub_version`, and `set_rollout_candidate` (bumps `rollout`) / `rollout_candidate`.
- Every instance reports itself on each renewal of the jobs lease (`leader::supervise`, every 5 s,
  holder or not); `control_instances(since)` drops rows older than `since`.
- `cluster::run` (every instance on PostgreSQL, not lease-gated): `LISTEN opngw_hub` through a
  `PgListener` plus a 5 s tick. Each pass: a version published by this instance is announced
  (`NOTIFY opngw_hub, 'sync:<v>'`) and, with a staged rollout, stored as the candidate; a newer
  stored snapshot (`MAX(version)` of `config_versions`) is published into the local `SyncHub`;
  promotions (by the lease holder's evaluation or by hand on any instance) raise
  `hub_versions('stable')` and every instance follows it (`SyncHub::follow_promotion`); halts are
  stored by the lease holder and followed by the others (`follow_halt`). Changes of the runner, storage and database hubs are
  announced the same way (`runner:<n>:<instance>`, …) as soon as they happen; the other instances
  poke their local hub. An instance ignores its own notifications, and a poke from a notification
  is not announced again. The e-mail wake-up needs nothing: delivery is a lease job.
- Migration 0178 (pair) adds `nodes.connected_instance`; every pass marks the nodes with an open
  stream on this instance (`last_seen_at`, `connected_instance`). The rollout evaluator counts a
  canary as connected when its stream is here or it was seen in the last 30 s, so the lease
  holder sees canaries connected to other instances.
- `GET /api/v1/platform/control-instances` lists the instances of the last minute with the `jobs`
  holder and their nodes; the platform console shows it on the Updates page.
- Not done: forwarding regional log queries (§3) to the instance holding a node's stream; until
  then such a query reaches the gateways connected to the instance that receives it.
