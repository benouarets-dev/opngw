# ADR-0151: Highly available control plane

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** ADR-0150 (PostgreSQL store, installation-wide write lock), ADR-0027 (staged
  rollout), ADR-0037 (audit checkpoints), ROADMAP M6 ("Highly available control plane");
  ADR-0153 covers the sync API across instances

## Context

With the store in PostgreSQL (ADR-0150) several `opngw-control` processes can share one database.
The HTTP APIs are stateless apart from the store and work on any instance. The background jobs
started by `server::spawn_jobs` are not: they assume they are alone. Two instances would both
write audit checkpoints, both run retention deletions, both drive the ACME client against the same
orders, both send the same e-mail queue entries and both advance rollouts.

## Decision

### 1. Instances

Every instance gets an `instance_id` at start (UUIDv7, logged, not persisted) and an
`instance_name` (`[cluster] name`, default the host name). All instances of one installation
share: the database URL, the signing key (`signing_key`), the vault key, the sync CA and its key,
and the configuration file. They are interchangeable; there is no primary in the configuration.

### 2. Leases in the database

Migration 0175 (`control_leases`, both engines) adds:

```sql
CREATE TABLE control_leases (
    name        TEXT PRIMARY KEY,      -- 'jobs'
    holder      TEXT NOT NULL,         -- instance_id
    holder_name TEXT NOT NULL,
    generation  INTEGER NOT NULL,      -- fencing token, +1 on every change of holder
    acquired_at TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);
```

Acquire and renew are one portable statement (`INSERT … ON CONFLICT (name) DO UPDATE … WHERE
control_leases.holder = excluded.holder OR control_leases.expires_at < $now RETURNING holder,
generation`); the instance holds the lease when the returned holder is its own id. Lease time 15 s,
renewal every 5 s. Timestamps are `clock::format` text from the renewing instance's clock; hosts
are expected to run NTP, and the 10 s margin below absorbs skew well beyond what NTP leaves. An
instance that fails to renew before its own deadline (renewal time + 10 s, measured on its
monotonic clock) stops its leader jobs before the lease can be taken over. A graceful shutdown
deletes the lease so the next instance takes over at its next renewal. The jobs run unchanged:
the supervisor (`leader::supervise`) starts them with a stop channel of their own when the lease
is taken and closes that channel when it is lost.

SQLite installations run the same code: the single instance always holds the lease.

### 3. Which jobs need the lease

One lease, `jobs`, gates the singleton jobs. A leader job checks `Leader::held()` at the top of
each tick and skips the tick when it is not held. The jobs' writes already go through write
transactions (ADR-0150 §3), so a former holder that has not yet noticed the loss of its lease cannot
interleave with the new one inside a transaction; the generation is logged with every job run.

| Job | Runs on |
|---|---|
| staged rollout (`sync::rollout`, ADR-0027) | lease holder |
| audit checkpoints (ADR-0037) | lease holder |
| retention and deletion jobs (ADR-0038) | lease holder |
| log export (ADR-0040) | lease holder |
| hosting, apps, billing reconcilers | lease holder |
| DNS record reconciler, ACME client (orders, renewals) | lease holder |
| e-mail queue delivery (`email::run`) | lease holder |
| update checks (`updates::run`), login purge | lease holder |
| listener certificate renewal (`SyncCert::renew`: sync API, ACME directory) | every instance: each instance issues its own key and certificate at start and keeps them in memory, so each renews its own; issuance goes through a write transaction (ADR-0150 §3) |
| HTTP APIs (tenant, platform, login, metrics) | every instance |
| sync API (`sync::serve`) and runner connections | every instance (ADR-0153) |
| SMTP submission listener | every instance (stateless, writes through the store) |

A job that wakes on an in-process `Notify` (e-mail, runners) also runs one tick when it becomes
leader, so work queued on another instance is picked up within the renewal period.

### 4. Health and operations

- `GET /healthz` stays "the process serves"; `GET /readyz` additionally checks the database.
- `opngw_control_leader{lease="jobs"}` (0/1) and `opngw_control_lease_generation` are exported;
  the platform console's system page lists instances seen in the last minute (from the lease
  renewals and from ADR-0153's instance table) and which one holds `jobs`.
- An instance that loses the database stops serving `/readyz` and its sync streams (ADR-0153), so
  gateways reconnect to another instance.

### 5. Deployment shape

- **Compose / `install.sh`:** `--control-replicas N` (default 1) runs `control-1 … control-N` with
  the same configuration and keys; N > 1 requires PostgreSQL, either `--database-url postgres://…`
  (external) or `--postgres` (a `postgres:17` service with a volume and a generated password in
  `.opngw/secrets`). The gateways' `[sync] endpoint` and the login/console upstreams point at the
  compose alias `control`, which resolves to all replicas; the sync certificate is issued for that
  name. A gateway whose stream breaks reconnects and resolves again.
- **Systemd / packages:** the same binary on several hosts behind a TCP load balancer or a DNS name
  with several addresses; documented in `docs/operations/ha-control-plane.md` of opngw-docs.
- One instance is enough for SQLite installations; `--control-replicas` > 1 with SQLite is
  refused by `install.sh`; a second `opngw-control` on the same SQLite file never gets the lease
  and runs no background jobs.

## Consequences

- Fail-over time for background jobs is at most lease time + one tick (~20 s); API and sync
  fail-over is the gateways' reconnect time.
- Jobs are not spread across instances; the leader does all background work. That is enough for
  the control plane's load and keeps the jobs' existing single-writer assumptions true.
- The installation needs a highly available PostgreSQL for a highly available control plane;
  opngw does not run PostgreSQL replication itself (the compose `postgres` service is a single
  instance and documented as such).

## Addendum 2026-12-07: jobs resume after a lost lease

On TST the control database was write-locked for 30 s; the `jobs` lease could not be renewed and
the jobs stopped (correctly, before another instance could take the lease). Two gaps showed:

- The instance heartbeat after each renewal had no time limit; it waited 26 s for the lock, so the
  loop stopped the jobs only after the database answered again. It is bounded like the renewal.
- After a failed renewal the next attempt waited a whole renewal period (5 s). It comes after
  1 s, so a short stall costs little of the grace period and stopped jobs resume as soon as the
  database answers.

Stopped jobs start again whenever the instance holds the lease again (renewed or taken back). The
loss and the return are logged as events (`event = "jobs_lease_lost"`, `"jobs_lease_regained"`,
with the reason `not_renewed` or `taken_over` and the pause), and the return is audited
(`control.jobs.resume` on `control_instance:<id>`, with `stopped_at` and `paused_ms`). Work the
pause delayed is caught up by the jobs themselves: cron fires within their catch-up window,
deployments, queues and stream jobs from their stored state.
