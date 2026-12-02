# ADR-0029: Timeouts, retries, circuit breakers and slow start

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §5.9, M7

## Context

Until now every route used the node's `limits.request_timeout_ms`. A failed upstream request
answered 502 or 504 at once. Active health checks take a dead target out only after several
check intervals, so the requests in between fail. Tenants want short timeouts for fast APIs, long
ones for reports, transparent retries for transient failures, and failing targets out of rotation
faster than the health check can do it.

## Decision

- **Route timeout.**
  - `timeout_ms` (1 ms – 300 s) bounds the time to the response head, all attempts and backoff
    included. Without it the node's `limits.request_timeout_ms` applies.
  - Running out of time answers 504.
- **Retries per route.**
  - `retries = { attempts, per_try_timeout_ms, on }`: 1–5 additional attempts, an optional timeout
    per attempt (at most the route timeout), and the statuses (500–599, default 502/503/504) that
    are retried.
  - Only requests without a body are retried. The gateway streams bodies to the target and does
    not keep a copy, and buffering every body for a possible retry would cost memory under load.
  - A connection error is retried for every method: the request never reached the target.
  - Timeouts, other transport errors and the listed statuses are retried only for idempotent
    methods (RFC 9110 §9.2.2: GET, HEAD, OPTIONS, TRACE, PUT, DELETE). A POST that timed out may
    have been processed.
  - Each retry prefers a target not tried yet and falls back to a tried one only if no other is
    available.
  - Backoff is 25 ms, doubling per retry. A retry that would not fit into the route timeout is not
    started.
  - When all attempts fail, the client gets the last outcome: the target's own response for a
    retried status, otherwise 502 or 504.
- **Circuit breaker per pool.**
  - `circuit_breaker = { consecutive_failures, open_ms }` (1–100 failures, 1 s – 10 min).
  - It counts gateway failures per target: connection errors, timeouts, and 502, 503 and 504.
    Other 5xx statuses are usually caused by the request and say little about the target.
  - After the given number of consecutive failures the circuit opens and the target gets no
    requests. After the open time exactly one request passes as a trial (half open). Success
    closes the circuit, failure opens it for another open time.
  - Circuit and health check are independent: a target needs both to get traffic. If every target
    is held back, the gateway answers 503 at once instead of waiting for a timeout.
  - The state is per gateway (no gossip). Each gateway sees its own failures quickly, and sharing
    them would add traffic for little gain.
  - Circuit state survives configuration updates, like the health state.
- **Observability.** `opngw_circuit_open{pool,target}` (gauge) and
  `opngw_upstream_retries_total{route}` (counter). A circuit change is logged as a warning.
- **Console.**
  - The route dialog has a "Timeouts & retries" tab.
  - The pool dialog has the circuit breaker settings.
  - Both are shown in the tables.

## Consequences

- Transient failures of one target are invisible to clients of idempotent requests. A dead target
  costs a few failed requests, not several health check intervals.
- Requests with a body still fail on the first error. Buffered retries for small bodies can be
  added later if tenants need them.
- There is no retry budget yet. Retries are bounded by the attempt limit, the route timeout and the
  circuit breaker, which together keep retry storms in check.

## Addendum: slow start (2026-11-23)

- **Setting.** `slow_start_ms` per pool (1 s – 10 min); off without it.
- **Trigger.** A target starts its slow start when it returns to rotation: the health check moves
  it from probation to healthy, or a trial request closes its circuit. Targets of a new
  configuration start at full weight. Otherwise a deployment would throttle every target.
- **Weight.** The weight rises linearly from 5 % to 100 % over the slow start time. The minimum
  makes sure that a recovering target gets some requests to prove itself.
- **Balancing.** Round robin stays the base. A ramping target takes its turn only with a
  probability equal to its weight, and skipped turns go to the next target. The probability comes
  from a SplitMix64 hash of the round-robin counter, so there is no random number generator on the
  hot path. If only ramping targets are left, one of them is used anyway.
- **State.** The ramp start is carried over on configuration updates, like health and circuit state.
