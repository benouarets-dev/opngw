# ADR-0102: Live logs, deployment events and health of applications

- **Status:** accepted
- **Date:** 2026-12-04
- **Refs:** ADR-0053 (runners), ADR-0054 (deployments), ADR-0057 (builds), ADR-0085 (scale to
  zero)

## Context

The console showed a component's output only on request (`GET …/logs`, read from the runner, not
stored) and a deployment's progress only on reload. The roadmap asks for build and runtime logs
and metrics streamed to the console.

## Decision

Three read endpoints, two of them server-sent events (SSE), built on what runners already report;
nothing new is stored.

- **Live logs:** `GET …/applications/{id}/logs/stream?environment=&component=` (`config:deploy`,
  output may hold personal data) asks the runner every 2 s for the last lines of the live
  version's containers and sends each line once (`event: line`, JSON with component, replica,
  stream, time, text). The first answer carries the last 100 lines. A line counts as sent while
  it is in the previous answer, so memory stays bounded. If the runner can't be reached the
  stream sends `event: error` and ends; every stream ends after 30 minutes (clients reconnect).
- **Deployment events:** `GET …/deployments/{deployment}/events` sends the full deployment view
  (status, message, containers, builds with status and the end of their output) whenever it
  changes, every 2 s at most, and ends when the deployment succeeded, failed or was superseded.
  Builds report their output when they end (ADR-0057), so a running build shows its status
  until then; streaming build output while it runs needs an agent change and is a follow-up.
- **Health:** `GET …/applications/{id}/metrics?environment=` returns, per component of the live
  version, desired replicas and the runner's containers that run, are ready and fail (with the
  newest message), plus scale-to-zero state and cold starts. Request rates and latencies stay in
  the traffic log and Prometheus (ADR-0034); per-application request metrics are a follow-up.
- The console proxies the SSE endpoints through route handlers with the user's session (the
  browser never reaches the API with cookies) and subscribes with `EventSource`.

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Push from the runner (log subscription in the runner protocol) | lower latency | protocol and agent change, connection fan-out |
| WebSocket | bidirectional | not needed; SSE passes through proxies and is simpler |

## Consequences

- Each open stream polls its runner every 2 s; streams are bounded to 30 minutes.
- Live build output and per-application request metrics remain open items.
