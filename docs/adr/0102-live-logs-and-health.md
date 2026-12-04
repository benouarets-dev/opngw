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
  Builds report the end of their output when they end (ADR-0057); output while a build runs
  follows the addendum below.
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
- Per-application request metrics remain an open item.

## Addendum: live build output

Runners send a build's output while it runs; the control plane keeps the end of it in memory and
streams it with the deployment events. Nothing new is stored.

**Wire contract** (`opngw.runner.v1`, additive): a new unary RPC
`BuildOutput(BuildOutputChunk) returns (BuildOutputResponse)`.

- `BuildOutputChunk { id, seq, text, truncated, last }`: `id` is the `BuildJob.id`; `seq` starts
  at 0 per build and grows by one per chunk (a repeated number is ignored as a retry, a skipped
  one marks the output incomplete); `text` is UTF-8, whole lines where possible, at most 16 KiB;
  `truncated` says the runner dropped output before this chunk; `last` says no more output
  follows for this build.
- `BuildOutputResponse { stop }`: the control plane takes no more output for this build (it is
  unknown, not running on this runner, finished, or over its limit).
- The runner sends one call at a time, in order, at most every 500 ms or when 16 KiB are
  buffered, and stops after 1 MiB per build with a chunk that has `last` set. Any error or
  `stop` ends the live output of that build, never the build itself.

**Limits in the control plane:** a longer chunk keeps its last 16 KiB; at most 1 MiB is taken
per build; the last 64 KiB of each build are kept; at most 256 builds are kept (the least recently
written goes first) and output idle for 30 minutes is dropped. Each case marks the output as
incomplete. The first chunk of a build is checked against the store (running on this runner);
the kept output is dropped when the result arrives.

**Deployment events:** besides `event: deployment`, `…/deployments/{deployment}/events` sends
`event: build_output` with `{ build, component, reset, text, truncated, capped }` as output
arrives: `reset` replaces what the client has for the build (first event of a stream, or after
output it had was dropped), otherwise the text is appended; `truncated` marks missing output,
`capped` the end of live output. The output lives in the memory of the control-plane instance the
runner calls; a stream served by another instance shows the status until the result, as before.

**Fallback:** `BuildReport.log` stays the stored end of the log. An agent without `BuildOutput`
sends no chunks and the events look as before; an agent talking to a control plane without it gets
`UNIMPLEMENTED` and stops sending. Runners from agent 0.1.6 on send output.
