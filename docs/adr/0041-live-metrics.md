# ADR-0041: Real-time metrics over WebSockets

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §5.10, M8 ("real-time metrics and dashboards over WebSockets, per tenant,
  route, node")

## Context

Each gateway exposes Prometheus metrics for the operator, but a tenant has no view of its own
traffic as it happens, and the gateways' metrics mix all tenants. The control plane already
receives every routed request of a tenant (traffic records, ADR-0036) every two seconds, with the
node that served it.

## Decision

- **Source.** The sync API's `Traffic` handler feeds the stored records into an in-memory
  aggregate (`live::Live` in the sync hub): per tenant and second, requests, 4xx and 5xx answers
  and a latency histogram (buckets 0.5 ms … 5 s), overall, per route and per node. Five minutes
  are kept; nothing is persisted. Gateways need no change.
- **Snapshot.** Over a window of 10–300 s (default 60): requests per second, server and client
  error rates, p50 and p95 (upper bound of the bucket), one point per second, the ten busiest
  routes and the gateways (by name) with their rates and p95.
  `GET /api/v1/tenants/{tenant}/live?window=60` (`config:read` or `audit:read`).
- **WebSocket.** `GET /api/v1/tenants/{tenant}/live/ws` sends a snapshot every 2 s; the
  connection is authorized once and closed after an hour (clients reconnect). Browsers send
  cookies with cross-site upgrades, so upgrades need the console's `Origin` like state-changing
  requests (bearer-token clients excepted).
- **Console.** The browser does not reach the control plane: the console's route handler
  `t/[tenant]/live/stream` opens the WebSocket server-side (session cookie, console origin) and
  relays it as Server-Sent Events; the Live page reads them with `useSyncExternalStore` (one
  `EventSource` per tenant, closed with its last subscriber).

## Consequences

- Live numbers lag by the reporting interval (about 2–4 s) and restart empty after a control plane
  restart; with several control plane instances each sees only its nodes (M6 multi-instance is
  deferred).
- Percentiles are bucket bounds, good enough to spot regressions, not for SLO accounting.
- The chart component sets colors as a style attribute: the console's CSP blocks `<style>`
  elements without a nonce.
