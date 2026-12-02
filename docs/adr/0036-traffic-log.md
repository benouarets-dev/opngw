# ADR-0036: Traffic log

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §5.10 (logging), §8.2 (GDPR: data minimization, storage limitation), M8

## Context

Tenants need to see what happened to their requests (status, latency, which key, which target)
without shell access to the gateways, and the operator must not collect more personal data than
needed. The gateways only wrote a local access log without the client address.

## Decision

- **Record.** One record per routed request (requests that match no route belong to no tenant and
  are not recorded): time, request id, route, API version, method, status, time to the response
  head, auth method, credential id (API key or OAuth client), the target that answered and the
  **pseudonymized client network**. No path, query, headers or bodies.
- **Pseudonymization** on the gateway, before anything leaves it: IPv4 addresses are cut to the
  /24, IPv6 to the /48 (IPv4-mapped IPv6 counts as IPv4). The network still serves abuse analysis
  and rate-limit questions; it no longer identifies a single connection. The local access log
  carries the same `client` field. The resolved client address is used (PROXY protocol, trusted
  `X-Forwarded-For`), not the edge's.
- **Transport.** Like security events: a bounded buffer on the gateway (10 000 records, about two
  seconds at 5 000 requests per second; more are dropped, counted and reported), sent every 2 s
  with the `Traffic` RPC, put back when the control plane is unreachable.
- **Storage.** `traffic_log` in the control plane database, kept **14 days** (PLAN §8.2 default;
  configurable retention per tenant follows with the retention item of M8). Records of unknown
  tenants are skipped.
- **API.** `GET /api/v1/tenants/{tenant}/traffic` – newest first, paging with `before`, filters
  `status` (`404` or `5xx`), `route` (prefix), `request_id`, `credential`, `limit` (≤ 500).
  Readable with `config:read` or `audit:read` (auditors read logs).

## Consequences

- The console log view and exports (OTLP, syslog, webhooks) build on this record.
- Every request becomes one database row: the control plane database grows with traffic. For high
  volumes, an export to an external log store (M8) is the way; the buffer bounds what a gateway
  sends.
- A single request can be found from the `x-request-id` a client reports.
