# ADR-0158: Request metrics per application

- **Status:** accepted
- **Date:** 2026-12-06
- **Context:** v0.2.0, ROADMAP M18 ("Build and runtime logs and metrics streamed to the
  console"); ADR-0054 (application routing, pool names), ADR-0102 (live logs and health),
  ADR-0110 (usage per tenant), ADR-0150 (store rules), PLAN §5.10 (data minimization)

## Context

An application's overview shows its containers, health and cold starts (ADR-0102), but not how
much traffic its components serve, how many requests fail and how fast they are answered. The
gateways see every request; the live metrics of `live.rs` are in memory, per route and only for
the last minutes, and the traffic records (PLAN §5.10) are single requests kept for the
tenant's retention, not a series that can be added up across gateways.

## Decision

- **The gateways count per application component and minute.** A request whose route belongs
  to an application component (its pool is `app-…`, `hosting::pool_name` of application,
  environment and component) counts on the gateway under (tenant, pool, minute): requests,
  status classes 2xx/3xx/4xx/5xx (1xx counts as a request only), the sum of the times to the
  response head and one of 14 latency buckets (upper bounds 1, 2.5, 5, 10, 25, 50, 100, 250, 500
  ms, 1, 2.5, 5, 10 s and an open-ended one; `opngw_core::app_metrics`). Requests the gateway
  answers itself after the route was chosen (413, 429, firewall blocks, 502 of an unreachable
  target) count too; requests without a route do not.
- **Cardinality is bounded by design.** No path, method, client, credential or user agent is part
  of the key; the number of keys is the number of routed components times the minutes between
  two reports (2 s). At most 10 000 keys are held between two reports; requests beyond that are
  dropped, counted and logged. A gateway that cannot report keeps its counts for the next report.
- **Reported with the usage.** `UsageReport.apps` (`AppRequests`: tenant, pool, minute, counts,
  latency buckets) goes out with the quota and tenant usage every 2 s. Older gateways send none.
  The control plane takes only `app-…` pools and minutes from the last 2 days up to 5 minutes
  ahead; latency buckets in another layout are dropped (the counts stay).
- **Stored as two series, added up across gateways** (`application_requests`, migration 0185):
  each report adds to its minute (resolution 60, kept 2 days) and to its hour (resolution 3600,
  kept 30 days) with an additive upsert, one column per latency bucket, so no read-modify-write
  is needed on SQLite or PostgreSQL. The hourly retention job prunes both. Rows are keyed by
  tenant and pool; they go with the tenant (cascade) and are not exported (runtime counters).
  A removed application's rows expire with the retention.
- **Read through the application's metrics.** `GET …/applications/{id}/metrics` keeps its health
  view and adds `requests`: `?environment=&from=&to=&step=&component=` (RFC 3339 or Unix
  seconds; step as seconds or `30s`/`5m`/`1h`/`1d`), by default the last hour in about 60
  points. The step is rounded up to the stored resolution (minutes while the range starts in the
  last 2 days, else hours), the range is at most 30 days and an answer at most 1440 points
  (`400` beyond). The answer has the total, one summary per routed component and every step
  (empty ones included), each with requests, status classes, mean and p50/p95/p99. Percentiles
  come from the summed latency buckets, interpolated within a bucket, so they are exact to the
  bucket and can be added up across gateways and minutes, which averages of percentiles cannot.
- **Clients:** `opngw app metrics` prints the summary and the series; the console's application
  overview shows requests and errors as a chart with the percentiles and a per-component table.

## Consequences

- Every routed component has request, error and latency numbers without an agent, an exporter or
  a metrics stack; the same numbers reach the console, the CLI and the API.
- Precision is that of the buckets: a p99 of "between 250 and 500 ms" is interpolated, not exact.
- The minute series covers 2 days. Longer ranges use hours; ranges older than 30 days have no
  data.
- Per-path or per-route metrics are not part of this; they would need bounded labels (for example
  the OpenAPI operations of an `api` component) and are left for later.
