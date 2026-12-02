# ADR-0035: Usage statistics per API version

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §5.3 ("which API keys still call v1?"), §5.10 (data minimization), M7

## Context

A version can only be retired when its clients have moved on. Tenants need to see how many requests
each version still receives and from whom, without the gateways sending request details or client
addresses to the control plane.

## Decision

- **What is counted.** Every request routed to a versioned route counts for its tenant, API,
  version, caller and UTC day, including requests that are rejected later (401, 429, `410 Gone` of
  a retired version). The caller is `key:<API key id>`, `client:<OAuth client id>` or empty when no
  valid credential was presented. No address, path or header is counted.
- **Snapshot.** `RouteVersion` carries the API id (`api`), so the gateway needs no lookup and the
  count stays with the version even if routes change.
- **Transport.** The gateway sums in memory (at most 10 000 entries between two reports; requests
  beyond that are dropped, counted and logged) and sends the counts with the quota report every
  2 s (`UsageReport.versions`). Counts that could not be delivered are merged back.
- **Storage.** `version_usage` (API, version, caller, day → requests, last request) in the control
  plane, added up from all gateways; rows of APIs outside the reporting tenant are skipped. Days
  older than 90 are removed.
- **API.** `GET /api/v1/tenants/{tenant}/apis/{id}/usage?days=1–90` (default 30) returns per
  version the requests, the last request, requests per day and the callers (API key names resolved;
  at most 200 per version, most requests first). Versions without requests are listed with zero, so
  a version nobody calls is visible; versions that no longer exist but had requests follow.
- **Console.** Once a version has requests, the API page shows the share, a daily trend, callers and the last request per
  version, and a table of all callers per version.

## Consequences

- Retirement decisions can be based on data: a deprecated version whose last request is weeks ago
  can be retired; remaining callers are named by their API key.
- OAuth callers are identified by client id only; end users never appear.
- Counts are best effort: a gateway that stops between two reports loses up to 2 s of counts.
