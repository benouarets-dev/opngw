# ADR-0015: Local rate limiting

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §5.1, §5.6, D5, M5

## Context

Routes need protection against overload and abuse: per client address, per credential and for the
target as a whole. Gateways run in parallel; exact global counting needs regional synchronization
(D5, M6).

## Decision

- **Rules per route** (at most 5), all must pass: `key` × `requests` per `window_seconds`
  (1 s – 1 day). Keys: `ip` (client address), `credential` (API key id or OAuth client id; per
  address for requests without one), `route` (all callers together).
- **Order in the pipeline:** `ip` and `route` rules run right after routing, before authentication –
  they also slow down credential guessing. `credential` rules run after authentication.
- **Algorithm:** sliding window approximated from the current and previous fixed window
  (`estimate = previous × remaining share + current`, rounded up). Constant memory per key, no double
  burst at window edges; error bounded by the assumption of evenly spread previous requests.
- **Addresses:** IPv4 as is, IPv6 per /64 (otherwise trivially evaded), IPv4-mapped IPv6 as IPv4.
  Until trusted proxies exist (M6), the TCP peer address counts.
- **Memory:** 64 sharded maps keyed by a keyed hash of rule id and value, at most 512 Ki entries
  (≈ 40 MB). A full shard first drops entries older than two windows; if still full, the request
  passes uncounted (no shared failure for every client because of one key flood) – visible as missing
  `RateLimit` headers.
- **Rule identity** is route id + key + numbers, so counters survive configuration updates while a
  rule is unchanged and reset when it changes.
- **Responses:** `429` with `{"error":"rate_limited"}` and `Retry-After` (seconds until the window
  ends); every response of a limited route carries the tightest rule as
  `RateLimit-Policy: "<key>";q=<requests>;w=<window>` and `RateLimit: "<key>";r=<remaining>;t=<reset>`
  (draft-ietf-httpapi-ratelimit-headers). Metric `opngw_rate_limited_total{route,key}`.

## Consequences

- Limits are **per gateway**: with N gateways behind DNS round robin a client can get up to N × the
  limit. Regional synchronization (D5) comes with M6.
- **Quotas** (day/month, per plan) are not done locally – they need central counting and come as a
  separate step.
- Rules with conditions (paths, methods, headers) follow with the expression language (D14).

## Addendum (2026-11-22): rate limiting rules

- A custom firewall rule (ADR-0019) can have the action `rate_limit { requests, window_seconds,
  keys }`: its condition selects the requests that count, and up to four **value expressions**
  form the key (default `ip.src`), e.g. `http.arg["user"]`, `auth.client_id`,
  `lower(http.header["x-tenant"])`. Keys are type-checked on save like conditions.
- Counting uses the same sliding-window limiter as route limits (rule id `fw:<rule id>`, key
  values joined with U+001F). Above the limit the gateway answers 429 with `RateLimit-Policy:
  "rule";…` and `RateLimit` headers; only exceeded limits become security events.
- Rules whose condition or keys read `auth.*` count after authentication, all others before it.

## Addendum (2026-11-22): quotas with central counting

- Routes can have up to three **quotas** `{ key, requests, period: day | month }` (UTC calendar
  periods). Keys as for rate limits; `credential` falls back to the client address.
- **Counting:** each gateway decides with the last known total of all gateways plus what it counted
  itself since, and reports its counts every 2 s (sync RPC `Usage`). The control plane adds them in
  `quota_usage` and answers with the new totals. Keys used in the last 10 minutes are reported
  even without new requests (count 0), so a gateway learns what the others counted.
- **Soft limit:** within one report interval every gateway may let a request through that another
  gateway already used up – with *n* gateways a quota can be exceeded by at most the traffic of
  ~2 s on the other *n − 1*. Exact global limits would need a round trip per request (rejected:
  latency, and the control plane must not be in the request path).
- Above the quota: 429 with `RateLimit-Policy: "day"|"month"` and the seconds until the period ends.
- Client addresses leave the gateway only as a truncated SHA-256 (`ip:<16 hex>`); usage rows are
  deleted 62 days after their last update.

