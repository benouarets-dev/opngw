# ADR-0020: WAF engine and managed ruleset v1

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §5.8, D7, ADR-0019, M5

## Context

The gateway must fend off the common attack classes without an external service, at a bounded cost
per request, with few false positives, and with a way to fix the false positives that remain.

## Decision

- **Own detectors in `opngw-waf::managed`** (D7), no libinjection FFI:
  - **SQL injection** by tokenization (the libinjection approach): the input is tokenized as SQL as
    is (numeric injection) and as if inside a `'` or `"` string (the first quote of the input ends
    the string), and the token sequence is matched against shapes only injected SQL has: `UNION
    [ALL] SELECT`, tautologies after a context break (`' OR 'a'='a`, `1 OR 1=1`), stacked queries,
    comment cut-offs, time-based (`SLEEP`, `BENCHMARK`, `WAITFOR`) and error/file functions. Text
    that merely contains SQL words ("select a plan", "O'Brien") does not form these shapes.
  - **XSS, command injection, path traversal / LFI, SSRF** with linear-time regex sets (`regex`)
    after normalization (double URL decoding, HTML entities, case, whitespace inside schemes,
    backslashes). SSRF resolves internal hosts including numeric IPv4 forms (`2130706433`,
    `0x7f000001`), IPv4-mapped IPv6 and cloud metadata names; no DNS lookups.
  - **Protocol violations:** `Content-Length` together with `Transfer-Encoding` (smuggling),
    conflicting or invalid lengths, transfer encodings other than `chunked`, control characters in
    the path.
- **Inspected parts:** path, query arguments, cookies, `User-Agent`, `Referer`, `X-Forwarded-Host`,
  `Origin`, and form/JSON bodies with a declared length up to 128 KiB (buffered, received within
  10 s, then forwarded unchanged). JSON string values and keys are inspected with their path
  (`body:user.name`). Larger or streamed bodies are forwarded without body inspection.
- **Budget:** at most 256 KiB of request data and 512 parameters per request; beyond that,
  inspection stops with the finding `protocol.budget`. All detectors are linear in their input.
  Measured: 5.6 µs for a typical request (JSON body, cookies, query) without findings.
- **Phases:** custom rules without `auth.*` → managed ruleset on path/arguments/cookies/headers →
  authentication → custom rules with `auth.*` → body. A custom `skip` rule (e.g. the office
  network) also skips the managed ruleset.
- **Per tenant (draft, deployed like routes):** mode `off`, `monitor` (default without settings) or
  `block` (403, error code `blocked`); disabled categories; exceptions by rule or category,
  optionally limited to a path prefix and a location (`arg:q`, `body:comment`, `cookie:x`,
  `header:referer`, `path`).
- **Security events:** one log line per finding (target `opngw::security`) with tenant, route, rule
  (`managed:sqli.union`), action and location – the parameter name (cut to 64 characters), never the
  value. Metric `opngw_firewall_rule_hits{rule, action}`.
- **Quality gates:** a corpus of 54 attack payloads (all detected) and 48 everyday values
  (none flagged) in the unit tests; fuzz targets `waf` and `expr` in `scripts/check.sh`.

## Consequences

- Monitor as the default lets tenants see findings before blocking; block mode is one switch.
- Bodies above 128 KiB and multipart uploads are not inspected yet (positive security with OpenAPI
  validation and the OWASP CRS import in M11 extend coverage).
- The detectors are heuristics: new bypasses are fixed by extending the corpus and the shapes;
  false positives by exceptions, then by tightening the shapes.

## Addendum (2026-11-22): security events in the control plane

- Gateways buffer events (at most 2 000) without blocking the request path and send them every
  2 s with the sync RPC `Events`; failed batches go back into the buffer, overflow is dropped and
  reported (`dropped`). The gateway's own `opngw::security` log line stays the complete record.
- An event has time, tenant, route (host + prefix), request id, rule, action, location (parameter
  name) and method – no client address and no request content (PLAN §5.10).
- The control plane stores events of known tenants in `security_events`, deletes those older than
  14 days on every batch, and serves `GET /tenants/{t}/security-events` (newest first, filter by
  action and rule prefix, paging with `before`). The console page "Security events" shows them;
  custom rules appear with their description.

## Addendum (2026-11-23): spam heuristics

- Part of the managed ruleset settings of a tenant (`spam`), off by default – API clients often
  send identical bodies on purpose. Findings use the WAF mode (monitor/block), exceptions and
  security events like the other managed rules: `spam.honeypot` (a configured form or top-level
  JSON field hidden from people has a value), `spam.duplicate` (the same body – ignoring case and
  whitespace – to the same path more often than allowed within 10 minutes, across clients),
  `spam.burst` (more bodies of one client per minute than allowed) and `spam.reputation` (a client
  with 5 blocked requests in the last hour; IPv6 per /64).
- Stateless parts in `opngw_waf::spam`, counters per node in the gateway (fixed windows, at most
  200 000 counters); like rate limits they are per node until regional synchronization (M6).
- They run in the body phase, after the managed rules, only for form and JSON bodies.

## Addendum (2026-11-23): OpenAPI request validation (positive security)

- An API can carry an OpenAPI 3.0/3.1 document and a mode (`off`, `monitor`, `block`), part of
  the draft. The console accepts JSON or YAML (converted to JSON in the Server Action); the control
  plane compiles it on save and reports problems with their JSON pointer; documents up to 2 MiB.
- `opngw_waf::openapi` compiles the document once per configuration: local `$ref`s resolved into
  an arena (recursive schemas work), paths with templates (literal segments win), path/query/header
  parameters, request bodies by media type. Validation is bounded (depth 64, 100 000 schema steps,
  10 violations) and fuzzed (`openapi` target).
- The gateway checks path (as the API sees it, after a stripped route prefix), method and
  parameters after the firewall's first phase, and the body in the body phase: JSON bodies against
  their schema (also streamed ones up to the inspection limit), other bodies by content type only.
  Violations are security events `schema:path|method|query|header|content_type|body` with the
  location (`arg:limit`, `body/items/0/qty`), never the value; block mode answers 400.
- Supported keywords: `type` (lists, `nullable`), `enum`, `const`, `properties`, `required`,
  `additionalProperties`, `items`, length/size/number bounds (both `exclusive…` forms), `pattern`
  (linear-time regex), `allOf`/`anyOf`/`oneOf`. Unknown keywords and `format` are not enforced
  (requests pass on them), cookie parameters are not checked.
- Since ADR-0032 versions can carry their own document, and paths match relative to the base
  paths of `servers`.
