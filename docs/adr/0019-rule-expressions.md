# ADR-0019: Rule expression language (D14)

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §5.8, D14, M5

## Context

Custom WAF rules and rate limiting rules need conditions such as
`http.path starts_with "/admin" and not ip.src in $office`. Tenants write them, and every request
of every tenant evaluates them, so a rule must never be able to slow the gateway down, and mistakes
(unknown fields, wrong types) must be reported when the rule is saved, not on a live request.

## Spike: CEL (`cel` 0.16, the maintained Rust implementation)

Measured on the development machine (release build) with the rule
`http.path.startsWith("/admin") && !(ip.src in office) && http.method == "POST" &&
headers["user-agent"].matches("(?i)curl|python")`:

| | Result |
|---|---|
| Evaluation | **65 µs per request** – the regex is compiled on every evaluation |
| Typo `http.pth` | compiles; fails only at runtime (`NoSuchKey`) |
| `xs.all(a, xs.exists(b, b == a))` over 2 000 items | **680 ms** for one evaluation – quadratic, no cost limit |
| Types | dynamic; no checker for our field schema |

CEL is a fine language, but this implementation has no type checking against a schema, no cost
model and recompiles regexes per evaluation. Making it safe would mean a checker, a cost estimator
and a regex cache around it – most of the work of an own language, plus a large dependency.

## Decision

An **own, small, typed expression language**, compiled when a rule is saved (control plane) and
again when a node activates a configuration version; requests only run the compiled tree.

- **Syntax** (wirefilter-like): `and`, `or`, `not`, parentheses; comparisons `==` `!=` `<` `<=` `>`
  `>=`; string operators `contains`, `starts_with`, `ends_with`, `matches` (regex); membership
  `in { "a", "b" }` and `in $list` (named lists, e.g. IP lists); functions `lower()`, `len()`,
  `url_decode()`. Strings in double quotes with `\"` and `\\` escapes; integers.
- **Types:** `string`, `int`, `ip`, `bool`. Every field has a fixed type; operators are checked at
  compile time (`ip.src in {"10.0.0.0/8"}` parses the set as networks, `http.path > 3` is an error).
  Errors carry the position.
- **Fields (request phase):** `ip.src`, `http.method`, `http.host`, `http.path`, `http.query`,
  `http.uri`, `http.user_agent`, `http.content_length`, `http.header["name"]`, `http.cookie["name"]`,
  `http.arg["name"]` (query parameter), `auth.method`, `auth.subject`, `auth.client_id`,
  `auth.key_id`. Body, geo/ASN, TLS fingerprint and bot score fields follow with their features.
  Missing values are the empty string (or 0), so rules never fail at runtime.
- **Cost bounds:** no loops or comprehensions; at most 4 KiB of source, 256 nodes, nesting depth 32,
  16 regexes per rule, 1 024 characters and a compiled size of 1 MiB per regex. The `regex` crate
  matches in linear time (no backtracking). Evaluation cost is therefore linear in the size of the
  request fields the rule reads.
- **Crate:** `opngw-waf` (no I/O), with a fuzz target for the parser and compiler.
- **Measured** with the spike's rule (same machine, release build): compile 0.9 ms (regex included),
  **evaluation 115 ns** per request – about 560 times faster than the CEL interpreter
  (`timing_of_the_spike_rule`, run manually).

## Consequences

- Rules are validated with exact error positions when saved; nodes compile the same source and can
  never hit a type error at runtime.
- The language grows with fields (body, geo, bot score) and functions as features need them; there
  is no general-purpose computation.
- Rate limiting rules (§5.6) reuse the language for conditions and keys.

## Addendum (2026-11-22): country and network fields

- **Fields:** `ip.country` (ISO 3166-1 alpha-2 in upper case, `""` if unknown), `ip.asn` (int, 0 if
  unknown) and `ip.as_org`. They work with every operator and with lists
  (`ip.country in $embargo`, `ip.asn in {64500, 64501}`) and as rate limiting keys.
- **Data:** each node reads databases in the MaxMind DB format (`.mmdb`) listed in its own
  configuration (`[geoip] databases = [...]`, crate `maxminddb`, ISC). The common layouts are
  understood: MaxMind GeoLite2/GeoIP2 and DB-IP (`country.iso_code`,
  `autonomous_system_number`/`_organization`) and IPinfo Lite (`country_code`, `asn`, `as_name`).
  Several files are combined; the first that knows a value wins. No database ships with opngw –
  the licences differ (DB-IP Lite CC BY 4.0, GeoLite2 needs an account); the operator chooses.
- **Updates:** files are checked every minute and reopened when they change; a broken file keeps
  the old one. A node without databases sees empty values (rules on them simply do not match).
- **Cost:** the address is only looked up when a rule of the tenant reads one of the fields (about
  a microsecond per lookup).
- Tests build small `.mmdb` files themselves (`geoip::testdb`), so no third-party data lives in the
  repository.

## Addendum (2026-11-24): `api.version`, path without version

`http.path` and `http.uri` no longer contain the version segment; `api.version` holds the selected
version (ADR-0028 addendum).
