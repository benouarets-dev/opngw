# ADR-0021: Bot detection

- **Status:** accepted
- **Date:** 2026-11-22
- **Context:** PLAN §5.7, M5

## Context

Tenants want to tell browsers, legitimate crawlers and scripts apart and act on it with their own
rules (block, log, throttle, flag, challenge). The detection must run locally on every node – no
third-party calls per request (GDPR, latency, availability) – and stay cheap for tenants that do
not use it.

## Decision

- **Fields of the rule language (ADR-0019):** `bot.score` (int, 1 = automated … 99 = person, the
  common convention), `bot.verified` (bool), `bot.name` (name of the verified crawler) and
  `tls.ja4`. Thresholds per route and monitoring before enforcement are ordinary rules
  (`http.path starts_with "/shop" and bot.score < 30` with `log`, later `block`).
- **TLS fingerprint:** the gateway records the raw `ClientHello` while rustls reads it (a stream
  wrapper that copies at most 32 KiB and stops once parsed) and computes **JA4** (TLS client
  fingerprint, BSD-3-Clause specification by FoxIO) in `opngw_waf::tls` – a bounded parser with a
  fuzz target, checked against the example of the specification. It is attached to every request
  of the connection. Requests through the edge listener carry the edge node's connection, so they
  have no client fingerprint (until edge nodes forward it).
- **Score (`opngw_waf::bot`):** a heuristic over the request, explainable by its reasons:
  missing user agent (1), automation libraries, scanners and headless browsers (2), crawlers (1),
  other non-browser clients such as apps (30); browser user agents start at 95 and lose points
  for missing `accept`, `accept-language`, `sec-fetch-*`, Chromium's `sec-ch-ua`, a `ClientHello`
  without GREASE while claiming Chromium, and no HTTP/2 offer in ALPN. Request rhythm and
  reputation across requests follow in M12 (stateful).
- **Verified crawlers:** a user agent that claims a known search engine crawler (Google, Bing,
  Apple, Yandex, Baidu, Amazon, Petal, Seznam) is checked like the search engines document it:
  reverse DNS of the client address must end in the crawler's domains and the forward lookup of
  that name must contain the address. System resolver on the blocking pool, 2 s timeout, cached
  per address and crawler (6 h confirmed, 30 min rejected). Crawlers without a DNS method
  (published IP ranges only) are not verified yet.
- **Cost:** score and crawler check only run for tenants whose rules read `bot.*`; the JA4 string
  is computed once per connection.

## Consequences

- Rules can allow verified crawlers (`bot.verified` with `skip`) and stop copied browser user
  agents. The heuristic has false positives for unusual but legitimate clients (non-browser apps
  score 30): tenants start in monitoring mode (`log`) and look at the security events.
- The challenge action (proof of work, own page) builds on these fields.

## Addendum (2026-11-22): challenge action

- **`challenge`** is a rule action like `block`. A client without clearance gets 403; a browser
  (`Accept: text/html`, GET/HEAD) gets a small page instead that computes a proof of work in
  WebCrypto (SHA-256 of seed and nonce with 16 leading zero bits, well under a second) and posts
  it to `/.well-known/opngw/challenge`. No third-party service, no images, no tracking.
- **Tokens:** challenge and clearance are compact JWS signed with the node's identity key and
  verified with the identity keys of all nodes from the snapshot, so a clearance earned on one node
  holds on every node. Both carry host, a hash of the client network (IPv4 /24, IPv6 /64) and an
  expiry (challenge 5 minutes, clearance 30 minutes); audiences `opngw:challenge` and
  `opngw:clearance` keep them apart from identity tokens.
- **Cookie:** `opngw_clearance`, `HttpOnly; Secure; SameSite=Lax`, return only to local paths (no
  open redirect). While it is valid, `challenge` rules let the request through; other rules still
  apply. Cookies starting with `opngw_` are the gateway's own: the managed ruleset does not inspect
  them and they are removed before forwarding.
- **Page:** strict CSP with a per-response nonce, `no-store`, `noindex`; without JavaScript it
  explains why the check cannot run. An accessible alternative without JavaScript follows in M12.
- Found while testing in a real browser: the managed ruleset no longer applies SSRF checks to
  `referer`, `origin` and `x-forwarded-host` – the server never fetches them, and a site referring
  to itself under an internal name was blocked.

