# ADR-0111: Email routing

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M26 "Email Routing" (PLATFORM.md §4: Email Service, the receiving half after
  Cloudflare Email Routing); builds on ADR-0108 (sending domains, DNS plan, the relay, the send
  queue), ADR-0087 (invocations of components through their runner), ADR-0083 (bindings and the
  internal contract between opngw and components), ADR-0024 (the edge tier) and the sync API
  between the control plane and nodes (PLAN §3.5)

## Context

A tenant with a verified sending domain (ADR-0108) still needs its own mail server to receive
mail: `info@example.com` for people, `support@example.com` for a ticket system, `orders+…@`
for an application. Cloudflare Email Routing shows the shape tenants expect: the platform's MX
servers take the mail, rules per address forward it to a verified inbox, drop it, or hand it to a
Worker's `email()` handler, which may forward, reply or reject it; an activity log tells what
happened, without keeping the messages.

opngw has the parts around it: edges terminate public traffic with the node's certificates and
talk to the control plane over the node-authenticated sync channel; sending domains are verified
with a DNS plan; a relay and a queue send mail; the control plane calls components of an
application through its runner (`POST /.opngw/v1/<kind>` with the environment's invocation
token). It has no inbound MTA.

## Decision

Edges get an **inbound SMTP listener** (`[smtp]` in `edge.toml`). It speaks ESMTP with STARTTLS,
checks **SPF, DKIM and DMARC** of each message, enforces size and abuse limits, and asks the
control plane over a new node-authenticated gRPC service **`opngw.mail.v1.Mail`** whether a
recipient exists and what to do with a message. The control plane holds the **routing domains,
rules, destinations, the activity log and the metrics**, forwards through the M22 relay with
**SRS**, and calls an application's **`email()` handler** through the invocation contract.
**Messages are never stored**: a message is handled while the sender waits for the answer to
`DATA`, and a temporary failure (`451`) makes the sender retry, as any MTA does.

### 1. Inbound SMTP on edges

- **Where:** `opngw-edge`, the tier that already takes public traffic (`[smtp]`, off by default):
  `address` (default `[::]:25`; development and tests use a high port such as `2525`),
  `hostname` (the name in the banner, `EHLO` and `Received` headers; the MX hosts of
  `[email.routing] mx` point at the edges). Gateways do not take mail.
- **Protocol:** RFC 5321 ESMTP: `EHLO`/`HELO`, `STARTTLS` (RFC 3207), `MAIL FROM` with `SIZE`
  (RFC 1870) and `BODY=8BITMIME`, `RCPT TO`, `DATA` with dot-unstuffing, `RSET`, `NOOP`, `QUIT`,
  `PIPELINING` and `ENHANCEDSTATUSCODES`. No `AUTH`, no `VRFY`/`EXPN` (`252`/`502`), no relaying:
  a recipient is accepted only when the control plane says so.
- **TLS:** `STARTTLS` uses the edge's listener certificates (the same resolver as HTTPS, chosen
  by SNI, falling back to the default certificate). After `STARTTLS` the session starts over, as
  RFC 3207 requires; commands pipelined behind `STARTTLS` are discarded (CVE-2011-0411 class).
  `require_tls` (default off: much of the internet still delivers in plain text) refuses
  `MAIL FROM` before `STARTTLS`.
- **Limits** (all in `[smtp]`): messages of at most **25 MiB** (`max_message_bytes`, announced
  with `SIZE`; larger ones are refused at `MAIL FROM` when declared, at the end of `DATA`
  otherwise, `552 5.3.4`), at most **50 recipients** per message (`max_recipients`,
  `452 4.5.3`), **30 messages per minute per client address** (`messages_per_minute_per_ip`, a
  token bucket; `421 4.7.0` and the connection closes), 512 connections (`max_connections`),
  8 per client address (`max_connections_per_ip`), 5 minutes per command (RFC 5321 §4.5.3.2
  allows less for the greeting), 10 rejected commands per session, and lines of 1000 octets
  (`500 5.5.2`). Recipients the control plane rejects count as errors, so dictionary attacks end
  after ten guesses.
- **SPF, DKIM, DMARC** are evaluated on the edge with Stalwart's `mail-auth` (Apache-2.0/MIT,
  maintained, verification only; its RSA comes from the `rsa` crate, whose timing advisory
  concerns private-key operations, which verification never performs): SPF of the `MAIL FROM`
  domain (or the `HELO` name for the null sender), every DKIM signature, DMARC of the `From`
  domain with its policy. DNS answers are cached in memory with their TTL. The edge **prepends**
  `Received` and `Authentication-Results` (RFC 8601, its `hostname` as the authserv-id) and
  removes `Authentication-Results` headers that claim its own authserv-id.
- **Decisions stay on the control plane:** the edge reports the results with the message; the
  control plane rejects a message that **fails DMARC under `p=reject`** (`550 5.7.1`) and
  records `quarantine` in the log (delivered, marked in `Authentication-Results`).
- **Answer to `DATA`:** the control plane answers per recipient. The edge answers `250` when every
  recipient was accepted (or some were rejected for good and the rest accepted: those are in the
  activity log), `451` when one of them failed temporarily (the sender retries the message;
  recipients that were handled may then see it twice, which is SMTP's at-least-once), and `550`
  with the first reason when every recipient was rejected.

### 2. The `Mail` service between edges and the control plane

`opngw.mail.v1.Mail` lives next to `Sync` on the control plane's node port, authenticated like it
(node token, approved **edge** nodes only):

- `Recipient(RecipientRequest{mail_from, recipient, client_ip}) → Verdict{code, enhanced,
  message}`, asked at `RCPT TO`. The edge caches an answer for 60 s (positive) or 10 s (negative).
  A control plane that cannot be reached is `451 4.4.3`.
- `Deliver(InboundMessage{id, mail_from, recipients, client_ip, helo, tls, auth, raw}) →
  DeliverResponse{recipients: [RecipientOutcome{recipient, verdict}]}`, at the end of `DATA`;
  `raw` is the message with the edge's trace headers. Its decoding limit is 32 MiB (the
  message plus the envelope); every other node API keeps tonic's 4 MiB.

### 3. Routing domains and the DNS plan

- **A routing domain is a sending domain** of ADR-0108 with routing enabled:
  `PUT /tenants/{tenant}/email/routing/domains/{domain} {"enabled": true, "subaddressing"}`.
  It must be **verified** (`422 domain_not_verified`): the DKIM and return-path records of the
  plan prove control of the domain, so **one verification serves sending and routing**. A domain
  routes mail for **one tenant of the installation** (`409 domain_routed_elsewhere`).
- **The DNS plan grows** for a routing domain (in the domain view of ADR-0108 and in the routing
  view): `routing_mx` — `<domain> MX <priority> <host>` for each host of `[email.routing] mx`
  (priority 10, 20, …) — and `routing_bounce_mx` — the same hosts at the return-path subdomain,
  so bounces to SRS addresses come back (only when `[email] bounce_mx` is not set). These
  records are not required for sending.
- **`POST …/routing/domains/{domain}/verify`** looks up the MX records: `ok` when every planned
  host is there, `missing`, or `conflict` when **other** MX hosts are there too (the domain's
  previous mail provider: mail would be split between them). The routing status is `disabled`,
  `pending` (enabled, MX not confirmed) or `active`. Mail is accepted for an enabled domain
  whatever the status: the MX check tells people whether mail can arrive, not whether it may.
- **Never at someone else's expense:** opngw does not change the apex MX records itself; enabling
  routing replaces the domain's inbound mail provider, which is the tenant's decision when they
  change the MX records (automatic DNS of M15/M22 applies them only after a preview).

### 4. Rules per address

`/tenants/{tenant}/email/routing/rules` (`GET` with `domain`, `offset`, `limit`; `POST`;
`GET`/`PUT`/`DELETE …/{id}`): `{"domain", "match": "address" | "catch_all", "local_part",
"name", "enabled", "action": "forward" | "drop" | "worker", "destinations", "worker":
{"application_id", "environment", "component"}}`.

- **Matching** of a recipient `local@domain` (local parts compared in lower case): the enabled
  `address` rule for `local`; with **subaddressing** (on by default) and `local = user+tag`, the
  rule for `user`; then the domain's `catch_all` rule. No match is `550 5.1.1` at `RCPT TO`.
  A domain has at most one catch-all and 200 address rules; a local part is 1–64 characters
  without whitespace, `@`, quotes, `<`, `>`, `(`, `)`, `,`, `;`, `:` or `\`.
- **`forward`** to 1–5 **destination addresses** of the tenant (§5). Only verified destinations
  receive the message; a rule whose destinations are all still unconfirmed answers `451 4.7.1`
  (the sender retries while someone confirms).
- **`drop`** accepts the message and discards it (`250`, logged as `dropped`).
- **`worker`** calls the component's `email()` handler (§6); the component must declare
  `email: true` in its manifest (checked when the rule is saved and on delivery).
- **Loops:** a message with more than 30 `Received` headers is rejected (`554 5.4.6`).

### 5. Destination addresses and SRS

- `/tenants/{tenant}/email/routing/destinations` (`GET`, `POST {"address"}`, `DELETE …/{id}`,
  `POST …/{id}/resend`): at most 200 per tenant. Adding one sends a **verification mail through
  M22's sending** (the send queue, signed with the DKIM key of the tenant's first verified
  routing domain, From `opngw-verify@<that domain>`, `409 no_routing_domain` without one); the
  link (`<tenant console>/email/confirm?token=…`, valid 24 h) opens a console page that shows the
  address and confirms it with a button (`POST /api/v1/email/destinations/confirm {"token"}`,
  public), so link scanners that only fetch pages confirm nothing. The token is stored as its
  SHA-256; resending (at most once a minute) issues a new one.
- **Forwarding goes out through the relay** of `[email.relay]` with the received bytes unchanged
  below the trace headers (DKIM signatures of the original sender stay valid) and the **envelope
  sender rewritten with SRS** (the Sender Rewriting Scheme), so SPF passes at the destination:
  `SRS0=<hash>=<tt>=<domain>=<local>@<return_path>.<routing domain>` — the return-path subdomain
  of ADR-0108, whose SPF record already authorizes the relay. `tt` is the day (base32, mod 1024),
  `hash` the first four base32 characters of HMAC-SHA256 over `tt`, domain and local part
  (lower case) with the installation's SRS key (32 random bytes, sealed with the vault in
  `email_srs_keys`, created on first use, the same for every control plane). The null sender
  stays null.
- **Bounces** to an SRS address (`RCPT TO` at the return-path subdomain) are accepted when the
  hash matches and the day is at most 21 days old, and go back to the original sender through the
  relay with the null sender; anything else at the return path is `550 5.1.1`.
- Forwarding is synchronous: the relay's answer decides the answer to `DATA` (`4xx` → `451`,
  `5xx` → `550` with the relay's reason), so nothing waits in opngw.

### 6. `email()` handlers in applications (Email Workers)

The control plane calls the component with the **invocation contract of ADR-0087**:

- **Manifest:** a component (container or isolate, not a workflow) declares `email: true`; like
  `cron` and `consumers`, that gives it `OPNGW_INVOCATION_TOKEN`.
- **Call:** `POST /.opngw/v1/email` through the runner (`Invocation`), `authorization: Bearer
  <OPNGW_INVOCATION_TOKEN>`, a 60 s timeout after the instance is ready (a sleeping environment is
  woken first, as for cron). The body is JSON, at most 1 MiB (the invocation limit):

  ```json
  {
    "version": 1,
    "id": "0193…",
    "from": "alice@example.org",
    "to": "orders+42@example.com",
    "domain": "example.com",
    "received_at": "2026-12-04T10:00:00Z",
    "headers": [["From", "Alice <alice@example.org>"], ["Subject", "Order 42"], …],
    "subject": "Order 42",
    "message_id": "<abc@example.org>",
    "text": "…",
    "html": "…",
    "attachments": [{"filename": "a.pdf", "content_type": "application/pdf", "size": 1234}],
    "raw": "<base64 of the whole message>",
    "raw_size": 4567,
    "truncated": false,
    "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "dmarc_policy": "none"}
  }
  ```

  `from` is the envelope sender (`""` for the null sender), `to` the one recipient this call is
  for (a message for several recipients handled by the same component is one call per
  recipient). When the JSON would exceed 1 MiB, `text` and `html` are left out
  (`"truncated": true`); a message whose `raw` alone does not fit is answered `552 5.3.4` (the
  invocation contract has no streaming bodies yet; Workers take 25 MiB).
- **Answer** (`200` with JSON; an empty body or `{}` means handled with nothing else to do):

  ```json
  {
    "reject": "reason",
    "forward": [{"to": "me@example.net", "headers": {"X-Ticket": "42"}}],
    "reply": [{"subject": "Re: Order 42", "text": "…", "html": "…", "headers": {…}}
             | {"raw": "<base64 MIME>"}]
  }
  ```

  - `reject` (`setReject(reason)`): the recipient is answered `550 5.7.1 <reason>` (at most
    256 printable ASCII characters; the rest is cut). `forward` and `reply` are ignored then.
  - `forward` (`forward(rcptTo, headers?)`): each `to` must be a **verified destination** of the
    tenant (others are refused and logged); headers only `X-…` (not `X-Opngw-…`). Sent like a
    rule's forward, with SRS, before the answer to `DATA`.
  - `reply` (`reply(message)`): at most one; it goes **to the envelope sender only**, From the
    original recipient (a `raw` message must have that From and no other recipients), with
    `In-Reply-To` and `References` set to the original `Message-ID`, through **M22's send
    queue** (DKIM-signed with the routing domain's key, audited as `email.send`, counted in the
    tenant's send rate). No reply goes to the null sender or to a message with
    `Auto-Submitted` other than `no`, nor when the sender's domain failed DMARC.
  - `501` (the component declares `email: true` but exports no `email()` handler, answered as
    `no_handler` by the runtimes) is a configuration error and permanent: `550 5.3.5`.
  - Any other status, a timeout or a broken answer is a temporary failure: `451 4.3.0`, and the
    sender delivers again — the handler may run more than once for a message.
- **Runtime side (follow-up, opngw-4a, M23):** the isolate entry module dispatches
  `POST /.opngw/v1/email` to the main module's `email(message, env, ctx)` with a
  `ForwardableEmailMessage`-like object: `from`, `to`, `headers` (a `Headers`), `raw` (a
  `ReadableStream` of the decoded `raw`), `rawSize`, `setReject(reason)`, `forward(rcptTo,
  headers?)` and `reply(message)` (an `EmailMessage(from, to, raw)` or opngw's structured
  `{subject, text, html, headers}`), plus opngw's `message.parsed` (`subject`, `text`, `html`,
  `attachments`, `auth`). The calls are collected and returned as the answer above; `forward()`
  and `reply()` resolve once recorded (they are carried out after the handler returns, unlike
  Workers, where `forward()` resolves on delivery). `@opngw/sdk` gets the same for containers
  (`opngw.handle(request, { email })`, the Go SDK's handler). Until then, a container answers the
  contract above by itself.

### 7. Activity log and metrics

- **`email_routing_events`** (migration 0117), one row per recipient of a message: when, the
  tenant and domain, the envelope sender and recipient, the matched rule, the action, the
  **outcome** — `forwarded`, `dropped`, `rejected`, `handled` (by an application), `failed`
  (temporary: the sender retries), `bounced` (an SRS bounce sent back) — a detail (the relay's or
  handler's reason, the DMARC policy), the SPF/DKIM/DMARC results, the size and whether it came
  with TLS. **Never the subject, the headers or the body.** Kept 30 days, then purged by the email
  worker. Recipients rejected at `RCPT TO` for a routing domain are logged as `rejected` too
  (unknown address); recipients of other domains are not (they belong to nobody).
- `GET /tenants/{tenant}/email/routing/activity` (`domain`, `outcome`, `offset`, `limit`, newest
  first) and `GET …/routing/metrics?days=1..30&domain=` with the totals per outcome (`received`
  is all of them) and one row per day.
- Rule, domain and destination changes are audited (`email.routing.domain.update|verify`,
  `email.routing.rule.create|update|delete`, `email.routing.destination.create|delete|confirm`);
  the per-message log is the activity log, not the audit log.

### 8. Configuration and export

- `control.toml`: `[email.routing]` with `mx` (1–4 host names of the edges' public names, in
  order of preference). Without it the routing endpoints answer `503` and the `Mail` service
  `UNAVAILABLE` (the edge answers `451 4.3.2`).
- `edge.toml`: `[smtp]` as in §1.
- Routing settings, rules and destinations belong to the tenant export (ADR-0071) with their
  domain; the activity log and the SRS key do not.

## Binding

Applications reach routing the other way round — mail comes to them — so there is no binding
resource for receiving: the `email()` handler is the binding. What an application uses:

- **Manifest:** `components.<name>.email: true` (§6); a routing rule with `action: worker` names
  the application, environment and component.
- **Runtime contract:** `POST /.opngw/v1/email` with the body and answer of §6, the version in
  `"version"` (additions within version 1 are backwards compatible).
- **SDK (follow-up, opngw-4a):** `export default { async email(message, env, ctx) { … } }` in
  isolates and `@opngw/sdk`'s `EmailMessage` with `setReject`, `forward`, `reply`, `raw`,
  `headers`, `parsed`; `reply()` uses the same send path as `env.mail.send()` of ADR-0108's
  binding (M22).

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Store and forward (a queue on the control plane or a node) | Answers `DATA` at once; retries on our side | Message bodies at rest, a second queue with retries and bounces; Cloudflare does not store either |
| SMTP on gateways | Gateways run applications' traffic already | Gateways sit behind edges; a public port 25 belongs to the public tier |
| Routing decisions on the edge from the snapshot | Works while the control plane is down | Rules, destinations and the SRS key in every edge's snapshot; forwarding and handlers need the control plane anyway, and senders retry a `451` for days |
| A hand-written SPF/DKIM/DMARC evaluator | No new crate | Security-sensitive parsing of three RFCs; `mail-auth` is maintained, fuzzed and permissively licensed |
| SRS1 compaction and SRS for every hop | The full scheme | Edges forward only once per message; SRS0 of the whole address is enough, longer local parts are accepted by every major provider |
| A binding resource `kind: email_routing` | Symmetric with sending | Mail arrives at the component; the rule names the component, a manifest flag is all the component needs |

## Verification

- Automated: an SMTP session test (plain and STARTTLS, accept and reject, size, recipients,
  rate), SPF/DKIM/DMARC with fixed DNS answers and signed fixtures, rule matching with catch-all
  and subaddressing, destination verification through the send queue, SRS and bounces, delivery
  to an application through a fake invoker, the activity log and metrics.
- **Needs a server reachable on port 25:** MX records of a real domain pointing at an edge,
  mail from Gmail/Outlook arriving with SPF/DKIM/DMARC `pass`, forwarding to a Gmail inbox
  passing SPF through SRS, a bounce coming back, and an `email()` handler on a runner (after the
  runtime follow-up).

## Consequences

- A tenant receives mail at its verified domain without an MTA of its own: forwarded to people,
  dropped, or handled by an application; nothing of the message stays in opngw.
- Operators open port 25 on the edges and name them in `[email.routing] mx`; providers that block
  port 25 need a different host. Forwarding uses the M22 relay, whose limits apply.
- The edges depend on the control plane for mail: while it is down, senders get `451` and retry.
- Follow-up: the runtime/SDK side of `email()` (opngw-4a), streaming invocation bodies for
  messages over 1 MiB to applications, ARC sealing of forwarded mail, a spam score
  (DNSBLs, reputation), automatic MX records through M15's record API, and inbound mail
  for the `email` binding's `allowed_destinations` (M22).

## Addendum 2026-12-04: routing on a subdomain next to another provider

§3 said opngw does not change the apex MX records; it still planned them at the apex, which for a
domain whose mail Microsoft 365 or Google Workspace receives means "replace your provider". Now:

- **Routing receives at the sending domain or at a subdomain of it.**
  `PUT …/routing/domains/{domain} {"enabled", "subaddressing"?, "subdomain"?, "takeover_apex"?}`.
  `subdomain` (`mail`) makes `mail.<domain>` the **address domain**: rules, addresses
  (`info@mail.<domain>`) and the planned `routing_mx` records live there; `routing_bounce_mx`
  stays on the sending domain's return path, whose SPF already authorizes the relay. The sending
  domain's DKIM key and return path serve the subdomain (SRS addresses at
  `opngw-bounce.<domain>`, replies signed `d=<domain>`, aligned with `From: …@mail.<domain>`
  under relaxed DKIM alignment). `email_routing_domains.domain` is the address domain,
  `subdomain` and `takeover_apex` are stored with it (migration 0121).
- **Foreign MX are never taken over by default.** When the chosen name has MX records that are
  not the edges' (`[email.routing] mx`), the request is refused with `409 foreign_mx`, naming the
  hosts and a free subdomain (the first of `mail`, `in`, `inbound`, `inbox`, `route` without MX,
  TXT or CNAME records). The routing view returns the sending domain's `foreign_mx` and
  `suggested_subdomain` from its survey (ADR-0108 addendum).
- **Taking the apex over** stays possible with `takeover_apex: true`: the plan then puts the MX
  records at the name and the view carries a `warning` that pointing them at opngw replaces the
  provider for every address. The flag is kept while the name stays the same and dropped when the
  routing moves. Domains without MX records route at the domain itself as before.
- Rules and the activity log take either name (`routing_domain` matches the address domain or
  the sending domain); bounces find their routing through the sending domain of the return path.
