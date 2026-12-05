# ADR-0123: Direct email delivery (opngw's own outbound MTA)

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** v0.2.0, ROADMAP M22 ("Own outbound MTA (relay) instead of an external provider",
  user decisions 2026-12-05: "bitte einen eigenen SMTP Relay Server erstellen ... außer dem
  echten Domain Check. den überspringen wir" and "bitte den SMTP wie bei Cloudflare Workers
  bitte"); ADR-0108 (sending: queue, DKIM, events, suppressions, webhooks), ADR-0111 (routing:
  the inbound path that carries bounces back), PLATFORM.md §4 (Email Service after Cloudflare)

## Context

ADR-0108 hands every signed message to one configured upstream relay (`[email.relay]`). That
makes a third-party provider a hard requirement of email sending, which Cloudflare's Email
Service does not have: a developer onboards a sending domain and the platform delivers the mail
itself; nobody configures SMTP. The user wants the same: opngw delivers mail itself.

What already exists and stays: the queue in `email_messages` with its worker (claims, leases,
DKIM signing, the suppression check before every attempt), delivery events, metrics and signed
webhooks (ADR-0108 §12), the suppression list (§11), and bounce processing — DSN (RFC 3464) and
ARF (RFC 5965) reports at `bounce-<id>@<return_path>.<domain>` arrive through ADR-0111's inbound
path and are read by `email::events`. Direct delivery is one more way to hand a signed message
over, not a second mail system.

## Decision

### 1. Two backends behind one worker

`[email.delivery] mode = "direct" | "relay"`.

- **`direct`** (the default): opngw's own MTA (`email::mta`) resolves each recipient domain's MX
  and delivers over SMTP on port 25.
- **`relay`**: the upstream relay of ADR-0108 (`[email.relay]`, lettre), unchanged; for networks
  where outbound port 25 is blocked or an operator wants a provider.
- **Compatibility:** without `[email.delivery]`, an `[email]` section with `[email.relay]` keeps
  `relay` (existing installations do not change behaviour on update); without both, `direct`.
  `mode = "relay"` without `[email.relay]` is a configuration error. The example
  configuration (`deploy/config/control.example.toml`) shows `[email.delivery]` with
  `mode = "direct"`.
- The worker, the queue, the content sealing, DKIM, the suppression check, events, webhooks and
  bounce processing are shared. The transport contract (`mail::RawTransport`) gains `deliver`,
  which answers **per recipient**; the relay answers once for all recipients (its default
  implementation), the MTA per recipient. Forwarded and bounced mail of email routing
  (ADR-0111, `Email::relay`) goes through the same backend.

### 2. Routing a recipient domain

- **MX** records sorted by preference (equal preferences in their DNS order). Each host's A and
  AAAA addresses are tried in turn (IPv6 only when an IPv6 source address is configured or none
  is configured at all), at most 5 hosts and 2 addresses per host per attempt.
- **No MX record** (NOERROR, empty answer): the domain itself is the implicit MX (RFC 5321
  §5.1, A/AAAA fallback). **NXDOMAIN**: permanent, `5.1.2` (the domain does not exist).
- **Null MX** (RFC 7505: one MX with preference 0 and host `.`): permanent at once, `556 5.1.10`;
  nothing is attempted.
- DNS failures (SERVFAIL, timeouts) are temporary (`4.4.3`).
- `[email.delivery] nameservers` (IP addresses, optionally `ip:port`) replaces the operating
  system's resolver for the MTA's lookups (a lab or an own recursive resolver); otherwise the
  system configuration is used.

### 3. TLS: opportunistic STARTTLS, MTA-STS, no DANE yet

- **Default `tls = "opportunistic"`** (RFC 7435): STARTTLS whenever the server offers it, TLS
  1.2 or newer, the certificate is not checked (most MX certificates do not match their names;
  a check would only push mail to plain text). A failed handshake is retried once in plain text
  on a new connection. `tls = "required"` refuses servers without STARTTLS (temporary failure).
- **MTA-STS (RFC 8461), on by default (`mta_sts = true`):** the MTA reads `_mta-sts.<domain>`
  (`v=STSv1; id=…`) and fetches `https://mta-sts.<domain>/.well-known/mta-sts.txt` (WebPKI,
  10 s, at most 64 KiB, no redirects). A policy is cached per domain until its `max_age`
  (at most one year) and refetched when the TXT `id` changes; a failed refetch keeps the cached
  policy (RFC 8461 §5.1). **`mode: enforce`**: only MX hosts that match an `mx` pattern
  (`*.example.net` covers one label) are used, STARTTLS is required and the certificate must be
  valid for the MX host name (WebPKI plus `[email.delivery] ca`); if no host qualifies, the
  attempt is a temporary failure (`4.7.5`), never a fallback to plain text. `testing`: delivered
  as without a policy, a would-be failure is logged. `none` or no policy: opportunistic.
  The cache is in memory; after a restart the next message refetches (the RFC recommends a
  persistent cache; that is a known gap, the downgrade window is one fetch per restart).
- **DANE/TLSA (RFC 7672): not in this version.** opngw resolves through the operating system's
  stub resolver (hickory with `system-config`), which does not validate DNSSEC, and trusting the
  AD bit of a resolver on another host is not a validation. DANE becomes possible together with
  a validating resolver on the same host (e.g. `nameservers = ["127.0.0.1"]` pointing at
  unbound) and a setting that declares it trusted — `needs: a DNSSEC-validating local resolver`.
- **TLS-RPT (RFC 8460): not sent.** TLS failures are in the log and in the `deferred` event's
  detail. Reports can follow.

### 4. Connections, concurrency and limits

- **Per destination** (the recipient domain): at most `connections_per_domain` (4) connections
  at once; at most `messages_per_minute_per_domain` (120) messages per minute (a token bucket; a
  message that would wait longer than 30 s is deferred for that recipient domain with
  `4.4.5 local rate limit`).
- **Connection reuse:** after a transaction a healthy connection is kept per MX host and
  address for 30 s (`RSET` before reuse) and up to `messages_per_connection` (100) messages;
  the worker closes idle ones on every pass.
- **Per tenant:** at most `tenant_parallel` (4) messages of one tenant are delivered at once,
  so one tenant cannot take every slot; the send rate and queue limits of ADR-0108 stay.
- The worker claims up to 64 messages per pass in `direct` mode and delivers 16 at a time (the
  relay keeps 16 and 4).

### 5. Results, retries and the maximum age

- One transaction per destination host: `MAIL FROM` (with `SMTPUTF8`/`8BITMIME` when needed),
  one `RCPT TO` per recipient, `DATA`. Each recipient gets its own answer.
- **4xx is temporary, 5xx permanent** — at `RCPT` for that recipient, at `MAIL FROM` or after
  `DATA` for every recipient of the transaction. A connection that cannot be opened, a greeting
  or `EHLO` that fails, or TLS that fails moves to the next address and host; when none is
  left, the recipients are temporarily failed (`4.4.1`).
- **Retries (direct):** exponential — 1, 2, 4, 8, 16, 32 min, 1, 2 h, then every 4 h — until the
  message is `max_age_hours` (120 h, 5 days) old; then it fails and each recipient still
  waiting **bounces** (`gave up after …`). Each attempt goes only to recipients without a
  final outcome (`delivered` or `bounced` events of the message); the relay keeps ADR-0108's
  schedule.
- **Message status** (unchanged values): `sent` when every recipient has a final outcome and at
  least one was delivered, `failed` when every recipient bounced, `deferred` otherwise.

### 6. Events and suppressions (Cloudflare parity)

Cloudflare's Email Service is the reference for what a developer sees (developers.cloudflare.com
/email-service, retrieved 2026-12-05). Within the delivery backend:

- **`delivered` per recipient when its MX accepts the message** (`250` after `DATA`, the detail
  is the server's reply and host). With the relay, `sent` still only means "the relay took it"
  and `delivered` needs a DSN; in direct mode acceptance by the recipient's own server is what
  Cloudflare calls delivered.
- **`bounced` per recipient on a permanent failure** (the SMTP reply as detail) — exactly what a
  DSN with `Action: failed` produces, so metrics, webhooks and the console treat synchronous and
  asynchronous bounces the same. Cloudflare's hard bounces are never retried; neither are ours.
- **`deferred`** per attempt as before (message-level, the detail names the recipient domains).
- **Suppressions** follow Cloudflare's reasons and expiries; one function
  (`events::suppression_for`) decides for synchronous rejections and for DSNs alike:

  | Cause | Reason | Expires |
  |---|---|---|
  | `5.1.1`, `5.1.2`, `5.1.3`, `5.1.6`, `5.1.10` (mailbox or domain does not exist, null MX) | `hard_bounce` | never |
  | still failing at the maximum age (recipient unavailable across retries) | `hard_bounce` | never |
  | another `5.x.x` that concerns the address | `hard_bounce` | after 7 days |
  | `5.2.2` / `4.2.2` mailbox full | `soft_bounce` | after 24 hours |
  | `5.3.4` too large, `5.7.x` policy and content | — (message-specific, not suppressed) | |
  | ARF complaint | `complaint` | never |
  | one-click unsubscribe, manual | `unsubscribe`, `manual` | never |

  Migration 0135 adds `expires_at` and the reason `soft_bounce` to `email_suppressions`.
  Expired entries no longer suppress, are not listed and are purged by the worker. A new entry
  for an address that is already suppressed only ever extends it (never shortens it); removal
  stays `DELETE …/suppressions/{address}`.
- **Not mirrored (recorded for the send API's owner):** Cloudflare scopes bounce and complaint
  entries to the sending domain (`scope: {type: sending_domain}`), manual ones to the account;
  ours are per tenant (= account). Cloudflare can drop suppressed recipients and send to the
  rest (a per-domain setting, off by default); ours rejects (`422 recipient_suppressed`,
  Cloudflare `E_RECIPIENT_SUPPRESSED` / `10205`), which equals Cloudflare's default. Cloudflare
  sends a bounce notification to the sender address; opngw reports bounces as events and
  webhooks only.
  *All three are mirrored since ADR-0117 (§6 scopes and the drop setting, §8 bounce notices).*

### 7. Egress address and greeting name

- `[email.delivery] source_addresses = ["203.0.113.10", "2001:db8::10"]`: the local addresses
  outgoing connections bind to. A tenant always uses the same address of a family (a stable
  hash of the tenant id), so reputation stays per address. Without any, the operating system
  chooses.
- `[email] helo` is the `EHLO` name (default: the host of `public_origin`). **In production it
  must be the PTR name of every source address and resolve back to it (forward-confirmed
  reverse DNS)**; large receivers reject or junk mail otherwise. The control plane cannot check
  PTR records of a NAT'ed address, so this is documented and shown, not enforced.
- **SPF:** in direct mode `[email] spf` defaults to `ip4:`/`ip6:` mechanisms of the source
  addresses; without source addresses it must be given (the public egress address, e.g.
  `ip4:198.51.100.7`).

### 8. Monitoring

- The `/email/metrics` and `/email/events` of ADR-0108 §12 count direct deliveries like any
  other event (`delivered`, `bounced`, `deferred`).
- `GET /api/v1/platform/email/delivery` (platform admins): the mode, counters since start
  (attempts, delivered, deferred, bounced recipients, TLS and plain-text sessions, MTA-STS
  enforced deliveries and failures), and per destination domain the open and idle connections
  and the last error. Each delivery is logged with the destination, MX host, TLS state and
  reply code.

## Consequences

- Email sending works without any third-party account; the relay remains for blocked port 25.
- Real Internet delivery needs what the code cannot provide: dedicated egress IPs with matching
  reverse DNS, an open outbound port 25 and a warmed-up reputation — `needs: dedicated egress
  IPs with reverse DNS` (ROADMAP M22). Verification is done in tests (an in-process MX) and in a
  lab (a private Docker network with its own DNS and MX, `scripts/e2e-mta.sh`).
- The MTA-STS cache is lost on restart; DANE and TLS-RPT are later work.
- Bounces of direct delivery arrive both synchronously (5xx) and as DSNs through the inbound
  path; both end in the same events and suppressions.

## Alternatives

- **A separate MTA (Postfix, Haraka) next to the control plane:** another daemon to configure,
  secure and update, its own queue next to `email_messages`, and bounce, event and suppression
  wiring through log parsing or milters. Rejected: the queue, signing and events exist.
- **lettre's `AsyncSmtpTransport` per MX:** stops at the first rejected recipient and hides the
  per-recipient answers; the MTA uses lettre's lower-level `AsyncSmtpConnection` instead.
- **Verified TLS for everyone:** would send mail to the many MX hosts with mismatched
  certificates in plain text instead (or not at all); MTA-STS is the opt-in of the receiver.
