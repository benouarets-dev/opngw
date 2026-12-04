# ADR-0108: Email sending

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M22 "Managed DNS & Email Sending" (PLATFORM.md §4: Email Service, the sending
  half after Cloudflare Email Sending; the receiving half is M26); ADR-0049 (the control plane's
  SMTP client for user directories), ADR-0034 (management tokens), ADR-0043 (TXT lookups for
  domain verification), ADR-0071 (tenant export), ADR-0083 (bindings and the bindings proxy),
  ADR-0018 (DNS providers for ACME DNS-01)

## Context

Applications on opngw send transactional mail: sign-up confirmations, receipts, password resets.
Today each one brings its own provider account, SMTP credentials and DNS records, and nothing in
opngw knows which application may send as which domain. Cloudflare's Email Sending shows the
shape tenants expect: a domain is onboarded once (DKIM, SPF, DMARC and a return path), then
applications send through an API or a binding, and the platform signs, queues, retries and
reports what happened.

opngw has the parts underneath: the vault seals secrets per record (ADR-0061 storage keys,
platform secrets), the control plane already speaks SMTP to a configured server for user
directories (`mail.rs`, ADR-0049: a bounded in-memory queue, a few retries, nothing on disk),
TXT lookups exist for domain verification (`domains::TxtLookup`), and tenants already hold
DNS-provider credentials for ACME (ADR-0018) with a record API that M15 is generalizing.

That SMTP client is not a mail service: it sends a handful of mails with one fixed sender, keeps
nothing across restarts and has no notion of tenants, domains or keys.

## Decision

The control plane gets an **email service**: tenants verify sending domains, applications send
through a **tenant-scoped HTTPS send API** with **sending keys bound to From domains or
addresses**, and a worker **signs every message with the domain's DKIM key** and hands it to a
**configured upstream SMTP relay**, retrying temporary failures with backoff. Configured by
`[email]` in `control.toml`; without it the email endpoints answer `503`.

### 1. Sending domains and their DNS plan

`POST /tenants/{tenant}/email/domains {"domain"}` adds a domain (any name the tenant controls,
also a subdomain such as `mail.example.com`; unique per tenant, at most 100). It generates an
**RSA 2048 DKIM key** (what every receiver verifies; 1024 is too weak, 4096 does not fit one TXT
string at many providers) and returns the **DNS plan**, a list of copyable records:

| Purpose | Name | Value | Required |
|---|---|---|---|
| `dkim` | `<selector>._domainkey.<domain>` | `v=DKIM1; k=rsa; p=<public key>` | yes |
| `return_path_spf` | `<return_path>.<domain>` | `v=spf1 <[email] spf> -all` | yes |
| `return_path_mx` | `<return_path>.<domain>` | MX 10 `<[email] bounce_mx>` | no; only with `bounce_mx` |
| `dmarc` | `_dmarc.<domain>` | `v=DMARC1; p=none` | no; only where none exists |

- **The selector is new and random** (`opngw` + 8 hex digits of the domain's random id), so it
  never collides with a selector of the domain's mail provider, nor with another tenant that adds
  the same domain.
- **The envelope sender is a dedicated subdomain** (`opngw-bounce.<domain>` by default,
  `[email] return_path`): `bounce-<message id>@opngw-bounce.example.com`. SPF is checked against
  the envelope sender, so the relay's authorization lives on that subdomain. **Nothing at the
  apex is required or changed**: an existing SPF, MX, DKIM or DMARC record of Exchange, Google
  Workspace or any other provider stays as it is, and inbound routing is untouched.
- **Alignment:** DKIM signs with `d=<domain>`, the From domain, so DKIM is always aligned (also
  under `adkim=s`); the return path is a subdomain, so SPF aligns under relaxed alignment. Where
  the domain's own DMARC policy sets `aspf=s`, the check says so and DKIM carries DMARC.
- **Verification** (`POST …/domains/{domain}/verify`) looks up every TXT record: DKIM must hold
  the planned key (`mismatch` otherwise), the return path exactly one SPF record with the planned
  value. Another SPF record there is a **`conflict`**: opngw never adds a second SPF record (a
  permerror) and never replaces one; the tenant decides by hand. DMARC is reported as `exists`
  (kept) or `missing` (recommended). The MX record is not checked (`skipped`) until bounces are
  processed. Split TXT strings are joined before comparing, whitespace in tag values ignored.
- **A domain sends only while it is `verified`**: every required record was found at the last
  check. A later check that misses a record sets it back to `pending` and stops sending. The
  result of each check is stored with the domain (`last_check`) and audited
  (`email.domain.verify`).
- **Manual DNS only, for now** (`dns_mode: manual`). Tenants' DNS providers exist for ACME
  (ADR-0018) and a Cloudflare record API with ownership tracking exists for deployment DNS
  (`dns::Provider::records_at`, `ensure_managed_record`, `managed_dns_records`), but M15's
  provider-neutral record API is not finished. **Automatic DNS** (opt-in, a preview of the exact
  changes, only new names or records owned by opngw, rollback of tracked record ids only) builds
  on it later; the plan's records are already the input it needs.

### 2. DKIM keys in the vault

The private key is PKCS#8, **sealed with the vault** under the context `email-dkim:{domain id}`
(`email_domains.sealed_key`, migration 0111); it is never returned by the API and never logged.
Only the worker opens it, for one signature. Generation uses the `rsa` crate (already in the
tree through webauthn-rs, pinned to that release candidate) and only for generating keys;
**signing uses ring**, whose RSA is constant-time, so the RUSTSEC-2023-0071 timing issue of the
`rsa` crate does not reach a private-key operation (`deny.toml` keeps its exception and reason).

Signatures are `rsa-sha256` with **relaxed/relaxed** canonicalization (RFC 6376), over `From`,
`Sender`, `Reply-To`, `To`, `Cc`, `Subject`, `Date`, `Message-ID`, MIME headers and
`List-Unsubscribe(-Post)` where present; `From` and `Subject` are **over-signed**, so a second one
added on the way breaks the signature. The `DKIM-Signature` header is folded between tags (no line
over 998 characters). Rotation (a second selector, then retiring the first) is a later step; the
schema keeps the selector per domain for it.

### 3. Sending keys

`POST /tenants/{tenant}/email/keys {"name", "allowed_from", "application_id"?}` creates a key
`opngw_mail_<43 characters>` (shown once; stored as SHA-256). `allowed_from` lists 1–20 domains
(`example.com`: any address there) or single addresses (`noreply@example.com`), each on one of the
tenant's sending domains. `application_id` ties the key to an application of the tenant (the
application identity of M18) for the console and the log.

A sending key reaches **only** `POST/GET /tenants/{its tenant}/email/messages[/{id}]`, and only on
the public API surface (like management tokens); every other endpoint answers 401, another
tenant's 403 `key_scope`. It sees only the messages it sent. Members send as well (a session or a
management token with `config:write`, e.g. the console's test send) and see all messages.

### 4. The send API

`POST /tenants/{tenant}/email/messages` with
`{"from", "to", "cc"?, "bcc"?, "reply_to"?, "subject", "text"?, "html"?, "headers"?}`:

- **From** (`addr` or `Name <addr>`) must be on a **verified** domain of the tenant (422
  `domain_not_verified`) and permitted for the key (403 `from_not_allowed`).
- **Recipients**: To, Cc and Bcc together, deduplicated, at most `max_recipients` (default 50,
  at most 100). Bcc goes into the envelope, never into the headers.
- **Content**: `text`, `html` or both (multipart/alternative); subject 1–998 characters; extra
  headers only `X-…` (not `X-Opngw-…`), `List-Unsubscribe`, `List-Unsubscribe-Post`,
  `In-Reply-To`, `References`, without line breaks. The message is composed with lettre (which
  encodes names and subjects, so line breaks never become headers) and may be at most
  `max_message_bytes` (default 1 MiB, at most 5 MiB; 413 `too_large`). Attachments come later.
- **Idempotency:** an `Idempotency-Key` header (1–255 characters) binds the key to the message for
  24 hours. The same request again returns the first message with `200` and
  `Idempotent-Replayed: true`, queues nothing and does not count against the rate; a different
  request (by the SHA-256 of the body) with the same key is `409 idempotency_conflict`.
- **Rate limit:** a token bucket per tenant, `rate_per_minute` (default 60) with bursts up to that
  many; `429 rate_limited` with `Retry-After`. In memory per control plane: with several control
  planes the limit applies per instance.
- **Bounded queue:** at most `queue_limit` (default 1000) messages per tenant waiting (`queued`
  or `deferred`); `429 queue_full` with `Retry-After: 60`.
- The answer is **`202`** with the message's status at once; the worker is woken.

### 5. Queue, delivery and status

The queue is the table `email_messages` in the control plane's database, so messages survive a
restart. While a message waits, its MIME content is **sealed** (`email-message:{id}`); it is
removed as soon as the message is sent or has failed. Status: `queued` → `sent` (accepted by the
relay) or `deferred` (a temporary failure, with `last_error` and `next_attempt_at`) → … →
`failed` (a permanent rejection, out of attempts, or its domain no longer verified).

- **Worker:** one per control plane, woken by sends and every 5 s; it claims up to 16 due
  messages with a 2-minute lease (several control planes never take the same message), opens
  content and key, signs, and sends up to 4 at a time.
- **Retries:** after 1 min, 5 min, 15 min, 1 h, 3 h, 6 h and 12 h (8 attempts, about 22 hours);
  SMTP 5xx answers are permanent at once.
- **Relay:** `[email.relay]` (host, port, `tls` | `starttls` | `none`, user and password file, an
  extra CA), the same lettre client as `[mail]` (`mail::transport`, shared); `none` only for a
  local development server such as Mailpit. The `EHLO` name is `[email] helo` or the host of
  `public_origin`. The message goes out with `send_raw`: exactly the signed bytes, with the
  envelope sender on the return path and every recipient.
- **Delivery log:** sent and failed messages (without content) stay 30 days, then the worker
  purges them. `GET …/email/messages` (newest first, `offset`/`limit`) and `GET …/messages/{id}`.

`sent` means the relay took the message, not that it reached the mailbox: `delivered`,
`bounced` and `complained` need bounce and feedback processing (the `return_path_mx` and the
VERP-style envelope sender are the hooks for it).

### 6. Audit

Domain changes and checks (`email.domain.create|verify|delete`), keys (`email.key.create|delete`)
and **every send** (`email.send`, subject `email-message:{id}`) are audited. A send records the
From address, the **number** of recipients, the size, the key and the idempotency key — never
the subject, the bodies or the recipients' addresses. A key's send has no user as actor; the key
is in the entry.

### 7. Export and import

`email_domains` (with the sealed key, re-sealed for the target's vault) and `email_keys` belong
to the tenant export (ADR-0071); `email_messages` does not (the queue and log of this
installation).

## Binding

How applications reach email sending without holding a key (not part of this first slice; the
send API and its keys are what the binding uses):

- **Manifest:** a resource `kind: email`, like Cloudflare's `send_email` binding:

  ```yaml
  resources:
    mail:
      kind: email
      allowed_senders: [noreply@example.com]       # or domains; default: every verified domain
      allowed_destinations: [ops@example.com]      # optional; or `destination:` for a fixed one
  ```

  A deployment creates (or keeps) a sending key per environment and resource, bound to
  `allowed_senders`, as the environment's secret `opngw-email-<resource>-key`, which is never
  provided to components: only the bindings proxy uses it.
- **Bindings proxy (ADR-0083):** `POST /v1/email/{name}/messages` with the send API's body and
  `Idempotency-Key`, and `GET /v1/email/{name}/messages/{id}`; the proxy checks the binding's
  allowed destinations, adds the key and forwards to the control plane's send API, so the rate
  limit, queue, audit and status are the same as for direct API calls.
- **SDK:** `env.mail.send({from, to, subject, text, html, headers, idempotencyKey})` in
  `@opngw/sdk`, an `EmailBinding` class with `send()` returning `{id, status}` and `status(id)`;
  `GET /v1/bindings` lists it as `{"kind": "email"}`.

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Extend the M17 mailer (`mail.rs`) | Already there | One fixed sender, in-memory queue, no tenants or keys; its mails carry one-time links and must stay out of the database |
| `lettre`'s `dkim` feature | Ready signing | Signs with the `rsa` crate (RUSTSEC-2023-0071 on a private-key operation); pulls `rsa` 0.9, `ed25519-dalek` and `sha2` 0.10 into the tree |
| Ed25519 DKIM only (ring, no new crate) | Small keys, ring only | Many receivers do not verify `ed25519-sha256` (RFC 8463); RSA is needed anyway |
| Queue in memory | Simple | Lost on restart; idempotency and status need storage anyway |
| Queue on a database node | Off the control plane | Messages are platform state (audit, keys, status), not application data; volumes are small |
| SPF at the apex | Familiar | Would mean editing the tenant's existing SPF record; the return-path subdomain needs no change at the apex |
| Management tokens as sending keys | No new credential | Tokens act with a person's rights on all tenant endpoints; sending keys are narrower and survive staff changes |

## Consequences

- An application can send authenticated mail as its tenant's verified domain through the HTTPS
  API, signed with a key that never leaves the vault, while the domain's existing mail setup keeps
  working unchanged.
- Operators configure one relay (`[email]`); its SPF mechanisms end up in every tenant's
  return-path record, so changing relays means tenants update one record.
- Follow-up work (ROADMAP M22): SMTP submission (`smtp.opngw` in internal DNS, TLS, per-application
  credentials), direct delivery (dedicated egress IPs, reverse DNS, bounce processing), automatic
  DNS through M15's record API, suppression list, delivery events with metrics and signed
  webhooks, attachments, the `email` binding and SDK methods, the console (domains, plan,
  verification, keys, delivery log, test send), DKIM key rotation, periodic re-verification, and
  domain onboarding shared with M26's routing.

## Addendum 2026-12-04: next to an existing mail provider

Most tenants that onboard a domain already run its mail somewhere else — Microsoft 365, Google
Workspace — and often let other services send for it on their own subdomains (Cloudflare's
`cf-bounce`, Amazon SES, SendGrid). opngw works the way Cloudflare Email Sending does there: it
adds its own names next to them and touches nothing else.

- **Zone plus optional subdomain.** `POST …/email/domains {"zone", "subdomain"?}` (the earlier
  `{"domain"}` still works; its zone is the domain itself). Without a subdomain opngw sends as the
  zone, next to its provider: the DKIM key under opngw's random selector and the return path
  `opngw-bounce.<zone>` are the only new names. With a subdomain (`mail`), From addresses and
  every opngw record — DKIM, return path, routing MX, DMARC if missing — live under
  `mail.<zone>`. The domain stores its zone (`email_domains.zone`, migration 0121); the view
  returns `zone` and `subdomain`. The return path's label and `_` labels are refused as subdomains.
- **Survey of the zone** (`email::survey`, on create and on every verify, stored in
  `email_domains.survey`): DNS cannot list a zone, so opngw looks at the names mail providers
  use — MX and TXT of the zone and the domain, `_dmarc`, the CNAMEs `autodiscover`,
  `enterpriseenrollment`, `enterpriseregistration`, `selector1/2._domainkey` (Microsoft 365),
  `s1/s2._domainkey` (SendGrid), `k1._domainkey` (Mailchimp), `zmail._domainkey` (Zoho), the TXT
  names `google._domainkey`, `cf-bounce`, `cf-bounce._domainkey`, `_amazonses`, and the MX of
  `cf-bounce`. What it finds is classified by role (`inbound_mx`, `spf`, `dkim`, `dmarc`,
  `verification`, `autodiscover`, `device_management`, `sending_subdomain`) and provider
  (`*.mail.protection.outlook.com`, `spf.protection.outlook.com`, `MS=` → Microsoft 365;
  `aspmx.l.google.com`, `_spf.google.com`, `google._domainkey`, `google-site-verification=` →
  Google Workspace; `*.mx.cloudflare.net`, `_spf.mx.cloudflare.net` → Cloudflare; and others) and
  returned as **`existing`: kept, not touched**. A DKIM key behind a CNAME is reported as the
  CNAME only.
- **DMARC:** the policy that applies is `_dmarc.<domain>` or, for a subdomain without one, the
  zone's (`sp`, else `p`). opngw proposes a DMARC record only when neither exists. The view's
  `dmarc` reports the policy, `adkim`/`aspf` and how opngw's mail meets it: DKIM signs with
  `d=` the From domain, so it is aligned in both modes and mail passes `p=reject` through DKIM;
  SPF of the return path aligns under relaxed alignment only.
- **Only opngw's own records ever change.** The plan contains nothing but names opngw owns.
  Automatic DNS (later) may update or delete a record only through the provider id it tracked
  when it created it (`PlannedRecord::managed_id`, `plan::changeable`); records of the survey
  are never inputs of a change, also not when they sit at a name opngw uses (a conflict there is
  reported, as for SPF).
- SPF records are recognised by their first term (`v=spf1`, not `v=spf10…`).
