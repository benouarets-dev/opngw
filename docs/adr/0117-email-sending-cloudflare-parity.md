# ADR-0117: Email sending with Cloudflare Email Service's API and binding

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** v0.2.0, ROADMAP M22 (user decision 2026-12-05: "SMTP wie bei Cloudflare Workers":
  the platform delivers itself, a developer onboards a domain and sends through the binding or
  REST); ADR-0108 (sending: queue, DKIM, keys, binding, suppressions), ADR-0123 (direct delivery
  through opngw's own MTA, events and suppression reasons after Cloudflare)
- **Reference:** developers.cloudflare.com/api/resources/email_sending (send, send_raw,
  suppressions, sending subdomains), /email-service/api/send-emails/{rest-api,workers-api},
  /email-service/reference/headers, /email-service/platform/limits,
  /email-service/concepts/suppressions, /email-service/configuration/{suppressions,domains};
  Cloudflare's OpenAPI schemas `email-sending_*`; wrangler's `email sending` commands
  (cloudflare/workers-sdk `packages/wrangler/src/email-routing/sending`). All retrieved
  2026-12-05.

## Context

ADR-0108 built sending with its own shapes: `202` and a message view, `{"error": {code,
message}}` with string codes, attachments with `content_type`, at most 20 of them, 1 MiB by
default (5 MiB at most), a fixed header allowlist, up to 100 recipients, raw messages as a field
of the send body, `from` only as a string, and one suppression list per tenant keyed by address.
ADR-0123 made the platform deliver itself. What a developer writes against still differs from
Cloudflare's Email Service in eleven places; code written for Cloudflare's binding or REST API
does not run unchanged. This ADR makes the API and the binding match Cloudflare's, and keeps
ADR-0108's shapes as deprecated aliases until 0.3.0 so the console, SDKs and CLI move one by one.

The Cloudflare *account* is an opngw *tenant* throughout: `/accounts/{account_id}/email/sending/…`
is `/api/v1/tenants/{tenant}/email/sending/…`, and an `account` suppression scope covers every
sending domain of the tenant.

## Decision

### 1. REST send: `POST /api/v1/tenants/{tenant}/email/sending/send`

The body is Cloudflare's `EmailBuilder`:

| Field | Shape |
|---|---|
| `from` | `"a@example.com"`, `"Shop <a@example.com>"`, or `{address, name?}` |
| `to`, `cc`, `bcc` | one address (string or object) or an array of them; at least one of the three; together at most 50 distinct addresses |
| `reply_to` | string or `{address, name?}` |
| `subject` | 1–998 characters |
| `text`, `html` | at least one non-empty |
| `headers` | object of strings (§5) |
| `attachments` | at most 32: `{content (base64), filename, type, disposition: "attachment"}` or `{…, disposition: "inline", content_id}` |

Address objects also take `email` for `address` (the Workers binding's `EmailAddress`), so
bodies built for either API work on both. opngw extensions, ignored by Cloudflare clients: the
`Idempotency-Key` header (24 hours; a replay answers the first result with
`Idempotent-Replayed: true`) and `unsubscribe: true` (RFC 8058 one-click link for a single
recipient, ADR-0108 §11).

The answer is `200` with Cloudflare's envelope:

```json
{"success": true, "errors": [], "messages": [],
 "result": {"message_id": "<0193…@example.com>", "delivered": [], "queued": ["a@x.test"],
            "permanent_bounces": [], "suppressed_recipients": []}}
```

`message_id` is the message's `Message-ID` header (`<{uuid simple}@{from domain}>`); `GET
…/email/messages/{id}` takes the UUID or this value. opngw queues every message and delivers it
from the worker (ADR-0123), so accepted recipients are in `queued`; `delivered` and
`permanent_bounces` stay empty at send time (Cloudflare fills them only when its own delivery
finished within the request). Delivery results arrive as events and webhooks (ADR-0108 §12).
`suppressed_recipients` lists the recipients dropped under §6's setting.

### 2. Raw send: `POST /api/v1/tenants/{tenant}/email/sending/send_raw`

Cloudflare's `SendRawRequest`: `{from, recipients: [..], mime_message}` with the MIME text
itself (not base64), no other fields. `from` and `recipients` are the envelope; the message is
completed and signed as before (ADR-0108 §9). Same answer as §1. Limits and checks as §1,
except the header rules of §5, which the MIME message is not held to (as Cloudflare's SMTP path
it only loses `Bcc` and platform-controlled headers).

### 3. Errors

REST failures use Cloudflare's error envelope with its numeric codes and machine-readable
messages; opngw adds `detail` (the human reason) to each error:

```json
{"success": false, "errors": [{"code": 10205,
  "message": "email.sending.error.email.recipient_suppressed",
  "detail": "on the suppression list: a@x.test"}], "messages": [], "result": null}
```

| Cause | HTTP | Code | Message | Binding `Error.code` |
|---|---|---|---|---|
| malformed body, bad address, no text/html, subject | 400 | 10001 | `email.sending.error.invalid_request_schema` | `E_VALIDATION_ERROR` |
| more than 50 recipients | 400 | 10001 | `…invalid_request_schema` | `E_TOO_MANY_RECIPIENTS` |
| more than 32 attachments | 400 | 10001 | `…invalid_request_schema` | `E_TOO_MANY_ATTACHMENTS` |
| header rules (§5) | 400 | 10001 | `…invalid_request_schema` | `E_HEADER_NOT_ALLOWED`, `E_HEADER_USE_API_FIELD`, `E_HEADER_VALUE_INVALID`, `E_HEADER_VALUE_TOO_LONG`, `E_HEADER_NAME_INVALID`, `E_HEADERS_TOO_LARGE`, `E_HEADERS_TOO_MANY` |
| message larger than 25 MiB (or the operator's lower limit) | 400 | 10200 | `email.sending.error.email.too_big` | `E_CONTENT_TOO_LARGE` |
| raw message unreadable | 400 | 10202 | `email.sending.error.email.invalid` | `E_VALIDATION_ERROR` |
| raw message without `From` | 400 | 10202 | `email.sending.error.email.invalid` | `E_FIELD_MISSING` |
| a recipient suppressed (setting off, or every recipient suppressed) | 400 | 10205 | `email.sending.error.email.recipient_suppressed` | `E_RECIPIENT_SUPPRESSED` |
| no credential / unknown key | 401 | 10101 | `email.sending.error.authentication.unauthorized` | — |
| key or binding may not use this sender | 403 | 10102 | `email.sending.error.authentication.forbidden` | `E_SENDER_NOT_VERIFIED` |
| binding may not send to a recipient | 403 | 10102 | `…authentication.forbidden` | `E_RECIPIENT_NOT_ALLOWED` |
| member lacks the permission / key of another tenant | 403 | 10102 | `…authentication.forbidden` | — |
| `[email]` not configured on the installation | 403 | 10105 | `email.sending.error.authentication.not_entitled` | `E_SENDER_DOMAIN_NOT_CONFIGURED` |
| sending turned off for the domain (§7) | 403 | 10203 | `email.sending.error.email.sending_disabled` | `E_SENDER_DOMAIN_NOT_AVAILABLE` |
| domain not added to the tenant | 403 | 10204 | `email.sending.error.email.sender_not_configured` | `E_SENDER_DOMAIN_NOT_AVAILABLE` |
| domain added, DNS not verified yet | 409 | 10206 | `email.sending.error.email.sending_not_ready` | `E_EMAIL_SENDING_NOT_READY` |
| unknown message or suppression | 404 | 10000 | `email.sending.error.not_found` | — |
| `Idempotency-Key` reused for another body (opngw) | 409 | 10001 | `…invalid_request_schema` | `E_VALIDATION_ERROR` |
| rate limit or queue limit (`Retry-After`) | 429 | 10004 | `email.sending.error.throttled` | `E_RATE_LIMIT_EXCEEDED` |
| anything else | 500 | 10002 | `email.sending.error.internal_server` | `E_INTERNAL_SERVER_ERROR` |

SMTP submission keeps its replies (ADR-0108 §10), now derived from the same causes.

### 4. The Workers binding

The binding speaks Cloudflare's `send_email` interface in every SDK:
`send(message) → {messageId}` where `message` is the builder of §1 in the language's casing
(TypeScript exactly Cloudflare's: `from: string | {email, name}`, `to`/`cc`/`bcc`, `subject`,
`text`, `html`, `replyTo`, `headers`, `attachments: [{content: string | ArrayBuffer |
ArrayBufferView, filename, type, disposition, contentId?}]`), or a raw `EmailMessage(from, to,
raw)`. Failures throw an `Error` whose `code` is the binding column of §3; an argument that does
not match the interface (no recipient, an address object without `name`) is a `TypeError`
without a code. Go, Python and Rust carry the same fields and codes with idiomatic names.

The bindings API (ADR-0108 §8) gains the calls the SDKs use:

- `POST /v1/environments/{application}/{environment}/email/{name}/send` — §1's body (snake
  case), answers `200 {"message_id": "<…>", "queued": [..], "suppressed_recipients": [..]}`.
- `POST …/email/{name}/send_raw` — §2's body, same answer.
- Errors: `{"error": {"code": "E_…", "message": "…"}}` and `x-opngw-error: E_…`, the HTTP
  status of §3 (`Retry-After` on 429). Authentication failures of the proxy token stay
  `denied` / `binding_not_found` (they are installation faults, not Cloudflare errors).

### 5. Limits and headers

- Message size **25 MiB** after encoding (`[email] max_message_bytes` may lower it; default
  25 MiB). Request bodies may be twice that (base64 and JSON escaping).
- **50 recipients** (To, Cc and Bcc together; `max_recipients` may lower it, default 50).
- **32 attachments**; subject 1–998 characters.
- Headers after Cloudflare's reference: any `X-[A-Za-z0-9_-]+` name (at most 100 bytes; `X-Opngw-…`
  stays reserved) and the allowlist `In-Reply-To`, `References`, `Thread-Index`, `Thread-Topic`,
  `List-Unsubscribe` (`<https://…>` and/or `<mailto:…>` URIs only), `List-Unsubscribe-Post`
  (exactly `List-Unsubscribe=One-Click`, needs an HTTPS `List-Unsubscribe`), `List-Id`,
  `List-Archive`, `List-Help`, `List-Owner`, `List-Post`, `List-Subscribe`, `Precedence`
  (`bulk`/`list`/`junk`), `Auto-Submitted`, `Content-Language`, `Keywords`, `Comments`,
  `Importance` (`high`/`normal`/`low`), `Priority` (`normal`/`non-urgent`/`urgent`),
  `Sensitivity` (`personal`/`private`/`company-confidential`), `Organization`,
  `Require-Recipient-Valid-Since`, `Expires`, `Reply-By`, `Archived-At`, `OTP-Token` (at most
  one). `From`, `To`, `Cc`, `Bcc`, `Subject`, `Reply-To` → `E_HEADER_USE_API_FIELD`;
  platform-controlled (`Date`, `Message-ID`, `MIME-Version`, `Content-Type`,
  `Content-Transfer-Encoding`, `DKIM-Signature`, `Return-Path`, `Received`, `Feedback-ID`,
  `ARC-*`, `TLS-Required`, `TLS-Report-Domain`, `TLS-Report-Submitter`, `CFBL-Address`,
  `CFBL-Feedback-ID`) and anything else → `E_HEADER_NOT_ALLOWED`. Values: UTF-8, at most 2,048
  bytes, no line breaks, not empty; all custom headers together at most 16 KB; at most 20
  non-`X-` headers. A disallowed header rejects the whole request.

### 6. Suppressions: scopes, ids and the management API

An entry has an `id` (UUID), `email`, `reason` (`manual`, `complaint`, `hard_bounce`,
`soft_bounce`, `policy`), `scope` (`{"type": "account"}` or `{"type": "sending_domain", "value":
"mail.example.com"}`), `note` (at most 1,000 characters), `created_at`, `expires_at` (`null` =
never) and `read_only` (set by the server: `policy` entries, which only operators create).
opngw also returns `detail` (the delivery diagnostic) and `message_id` (the message that caused
it). One active entry per address and scope.

- **Automatic entries** are scoped to the sending domain (the `from` domain of the message):
  bounces with ADR-0123 §6's reasons and expiries, complaints without expiry; a complaint that
  names no message would be `account`. One-click unsubscribes (ADR-0108 §11) become `manual`
  `account` entries with the note `one-click unsubscribe`.
- **Sending** checks a recipient against its `account` entries and the `sending_domain` entries
  of the message's `from` domain (exact domain; `example.com` does not cover
  `mail.example.com`), at send time and again before each delivery attempt.
- **Drop suppressed recipients** is a setting of each sending domain (`drop_suppressed_recipients`,
  default off). Off: a suppressed recipient fails the request (§3, 10205). On: suppressed
  recipients are removed (one `suppressed` event each), listed in `suppressed_recipients`, and
  the rest is sent; if none remains, 10205. SMTP submission follows the same setting.

The API, members (sessions and management tokens) only, in Cloudflare's envelope:

| Call | Path (`/api/v1/tenants/{tenant}/email/sending/…`) |
|---|---|
| list | `GET suppressions?email=&reason=&scope_type=&scope_value=&search=&per_page=&cursor=` (100 per page by default, at most 1,000; newest first; `result_info: {count, per_page, next_cursor}`; `search` is an exact address or `user@` for that user on every domain; `scope_value` needs `scope_type=sending_domain`, else 400 `scope_value_requires_type`) |
| get | `GET suppressions/{id}` |
| create | `POST suppressions {email, expires_at?, note?, scope?}` → `{id, scope}`; scope defaults to `account`; an existing mutable entry of the same address and scope is replaced (reason `manual`); a read-only one is 403 |
| update | `PATCH suppressions/{id} {expires_at?, note?}` (`expires_at: null` = permanent, `note: ""` clears, any `scope` → 400 `scope_immutable`) → the entry; read-only → 403 |
| delete | `DELETE suppressions/{id}` → `{id, scope}`; read-only → 403 |
| bulk import | `POST suppressions/bulk {items: [{email, expires_at?, note?, scope?}]}` (at most 1,000 items, 10 imports per minute per tenant) → `{total, processed, deduplicated, invalid, skipped, errors, items: [{index, status: processed\|invalid\|skipped\|error, id?, email?, scope?, error?}]}` |

Scope values are lowercased, lose trailing dots, and are letters, digits, `.`, `-`, `_` up to 253
characters (else 400 `invalid_scope_value`). Validation failures of these calls are `400 /
10001` with the Cloudflare code word (`invalid_scope_value`, `scope_value_requires_type`,
`scope_immutable`) as `message`. Migration 0126 creates `email_sending_suppressions` with `id`,
`scope_type`, `scope_value`, `note` and the reason `policy` (a table of its own: migration 0135
rebuilds `email_suppressions` and runs after 0126 on a new database). When the store opens it
moves the rows of `email_suppressions` there: bounce and complaint rows take the sending domain
of their message, manual and unsubscribe rows become `manual` `account` entries; the old table
stays empty and is dropped in 0.3.0.

### 7. Sending domains: settings

Every sending domain gains `enabled` (default on; off rejects sends with 10203) and
`drop_suppressed_recipients` (default off), shown in its view and changed with `PATCH
/api/v1/tenants/{tenant}/email/domains/{domain} {enabled?, drop_suppressed_recipients?}`
(migration 0126). The CLI mirrors wrangler's `email sending` commands: `opngw email sending
enable <domain>` (adds the domain, or turns sending on again, and prints the DNS records),
`disable <domain>` (asks unless `--force`), `status <domain>` (wrangler's `settings`), `dns
<domain>` (wrangler's `dns get`: type, name, content, priority, TTL per record) and `list`.

### 8. Bounce notices to the sender

Like Cloudflare, a hard bounce also notifies the sender: when a delivery attempt or a DSN marks
recipients of a message `bounced`, opngw queues one notice to the message's `from` address,
from `Mail Delivery System <mailer-daemon@{from domain}>`, signed with the domain's DKIM key,
subject `Undelivered Mail Returned to Sender`, a plain-text body naming each bounced recipient
with its diagnostic and the original `Message-ID` (never the content). The notice is an ordinary
queued message (source `notice`: events, no rate limit, the queue limit applies); a notice never
causes another notice, and none is queued while the sender address is suppressed for that
domain. `[email] bounce_notices = false` turns them off.

### 9. Deprecated aliases (removed in 0.3.0)

These keep working unchanged and answer with `Deprecation: true` and a `Link: <…>;
rel="successor-version"` header:

- `POST /api/v1/tenants/{tenant}/email/messages` (202 + message view, `{"error"}` string codes,
  the `raw` field) → §1 and §2. Its attachments also accept `type` next to `content_type`, and
  `from`/`reply_to` the address objects; limits are §5's.
- The bindings API's `POST …/email/{name}/messages` → `…/send`, `…/send_raw`.
- `GET/POST /api/v1/tenants/{tenant}/email/suppressions` and `DELETE …/suppressions/{address}`
  (`address`, `detail`, per address) → §6. The list shows every entry; `POST` creates a
  `manual` `account` entry; `DELETE` removes every mutable entry of the address.

`GET …/email/messages`, `…/messages/{id}` and the binding's status call stay (Cloudflare has no
equivalent; they are opngw's activity log).

## Consequences

- Code written for Cloudflare's `send_email` binding or Email Sending REST API runs against
  opngw with the base URL and credential changed; error handling keyed on `E_*` or the numeric
  codes works unchanged.
- Recipients appear in `queued` rather than `delivered`, because opngw answers before delivery;
  clients that read `delivered` at send time must use events or webhooks instead.
- Suppressions are per sending domain: a bounce from `mail.example.com` no longer blocks the
  same recipient for `example.com`. Manual entries stay tenant-wide by default.
- The SDKs, console, CLI and docs move to the new calls; the aliases go in 0.3.0.

## Alternatives

- **Change the existing endpoints in place.** Breaks the console, CLI and released SDKs in the
  middle of a release; rejected for paths under Cloudflare's names with aliases.
- **Deliver within the request to fill `delivered`.** Would hold HTTP requests open for MX
  lookups and remote SMTP sessions and bypass the queue's retries, rate and egress limits;
  rejected — `queued` is one of Cloudflare's documented outcomes.
- **Keep one suppression per address and tenant.** Simpler, but a bounce on one sending domain
  would block every other; Cloudflare's scopes are what developers will expect.
