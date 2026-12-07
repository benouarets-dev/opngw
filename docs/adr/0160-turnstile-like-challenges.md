# ADR-0160: Turnstile-like challenges

- **Status:** accepted
- **Date:** 2026-12-07
- **Context:** M30 item "Turnstile-like challenges" (ADR-0140 decided the Analytics Engine part of
  the same ROADMAP line; Pub/Sub is a separate decision). The model is Cloudflare Turnstile:
  - the widget script `https://challenges.cloudflare.com/turnstile/v0/api.js`;
  - `POST /turnstile/v0/siteverify`;
  - the widget API `/client/v4/accounts/{account}/challenges/widgets`.

  Related decisions: ADR-0021 addendum (the gateways' proof-of-work `challenge` rule action),
  ADR-0131 §6 and its addendum of 2026-12-06 (the Stream host as a platform route with its own
  listener), and ADR-0150 (portable control store SQL).

## Context

Turnstile protects forms without a CAPTCHA:

1. A page loads `api.js` and marks a container (`<div class="cf-turnstile" data-sitekey="…">`), or
   calls `turnstile.render()` itself.
2. The widget runs a challenge in an iframe and puts a token into the form, in the hidden field
   `cf-turnstile-response`, or hands it to a callback.
3. The site's server posts the token with the widget's secret to `siteverify`, which answers once
   per token, for 300 seconds after it was issued.

Widgets belong to the account. Each widget has:
- a site key (public) and a secret;
- a name;
- up to 10 domains;
- a mode: `managed`, `non-interactive` or `invisible`.

Existing integrations hard-code the host `challenges.cloudflare.com` in two places: the script
URL and the siteverify URL. Swapping that host must be the only change.

opngw already has a challenge that respects privacy. The gateways' `challenge` rule action
(ADR-0021 addendum) asks for a SHA-256 proof of work with 16 leading zero bits, solved in
JavaScript in well under a second. It uses no third-party service, no fingerprinting and no
tracking cookie.

## Decision

### 1. The challenges host

`[hosting.challenges]` follows the shape of `[hosting.stream]`:

- `host`: for example `challenges.example.com`;
- `upstream`: the control plane's management API as the gateways reach it;
- `listen`: optional; the control plane's own plain-HTTP listener for this host only, for
  gateways in another container.

The gateways serve `host` as an uncached platform route. The control plane maps
`/turnstile/v0/…` on that host to its routes under `/api/v1/turnstile/v0/…`. Without a host, the
same paths answer under the console origin's `/api/v1/turnstile/v0/`, which is enough for
development and tests.

| Path | What |
|---|---|
| `GET api.js` | The widget script (`turnstile.render`, `reset`, `remove`, `getResponse`, `execute`, `isExpired`, `ready`; implicit rendering of `.cf-turnstile` unless `?render=explicit`; `?onload=<fn>`). Cached 5 minutes. |
| `GET widget` | The iframe the script renders. It solves the challenge and posts the result to its parent. |
| `POST challenge` | A signed challenge for a site key, host name, action and cData. |
| `POST solve` | Checks a proof of work and returns the token. |
| `POST siteverify` | Cloudflare's verification, form-encoded or JSON. |

### 2. Widgets: Cloudflare's API and the store

The widget routes are the following, each under `/api/v1/tenants/{tenant}` and under
`/client/v4/accounts/{tenant}` (Cloudflare's path):

- `GET` and `POST` on `challenges/widgets`;
- `GET`, `PUT` and `DELETE` on `challenges/widgets/{sitekey}`;
- `POST` on `challenges/widgets/{sitekey}/rotate_secret`.

They use Cloudflare's envelope and fields:
- `sitekey`, `secret`, `name` (1–254 characters), `domains` (at most 10), `mode`;
- `created_on`, `modified_on`;
- `bot_fight_mode`, `clearance_level`, `ephemeral_id`, `offlabel` and `region` are accepted and
  echoed; `ephemeral_id` also adds `metadata.ephemeral_id` to `siteverify`'s answers;
- opngw's own field `difficulty`: the proof of work's leading zero bits, 12 to 22, default 16.
  `clearance_level` is not reused for it, because on Cloudflare it means the level of a
  pre-clearance cookie, which opngw does not issue.

Cloudflare's test keys (§4) are never stored, so they count neither as widgets nor against the
limit of 1000 widgets per tenant.

Access:
- Reading needs `config:read` on the tenant; changes need `config:write`.
- Changes are audited.
- Lists leave the secret out, as Cloudflare's do.

Site keys are `0x4AAAAAAA` followed by 14 random base62 characters; secrets are `0x4AAAAAAA`
followed by 25. Two tables back this (migration 0191, SQLite and PostgreSQL in a pair):

- `turnstile_widgets` holds:
  - the widget's fields;
  - the secret, sealed in the vault (`turnstile-secret:<sitekey>`), and its SHA-256, which
    `siteverify` looks up;
  - after a rotation without `invalidate_immediately`, the previous secret's hash, valid for two
    hours as on Cloudflare;
  - the widget's token key: 32 random bytes, sealed, that sign its challenges and tokens.
- `turnstile_spent` holds the ids of solved challenges and verified tokens until they expire, with
  the idempotency key and the answer. Expired rows are deleted at most once a minute, by the next
  `solve` or `siteverify`.

The domains a widget allows are checked when a challenge is issued, so a site key copied to
another site gets no challenge. The iframe takes the page's host name from the `Referer` of its
own request (the embedding page's origin), else from `location.ancestorOrigins`, else from the
script. The token carries the host name, and `siteverify` returns it as `hostname`. An empty
domain list allows any host. A domain also allows its subdomains.

### 3. The challenge: proof of work, no tracking

The challenge is the one of the gateways' rule action:
- a seed;
- a difficulty of the widget's `difficulty` (default 16) leading zero bits of
  `SHA-256(seed + nonce)`;
- at most 5 minutes to live.

It is signed with the widget's token key (HMAC-SHA-256) and carries the site key, host name, action
and cData. The iframe solves it with WebCrypto. `solve` checks the work and claims the challenge
id in `turnstile_spent`, so one solved challenge gives one token. The token is
`<payload>.<HMAC>` in base64url, at most 2048 characters. Its payload holds:
- the site key and host name;
- the action (at most 32 characters `[A-Za-z0-9_-]`) and cData (at most 255);
- the issue time and a random id.

The modes differ only in what is shown; the work is the same:
- `managed` and `non-interactive`: a small box that shows progress and success;
- `invisible`: nothing is shown.

There is no interactive puzzle, so `managed` never asks the visitor for anything. The challenge
uses:
- no cookie;
- no fingerprint;
- no third party;
- no data about the visitor beyond what `siteverify` returns (the host name, the action, the
  cData, and an `ephemeral_id` that is the token's random id, not a device id).

### 4. `siteverify`

`POST siteverify` accepts `secret`, `response`, `remoteip` and `idempotency_key`, form-encoded or
JSON, and answers in Cloudflare's shape:

```json
{"success": true, "challenge_ts": "2026-12-07T10:00:00.000Z", "hostname": "example.com",
 "error-codes": [], "action": "login", "cdata": "session-1", "metadata": {"ephemeral_id": "x:…"}}
```

It uses Cloudflare's errors:

| Error | When |
|---|---|
| `missing-input-secret` | No secret was sent. |
| `invalid-input-secret` | The secret matches no widget, or a rotated secret has expired. |
| `missing-input-response` | No token was sent. |
| `invalid-input-response` | The token is malformed, its signature is wrong, or it is another widget's. |
| `timeout-or-duplicate` | The token is older than 300 seconds, or was already verified without the same idempotency key. |
| `bad-request` | The body cannot be read. |
| `internal-error` | The store failed. |

- A token is verified once. Verifying again with the same `idempotency_key` returns the stored
  answer.
- `remoteip` is accepted but not compared: the challenge is not bound to an address, because
  visitors behind several NAT exits would fail.

Cloudflare's test keys behave as Cloudflare documents, with no widget needed:

| Key | Behaviour |
|---|---|
| Site key `1x00000000000000000000AA` | Always passes. |
| Site key `2x00000000000000000000AB` | Always fails. |
| Site key `3x00000000000000000000FF` | Passes, after a click in `managed` mode. |
| Secret `1x0000000000000000000000000000000AA` | `siteverify` succeeds. |
| Secret `2x0000000000000000000000000000000AA` | `siteverify` fails. |
| Secret `3x0000000000000000000000000000000AA` | `siteverify` answers `timeout-or-duplicate`. |

The test site keys issue the dummy token `XXXX.DUMMY.TOKEN.XXXX`. Real secrets refuse it with
`invalid-input-response`.

### 5. No binding, no SDK surface

Turnstile has no Workers binding on Cloudflare. A site verifies tokens with an HTTP call to
`siteverify`, from any language. opngw adds no binding and no SDK helper, so applications keep
their own code and change only the host.

### 6. Console

The console has a Turnstile page per tenant. It:
- lists the widgets (paged);
- creates a widget (name, domains, mode);
- shows the site key, the secret and the embed snippet for the installation's challenges host;
- edits a widget;
- rotates the secret;
- deletes a widget.

## Consequences

- Existing Turnstile integrations work by swapping `challenges.cloudflare.com` for the
  installation's challenges host. Widgets come from the console or from Cloudflare's API with
  another base URL.
- Verifying a token is a write to the control store (claiming it). That is one row per form
  submission, deleted after five minutes.
- Bots that run JavaScript can pay the proof of work. As with the rule action, the work raises
  the cost of mass submissions but does not stop a determined bot. There is no behavioural
  scoring, by design.
- Not built:
  - Turnstile analytics (solve rates per widget);
  - pre-clearance cookies (`clearance_level`, accepted but ignored);
  - the `offlabel` branding switch (the widget carries no Cloudflare branding anyway).
