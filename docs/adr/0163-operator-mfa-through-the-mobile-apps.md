# ADR-0163: Operator MFA through the mobile apps, native APNs push and app discovery

- **Status:** accepted
- **Date:** 2026-12-07
- **Context:** operators (people signing in to the console or the platform console) sign in with a
  passkey, SSO or a recovery code. Platform admins and organization owners and admins hold the
  keys of the installation and its organizations; one stolen passkey sync account or one SSO
  session takeover reaches everything. The opngw iOS app and the separate Authenticator app are
  in the operators' pockets anyway. ADR-0078 delivered the app's notifications through the Expo
  push service, which sees push tokens and message texts and needs a third party in every
  installation's path. The apps asked for the console's address by hand.

  Related decisions: ADR-0009 (sessions), ADR-0017 (surfaces), ADR-0078 (app sign-in and
  notifications; its push section is replaced by §3 here), ADR-0089 (CLI device login), ADR-0150
  (portable control store SQL), ADR-0151 (several control plane instances).

## Decision

### 1. Discovery: `/.well-known/opngw-configuration`

`GET /.well-known/opngw-configuration` (no credential) is served by both surfaces of
opngw-control; the console proxies it on its origin like `/api/v1`, the platform console on its
own:

```json
{
  "version": 1,
  "console": "https://console.example.com",
  "platform": "https://platform.example.com",
  "api": "https://console.example.com",
  "registry": "registry.example.com",
  "push": { "provider": "relay", "relay_url": "https://apn.opngw.com" }
}
```

`console`, `platform`, `api` and `relay_url` are absolute `https://` URLs without a trailing
slash (`http://` only on a local development installation). `registry` is different: a bare host
name, optionally with a port, as `docker login` takes it (`registry.opngw.lab`,
`registry.example.com:5443`), never a URL with a scheme; clients must not validate it as a URL.
`api` is the base of `/api/v1` (the console origin, ADR-0078 "one origin"); `registry` is
`[registry] public_host` or `null`; `push.provider` is `apns`, `relay` or `none` (the legacy Expo
provider is reported as `none`: the native apps do not speak it), `relay_url` is set only for
`relay`. The document holds only what any visitor of the console already sees. The apps never ask
for a URL: they read this document from the origin of a pairing link (§2) or of a scanned QR code.

### 2. Pairing by QR code and Universal Link

The account page of the console offers **Connect the opngw app** and **Connect Authenticator**.
Each asks `POST /api/v1/me/app-pairings` (`{"client": "app" | "authenticator"}`; a browser session
only, also in the enrollment state of §5) for a one-time code and shows a QR code of
`https://<console>/app/connect?code=…` or `https://<console>/authenticator/connect?code=…`. The
Apple App Site Association of the console (`OPNGW_APPLE_APP_IDS`) hands these paths to the
matching app; a desktop browser that opens the link gets a console page that asks to scan it with
the phone.

- Codes are 256 random bits, stored as SHA-256 in `app_pairings` (migration 0194, so every control
  plane instance redeems them, ADR-0151), last **5 minutes**, work **once**, and remember the
  client they were made for. A new code of the same person and client replaces the previous one.
- The app redeems the code with `POST /api/v1/app/connect`
  (`{"code", "device_name", "client"}`; no credential, no `Origin`) and gets the answer of
  `POST /api/v1/app/token` (ADR-0078): `{"token": "opngw_app_…", "id", "expires_at"}`. An unknown,
  used or expired code answers `400 {"error": "invalid_grant"}`; a code made for the other client
  answers `409` and stays valid (the person scanned with the wrong app).
- Pairing always creates a session of the **tenant surface**, even when the code was made in the
  platform console: phones reach the console's origin, the platform API stays on its private
  network (ADR-0017), and a tenant-surface session of a platform admin carries no platform rights.
- Sessions remember their client (`app_logins.client`). Authenticator sessions reach only
  `/app/*` (push, notifications, MFA challenges, signing out) and `GET /me`; the opngw app keeps
  the reach of ADR-0078.
- Audit: `app.pairing` (a code was made, with the client and `surface` `console` or `cli`) and
  `app.login` (with the client).

### 3. Push: native APNs or the opngw relay, content-free

Notifications are delivered by APNs directly or through the relay `https://apn.opngw.com`
(repository `opngw-apn`); the Expo push service is **deprecated** and kept only so registrations
made before this decision keep working.

```toml
[push]
provider = "relay"             # "apns" | "relay" | "expo" | "none" (default "relay")

[push.apns]                    # provider = "apns": the installation's own build of the app
key_file = "/var/lib/opngw/apns/AuthKey.p8"
key_id = "ABC123"
team_id = "TEAM123456"
topics = ["com.opngw.app", "com.opngw.authenticator"]

[push.relay]                   # provider = "relay": the published app
url = "https://apn.opngw.com"  # default
installation_key_file = "/var/lib/opngw/push-relay.key"  # default: next to signing_key
```

- **Registration.** `PUT /api/v1/app/push` (app session only) takes
  `{"provider": "apns" | "relay" | "expo", "token", "environment": "sandbox" | "production",
  "bundle_id", "events"}` and answers `204`; `DELETE` clears it. Events are
  `deployment_failed`, `certificate_expiring`, `security_event` and `mfa_challenge`. An `apns`
  token is the device token in hex and needs `[push.apns]` with the bundle id among its `topics`;
  a `relay` token is the relay's opaque token (the server never sees the APNs token); `expo` is
  the legacy Expo token (`ExponentPushToken[…]`). `provider` and `environment` may be left out
  by old apps: an Expo token then means `expo`. `GET /api/v1/app/push/config` tells the app what
  to register: `{"provider", "relay_url", "bundle_id", "events"}`. `bundle_id` follows the
  session's client, for `apns` and `relay` alike: `com.opngw.app` for the opngw app,
  `com.opngw.authenticator` for Authenticator (with `apns`, the `topics` entry ending in
  `.authenticator` resp. the first other one, so own builds keep their ids); `null` with `none`.
- **Delivery follows the registration**, not the current `provider`: a device registered through
  the relay keeps working after a switch to `apns` until the app registers again. `provider =
  "none"` (or the legacy `enabled = false`) sends nothing.
- **Every push is content-free**, in every mode:

  ```json
  {"aps": {"alert": {"title": "opngw", "body": "New activity"}, "mutable-content": 1,
           "sound": "default", "interruption-level": "time-sensitive"}, "opngw": {}}
  ```

  The app's Notification Service Extension fetches the real content (below) and replaces the
  alert; without an answer in time the generic alert stays. Neither Apple, the relay nor Expo see
  names, ids, numbers or addresses.
- **Stored notifications.** Every event first stores a notification per app session that asked
  for it (`app_notifications`, migration 0194): `title`, `body`, `category` (the event), `data`
  (ids the app opens, e.g. `{"tenant": …}` or `{"challenge": …}`). The app reads them with
  `GET /api/v1/app/notifications` (`{"notifications": [{id, title, body, category, data,
  created_at}]}`, unacknowledged ones of the calling session from the last 10 minutes, newest
  first) and drops them with `POST /api/v1/app/notifications/ack` (`{"ids": […]}`, `204`). Rows
  older than a day are pruned when new ones are written.
- **APNs directly** (`apns`): HTTP/2 to `api.push.apple.com` or `api.sandbox.push.apple.com` by
  the registration's environment, `apns-push-type: alert`, `apns-priority: 10`, `apns-topic` = the
  registered bundle id, and an ES256 provider token (`kid` = key id, `iss` = team id) refreshed
  every 50 minutes. `410` and `400 BadDeviceToken` forget the device.
- **Relay** (`relay`), the protocol `opngw-apn` implements:
  - `POST {url}/v1/installations` `{"public_key": "<base64url of the raw 32-byte Ed25519 public
    key>"}` → `201 {"installation_id": "…"}`. The control plane generates the key on first use
    (PKCS#8, mode 0600, at `installation_key_file`) and keeps the id next to it
    (`<file>.installation`). Nothing else identifies the installation.
  - `POST {url}/v1/push` with the body `{"relay_token": "…"}` and the headers
    `Date` (IMF-fixdate), `Content-Digest: sha-256=:<base64 of SHA-256(body)>:` (RFC 9530),
    `X-Opngw-Nonce` (16 random bytes, base64url without padding, fresh per request) and
    `Authorization: Signature installation="<id>", signature="<base64url>"`, where the signature is
    Ed25519 over exactly `POST\n/v1/push\n<Date>\n<Content-Digest>\n<nonce>` (other signed paths:
    the same shape with their method and path). Replay guard: the relay accepts a `Date` at most
    ±60 s off and rejects a nonce repeated within 120 s; the control plane always sends the nonce
    (the relay makes it mandatory with `OPNGW_APN_REQUIRE_NONCE=1`).
    `2xx` delivered; `410` forgets the device; `401` with `{"error": "unknown_installation"}` makes
    the control plane register again once; `429` is logged.
  - Several control plane instances may each register their own key; installations are
    pseudonymous anyway.
  - `GET /api/v1/app/push/config` names the installation id (`installation`, `relay` only): the
    app sends it with `POST {url}/v1/devices`, and the relay binds the relay token to it.
- Key material (the `.p8` key, the installation key) never appears in logs, API answers or the
  repository; only paths are configured.

### 4. MFA challenges

An app session (bearer `opngw_app_…`, never a browser session, token or CLI login) answers
challenges of its own person:

- `GET /api/v1/app/mfa/challenges` → `{"challenges": [Challenge]}`, newest first (the last 24
  hours, at most 50); `GET /api/v1/app/mfa/challenges/{id}` → `Challenge`, someone else's or an
  unknown one is `404`.
- `POST /api/v1/app/mfa/challenges/{id}/approve` `{"number": 42}` → `200 {"status": …}`. The
  matching number approves; any other number **denies** (`200 {"status": "denied"}`); a challenge
  is answered once, later calls return its final status (`approved`, `denied` or `expired`).
- `POST /api/v1/app/mfa/challenges/{id}/deny` `{"report": bool}` → `204`; `report: true` also
  records an account security event: the audit entry `mfa.report` (operators have no tenant,
  so it is not a firewall event) and a warning in the control plane log.
- `Challenge = {id, status: "pending"|"approved"|"denied"|"expired", surface: "console"|"platform",
  account: <email>, client: {browser, os, ip, location}, numbers: [3 ints], created_at,
  expires_at}`. `numbers` holds the browser's number (10–99) and two other distinct ones in random
  order. Ids are UUIDs (within `[A-Za-z0-9_-]{1,128}`). `browser` and `os` come from the
  sign-in request's `User-Agent`, `ip` from its `X-Forwarded-For` (the console proxy appends the
  peer), `location` is `null` (the control plane has no GeoIP database).
- A challenge expires after **2 minutes**. At most **5 challenges per account in 10 minutes**
  are created; more answer `429`.
- App sessions of both surfaces answer challenges of both surfaces: the person is the same, and
  phones usually reach only the console's origin.
- Audit: `mfa.challenge` (created), `mfa.approve`, `mfa.deny`, `mfa.report`, `mfa.bypass`.

### 5. Sign-in with the app

- **Enrolled** is an account with an unexpired app session registered for `mfa_challenge`.
  **Required** are platform admins and super admins, and owners and admins of any organization.
  Everyone else may enroll (connect an app and allow sign-in requests) and is then asked too.
  `[mfa] required_for_admins = false` lifts the requirement (labs, development); enrolled accounts
  are still asked.
- After a passkey or SSO sign-in to either console, an enrolled account gets a session in the
  state `challenge` (`sessions.mfa`, migration 0194). The control plane creates a challenge,
  stores the notification ("Sign-in request", "Approve the sign-in of <email> to <host>?",
  `{"challenge": id}`) for every app session of the person registered for `mfa_challenge` and
  pushes to them. The sign-in answer carries `"mfa": "challenge"` beside the account.
- A required account that is not enrolled gets a session in the state `enroll`: it may only
  create pairing codes (§2), list its app sessions and read its MFA state. The console shows only
  "Connect the opngw app" until an app of the person is registered for `mfa_challenge`; then it
  sends a challenge to it (`POST /api/v1/auth/mfa/challenge`), and approving it makes the
  session complete. Pairing therefore never needs more than the first factor once, at the first
  enrollment; later devices are paired from a complete session.
- A session in `challenge`, `enroll` or `denied` reaches only `GET /api/v1/auth/mfa`,
  `POST /api/v1/auth/mfa/challenge`, `POST /api/v1/auth/logout` (and in `enroll` the pairing and
  app session list); everything else answers `403 {"error": "mfa_required"}`. Approval in
  the app clears the state in the same transaction. Denial (or a wrong number) puts the session
  into `denied`: it cannot ask again and only signs out. An expired challenge may be replaced by a
  new one (rate limit above).
- The browser polls `GET /api/v1/auth/mfa` (every two seconds) →
  `{"state": "none"|"challenge"|"enroll"|"denied", "account", "enrolled", "challenge": {id,
  number, status, expires_at} | null}`. No SSE: the poll is cheap and survives proxies.
- **Recovery codes bypass the challenge** (audit `mfa.bypass` beside `session.recovery`); a
  required account without an app still lands in `enroll`.
- Device approvals (`opngw login`, ADR-0089), app sign-ins (ADR-0078) and every other credential
  endpoint need a complete session, so none of them sidesteps the challenge.
- Existing sessions stay complete; the requirement applies at the next sign-in.

- **Rate limit feedback** (2026-12-07): `429 rate_limited` of `POST /api/v1/auth/mfa/challenge`
  carries `Retry-After` (seconds until the oldest request leaves the 10-minute window), and
  `GET /api/v1/auth/mfa` names the same as `retry_after` while the account is at the limit, so the
  page shows only a countdown and keeps its button disabled.
- **Live Activity token** (2026-12-07): `PUT /api/v1/app/push` takes an optional
  `live_activity_token` (APNs: hex, at most 512; relay: a relay token), stored per app session
  (`app_logins.live_activity_token`); an invalid one answers `422 invalid_live_activity_token`.
  Nothing is sent with it until the Live Activity addendum.

## Consequences

- A stolen passkey or SSO session alone no longer opens an admin's console; the phone with Face ID
  is the second factor, and the number match defeats push fatigue.
- Losing the phone means signing in with a recovery code and pairing the new phone.
- Self-hosted installations need no Apple key: the relay wakes the app without learning anything
  but a sealed token. Installations with their own app build talk to APNs themselves.
- Stored notifications live up to a day in the control store; a restart loses nothing.
- The platform console needs the same verify and enrollment pages as the console.

## Addendum 2026-12-07: `opngw app connect`

- `POST /api/v1/me/app-pairings` also accepts the person's interactive login of the command line
  tool (the browser device login of ADR-0089, `opngw_rt_…`): it is the person's own complete
  session, approved in the console. Management tokens, access grants, CI tokens and app sessions
  stay refused (`403`).
- `opngw app connect [--authenticator] [--json]` prints the pairing link and its QR code in
  Unicode half blocks; Enter makes a new code, `q` or Ctrl-C quits; `--json` prints
  `{"url", "client", "expires_at"}` once. The link always points at the console's origin.
- The audit entry `app.pairing` records `surface`: `console`, `platform` or `cli`.

## Addendum 2026-12-07: confirmed pairing and visible devices

A scanned QR code alone no longer connects a device: someone who photographs the code from a
screen would otherwise own a device of the account. The pairing completes only when the app picks
the number the console shows after the scan.

- `POST /api/v1/app/connect` still answers with the session token, but the session is **pending**.
  A pending session reaches only `GET /api/v1/me`, `GET`/`DELETE /api/v1/app/pairing` and
  `POST /api/v1/app/pairing/confirm` (and the public `/.well-known/opngw-configuration`);
  everything else answers `403 {"error": "pairing_pending"}`. Pending sessions get no
  notifications and do not count as enrolled for §5.
- `POST /api/v1/me/app-pairings` answers `{id, code, url, client, expires_at}`. The console follows
  `GET /api/v1/me/app-pairings/{id}` (every two seconds) →
  `{id, client, status: "waiting"|"scanned"|"active"|"rejected"|"expired", number, device_name,
  expires_at}`; `number` (10-99) is set only while `scanned`, `expires_at` is the code's expiry
  and after the scan the confirmation deadline. Another person's pairing is `404`.
- `GET /api/v1/app/pairing` → `200 {status: "pending"|"active", numbers: [n, n, n], expires_at,
  id, client, surface, account}`; `numbers` holds the console's number and two others in random
  order while pending and is empty once active; `expires_at` is the confirmation deadline (null
  once active). Sessions signed in through the authorize page (ADR-0078) have no pairing and are
  `active` (`id` and `surface` null).
- `POST /api/v1/app/pairing/confirm {number}` **always answers 200**, the outcome is in the body:
  `{status: "active"}` for the right number (also when repeated on an active pairing),
  `{status: "rejected"}` for a wrong number, `{status: "expired"}` after the deadline. Rejected
  and expired pairings end the session; later calls answer `401`. The 200 is deliberate: the app
  shows the outcome rather than handling an error. `404 {"error": "no_pairing"}` for a session
  without a pairing, `400` for a malformed body.
- `DELETE /api/v1/app/pairing` (Cancel in the app) → `204` for a pending session: the session
  ends and the console shows `rejected`. An active session gets `409 {"error":
  "pairing_active"}` (sign out with `DELETE /api/v1/app/session`); `404 no_pairing` as above.
- A scanned pairing must be confirmed within **ten minutes**; past that it is `expired` and its
  session ends when the app or the console next asks (no background job needed: a pending session
  can do nothing meanwhile).
- **Devices:** `GET /api/v1/me/app-devices?page=&per_page=` (browser sessions; 1-100 per page,
  default 20) → `{devices: [{id, name, client, status: "pending"|"active", paired_at,
  last_used_at, push}], page, per_page, total}`, the person's app sessions of both surfaces,
  newest first; `DELETE /api/v1/me/app-devices/{id}` → `204` ends the session with its push
  registration. Platform administrators read a person's devices at
  `GET /api/v1/platform/users/{user}/app-devices` (`{user}`: id or e-mail address).
- Audit: `app.pairing` (code made), `app.pairing.scanned`, `app.pairing.confirm`,
  `app.pairing.reject`, `app.pairing.cancel`, `app.pairing.expire`, `app.device.remove`.

## Addendum 2026-12-07: a lost phone

In order:

1. **Recovery code** (the person): `POST /api/v1/auth/recovery` skips the approval (`mfa.bypass`);
   the complete session removes the lost phone (`DELETE /api/v1/me/app-devices/{id}`) and pairs a
   new one.
2. **Another platform administrator**: `DELETE /api/v1/platform/users/{user}/app-devices/{id}`
   (`{user}` id or e-mail, `PlatformManage`, audit `app.device.remove` with the person in `after`).
   An administrator's own devices answer `403 own_device`: a stolen admin session must not be
   able to drop the approval of its own sign-ins; one's own devices go through the settings.
3. **The host** (a sole administrator without recovery codes): `opngw-control mfa reset <email>`
   ends every app session, pairing, open sign-in request and waiting browser session of the
   account; audit `mfa.reset` (no actor user, `before = {"actor": "host"}`, `after` the number of
   app sessions). It prints only the account id and the count. The person signs in with a passkey
   and connects a new phone (enrollment when required).

`[mfa] required_for_admins = false` lifts the requirement for accounts without an app; it does
not skip the approval of accounts that have one. `install.sh --mfa-required-for-admins` writes it
and keeps it on `--update`.

## Addendum 2026-12-07: Live Activity of a sign-in request

The app shows a pending sign-in request as a Live Activity (ActivityKit, attributes type
`SignInActivity`). It names the console's surface and host, the deadline and the status, and
never the account, the numbers or the browser's address.

- **Tokens.** `PUT /api/v1/app/push` takes `live_activity_token`, the push-to-start token
  (`liveactivity_start`), used for `start` only. `PUT /api/v1/app/mfa/challenges/{id}/activity`
  `{"token"}` registers the activity token of that request (`liveactivity_update`), used for
  update and end only. APNs tokens are hex (at most 512 characters). Relay tokens come from the
  relay's `POST /v1/devices` with the matching `kind`, bound to the installation as before.
- **Start.** One start per request (`mfa_challenges.activity_started_at`), to every app session
  of the person with a push-to-start token that asked for `mfa_challenge`.
- **End.** The app links an activity to the person's newest open request, so the server ends
  activities only when no request of the person is open any more. It then ends all of them with
  the final status, `approved`, `denied` or `expired`, a fixed set. An approve or deny triggers
  this at once; a sweep every 15 seconds handles requests that expire. The app also ends its
  activity itself, and `stale-date` is the fallback.
- **Direct APNs.** Headers `apns-push-type: liveactivity`, topic
  `<bundle>.push-type.liveactivity`, `apns-priority: 10`.
  - Start: `{"aps": {"timestamp", "event": "start", "attributes-type": "SignInActivity",
    "attributes": {"surface", "host"}, "content-state": {"expires_at", "status": "pending"},
    "stale-date": expires_at, "alert": {"title": "opngw", "body": "New activity"}}}`.
  - End: `{"aps": {"timestamp", "event": "end", "content-state": {"expires_at", "status"},
    "dismissal-date": now + 30 s}}`.
- **Relay.** The relay learns no origin. `POST /v1/push` with
  `{"relay_token", "kind": "liveactivity_start" | "liveactivity_update", "event": "start" | "end",
  "expires_at", "status"?}`, signed with the nonce as every push. The relay builds a fixed
  payload without a host and answers `400 kind_mismatch` for the wrong kind.
- **Limits.** At most 5 starts per push-to-start token in 10 minutes, the same as the request
  limit per account. At most 10 updates or ends per activity token in a minute. Pushes over a
  limit are skipped and logged.

## Addendum 2026-12-07: same-device approval

Signing in on the phone that holds the app meant reading a number in the browser, switching to
the app and picking it. A link hands the waiting sign-in over to the app instead:

- `POST /api/v1/auth/mfa/challenges/{id}/handoff` answers only to the waiting browser session of
  that pending challenge (else 404) with `opngw-auth://approve?origin=…&challenge=…&handoff=…` for
  the Authenticator and the same query under `opngw://approve` for the opngw app. The handoff code
  has 256 bits, is stored as its SHA-256 only, is valid two minutes and used once; a new link
  replaces the previous code. It appears only in this answer, never in
  `GET /api/v1/app/mfa/challenges` or `GET /api/v1/app/mfa/challenges/{id}`, nor in the browser's
  `GET /api/v1/auth/mfa`.
- The app approves with `{"handoff": "…"}` instead of `{"number": …}` (exactly one of them, else
  422 `invalid_answer`). A wrong, replaced, used or expired code counts as a denial, like a wrong
  number.
- Same device: the app's request must come from the client address the waiting browser signed in
  from (the last `X-Forwarded-For` entry, as recorded on the challenge). Otherwise the answer is
  409 `handoff_not_same_device`, not a denial, the code stays usable and the app falls back to the
  number screen.
- The link never approves by itself: the app shows the full context (account, surface, browser,
  system, address, time) and requires Face ID (or the device passcode) before it sends the
  approval. A link opened by a third party therefore still needs the owner's face on the owner's
  phone.
- `GET /api/v1/auth/mfa` names `apps`: the client kinds (`app`, `authenticator`) with an active
  registration for sign-in requests, the most recently used first (kinds only, no device details).
  Console and platform show the approve button only on mobile user agents, open the first app's
  link (`opngw://` or `opngw-auth://`; `opngw://` when the list is empty) by themselves at most
  once per challenge, and offer the other app as "Use … instead".
- The audit entry `mfa.approve` (and `mfa.deny` for a wrong code, reason `wrong_handoff`) names
  `method`: `handoff` or `number`.
