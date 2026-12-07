# ADR-0078: Sign-in and notifications of the mobile app

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** the mobile app (`opngw-app`, iOS, iPadOS and Android) shows applications,
  deployments, traffic and security events of all tenants a person can open, deploys and redeploys,
  and notifies about failures. Console sessions are cookies bound to the console origin (ADR-0009)
  and management tokens are bound to one tenant (ADR-0034); neither fits an app that works across
  organizations and tenants.

## Decision

- **Sign-in through the console in the system browser.** The app opens
  `{console}/app/authorize?redirect_uri=opngw://auth&code_challenge=…&code_challenge_method=S256&state=…&name=…`
  in the system's authentication browser (ASWebAuthenticationSession, Custom Tabs), so passkeys,
  SSO and an existing console session work unchanged. The page requires a console session, shows
  the device name and the account, and on "Allow" calls `POST /api/v1/me/app-logins/authorize`
  (`code_challenge`, `name`; a browser session only), then redirects to
  `opngw://auth?code=…&state=…`; "Deny" redirects with `error=access_denied`. Only
  `opngw://auth` and S256 are accepted.
- **Code exchange with PKCE.** `POST /api/v1/app/token` (`code`, `code_verifier`; no credential,
  no `Origin`) returns an app session `opngw_app_<256 bits>` once. Codes live in memory (at most
  1000 pending), last two minutes and work once; a wrong verifier uses the code up. Errors are
  `400 {"error": "invalid_grant"}` like RFC 6749 §5.2.
- **App sessions** (migration 0082 `app_logins`): stored as SHA-256 like management tokens, per
  user, labelled with the device name, ending 90 days after their last use (sliding, recorded at
  most once a minute). At most 20 per user: a new one replaces the least recently used. Erasing a
  person (ADR-0039) deletes them.
- **Rights.** `Authorization: Bearer opngw_app_…` acts as the person on the tenant surface
  (`Actor` without a token grant), like a browser session. The account's credentials stay with
  browser sessions: management tokens, passkeys, recovery codes, sessions, app sign-ins, registry
  logins and device approvals, the data export, erasing the account and the tenants' identity
  providers answer `403 app_scope`. Bearer requests skip the origin check (no ambient
  credential).
- **Platform surface** (migration 0084 `app_logins.surface`). The platform console offers the same
  `/app/authorize` page, so the app can also connect to it for the platform's updates (ADR-0079).
  An app session, like a browser session (ADR-0017), is valid only on the surface whose console
  approved it: a code approved on one surface is not redeemable on the other, and the session
  answers `401` there. On the platform surface it acts as the platform admin for reading `/me`,
  `/platform/updates` (with everything below it) and `DELETE /app/session` only; everything else
  answers `403 app_scope`. Each console lists only its own app sign-ins; platform app sessions
  receive no notifications.
- **Signing out.** `DELETE /api/v1/app/session` ends the calling app session;
  `GET /api/v1/me/app-logins` and `DELETE /api/v1/me/app-logins/{id}` list and end them from the
  console (Settings → Sessions).
- **One origin.** The console proxies `/api/v1/*` to opngw-control, so the app only needs the
  console's address.
- **Notifications through the Expo push service.** The app registers its Expo push token and the
  events it wants with `PUT /api/v1/app/push` (`token`, `events`: `deployment_failed`,
  `certificate_expiring`, `security_event`; app session only) and clears them with
  `DELETE /api/v1/app/push`. The push token belongs to the app session, so signing out ends the
  notifications. Recipients are app sessions of the tenant's members and of its organization's
  owners and admins. The control plane posts to `[push] endpoint` (default
  `https://exp.host/--/api/v2/push/send`, optional access token); a `DeviceNotRegistered` answer
  forgets the device. Messages carry the event, the application and environment names and ids
  only, never logs, secrets or addresses of people.
  - A deployment that fails notifies at once.
  - Public certificates of tenants that are valid but expire within 14 days are reported hourly,
    once a day per certificate (renewal normally happens 30 days before).
  - New security events are counted every five minutes and summarized per tenant at most hourly.
- **Audit:** `app.login` and `app.logout`.

## Consequences

- One sign-in covers every organization and tenant of the person; leaving a tenant takes the
  app's access with it, as for sessions.
- The Expo push service sees push tokens and message texts. Operators who do not want that set
  `[push] enabled = false`; the app then works without notifications. Delivering through APNs and
  FCM directly would need the app publisher's keys on every installation.
- App sessions are not tied to a device key; a stolen token works until it is ended in the console
  or expires. Binding sessions to a device key (App Attest, Play Integrity) is left for later.
- Pending codes and notification state (cursor, de-duplication) live in memory: a restart drops
  sign-ins in progress and may repeat a certificate notice once.

## Addendum 2026-12-07: native push replaces the Expo push service (ADR-0163)

- Notifications go through APNs directly (`[push] provider = "apns"`, the installation's own app
  build and `.p8` key) or through the opngw relay `https://apn.opngw.com` (`provider = "relay"`,
  the default). The Expo push service is **deprecated**: registrations with an Expo token keep
  being delivered, new apps register `apns` or `relay` tokens.
- Every push carries the same generic alert ("New activity"); the content is stored per app
  session and fetched by the app (`GET /api/v1/app/notifications`). The "Messages carry the event,
  the application and environment names" rule above now applies to the stored notifications, not
  to the push service.
- `PUT /api/v1/app/push` gains `provider`, `environment` and `bundle_id`, and the event
  `mfa_challenge`; `GET /api/v1/app/push/config` tells the app what to register.
- Apps also connect by scanning a pairing QR code (`POST /api/v1/app/connect`), and the platform
  surface lets app sessions use `/app/push`, `/app/notifications` and `/app/mfa`.
