# ADR-0048: User directories with hosted sign-in pages

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §5.11, M17

## Context

Applications behind opngw should get user management without implementing it: accounts, sign-in pages on the
application's own domain, tokens. Until now opngw only checked the tokens of other providers.

## Decision

- **A user directory** (`realm` in code and API) belongs to a tenant: people, applications, sign-in pages and
  an OpenID provider of its own. People in it are not opngw accounts and never reach the consoles.
- **Own domain per directory.** The issuer is `https://<domain>`, proven with a DNS record before anything
  is served, immutable afterwards. The host of a request selects the directory, so cookies, passkeys (relying
  party id) and tokens of two directories never meet. `http://localhost[:port]` only with
  `[login] allow_localhost` (development).
- **Protocol:** authorization code with PKCE S256 for every application; nothing implicit, no password grant.
  Exact redirect URIs, `iss` in the answer (RFC 9207), codes single-use and bound to the browser, 60 s.
  ES256 access tokens (`at+jwt`, 10 minutes) with one audience per directory; `client_credentials` for
  services. Refresh tokens rotate; a reused one ends the whole family – for applications with a
  secret only after 30 seconds, because their servers renew in parallel. RP-initiated logout asks the person.
- **Sign-in:** passkeys (discoverable, user verification) first, passwords next to them (can be switched
  off), recovery codes. Argon2id (19 MiB, 2 passes), at least 12 characters, common passwords refused, ten
  wrong ones lock the password (not passkeys) for 15 minutes, unknown accounts cost the same time. Changing
  how one signs in needs a sign-in within 15 minutes; the last method cannot be removed.
- **Accounts by invitation** (single-use link, hash stored).
- **Gateways need no setup:** the directory's public keys travel in the signed snapshot and are never
  fetched. A route accepts a directory like a token issuer. The identity header gains `issuer`, because `sub`
  is unique per issuer only. The domain itself is routed to the sign-in pages by the control plane; tenants
  cannot put own routes on it.
- **Two processes:** the sign-in API is a listener of the control plane of its own (`[login]`), without any
  management endpoint; the pages (`login/`, Next.js) are the only client. The browser never talks to the
  control plane.
- **Branding is data, not code:** colors, radius, position, texts, links and raster pictures per directory,
  overridden per application. No style sheets, no scripts, no SVG from tenants; the content security policy
  has a nonce and no external source. Black or white text on the brand color, whichever contrasts more.

## Alternatives

- *Keycloak, Zitadel, Ory next to opngw:* a second system to operate with its own tenants, roles and
  upgrades. They remain possible as a token issuer.
- *One shared sign-in domain:* passkeys and cookies of all tenants on one origin; applications would show
  opngw's name instead of their own.

## Verification

- End-to-end tests of protocol, sign-in, rate limits and isolation (`tests/realms`), gateway tests with
  directory tokens, browser walkthrough with a real application (invitation, passkey, single sign-on,
  password, branding, phone width, sign-out, disabled person).

## Consequences

- The gateway reaches the sign-in pages with mTLS only if `upstream_tls` is set and the pages sit behind a
  TLS endpoint; otherwise they must run on the same host or a private network.
- Losing the PKI master key loses the signing keys: applications must sign people in again.
- Mail, sign-up, password reset, TOTP, organizations and federation follow in M17.
