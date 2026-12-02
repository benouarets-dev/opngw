# ADR-0009: Console sessions issued by the control plane (D13)

- **Status:** accepted (recommendation of PLAN D13; open for revision by the maintainer)
- **Date:** 2026-11-22
- **Refs:** PLAN.md §4.3, D13

## Context

The console (Next.js) needs authenticated access to the management API. Either the console runs its
own auth (e.g. Auth.js) and talks to the API with its own credentials, or the control plane is the
single authority for identities and sessions.

## Decision

**The control plane issues sessions; the console is a backend-for-frontend without secrets.**

- Sign-in uses **passkeys (WebAuthn)** with user verification required, so a passkey is
  phishing-resistant MFA (satisfies "MFA for admins").
- The session token (256 bit) is sent as cookie `__Host-opngw_session`
  (`HttpOnly; Secure; SameSite=Strict; Path=/`). Only its SHA-256 hash is stored.
  Lifetime 12 h, idle timeout 60 min (configurable). Every sign-in is written to the audit log.
- The console is **server-first** (decision of 2026-11-22): Server Components load data and Server
  Actions perform changes on the console server, which calls the control plane with the user's
  session cookie. The browser never talks to the management API; there is no `/api` proxy on the
  console origin. The control plane is only reachable from the console server (and CLI/automation).
- Sign-in: the console server relays the session cookie set by the control plane to the browser
  (`HttpOnly`, `Secure`, `SameSite=Strict`, same name and lifetime).
- CSRF: `SameSite=Strict`; Next.js rejects Server Action requests whose `Origin` does not match the
  host; the control plane additionally checks `Origin` against `public_origin` (the console server
  sends it on every call).
- The initial setup is protected by a one-time token that `opngw-control` logs on first start.
- Pending WebAuthn ceremonies live in memory (single control plane until M6), bounded in size and
  time (5 min, 10,000 entries).

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Control plane sessions, console as BFF | one source of truth, CLI/Terraform/console share the same auth, no secrets in Next.js | console depends on the API for every page |
| Auth.js in Next.js | rich provider ecosystem | second identity store, secrets in the console, permissions duplicated |

## Consequences

- SSO (M9) is implemented in the control plane, not in the console.
- With several control plane instances (M6) the ceremony state moves into the database.
- Open: e-mail-based sign-in start reveals whether an account exists (rate limiting in M5,
  discoverable credentials as an option).

## Addendum 2026-11-22: recovery codes instead of TOTP

Passkeys with user verification already satisfy MFA. The remaining risk is a *lost* passkey, so every
user can generate 10 one-time recovery codes (16 characters from a 32-symbol alphabet = 80 bit, only
SHA-256 stored, each use audited as `session.recovery`, a new set invalidates the old one). TOTP is not
offered: it would reintroduce a phishable factor and does not help with lost devices.
