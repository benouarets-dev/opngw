# ADR-0039: Data subject rights (export and erasure)

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §8.2 (GDPR Art. 15 and 17: export and deletion for a user or API key), M8

## Context

People with an account (console users) and people an API key belongs to can ask what is stored
about them and ask for it to be erased. Some records must stay as evidence (the audit log, Art.
17(3)(b) and (e)); its hash chain also forbids changing records.

## Decision

- **Account export (Art. 15).** One JSON document: the account, organization and tenant
  memberships, passkeys (label and times – no key material), sessions (times), management tokens
  (no secrets) and every audit record the account made or is the subject of, as stored.
  - Self-service: `GET /api/v1/me/export` (session only; tokens cannot reach `/me`), in the
    console under Settings → Your data.
  - On request: `GET /api/v1/platform/users/export?email=…` for platform administrators, audited
    as `user.export`; platform console → Data requests.
- **Account erasure (Art. 17).** Sessions, passkeys, recovery codes, SSO identities, management
  tokens, memberships and all invitations to the address are deleted; e-mail and name are
  replaced (`erased+<id>@invalid`, "Erased account") and the account is disabled. The account id
  stays, so audit records keep a pseudonymous reference; their content is not changed (evidence,
  hash chain). The erasure is audited (`user.erase`).
  - Self-service: `DELETE /api/v1/me` with the account's e-mail address as confirmation.
  - On request: `POST /api/v1/platform/users/erase` (platform administrators).
  - Refused for the super admin (transfer the role first) and for the only owner of an
    organization (hand over ownership first).
- **Credential erasure.** `DELETE /api/v1/tenants/{tenant}/credentials/{credential}/data` deletes
  the traffic records, usage per version and quota counters recorded for one API key or OAuth
  client; tenant admins only, audited as `credential.erase` with the counts. The export for such a
  request is the traffic log filtered by the credential. Console: API keys → "Erase recorded data"
  and the traffic log filtered by a key.

## Consequences

- Audit records may still contain personal data written at the time (e.g. an invitation's
  address); they are kept as evidence for the audit retention and are covered by the export.
- Security events hold no credential or client data (ADR-0036), so they need no erasure per
  credential.
- Erased accounts cannot sign in again; the address can be invited anew as a new account.
