# ADR-0049: Mail and second factor for user directories

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §5.11, M17; extends ADR-0048

## Context

Without mail, invitations are passed on by hand, nobody can create an account or regain access alone, and
people do not learn when somebody changes how they sign in.

## Decision

- **SMTP only** (`[mail]`, `lettre` with rustls): TLS or required STARTTLS, TLS 1.2 or newer, password from a
  file. No protection (`security = "none"`) is accepted for development servers only: loopback or a host
  without a domain (a container), and never with credentials. The development server is **Mailpit**.
- **One sender address** per installation; the name is the application's or directory's. Senders per
  tenant need proof of the domain (SPF, DKIM) and come later.
- **Queue in memory** (1 000 mails, 4 at a time, three retries). Mails carry one-time links whose tokens are
  stored as hashes only; a queue on disk would undo that. A restart loses waiting mails; people ask again.
- **Content:** plain text and simple HTML in the brand color, German or English, no pictures, nothing that
  tracks. Addresses and contents are never logged.
- **Links** are random, single-use, bound to directory and kind, and valid for 7 days (invitation), 24 hours
  (sign-up, new address, help by an administrator) or 1 hour (regaining access). Opening one changes nothing:
  mail scanners open links.
- **No hint whether an account exists:** asking for a link always gets the same answer; the work happens
  after it. An existing address that signs up gets a mail saying so. One mail per kind and address in five
  minutes.
- **Regaining access** sets a new password or passkey and ends all sessions. A second factor stays: with it,
  only the password can be reset. An administrator can create the link, or remove a lost second factor;
  both are in the audit log.
- **Sign-up** is off by default and needs a mail server: the account exists only after the address is
  confirmed.
- **Second factor:** TOTP (RFC 6238) in addition to the password; passkeys already are two factors. The secret
  is sealed, a code works once, wrong ones count towards the lock of the password. A recovery code replaces
  everything.
- **Notices** go out when password, passkeys, second factor or address change; to the old address for the
  latter.

## Alternatives

- *Mail providers' HTTP APIs:* tie the installation to a provider; all of them offer SMTP.
- *Codes by SMS:* weak (SIM swapping) and needs a provider.

## Consequences

- Delivery (SPF, DKIM, DMARC, bounces) is the mail server's job.
- Whoever reads a person's mail can set a new password, unless a second factor is on.
- A directory can require MFA before applications receive new tokens. A verified passkey or password
  with TOTP meets the requirement. Existing password-only and recovery sessions can open the
  account page for setup or recovery, with sign-in settings protected after enrollment. Codes and
  refresh tokens issued before enabling the policy must also prove MFA at exchange time.
