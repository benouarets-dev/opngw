# Technical and organizational measures (GDPR Art. 32)

What opngw provides out of the box, and what the operator of an installation adds. Each measure
names where it is specified. "Operator" marks measures opngw cannot take for you.

## 1. Confidentiality

### Access control to systems and data

| Measure | Provided by | Reference |
|---|---|---|
| Sign-in with passkeys (WebAuthn, user verification required: phishing-resistant MFA for every account); one-time recovery codes, stored hashed | opngw | ADR-0009 |
| Single sign-on (OIDC and SAML 2.0) per platform and per tenant, enforceable per member, with roles by group and SCIM 2.0 provisioning/deprovisioning | opngw | ADR-0016, ADR-0045, ADR-0046, ADR-0047 |
| Built-in user directories for applications: passkeys, Argon2id passwords, TOTP, recovery codes, directory-wide MFA enforcement, and external OIDC federation | opngw | ADR-0048, ADR-0049 |
| Sessions: cookies `HttpOnly`, `Secure`, `SameSite=Strict`; idle and absolute timeouts; list and revoke per device; separate platform and tenant consoles and listeners | opngw | ADR-0009, ADR-0017 |
| Role-based access: organization roles (owner, admin, compliance, member) and tenant roles (admin, editor, operator, viewer, auditor) as bundles of permissions; tenant admins cannot lock themselves out | opngw | PLAN §4.2 |
| Management API tokens: one tenant, scopes, 1–365 days, stored as SHA-256, no account or member changes | opngw | ADR-0034 |
| API keys of tenants stored as SHA-256 of a 256-bit secret; rotation with overlap; revocation | opngw | ADR-0011 |
| Origin checks against cross-site requests and WebSocket hijacking; strict Content Security Policy in both consoles | opngw | ADR-0009, ADR-0041 |
| Physical access to servers, operating system hardening, administrative access to hosts | Operator | – |

### Separation

| Measure | Provided by | Reference |
|---|---|---|
| Tenants: configuration, keys, logs, audit records and exports are separated per tenant and only visible to its members | opngw | PLAN §4 |
| Data regions: a pinned tenant is served only by gateways of its region, which keep its traffic records and security events; the control plane reads them on request and stores none | opngw | ADR-0042 |
| Platform administration on a separate console and listener, meant for a private network | opngw | ADR-0017 |

### Pseudonymization and data minimization

| Measure | Provided by | Reference |
|---|---|---|
| Traffic records hold no path, query, headers or bodies; client addresses are cut to the IPv4 /24 or IPv6 /48 network on the gateway | opngw | ADR-0036 |
| Security events hold no client address and no request content | opngw | ADR-0020 |
| Usage statistics count per credential id and day, never per address | opngw | ADR-0035 |
| The identity header for targets carries no e-mail address or name | opngw | ADR-0011 |

### Encryption

| Measure | Provided by | Reference |
|---|---|---|
| TLS 1.3 by default for clients (TLS 1.2 optional); mTLS between edges, gateways and the control plane with node identities from the internal PKI | opngw | ADR-0007, ADR-0012 |
| Secrets at rest (private keys, introspection secrets, webhook keys, OTLP tokens) sealed with AES-256-GCM under the vault master key | opngw | ADR-0012, ADR-0040 |
| Encryption of disks and backups holding the database | Operator | – |

## 2. Integrity

| Measure | Provided by | Reference |
|---|---|---|
| Every change in the control plane is recorded with actor, before and after, in a hash chain | opngw | PLAN §5.10 |
| The chain's end is signed every ten minutes with a key outside the database; exports are verifiable offline (`opngw audit verify`) | opngw | ADR-0037 |
| Configuration snapshots are signed (Ed25519) and verified by every node before use; deployments are versioned with rollback | opngw | ADR-0010 |
| Log exports to webhooks are signed (HMAC-SHA-256); syslog and OTLP over TLS | opngw | ADR-0040 |
| Supply chain: dependencies checked with `cargo deny` and `cargo audit`, fuzzing of parsers, signed container images with SBOM | opngw | ADR-0004, `scripts/check.sh` |

## 3. Availability and resilience

| Measure | Provided by | Reference |
|---|---|---|
| Several edges and gateways per region; health checks, circuit breakers, retries, slow start | opngw | ADR-0024, ADR-0029 |
| Gateways keep serving with their last verified configuration when the control plane is unreachable | opngw | ADR-0010 |
| Rate limits, quotas, connection limits, WAF and bot detection against overload and attacks | opngw | ADR-0015, ADR-0020, ADR-0021 |
| Backups of the control plane (database, `signing_key`, vault master key) and restore tests | Operator | – |
| Highly available control plane | planned (M6) | ROADMAP |

## 4. Storage limitation and data subject rights

| Measure | Provided by | Reference |
|---|---|---|
| Retention per tenant (traffic log 14, security events 90, usage 90 days by default); hourly deletion, each deletion recorded in the audit log | opngw | ADR-0038 |
| Export of all data about an account; erasure of accounts; erasure of what was recorded for an API key | opngw | ADR-0039 |
| Retention of the audit log | Operator (keeps it as evidence; PLAN §8.2 proposes one year) | – |

## 5. Procedures for regular review

| Measure | Provided by | Reference |
|---|---|---|
| Every change passes formatting, linting, tests, fuzzing, license and advisory checks and a secret scan before it is merged | opngw project | `scripts/check.sh` |
| Vulnerability reports through GitHub Private Vulnerability Reporting | opngw project | `SECURITY.md` |
| Review of members, roles, tokens and log export destinations; review of audit exports | Operator | – |
| Updates of opngw within the supported versions | Operator | `SECURITY.md` |
