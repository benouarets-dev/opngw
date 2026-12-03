# ISO/IEC 27001, NIS2 and EU Cyber Resilience Act (CRA) mapping

opngw does not make an organization compliant on its own; it supplies technical controls,
documentation, and verifiable evidence for these requirements (PLAN §8.3). Items marked *planned*
are tracked on the [roadmap](../../ROADMAP.md).

## ISO/IEC 27001:2022 Annex A and NIS2 (EU 2022/2555)

| Topic | ISO 27001:2022 Annex A | NIS2 Art. 21 | opngw |
|---|---|---|---|
| Access control & identity | 5.15, 5.16, 5.18, 8.5 | (2) i, j | RBAC with organization and tenant roles, phishing-resistant passkeys (WebAuthn UV = MFA), OIDC and SAML 2.0 single sign-on, roles by group, SCIM 2.0 provisioning and deprovisioning, scoped management tokens (`opngw_pat_*`), user directories with passkeys/TOTP/directory-wide MFA and external OIDC federation |
| Cryptography & PKI | 8.24 | (2) h | Internal PKI with offline root CA, CRL & OCSP, TLS 1.3 by default, mTLS between edges/gateways/targets, automated ACME (HTTP-01, TLS-ALPN-01, DNS-01) and internal ACME server, sealed secrets (AES-256-GCM), Ed25519-signed snapshots and identity headers |
| Logging, monitoring & audit | 8.15, 8.16 | (2) b | Hash-chained audit log with Ed25519-signed checkpoints and offline verification (`opngw audit verify`), pseudonymized traffic log, security events, real-time WebSocket metrics, SIEM export (signed webhook, syslog/TLS, OTLP/HTTPS), regional log pinning |
| Configuration & change management | 8.9, 8.32 | (2) e | Draft/deploy workflow, signed versioned deployments, staged canary rollout by region with automatic halt on NACK, instant rollback, declarative GitOps configuration (`opngw config apply`) |
| Network & application security | 8.20, 8.21, 8.22, 8.26 | (2) a, e | Default-deny routing, WAF (managed ruleset, custom expressions, OpenAPI positive validation, exceptions), rate limiting, central quotas, bot detection & PoW challenge, spam heuristics, separate platform API on private network |
| Incident handling | 5.24–5.28 | (2) b, Art. 23 | Security events, traffic log, real-time dashboards, SIEM export, verifiable audit export; dedicated 24 h / 72 h incident notification export *planned* |
| Business continuity & resilience | 5.29, 5.30, 8.13, 8.14 | (2) c | Multiple edges and gateways per region, health checks with hysteresis, circuit breakers & retries, static stability during control plane outages, documented and tested SQLite backup/restore and upgrade procedures; HA control plane (PostgreSQL) *planned* (M6) |
| Supply chain & secure development | 5.19–5.22, 8.25, 8.28 | (2) d | `unsafe_code = "forbid"`, `cargo deny`, `cargo audit`, secret scanning (`gitleaks`), continuous parser fuzzing (9 targets), reproducible signed releases (`scripts/release.sh`), signed distroless container images with SBOM and provenance |
| Privacy & data protection | 5.34, 8.10, 8.11 | – | Data minimization, IP pseudonymization on the gateway (`/24`, `/48`), configurable per-tenant retention with audited deletion jobs, GDPR Art. 15/17 export and erasure for admins, API keys, and directory users, data region pinning |

## EU Cyber Resilience Act (Regulation (EU) 2024/2847)

The CRA applies to products with digital elements placed on the EU market. Below is how opngw maps
to the essential cybersecurity requirements (Annex I, Part I), vulnerability handling requirements
(Annex I, Part II), and manufacturer obligations (Art. 13–14).

### Annex I, Part I – Security by design and by default

| CRA Annex I, Part I requirement | opngw control & evidence |
|---|---|
| **(1) Appropriate level of cybersecurity based on risks** | Complete STRIDE threat model ([threat-model.md](../security/threat-model.md)), memory-safe Rust (`unsafe_code = "forbid"`), strict parser fuzzing across 9 attack-surface parsers (`fuzz/`). |
| **(2a) No known exploitable vulnerabilities at release** | `scripts/check.sh` and `scripts/release.sh` enforce `cargo audit --deny warnings`, `cargo deny --locked check`, and reviewed [advisory-exceptions.md](../security/advisory-exceptions.md). |
| **(2b) Secure by default configuration** | Default-deny routes (no unauthenticated route without explicit `public`), TLS 1.3 only by default, plain HTTP listeners rejected outside loopback, WAF/limits enabled by default, passkey-only admin authentication with user verification, hardened systemd units and distroless non-root containers. |
| **(2c) Security updates (automated or clear operator notification)** | Reproducible versioned releases with SHA-256 sums and signatures (`scripts/release.sh`), backward-compatible automated database migrations on startup, documented upgrade and rollback runbook ([operator documentation](https://developers.opngw.com/operators)). |
| **(2d) Protection from unauthorized access** | Passkey MFA, OIDC/SAML SSO, RBAC, surface-bound sessions, CSRF/CSP guards, mTLS between all cluster nodes, scoped short-lived tokens, default-deny API gateway rules. |
| **(2e) Confidentiality of stored, transmitted, and processed data** | TLS 1.3 / mTLS everywhere in transit; AES-256-GCM vault sealing for keys, secrets, and tokens at rest; SHA-256 hashing of API keys, sessions, and tokens; Argon2id for directory user passwords. |
| **(2f) Integrity of stored, transmitted, and processed data** | Ed25519-signed configuration snapshots and identity headers, SHA-256 hash-chained audit log with Ed25519 checkpoints (`opngw audit verify`), HMAC-signed webhook exports, strict XML signature verification (`opngw-saml`). |
| **(2g) Data minimization** | Gateway pseudonymizes client IPs (`/24`, `/48`) before logging; traffic and security logs omit request payloads; identity headers exclude e-mail/display names. |
| **(2h) Availability and resilience against DoS** | Connection limits (global and per-IP/64), header/body/HTTP2 limits, sliding-window and regional rate limits, central quotas, bot scoring and PoW challenge, static stability when control plane is unavailable. |
| **(2i) Minimize negative impact on other devices/networks** | Bounded upstream connection pools, circuit breakers, retry budgets, SSRF protections (allowlisted DNS webhooks and OIDC upstream hosts, TLS enforcement on log exports). |
| **(2j) Limit attack surfaces** | Separate platform API listener for private networks, no `/api` proxy in consoles, minimal distroless runtime images with no shell, explicit listener opt-in for HTTP-01/login/sync. |
| **(2k) Mitigate exploitation impact** | Non-root execution, `cap_drop: ALL`, `read_only` filesystems, systemd sandboxing, offline root CA option, tenant and region isolation. |
| **(2l) Security monitoring and recording** | Audit log, traffic log, WAF security events, Prometheus metrics, real-time WebSocket dashboards, SIEM export (webhook, syslog, OTLP). |
| **(2m) Secure data removal and portability** | GDPR Art. 15/17 export and erasure endpoints for admins, API keys, and directory users; configurable retention with audited deletion; offline root key deletion when moved offline. |

### Annex I, Part II – Vulnerability handling & Art. 13–14 obligations

| CRA requirement | opngw process & artifact |
|---|---|
| **Annex I Part II (1) – Software Bill of Materials (SBOM)** | Container builds generate SPDX/SBOM and SLSA provenance attestations (`scripts/images.sh`); binary releases emit a machine-readable CycloneDX/Cargo metadata SBOM alongside `SHA256SUMS` (`scripts/release.sh`). |
| **Annex I Part II (2, 4, 8) – Remediate vulnerabilities and distribute security updates promptly and securely** | Security fixes are distributed as signed, reproducible releases with verified SHA-256 manifests and container image digests signed via `cosign`. |
| **Annex I Part II (3) – Regular security testing and review** | Mandatory local quality/security gate (`scripts/check.sh`) with unit/integration/chaos tests, fuzzing, dependency audit, and secret scan; external penetration test planned prior to 1.0 GA. |
| **Annex I Part II (5, 6) – Coordinated vulnerability disclosure policy & contact** | Documented in [SECURITY.md](../../SECURITY.md) using GitHub Private Vulnerability Reporting, with response SLAs (3 business days acknowledgement, 10 business days assessment, 90-day coordinated disclosure). |
| **Art. 13(8), Art. 13(18) – Support period & user instructions** | Defined upon release 1.0 in [SECURITY.md](../../SECURITY.md); full installation, hardening, backup/restore, and upgrade instructions in the [operator documentation](https://developers.opngw.com/operators). |
| **Art. 14 – Reporting of actively exploited vulnerabilities & severe incidents** | Operator incident detection via SIEM exports and audit logs; maintainer reporting workflow follows CRA 24 h early warning / 72 h notification timelines once release 1.0 enters active support. |
