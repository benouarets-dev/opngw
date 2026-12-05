# Threat model v1.0 (STRIDE)

> As of: 2026-11-24 · Status: final for M10 (release 1.0 hardening) · Covers M0–M9 and M17.

## Scope

This threat model covers every component shipped in opngw 1.0:

- **Data plane:** `opngw-edge` (optional L7 edge tier) and `opngw-gateway` (routing, WAF, rate limiting, quotas, bot/spam protection, authentication, signed identity header, regional logs, gossip).
- **Control plane:** `opngw-control` (tenant management API, platform management API, login API, gRPC sync API, PKI/CA, ACME client and internal ACME server, SCIM 2.0 server, audit log, log export, live metrics).
- **Web surfaces:** `console/` (tenant console), `platform/` (operator console), `login/` (hosted sign-in pages for user directories).
- **CLI & tooling:** `opngw-cli` (`opngw config`, `opngw audit`; repository benouarets-dev/opngw-cli, Homebrew tap and install script), container images, packages, release artifacts.

Items deferred to post-1.0 milestones (PostgreSQL/HA control plane in M6, infrastructure providers in M15, application hosting in M18, data services in M19) are out of scope and noted under residual risks where relevant.

## Trust boundaries

1. **TB1 – Internet → Edge / Gateway:** untrusted HTTP/1.1, HTTP/2, WebSocket, gRPC clients, automated scanners, bots, and ACME HTTP-01/TLS-ALPN-01 validators.
2. **TB2 – External Load Balancer → Gateway (optional):** TCP + PROXY protocol v2 or trusted HTTP reverse proxy headers (`X-Forwarded-*`).
3. **TB3 – Edge ↔ Gateway & Gateway ↔ Gateway (region):** mTLS with SPIFFE-style node certificates from the internal infrastructure CA; regional gossip over authenticated node links.
4. **TB4 – Gateway → Upstream Targets & Hosted Login:** mTLS with the tenant CA (or internal login upstream); application authorization trusts `X-Opngw-Identity` signed by the gateway.
5. **TB5 – Browser → Tenant Console / Platform Console / Hosted Login:** untrusted browser environment, BFF pattern (Next.js Server Components + Server Actions), separate origins and surface-bound sessions.
6. **TB6 – Consoles / CLI → Management APIs:** authenticated requests over loopback or TLS (`[listener]`, `[platform]`, `[login]`), session cookies or scoped management tokens (`opngw_pat_*`).
7. **TB7 – Nodes → Sync API:** gRPC over TLS 1.3 only, node bearer token + pinned control plane Ed25519 signing key + mTLS node certificates, bi-directional regional log query stream.
8. **TB8 – Control Plane ↔ External Systems:** external OIDC/SAML identity providers, incoming SCIM 2.0 provisioning clients, external ACME CAs, DNS-01 webhook/Cloudflare APIs, SMTP servers, and SIEM log export targets (webhook, syslog/TLS, OTLP/HTTPS).
9. **TB9 – Control Plane → Local Persistence & Secrets:** SQLite database (WAL mode), snapshot signing key (`signing_key`, mode `0600`), PKI vault master key (`pki.master_key`, mode `0600`), offline root export.

## Component data-flow diagrams

### Data plane & edge traffic flow

```mermaid
flowchart LR
    Client["Internet Client"] -->|"TLS 1.3 / HTTP(S)<br>(TB1)"| Edge["opngw-edge<br>(optional)"]
    Client -->|"PROXY v2 / TLS 1.3<br>(TB1/TB2)"| GW["opngw-gateway"]
    Edge -->|"mTLS node cert<br>(TB3)"| GW
    GW <-->|"Regional gossip<br>rate limits (TB3)"| GW2["Peer Gateway<br>(same region)"]
    GW -->|"mTLS + X-Opngw-Identity<br>(TB4)"| Target["Upstream API Target"]
    GW -->|"System route<br>(TB4)"| Login["Hosted Login App<br>(login/)"]
    GW -->|"Regional logs<br>local JSONL"| Disk[("Local State Dir<br>snapshot, keys, logs")]
```

### Control plane, consoles & sync flow

```mermaid
flowchart LR
    Admin["Tenant Admin<br>(Browser)"] -->|"HTTPS + __Host- cookie<br>(TB5)"| Console["Tenant Console<br>(console/)"]
    Op["Platform Operator<br>(Private Net/VPN)"] -->|"HTTPS + __Host- cookie<br>(TB5)"| Platform["Platform Console<br>(platform/)"]
    CLI["Operator / CI<br>(opngw-cli)"] -->|"HTTPS + opngw_pat_*<br>(TB6)"| CP["opngw-control"]
    Console -->|"BFF Server Actions<br>(TB6)"| CP
    Platform -->|"BFF Server Actions<br>(TB6)"| CP
    CP -->|"SQLite WAL + Vault<br>(TB9)"| DB[("control.db +<br>signing & vault keys")]
    CP <-->|"gRPC TLS 1.3 Sync<br>signed snapshots, events,<br>regional queries (TB7)"| Nodes["Edges & Gateways"]
    CP -->|"HMAC webhook / TLS syslog /<br>OTLP (TB8)"| SIEM["External SIEM"]
```

### Identity, directory & PKI flow

```mermaid
flowchart LR
    EndUser["Application End User"] -->|"HTTPS custom domain<br>(TB1)"| GW["opngw-gateway"]
    GW --> Login["Hosted Login App"]
    Login -->|"Login API (TB6)"| CP["opngw-control"]
    CP <-->|"OIDC + PKCE + Nonce<br>(TB8)"| ExtIdP["External OIDC / SAML IdP"]
    CP -->|"TLS / STARTTLS<br>(TB8)"| SMTP["SMTP Server"]
    SCIM["Customer IdP<br>(SCIM 2.0)"] -->|"HTTPS Bearer<br>(TB8)"| CP
    CP <-->|"ACME HTTP-01 /<br>TLS-ALPN-01 / DNS-01 (TB8)"| ACME["Public ACME CA"]
    Target["Upstream Target"] -->|"Internal ACME + EAB<br>(TB4)"| CP
```

## Threats and mitigations (STRIDE)

### Data plane, edge & WAF

| STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|
| Spoofing | Client forges `X-Opngw-Identity` or internal headers | Every `x-opngw-*`, `Forwarded`, and hop-by-hop header is stripped at the gateway before authentication; `X-Opngw-Identity` is freshly signed (JWS EdDSA, 60 s TTL, `aud` = pool ID) with a per-node key verified via `/.well-known/opngw/jwks.json` | `opngw-gateway/tests/gateway.rs`, `opngw-identity` |
| Spoofing | Client spoofs `X-Forwarded-For` or PROXY protocol v2 headers | Forwarded headers are only trusted from configured `trusted_proxies` CIDRs; PROXY protocol v2 is explicit per listener and rejected from untrusted peers | `opngw-proxy/src/forwarded.rs`, `gateway.rs` |
| Tampering | Path traversal / route confusion (`..`, encoded `/`, `\`, NUL) bypasses route auth | Router rejects dot segments and encoded `/`, `.`, `\`, NUL (`is_safe_path`) before route matching; firewall rules and WAF exceptions evaluate paths normalized without the API version segment | `router` fuzz target, `opngw-proxy/src/router.rs`, `sync.rs` |
| Tampering | Request smuggling or oversized headers/bodies bypass WAF inspection | Strict hyper HTTP/1.1 & HTTP/2 parser, explicit header/body size limits (global and per-route `max_body_bytes`), streamed `Limited` body enforcement → `413`, protocol violation rules in WAF | `gateway.rs`, `waf` fuzz target |
| Denial of service | ReDoS or CPU/memory exhaustion in WAF or expression engine | Linear-time Rust regex engine (no backtracking), typed compiled expression language (`opngw-waf`), strict per-request inspection budget (256 KiB, 512 parameters), bounded OpenAPI arena | `expr`, `waf`, `openapi` fuzz targets |
| Denial of service | Volumetric flood, Slowloris, HTTP/2 rapid reset, connection exhaustion | Global and per-IP/64 connection semaphores (`max_connections_per_ip`), handshake & header read timeouts, HTTP/2 stream/window/header limits, sliding-window rate limits, distributed regional rate limits, central quotas, bot scoring & PoW challenge, spam heuristics | `gateway.rs`, `sync.rs`, `tls` fuzz target |
| Elevation of privilege | Route accidentally exposed without authentication | Default-deny: every route must declare `public`, `api_key`, or `oauth` (with scopes/permissions/organization); missing access rules are rejected at config load, save, and deploy | `opngw-core::auth::validate_access`, `gateway.rs` |
| Information disclosure | TLS downgrade or weak cipher negotiation | TLS 1.3 only by default (rustls/ring); TLS 1.2 is opt-in; internal sync API and mTLS enforce TLS 1.3 strictly | `gateway.rs`, `opngw-proxy/src/server.rs` |
| Information disclosure | Sensitive request data or raw client IPs leaked in logs | Access and traffic logs omit paths, queries, headers, and bodies; client IPs are pseudonymized on the gateway (`/24` IPv4, `/48` IPv6); security events store no client IP or request payload | `sync.rs`, ADR-0036 |
| Information disclosure | Region-pinned tenant traffic or logs leave their data region | Edge routes pinned hosts strictly to their region (`503` if none healthy); gateways reject misdirected pinned requests with `421` before recording; pinned logs remain on regional gateways and are queried/exported on demand without central storage | `pinned_tenants_are_served_in_their_region_only` |
| Denial of service | Control plane outage stops API traffic | Static stability: gateways and edges persist the last verified signed snapshot to `state_dir`, restore it across restarts, and keep serving while the control plane is down | `sync.rs`, chaos tests |

### Control plane, consoles & BFF (D13 assessment)

The consoles (`console/`, `platform/`) and hosted sign-in app (`login/`) use a **server-first BFF architecture** (ADR-0009, ADR-0017, ADR-0048):

- **No browser access to management APIs:** There is no `/api` proxy rewrite. Next.js Server Components read through server-only clients (`lib/control.ts`) and mutations execute via Next.js Server Actions. The control plane refuses non-loopback plain HTTP listeners.
- **XSS mitigation:** Server rendering minimizes client JS; `proxy.ts` generates a cryptographic per-request nonce and sets a strict `Content-Security-Policy` (`script-src 'self' 'nonce-…'`, no `unsafe-inline` scripts, no external script origins). Session cookies are `HttpOnly` so script execution cannot exfiltrate tokens.
- **CSRF mitigation:** Triple defense — `__Host-` cookies use `SameSite=Strict`, Next.js Server Actions verify `Origin`/`Host`, and `opngw-control` enforces an `Origin` header guard on all state-changing requests and WebSocket upgrades (excluding explicitly authenticated machine endpoints like ACME/SCIM/management tokens).
- **Session fixation & surface separation:** Sessions are 256-bit random tokens stored only as SHA-256 hashes, freshly issued on every sign-in, bound to their surface (`tenant` vs. `platform`, ADR-0017), and enforced with both idle and absolute timeouts plus per-session listing and global revocation.

| STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|
| Spoofing | Phishing of console administrator credentials | Passkeys only (origin-bound WebAuthn, user verification required = phishing-resistant MFA); no admin passwords | `opngw-control/src/auth.rs`, walkthrough |
| Spoofing | Session theft or cross-surface reuse | 256-bit token (SHA-256 stored), `__Host-` cookie (`HttpOnly; Secure; SameSite=Strict`), surface-bound sessions, separate platform listener meant for private VPN | `tests/api.rs`, ADR-0017 |
| Spoofing | Guessing admin recovery codes | 80-bit single-use codes stored as SHA-256, every redemption audited | `tests/api.rs`, ADR-0009 |
| Elevation of privilege | Hijacking a fresh installation before first admin setup | One-time setup token logged only once, when it is created (only its SHA-256 is stored; it survives restarts until the first admin exists, `opngw-control setup-token --rotate` on the host replaces it); setup succeeds only while `user_count == 0` inside a single transaction, on the platform surface only | `tests/api.rs`, `server.rs`, `store/sqlite.rs` |
| Elevation of privilege | Privilege escalation via organization/tenant roles or management tokens | Explicit permission checks per scope, only org owners grant/revoke owner, last owner & self-demotion protected, invisible resources return `404`; `opngw_pat_*` tokens are tenant-scoped, max 365 days, and cannot alter members/accounts | `tests/api.rs`, ADR-0034 |
| Tampering | Manipulated configuration snapshot or delta in transit or on disk | Control plane signs the canonical snapshot bytes with Ed25519 (`signing_key`); nodes verify the signature against the pinned public key before activation and on disk restore | `sync.rs`, ADR-0010 |
| Tampering / Repudiation | Audit log altered or admin denies a change | Every mutation writes an audit entry (actor, before/after, timestamp) in the same DB transaction into a SHA-256 hash chain; signed checkpoints every 10 min with a key outside the DB; offline verification via `opngw audit verify` | `opngw-core::audit`, `tests/api.rs`, ADR-0037 |
| Information disclosure | Tenant reads or alters another tenant's configuration, keys, or logs | Strict tenant scoping on every query, sync projection, and regional query; cross-tenant isolation tests across APIs, SCIM, and realms | `tests/api.rs`, `tests/realms/` |
| Denial of service | Flooding unauthenticated WebAuthn ceremony endpoints | In-memory pending ceremonies bounded (`10,000` entries, 5 min TTL), `64 KiB` request body limit | `opngw-control/src/auth.rs` |
| Information disclosure | SSRF via log export destinations or ACME DNS webhooks | Log exports require TLS for non-local endpoints and validate target URLs; DNS-01 webhooks are disabled unless URL prefixes are explicitly allowlisted in `[acme] dns_webhooks` | `export.rs`, `dns.rs`, `config.rs` |

### PKI, mTLS & ACME

| STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|
| Elevation of privilege | Compromised CA private keys | CA keys sealed at rest with AES-256-GCM (record ID as AAD) under `pki.master_key` (`0600`); root CA can be exported to PKCS#12 and taken offline (private key deleted from DB, 1-year root CRL issued); separate infrastructure and tenant intermediates; leaf keys are never stored | `opngw-pki`, `tests/api.rs`, ADR-0012 |
| Spoofing | Rogue node joins the cluster | Setup keys bound to node role, region, TTL, and usage count; optional manual approval; joined nodes obtain short-lived SPIFFE node certificates via CSR and rotate tokens without gaps | `sync.rs`, ADR-0023 |
| Spoofing | Compromised target obtains a certificate for another host via internal ACME | EAB credentials per tenant (sealed), orders restricted strictly to hostnames/IPs configured in the tenant's pools, 30-day leaf validity, all issuances audited | `acme_server.rs`, `tests/api.rs`, ADR-0014 |
| Tampering | Revoked certificate still accepted | Public CRL per CA and OCSP responder signed by the issuing CA (POST/GET), fuzzed DER/OCSP parser | `ocsp` fuzz target, `opngw-pki` |

### Enterprise identity (M9) & user directories (M17)

| STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|
| Spoofing | Forged SAML 2.0 assertion (XML signature wrapping, downgrade, replay) | Own strict Rust verifier (`opngw-saml`) with zero C/OpenSSL dependencies: parses only signed byte ranges, pinned IdP certificates, single-use `InResponseTo` tracking, strict audience/time checks | `opngw-saml`, `saml` fuzz target, ADR-0047 |
| Elevation of privilege | SCIM token or IdP of one tenant modifies accounts of another | Verified domains (DNS TXT), binding to the tenant's own IdP, SCIM endpoints strictly scoped to `/scim/v2/{tenant}`; deactivated users are rejected at sign-in and sessions revoked | `tests/api.rs`, ADR-0043, ADR-0046 |
| Spoofing | Password guessing and account enumeration on hosted sign-in pages | Passkeys first, Argon2id hashing, per-account lockout, per-address rate limits, constant-response behavior on sign-up/password-reset with deferred mail work (1 mail per 5 min) | `tests/realms/mail.rs`, ADR-0048, ADR-0049 |
| Spoofing | Account takeover via mailed links or external OIDC federation | Mailed tokens are hashed, single-use, short-lived, confirmed via POST button, and preserve enrolled 2FA; external OIDC requires allowlisted upstream hosts (`oidc_upstream_hosts`), PKCE + nonce verification, and explicitly verified e-mail for new accounts; directory-wide `require_mfa` enforced at sign-in, code exchange, and refresh | `tests/realms/federation.rs`, `tests/realms/mail.rs` |
| Spoofing | Stolen OAuth authorization code or refresh token | PKCE S256 required, single-use browser-bound codes, exact redirect URI matching, refresh token rotation with reuse detection (30 s grace for confidential clients) | `tests/realms/`, ADR-0048 |
| Spoofing | Tenant claims a foreign sign-in domain | DNS TXT ownership proof required before serving (except explicit dev `allow_localhost`), domain globally unique, tenant routes blocked on sign-in hosts | `tests/realms/`, ADR-0048 |
| Tampering | Malicious branding injects scripts or external assets into hosted login | Branding accepts structured data only (validated colors, plain text, raster images — no SVG/CSS/HTML); strict nonce CSP without external sources | `realm/brand.rs`, `login/proxy.ts` |
| Elevation of privilege | Stolen application `people:*` token or member escalates privileges | `people:read`/`people:manage` tokens cannot issue recovery links, strip 2FA, or alter role definitions; staff roles managed by tenant admins only; organization memberships re-checked on every token/refresh | `tests/realms/org.rs`, `tests/realms/people.rs`, ADR-0050, ADR-0051 |

### Supply chain & runtime hardening

| STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|
| Tampering / Elevation | Memory corruption or vulnerable/malicious dependencies | `unsafe_code = "forbid"` across the workspace; `cargo deny` (licenses, bans, sources), `cargo audit --deny warnings`, pinned lockfiles (`Cargo.lock`, `pnpm-lock.yaml`), explicit `advisory-exceptions.md`, `gitleaks` secret scan, continuous parser fuzzing (9 libFuzzer targets) | `scripts/check.sh` |
| Elevation of privilege | Container or service escape on host | Distroless non-root read-only containers (`cap_drop: ALL`, `no-new-privileges`); hardened systemd units (`DynamicUser`/dedicated `opngw` user, `ProtectSystem=strict`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, syscall filters) | `deploy/docker/`, `deploy/systemd/` |
| Tampering | Compromised release artifact | Reproducible builds via `scripts/release.sh`, SHA-256 manifests, CycloneDX/SPDX SBOMs, cryptographic signatures (cosign / minisign) | `scripts/release.sh`, `scripts/images.sh` |

## Residual risks & operator responsibilities

1. **Console sign-in start e-mail check:** Admin sign-in on `console/` and `platform/` looks up passkeys by e-mail address, so an unknown e-mail fails before the WebAuthn prompt. Mitigated operationally by keeping `platform/` on a private VPN (ADR-0017) and placing rate limits in front of the tenant console; discoverable (resident) passkeys remain a future enhancement.
2. **Single control plane availability (pre-M6 HA):** Until PostgreSQL and multi-instance control plane support land in M6, a control plane host outage halts configuration deployments, ACME renewals, and new end-user logins, while gateways continue serving existing API traffic via static stability. Operators must maintain tested automated backups of `control.db`, `signing_key`, and `pki.master_key`.
3. **Host security & backup encryption:** opngw seals secrets inside the database with `pki.master_key`, but disk encryption, host OS patching, key file backups, and private network isolation of `platform/` and admin endpoints (`:9090`/`:9091`) remain the operator's responsibility.
4. **External penetration test:** Independent third-party testing against a realistic deployment is scheduled before declaring release 1.0 GA (see `ROADMAP.md` M10).
