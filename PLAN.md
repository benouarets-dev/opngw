# opngw – Project Plan

> Status: **M0 – Foundation (done)** · As of: 2026-11-22 · License: AGPL-3.0-only
>
> This document is the shared working basis. Decisions are recorded in §10; open items carry an ID
> (`D…`) so they can be referenced in issues and ADRs.

---

## Contents

1. [Vision & Goals](#1-vision--goals)
2. [Key Decisions](#2-key-decisions)
3. [Architecture](#3-architecture)
4. [Console (Management)](#4-console-management)
5. [Gateway (Data Plane)](#5-gateway-data-plane)
6. [Cluster, Sync & Provisioning](#6-cluster-sync--provisioning)
7. [PKI, mTLS & ACME](#7-pki-mtls--acme)
8. [Security, GDPR, ISO 27001 & NIS2](#8-security-gdpr-iso-27001--nis2)
9. [Additional Features (Proposals)](#9-additional-features-proposals)
10. [Open Decisions](#10-open-decisions)
11. [Milestones](#11-milestones)
12. [Repository Structure](#12-repository-structure)
13. [Quality Gates](#13-quality-gates)

---

## 1. Vision & Goals

opngw is a self-hostable, multi-tenant open-source API gateway focused on **security, privacy and simple
operations**. All network components are written in **Rust**.

**Goals**

- Secure by default: encrypted communication only, default-deny, short-lived certificates.
- GDPR (DSGVO) compliant out of the box: data minimization, automatic retention periods, pseudonymization.
- Supports operators with ISO 27001 and NIS2 (evidence, audit trail, change management).
- Horizontally scalable via Docker; new nodes join on their own using a setup key.
- Modern, clear console for organizations, tenants and users.

**Non-goals (for now)**

- No full service mesh (sidecars, east-west traffic between targets).
- No Kubernetes operator in 1.0: the focus is a single binary / system service and standalone Docker;
  Kubernetes (Helm chart, later an operator) follows in M16 (§6.3, §6.8).
- No general-purpose identity platform in 1.0. The optional **user directory** for application end
  users (§5.11, M17, ADR-0048) is not one: it serves the applications of a tenant only. Tokens of existing
  providers are validated as well.

---

## 2. Key Decisions

| Area | Decision |
|---|---|
| Network components, control plane, CLI | **Rust** (tokio, rustls) |
| Console | **Next.js + TypeScript**, shadcn/ui, Tailwind (`console/` tenant, `platform/` platform console) |
| Control plane database | **SQLite first, PostgreSQL** from the HA milestone (M6) |
| Deployment | **Docker** images for all components |
| License | **AGPL-3.0-only** |
| CI | **No CI in the repository** – all gates run locally via `scripts/check.sh` |
| Local tooling | Homebrew |

---

## 3. Architecture

### 3.1 Components

| Component | Language | Responsibility |
|---|---|---|
| `opngw-edge` | Rust | Load balancer. Reachable via DNS round robin, distributes traffic round robin to the responsible gateway nodes. |
| `opngw-gateway` | Rust | Data plane: routing, auth, rate limiting, bot/spam/SQLi protection, header signing, forwarding to targets. |
| `opngw-control` | Rust (axum, tonic) | Control plane: management API, central sync API for all nodes (§3.5), provisioning, audit log. |
| `console` / `platform` | Next.js | Tenant console (public) and platform console (private network only, e.g. Netbird) – two separately deployable apps (ADR-0017). |
| `opngw-agent` | Rust | Agent on remote containerd hosts: connects outbound to the control plane and runs node containers with a restricted operation set (§6.6, M15); on deployment nodes also the containers of hosted applications (§6.9, M18). |
| `opngw-pki` | Rust | Own CA: root, intermediates, issuance, revocation (CRL/OCSP), ACME client and internal ACME server. |
| `opngw-cli` | Rust | CLI for operations and automation (`opngw node join`, `opngw config apply`, …); own repository [opngw-cli](https://github.com/benouarets-dev/opngw-cli) since ADR-0089 step 3. |
| `console` | Next.js | Management UI, talks exclusively to the control API. |

### 3.2 Overview

```mermaid
flowchart TB
    client["Clients / Bots"] -->|"DNS Round Robin"| dns[("DNS")]
    dns --> lb1 & lb2 & lb3

    subgraph edge["Load balancer cluster (synchronized)"]
        lb1["opngw-edge 1"]
        lb2["opngw-edge 2"]
        lb3["opngw-edge 3"]
    end

    subgraph regA["Region eu-central"]
        gwa1["opngw-gateway A1"]
        gwa2["opngw-gateway A2"]
        gwa1 <-.->|"Gossip / Sync"| gwa2
    end

    subgraph regB["Region eu-west"]
        gwb1["opngw-gateway B1"]
        gwb2["opngw-gateway B2"]
        gwb1 <-.->|"Gossip / Sync"| gwb2
    end

    lb1 & lb2 & lb3 -->|"mTLS, Round Robin"| gwa1 & gwa2
    lb1 & lb2 & lb3 -->|"mTLS, Round Robin"| gwb1 & gwb2

    subgraph targets["Targets (Upstreams)"]
        t1["Target #1 – /auth"]
        t2["Target #2 – /users"]
        t3["Target #3 – /orders"]
    end

    gwa1 & gwa2 -->|"mTLS, Round Robin"| t1 & t2
    gwb1 & gwb2 -->|"mTLS, Round Robin"| t3

    subgraph cp["Control Plane"]
        console["Console (Next.js)"]
        api["opngw-control"]
        pki["opngw-pki"]
        db[("SQLite → PostgreSQL")]
        logs[("Log / audit storage")]
        console -->|"HTTPS"| api
        api --> db
        api --> pki
    end

    api -.->|"Sync API (gRPC over mTLS)"| edge
    api -.->|"Sync API (gRPC over mTLS)"| regA
    api -.->|"Sync API (gRPC over mTLS)"| regB
    regA & regB -.->|"Logs & metrics (mTLS)"| logs
```

### 3.3 Principles

- **Control plane ≠ data plane:** gateways keep working with the last valid configuration snapshot if
  the control plane fails (static stability).
- **Versioned configuration:** every change produces an immutable, signed snapshot
  (rollback, diff, audit).
- **Push instead of poll:** edge and gateways hold a gRPC stream to the central sync API (§3.5);
  updates are applied incrementally and atomically.
- **Default-deny:** a route without explicit auth configuration is unreachable; "public" must be set
  explicitly.

### 3.4 Database: SQLite → PostgreSQL

- **Up to M5: SQLite only** (WAL mode, a single control plane instance). It is simple to operate and
  sufficient for development and small installations. Gateways keep running even if the control plane
  fails (§3.3).
- **From M6: PostgreSQL** as a second backend for a highly available control plane with multiple
  instances. SQLite remains supported for single-node installations.
- To keep the switch cheap, the following applies from day one:
  - Access only through a repository layer (traits) in `opngw-control`; no SQL in business logic.
  - `sqlx` with separate, versioned migrations per backend (`migrations/sqlite`, `migrations/postgres`).
  - Portable SQL features only: IDs as UUIDv7 (text/`uuid`), timestamps in UTC, JSON only where both
    backends support it, no reliance on SQLite's loose typing.
  - From M6, the tests in `scripts/check.sh` run against both backends (PostgreSQL via Docker).
- Migrating existing installations: `opngw db migrate --from sqlite://… --to postgres://…`
  (export, checksum comparison, cut-over).
- Backups: SQLite via the online backup API, PostgreSQL via `pg_dump`/WAL archiving, both encrypted.

### 3.5 Central Sync API

`opngw-control` is the **single source of truth**. A central sync API keeps all network components
(`opngw-edge`, `opngw-gateway`) continuously up to date. Nodes never access the database directly.

**Two interfaces, one dataset**

| API | Consumers | Protocol | Auth |
|---|---|---|---|
| Management API | Console, CLI, Terraform, automation | REST/JSON (OpenAPI 3.1) over HTTPS | Session, API token |
| Sync API | Edge and gateway nodes | gRPC streaming over mTLS (`opngw-proto`) | Node certificate (§6.5) |

**What gets distributed**

- Routes, APIs, versions, target pools, health check settings
- Auth configuration: JWKS sources of directories, hashed API keys, scopes
- Protection policies: rate limits, quotas, bot/WAF rules, IP lists
- Certificates and private keys (encrypted for the respective node), trust anchors, CRLs
- Signing keys for the identity header, revocation lists (revoked keys, tokens, nodes)
- Cluster topology: regions, gateways per region, responsibilities

Each node receives only what it needs (**scoping** by role, region and tenant). A gateway in `eu-west`
does not see the configuration of tenants that run only in `eu-central`.

**Flow**

```mermaid
sequenceDiagram
    autonumber
    participant Admin as Console / CLI
    participant MAPI as Management API
    participant CP as opngw-control
    participant SAPI as Sync API
    participant Node as Edge / Gateway

    Node->>SAPI: Subscribe(node ID, last known version) over mTLS
    SAPI-->>Node: Delta since that version (or full snapshot)
    Node->>Node: verify (signature, schema), activate atomically
    Node-->>SAPI: ACK(version, hash)
    Admin->>MAPI: Change route
    MAPI->>CP: validate, store, audit entry
    CP->>CP: create new signed snapshot (version n+1)
    CP->>SAPI: publish change
    SAPI-->>Node: Delta n → n+1
    Node->>Node: verify, activate atomically
    Node-->>SAPI: ACK(n+1) or NACK(error) → old version stays active
    SAPI-->>Admin: Rollout status (which node runs which version)
```

**Guarantees**

- **Real-time push:** changes usually reach all nodes within seconds, without polling.
- **Versioned and signed:** every configuration has a monotonic version and a control plane signature.
  Nodes only accept validly signed snapshots.
- **Atomic:** a node activates a version completely or not at all; in-flight requests finish with the
  old version.
- **Resumable:** after a disconnect, the node reports its last version and receives only the delta. If
  it is too old, it gets a full snapshot.
- **Self-check:** nodes report version + hash. Deviations (drift) are visible in the console and trigger
  a resync.
- **Static stability:** if the control plane fails, nodes keep working with the last valid snapshot
  (stored locally and encrypted, survives restarts).
- **Urgent changes first:** revocations (key revoked, node removed) are delivered before regular
  configuration changes.

**Rollout control**

- Rollout status in the console: version per node, pending ACKs, errors (NACK with reason).
- Optional **staged rollout** (one gateway/region first, then all) and automatic rollback if the error
  rate rises after a change.
- Nodes also report their **software version**; the console shows outdated nodes and compatibility
  between control plane and node (at least the current and the previous minor version are supported).

**High availability (from M6)**

- Multiple `opngw-control` instances behind a stable address; nodes connect to any instance and fail
  over automatically.
- Changes are propagated between instances via PostgreSQL (`LISTEN/NOTIFY` + version table), so every
  instance notifies its connected nodes immediately.
- With SQLite (up to M5) there is exactly one instance.

---

## 4. Console (Management)

### 4.1 Tenancy Model

- An **organization** owns multiple **tenants**.
- A **user** can be a member of multiple tenants (including across organizations), with one role per
  membership.
- **SSO** (SAML 2.0, OpenID Connect) is configured for the platform (platform admins) and per tenant;
  it can be enforced per user, for new members or for all members (§4.5).

```mermaid
erDiagram
    ORGANIZATION ||--o{ TENANT : owns
    ORGANIZATION ||--o{ SSO_CONNECTION : configures
    ORGANIZATION ||--o{ VERIFIED_DOMAIN : verifies
    ORGANIZATION ||--o{ ORG_MEMBERSHIP : has
    USER ||--o{ ORG_MEMBERSHIP : has
    USER ||--o{ TENANT_MEMBERSHIP : has
    TENANT ||--o{ TENANT_MEMBERSHIP : has
    TENANT ||--o{ API : contains
    TENANT ||--o{ API_KEY : owns
    TENANT ||--o{ CERTIFICATE : owns
    TENANT ||--o{ TARGET_POOL : owns
    API ||--o{ API_VERSION : has
    API_VERSION ||--o{ ROUTE : defines
    ROUTE }o--|| TARGET_POOL : "routes to"
    TARGET_POOL ||--o{ TARGET : contains
```

### 4.2 Roles (Proposal)

| Level | Roles |
|---|---|
| Organization | Owner, Admin, Billing/Compliance (read-only), Member |
| Tenant | Admin, Editor, Operator (deploy/rollback, no secrets), Viewer, Auditor (logs only) |
| Platform | Super admin (operator of the installation), break-glass account |

Rights are modeled as fine-grained permissions; roles are just bundles of them (custom roles later).
Org owners and admins are admins of every tenant of the organization. In the console, organization
roles and tenant access per member are set under Settings → Members, and tenant admins manage their
tenant's members under Manage → Members (they cannot change their own tenant role).

### 4.3 Sign-in & Identity

- Local accounts with **passkeys (WebAuthn)**, user verification required – a passkey is
  phishing-resistant MFA, so MFA holds for every account. **One-time recovery codes** (10 × 80 bit,
  hashed, audited) cover lost passkeys. TOTP is deliberately not offered: it would add a phishable
  factor without solving a problem passkeys leave open (decision 2026-11-22, ADR-0009).
- SSO via **SAML 2.0** (preferred) and **OIDC** – see §4.5 for the two levels, enforcement and the
  super admin rules; just-in-time provisioning, group→role mapping.
- **SCIM 2.0** for automatic user provisioning/deprovisioning (proposal, see §9).
- Email invitations, session management ("sign out everywhere"), sign-in history.
- **Persistent browser sessions:** "stay signed in" on trusted devices (long-lived, revocable, bound
  to the device's passkey or SSO session; idle and absolute limits configurable per organization),
  list of active sessions per user with revoke.
- Management API tokens (personal and service accounts) with scopes and expiry date. Personal
  tokens are implemented (ADR-0034): one tenant, scopes `config:read|write|deploy`, `audit:read`,
  1–365 days; service accounts follow.

### 4.4 Design

- **Two consoles (ADR-0017):** the public **tenant console** (`console/`) and the private
  **platform console** (`platform/`, reachable only via a private network such as Netbird) with
  setup, organizations, nodes, CA and platform admins. Node administration and gateway bootstrap
  are platform-only; tenant users manage APIs and service configuration without installation
  instructions or node-level details. Each talks to its own listener of opngw-control; sessions and
  platform rights are bound to the surface.

- Left **sidebar** (collapsible) with sections: Overview, APIs, Routes, Targets, Auth (API keys,
  directories), Security (rate limits, bot, WAF), Certificates, Cluster/Nodes, Logs, Audit, Settings.
- **Tenant switcher** at the top of the sidebar: organization → tenant, search, recently used tenants,
  keyboard shortcuts (`⌘K` command palette).
- Light/dark mode, responsive, accessible (WCAG 2.2 AA), German and English (i18n from the start).
- Basis: shadcn/ui + Tailwind (already in the `console/` scaffold).
- **Server-first:** pages are React Server Components that load data from `opngw-control` on the
  console server; every change is a **Server Action** (progressive enhancement, pending states,
  validation errors next to the field, `revalidatePath` instead of client caches). Client components
  only where the browser is required (passkey ceremonies, theme toggle, small widgets). The browser
  never calls the management API directly; the session cookie stays `HttpOnly` on the console origin
  (ADR-0009). Tenant context lives in the URL (`/t/<tenant>/…`), so every page is linkable.
- **Pending changes banner:** while a tenant has undeployed changes, a sticky banner at the bottom
  shows what changed (counts) with *Deploy* and *Discard*; discard resets the draft to the deployed
  revision (M5).
- **Guided setup:** the platform console provisions the first node using a setup key; the tenant
  console guides customers through a target pool, API, route, deployment and test request without
  exposing gateway installation steps; it can be skipped and reopened (M6).

### 4.5 Single Sign-On and Enforcement

Two independent levels, each with SAML 2.0 (preferred) or OpenID Connect – e.g. Microsoft Entra ID,
Okta, Google Workspace, Keycloak, ADFS:

| Level | Who signs in with it | Configured by | Enforcement |
|---|---|---|---|
| **Platform IdP** | platform administrators | super admin | "platform admins must use SSO"; a **fallback link** on the sign-in page (`/login/passkey`) still allows passkeys (break-glass) |
| **Tenant IdP** | members of a tenant | tenant admins | per user, for all new members, or for all existing members at once |

- **Sign-in starts with the email address.** If the user is bound to an IdP (enforced), the console
  redirects to it; otherwise passkey or the optional IdP. Unknown addresses get the same neutral
  answer (no account enumeration).
- **Binding:** a user can be bound to at most one IdP. Forcing a tenant's members binds every member
  except the super admin; members already bound to another IdP are listed as conflicts instead of
  being rebound silently. Unbinding is a tenant admin action and audited.
- **Matching:** IdP subject (`NameID` / `sub`) is stored after the first SSO sign-in; later sign-ins
  match on issuer + subject, never on a changeable email alone. Optional just-in-time creation of
  members for configured email domains (verified domains).
- **Super admin:** exactly one account (normally the first one); **never forced** to SSO in any
  tenant and can always use passkeys. It can be **handed over** to another platform admin: the
  previous super admin stays a platform admin (same rights for now), the new one becomes the single
  super admin – one audited transaction.
- **Passkeys stay possible** for every account that is not bound to an IdP; recovery codes are not
  offered to bound accounts (their IdP is responsible for recovery).
- **SAML:** SP-initiated Web SSO with HTTP-Redirect/POST bindings, signed assertions required,
  strict validation (audience, recipient, `InResponseTo`, time window, one-time use of assertion IDs),
  protection against signature wrapping by verifying exactly the element that is consumed; SP
  metadata download and IdP metadata import (decision D18 for the XML signature implementation).
- **OIDC:** authorization code flow with PKCE, `state` and `nonce`, ID token validation against the
  IdP's JWKS (reuses the gateway's JWT validation), discovery via `.well-known/openid-configuration`.

---

## 5. Gateway (Data Plane)

### 5.1 Request Pipeline

Cheap checks first, expensive ones last:

```mermaid
flowchart LR
    A["TLS termination<br>(TLS 1.3)"] --> B["Connection &<br>size limits"]
    B --> C["IP rules /<br>Geo"]
    C --> D["Bot detection"]
    D --> E["Rate limit<br>(per IP)"]
    E --> F["Routing<br>(Host + Prefix)"]
    F --> G["Version resolution"]
    G --> H{"Route<br>public?"}
    H -->|"no"| I["Auth<br>(OAuth / API key)"]
    H -->|"yes"| K
    I --> J["Rate limit &<br>quota (per key/user)"]
    J --> K["WAF / SQLi /<br>Spam"]
    K --> L["Sign identity<br>header"]
    L --> M["Load balancing<br>(RR, Health)"]
    M --> N["Target (mTLS)"]
    N -.-> O["Traffic &<br>audit log"]
```

### 5.2 Routing

- Matching by **host** (including wildcards) and **path prefix**; longest prefix wins, conflicts are
  rejected on save.
- Optional: method, headers, query parameters as additional conditions.
- One **target pool** per route (e.g. `/auth` → Target #1, `/users` → Target #2).
- Options: strip/rewrite prefix, request and response header rewrites, CORS, timeouts, retries,
  maximum body size, WebSockets (ADR-0029, ADR-0030, ADR-0031).
- Pools speak HTTP/1.1 or HTTP/2 to their targets (gRPC, ADR-0031).
- **Public routes** are marked explicitly: no authentication, but still rate limiting, bot and WAF
  protection. Highlighted visually in the console.

### 5.3 API Versioning

- An API has multiple **versions** with a lifecycle:

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Beta
    Beta --> Stable
    Stable --> Deprecated: newer version becomes stable / manual
    Deprecated --> Retired: sunset date reached
    Retired --> [*]
```

- The **default path** (`/users/…`) always points to the **latest stable** version (not beta).
- Older, available versions can be selected explicitly:
  - Path: `/v2/users/…` (default scheme, configurable)
  - Header: `Api-Version: 2`
  - optional query: `?api-version=2`
- Deprecated versions return `Deprecation` (RFC 9745) and `Sunset` headers (RFC 8594) plus a `Link` to
  the migration docs. Retired versions respond with `410 Gone`.
- **OpenAPI import** (ADR-0032): a document creates or updates the API, a version with its own
  validation document and a route from the first server URL; a leading `/v2` of the server URL is
  the version segment.
- The console shows usage per version (which API keys still call v1?) so retirements can be planned
  (ADR-0035: requests per version, caller and day, kept 90 days).
- Note: "always latest" can break clients on a version jump. Recommendation in the docs: production
  clients pin a version; the default path is meant for exploration and internal clients.

### 5.4 Authentication

- **API keys:** prefix + random part (e.g. `opngw_live_…`), stored only as a hash (Argon2id or
  HMAC-SHA-256 with pepper for fast verification), scopes, expiry date, rotation with an overlap period,
  optional IP binding, last use visible.
- **Directory (OAuth 2.0 / OIDC):** connects an *external* identity provider that issues access tokens
  to API clients (e.g. Entra ID, Keycloak, Auth0): the gateway validates those tokens (JWT via JWKS,
  opaque tokens via introspection RFC 7662) and checks audience/issuer/scopes per route. In the
  console this is renamed to **"Token issuers"** to make clear it is not a user list; the own user
  directory follows in §5.11.
- Optional (proposal): **client certificates (mTLS)** as a third method for machine clients.

### 5.5 Signed Identity Header

The gateway passes user information to the target in a signed header:

```
X-Opngw-Identity: <JWS Compact Serialization, Base64url>
```

- Format: **JWS** (Base64url-encoded, Ed25519/`EdDSA`) instead of a custom format – targets can use
  standard libraries.
- Claims (example): `iss`, `aud` (target pool), `sub`, `tenant`, `auth_method` (`api_key`/`oauth`),
  `key_id`/`client_id`, `scopes`, `iat`, `exp` (≤ 60 s), `jti`, optional `request_id`.
- Public keys via JWKS (`/.well-known/opngw/jwks.json`), key rotation via `kid`.
- **Data minimization:** personal claims (email, name) only via per-route opt-in.
- Incoming headers with the same name are **always stripped** (spoofing protection).
- Base64 is not encryption – confidentiality is provided by the mTLS link to the target.

### 5.6 Rate Limiting & Spam Detection

- Algorithms: token bucket and sliding window; dimensions: IP, API key, user, route, tenant.
  Implemented first (ADR-0015): sliding window per route with keys IP (IPv6 per /64), credential and
  route; limits are per gateway until regional synchronization (M6).
- Local counters in the gateway + regional synchronization (see §6.4, D5); quotas (day/month) central.
- Responses with `429` and `RateLimit-*` headers (IETF draft) or `Retry-After`.
- Spam heuristics: identical payloads in quick succession, burst patterns, form endpoints with honeypot
  fields, reputation per key/IP.

### 5.7 Bot Detection

- Signals: user agent/header consistency, TLS fingerprint (JA4), HTTP/2 fingerprint, request rhythm,
  IP reputation lists (maintained locally, no third-party calls per request).
- Allow verified bots (e.g. search engines) via reverse DNS check.
- Actions: allow, flag (header to target), throttle, block, **challenge** – privacy-friendly
  proof-of-work challenge without external CAPTCHA services (GDPR).
- Score per request, thresholds configurable per route, monitoring mode before enforcement.

### 5.8 Web Application Firewall (WAF)

The WAF runs inside `opngw-gateway` (no external service) and is configured per tenant, host and
route. Rules are part of the signed configuration snapshot (§3.5), so every change is versioned,
audited and can be rolled back.

**Rule types**

- **Managed rulesets** maintained by the project and shipped with releases: SQL injection
  (tokenization-based, approach similar to libinjection), XSS, remote code / command injection, path
  traversal and local file inclusion, SSRF, protocol violations and request smuggling (conflicting
  `Content-Length`/`Transfer-Encoding`, invalid encodings), insecure deserialization, scanner and
  exploit-kit signatures, known CVE patterns ("virtual patching").
- **OWASP CRS compatibility:** import of a SecLang subset so that the OWASP Core Rule Set can run with
  anomaly scoring and paranoia levels (1–4).
- **Custom rules** in a typed expression language (D14), e.g.
  `http.path starts_with "/admin" and not ip.src in $office_ips`. Fields: IP, country, ASN, method,
  host, path, query, headers, cookies, JSON/form body fields, TLS/JA4 fingerprint, bot score, auth
  identity (key/client id). Actions: `block`, `challenge`, `log`, `skip` (bypass later rules),
  `rate_limit`, `set_header`.
- **Rate limiting rules** with the same expressions as keys and conditions (complements §5.6).
- **Positive security:** request validation against imported OpenAPI schemas – the most effective
  protection, because only allowed structures pass (§9.1 "API protection").
- **Response inspection (later):** detection of leaked sensitive data (card numbers, credentials,
  stack traces) and blocking or masking it; leaked-credential checks for sign-in endpoints against a
  local hash list (no third-party calls per request).

**Operation**

- Modes per rule/ruleset: `monitor` (log only) → `block`; exceptions per route, parameter or rule id to
  fix false positives; simulation of a rule change against sampled traffic before activation.
- Evaluation order: cheap checks first (IP/geo, size), then managed rules, then custom rules; strict
  CPU and memory budgets per request, regex engine without backtracking (linear time).
- Security events with rule id, matched field (value redacted by default) and request id, visible in the
  console and exportable (§5.10).
### 5.9 Health Checks

- **Active:** HTTP(S)/TCP/gRPC checks per target with interval, timeout and expected status.
- **Passive:** outlier detection from real traffic (5xx rate, timeouts). Implemented as a circuit
  breaker per target: consecutive connection errors, timeouts or 502/503/504 open the circuit, one
  trial request after the open time closes it again (ADR-0029). Routes add timeouts and retries.
  Targets returning to rotation ramp up their share during `slow_start_ms`.
- **Hysteresis:** removal after *N* failures; re-admission only after *M* consecutive successes **and** a
  minimum duration, followed by slow start (weight increases gradually).
- Applies equally to targets (checked by the gateway) and gateways (checked by the edge).

```mermaid
stateDiagram-v2
    [*] --> Healthy
    Healthy --> Unhealthy: N failures or outlier
    Unhealthy --> Probation: M consecutive successes
    Probation --> Unhealthy: one failure
    Probation --> Healthy: minimum duration passed (slow start)
```

### 5.10 Logging

- **Traffic log:** structured (JSON), request ID, route, version, status, latency, auth method, key ID –
  **no** bodies and no secrets by default; IP addresses pseudonymized (see §8.2). Implemented in
  ADR-0036: one record per routed request, client network /24 or /48, kept 14 days.
- **Audit log:** every change in the control plane (who, what, when, before/after), tamper-evident via
  hash chain, exportable. Signed checkpoints and JSON Lines export, verified offline with
  `opngw audit verify` (ADR-0037).
- Export: OTLP, syslog (RFC 5424), webhooks; metrics for Prometheus. Destinations per tenant,
  delivered by the control plane (ADR-0040, guide [administrators/log-export](https://developers.opngw.com/administrators/log-export)).

### 5.11 User Directory (customer identity, M17)

An optional, built-in directory of **application end users**, so that applications behind opngw do
not have to implement sign-up, sign-in and user management themselves:

- Per tenant: users, groups, attributes (schema per tenant), sign-up/sign-in with passkeys,
  email + password (Argon2id) and optional social/enterprise login, email verification, password
  reset, account lock, GDPR export and deletion.
- **OIDC provider** for the tenant's applications (authorization code + PKCE, refresh tokens, client
  credentials for services); the gateway validates these tokens like any other token issuer, so
  routes can require "signed-in user of directory X" without extra configuration.
- **Management API for the application** (create/update/disable users, groups, sessions), reachable
  only with mTLS (client certificate from the tenant CA) or a scoped service token – the
  application's backend talks to the directory, never the browser.
- **Hosted sign-in pages on a domain of their own** (like login.microsoftonline.com), e.g.
  `id.manduo.app`: the application redirects there (authorization code + PKCE), the person signs in on
  the branded page, and the application gets its tokens. Decided 2026-11-24:
  - **Sign-in:** passkey first, password (Argon2id) with recovery codes as the alternative.
  - **Accounts:** by invitation; open sign-up can be switched on per directory.
  - **Branding** per directory, with overrides per application and later per organization: logo (light
    and dark), colors, background, corner radius, texts in several languages, favicon, links to imprint,
    privacy policy and support. Settings only, never custom JavaScript or CSS of the tenant.
  - **Domains:** verified like organization domains (DNS TXT), public certificate through ACME, the
    issuer is the domain.
  - The identity header gets the token issuer, so the same `sub` of two issuers cannot collide.
  - The first application is **Manduo** (Next.js, Go API behind opngw); its sign-in is blocked by M17.
- **Order (decided 2026-11-24):** M9 is finished first, then M17 is taken ahead of M10–M16.
- Data stays in the control plane database (encrypted sensitive fields); gateways only receive
  public keys and revocation data in the snapshot.
- **The primary identity feature for applications**: an own IdP with **organizations** (the tenant's
  customers, B2B), groups, **roles and permissions** in the tokens (routes can require them),
  second factors (passkeys, TOTP, recovery codes). External IdPs can be connected as an upstream
  (federation), but the built-in user store comes first.

### 5.12 Enterprise SSO for applications (M20)

Tenants can offer their own enterprise customers single sign-on into the tenant's application:

- An SSO connection per directory organization (§5.11): **SAML 2.0** (same strict verifier as the
  console, D18) or **OIDC**. The tenant admin sets it up, or sends the customer's IT a setup link.
- **Domain verification** (DNS TXT) and home realm discovery: users of a verified domain are sent to
  their IdP; everyone else signs in as usual (passkey, password).
- **Just-in-time provisioning** with attribute and group → role mapping per connection, and a
  **SCIM 2.0** server per organization, so the customer's IdP creates, updates and deactivates users
  and groups; deactivation ends sessions.
- Enforcement per organization (SSO only or with fallback), certificate expiry warnings, a sign-in
  test and an audit trail per connection.

---

## 6. Cluster, Sync & Provisioning

### 6.1 Topology

- **Edge tier:** multiple `opngw-edge` instances behind **DNS round robin**. They synchronize
  configuration and gateway health and distribute **round robin** to the responsible gateways
  (responsible = region/tenant assignment of the route).
- **Gateway tier:** gateways are assigned to **regions** and synchronized within a region (rate limit
  counters, blocklists, revoked keys, bot reputation).
- **Target tier:** gateways distribute round robin (later weighted / least connections) to healthy
  targets.
- Edge node failure: DNS RR alone does not detect it – hence short TTLs and health-based removal of DNS
  records (DNS provider API) or optionally anycast/floating IP (see D3).

### 6.2 Docker and binaries

- **Binaries first-class:** every component is a single static binary that runs as a system service
  (systemd units with hardening: own user, `ProtectSystem=strict`, `NoNewPrivileges`, capability only
  for ports < 1024); packages (deb/rpm) and a tarball per release.
- One image per component, distroless/scratch-based, non-root, read-only rootfs, no shell.
- Multi-arch (amd64, arm64), signed (Cosign), with SBOM (CycloneDX).
- `docker compose` examples: single node (all-in-one) and cluster (3 edge, 2 regions × 2 gateways).

### 6.3 Deployment targets and external load balancers

| Target | Priority | Notes |
|---|---|---|
| Binary / systemd service | focus | single host or many hosts, configuration files, no container runtime needed |
| Docker standalone / compose | focus | images from §6.2, setup keys via secrets, providers in §6.6 |
| Kubernetes | later (M16) | Helm chart, see §6.8 |

The edge tier is **optional** (D17): in front of the gateways sits either `opngw-edge` (DNS round
robin) or an **external load balancer** – e.g. a Hetzner Load Balancer, a cloud load balancer or a
Kubernetes `Service` of type `LoadBalancer`. For that, gateways support:

- **PROXY protocol v2** on the listener (opt-in per listener, only from configured source networks),
  so the real client address reaches rate limits, WAF and logs while TLS stays end-to-end at the
  gateway (LB in TCP mode);
- **trusted proxies** for `X-Forwarded-For` when an LB terminates TLS (HTTP mode);
- health endpoints for LB checks (`/readyz` on the admin listener, already in place);
- the Hetzner provider (§6.6) can create and maintain the Hetzner Load Balancer itself (targets =
  gateways via private network, TCP mode with PROXY protocol, health checks).

### 6.4 Synchronization

| Data | Source | Consistency | Mechanism (proposal) |
|---|---|---|---|
| Configuration | Control plane | strong (versioned snapshots) | central sync API (§3.5), signed snapshots |
| Rate limit counters | Gateways of a region | eventual | Gossip (SWIM) + CRDT counters, see D5 |
| Blocklists / revoked keys | Control plane | fast, eventual | Push + gossip |
| Gateway health | Edge nodes | local + shared | active checks + gossip |

### 6.5 Provisioning via Setup Key

```mermaid
sequenceDiagram
    autonumber
    participant Admin as Admin (Console)
    participant CP as opngw-control
    participant CA as opngw-pki
    participant Node as new node (Docker)

    Admin->>CP: Create setup key (role, region, TTL, max. uses)
    CP-->>Admin: Setup key (shown once)
    Node->>Node: Generate key pair locally
    Node->>CP: Join(setup key, CSR) over TLS (CA fingerprint pinned)
    CP->>CP: Verify key, count use, audit entry
    CP->>CA: Sign CSR (node identity, short lifetime)
    CA-->>CP: Node certificate
    CP-->>Node: Certificate + bootstrap configuration
    Node->>CP: Config stream over mTLS
    Note over Node,CP: Certificate is renewed automatically before expiry
```

- Setup keys are restricted to role (`edge`/`gateway`), region, lifetime and number of uses, and can be
  revoked at any time. Passed to containers via `OPNGW_SETUP_KEY` or a Docker secret.
- New nodes can optionally require **manual approval** before becoming active (four-eyes principle).

### 6.6 Infrastructure Providers (one-click deployment)

Gateways, edges and further nodes are created from the console without manual work on hosts. Every
provider implements the same interface (create, list, delete machines; networks, firewall rules,
floating IPs where available), so the console flow is identical for all of them.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Admin (Console)
    participant CP as opngw-control
    participant P as Provider API (Proxmox / Hetzner)
    participant VM as new machine

    Admin->>CP: Deploy 2 gateways (provider, location, size, region)
    CP->>CP: Provisioning job + single-use setup key per machine (short TTL)
    CP->>P: Create machine from image with cloud-init (setup key, CA fingerprint, DNS)
    P-->>CP: Machine id, addresses
    VM->>VM: Boot, start opngw container
    VM->>CP: Join with setup key (§6.5), node certificate
    CP->>CP: Node active, internal DNS records (§6.7), job done
    Note over CP,P: Failure or timeout: machine is deleted again, setup key revoked
```

- **Providers:**
  - **Proxmox VE** – API token (`PVEAPIToken`, least privilege), clone of a cloud-init template VM
    (later LXC), placement by cluster node, storage and bridge/VLAN, tag `opngw`.
  - **Hetzner Cloud** – API token per project, server from a Debian image with cloud-init, private
    networks, firewalls, placement groups (spread over hosts), primary/floating IPs for edges;
    optionally Hetzner DNS for public edge records. Dedicated servers (Robot) later.
  - **Docker (local socket)** – the control plane starts node containers on its own host via the
    Docker socket (single-host setups, labs); no VM, the setup key is passed as Docker secret.
  - **containerd via remote agent** – `opngw-agent` connects *outbound* to the control plane
    (mTLS with an agent certificate from the infrastructure CA, enrolled with a setup key).
    The agent uses containerd's local gRPC Unix socket for restricted operations on opngw-owned
    workloads, with an image allowlist, constrained mounts and audit records. Ordinary Linux
    images use the runc shim. Wasm/WASI workloads explicitly select the runwasi Wasmtime shim.
    `opngw-agent check-runtime` queries the daemon version and checks the chosen shim file.
  - Further providers (e.g. other clouds, Terraform/OpenTofu) via the same interface.
- **Reconciliation:** desired state (count per role, region, size) vs. actual machines; jobs are
  idempotent and resumable after a control plane restart, with a visible state machine
  (requested → creating → booting → joined → active, or failed with cleanup). Scaling down drains a
  node before deleting the machine.
- **Security:** provider tokens sealed with the PKI vault (ADR-0012), scoped per organization or
  platform; cloud-init carries only the single-use setup key and the CA fingerprint, nothing long-lived;
  no SSH access needed; every provider call is audited.
- **Images:** generic cloud image + container runtime via cloud-init first (D15); an own minimal OS
  image (e.g. built with Packer) later.

### 6.7 Internal DNS

The control plane provides DNS for an internal zone (configurable, e.g. `opngw.internal`), so hosts,
edges and gateways reach each other by name:

- Records are derived from the control plane's state: nodes (`gw-1.eu-central.nodes.opngw.internal`),
  services (`control.opngw.internal`, `sync.opngw.internal`), roles (`gateways.eu-central…` with all
  healthy gateways), optionally tenant-defined internal names for targets.
- Joined nodes get their records automatically; unhealthy or removed nodes disappear (short TTLs).
- **Static stability (D16):** the zone is also part of the signed snapshot, so every node can answer
  internal names locally while the control plane is unreachable; the control plane serves it as well.
- Names outside the zone are forwarded to configured upstream resolvers (no open recursion); listens on
  internal networks only, with rate limits. Provisioned machines get it as resolver via cloud-init.
- Engine: `hickory-server` (MIT/Apache-2.0); the same component later serves public authoritative
  zones with DNSSEC (M14).

### 6.8 Kubernetes (M16)

- **Helm chart** for control plane, gateways and (optional) edges: Deployments/StatefulSet,
  `Service` of type `LoadBalancer` with PROXY protocol where the cloud LB supports it, otherwise
  `externalTrafficPolicy: Local` to keep client addresses; PodDisruptionBudgets, anti-affinity,
  readiness/liveness on the admin endpoints, secrets for setup keys and the PKI master key.
- Gateways still join via setup keys and receive their configuration over the sync API – no
  Kubernetes-specific configuration path; the same images as for Docker.
- Later: an operator (CRDs for tenants/routes are explicitly *not* planned; the control plane stays
  the source of truth), cert-manager issuer for the internal ACME server.

### 6.9 Application hosting (M18)

opngw can also **run the applications** it protects – similar to Coolify or Dokploy, but with the
gateway, WAF, PKI and internal DNS of opngw in front of and between the services. A tenant connects a
Git repository; opngw builds it and deploys it to deployment nodes on Docker or Kubernetes.

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer
    participant GH as GitHub
    participant CP as opngw-control
    participant B as Builder node
    participant R as Registry
    participant N as Deployment node (Docker / Kubernetes)
    participant GW as Gateways

    Dev->>GH: git push (opngw.yaml in the repository)
    GH->>CP: Webhook (GitHub App installation)
    CP->>CP: Validate opngw.yaml, create build job
    CP->>B: Build commit (short-lived clone token)
    B->>R: Push image (digest)
    CP->>N: Deploy services (image digests, secrets, internal names)
    N-->>CP: Healthy (readiness checks)
    CP->>GW: Routes + targets in the next snapshot
    Dev->>GW: https://app.example.com
```

- **Git connection:** a GitHub App per installation; tenants install it on their organization or
  selected repositories ("Connect GitHub"). Pushes and pull requests arrive as signed webhooks;
  clones use short-lived installation tokens, never stored long-term. Other Git hosts (GitLab,
  Gitea/Forgejo, plain Git with a deploy key) follow the same interface.
- **`opngw.yaml`** in the repository describes the application:
  - one repository may be a monorepo containing multiple components with distinct build contexts,
    start commands and dependencies. A component is an API, an application (server-rendered or
    static frontend), or a workflow; a single deployment may mix all three. The manifest binds
    components to an environment and a source revision so rollbacks stay consistent;
  - services: build (Dockerfile path and context, build args) or a ready image, port, replicas,
    resources (CPU, memory), health check, volumes, environment and references to secrets (the
    values live sealed in the control plane, never in the repository);
  - routes: host, path prefix, access rule, rate limits – the same model as hand-made routes, so the
    WAF, authentication and the identity header apply unchanged;
  - internal names: API, application-server and workflow components resolve each other in the
    internal DNS zone (§6.7), e.g. a server-side UI calls `api.shop.<tenant>.opngw.internal`
    over HTTP/HTTP2 or gRPC without the public gateway. Worker-style service bindings and SDK
    configuration expose these names without hard-coding node addresses. Traffic stays in the
    environment's private network, with scoped service identity and optional mTLS from the
    internal ACME server. Browser JavaScript uses a public route or a same-origin server proxy;
    it cannot resolve the private DNS zone;
  - workflows: Python or TypeScript entry points, schedules, events/queues or explicit API
    invocation, with run-level retry, timeout and log policy; they need no public route unless
    one is declared;
  - environments: production from the default branch, previews per pull request with their own
    hostnames, removed when the pull request closes.
  The schema is versioned and validated with positions (like WAF rules); invalid files fail the
  build with a clear message. The creation wizard first offers API, Application, Workflow, or
  import from `opngw.yaml`. Repository detection may suggest a template, but the manifest is
  authoritative when present. Initial presets cover Next.js, Astro, vinext, Angular and static
  sites; Go, Python/FastAPI, Hono and Express APIs; and Python/TypeScript workflows. Dockerfiles,
  ready images and custom build commands keep other stacks possible.
- **Cloudflare migration:** after the native `opngw.yaml` path works, a `wrangler.jsonc`/`wrangler.json`
  importer parses JSONC and shows a dry-run mapping before creating an opngw application. It maps
  supported entry points, static assets, build settings, routes, environments, non-secret variables,
  secret references, service bindings and schedules; multiple Wrangler projects in a monorepo map
  to separate components of one application. Every unsupported binding, compatibility flag and
  Workers API receives an explicit diagnostic and migration option rather than being ignored.
  Secret values are entered into opngw's write-only secret store; importing a config never changes
  public DNS. The importer can later become direct support for a documented Wrangler subset.
  Configuration compatibility does not imply full Workers runtime compatibility: KV, D1, R2,
  queues and similar bindings require corresponding opngw services or explicit external bindings
  (M19 and later), while execution must be checked against the chosen Wasm/JS runtime.
- **Deployment nodes:** a new node role `runner`, joined with a setup key like gateways. Each node
  selects a deployment backend:
  - **containerd** through `opngw-agent` (§6.6): per-tenant namespaces, private CNI networks and
    explicit OCI Linux or Wasm/WASI execution via runwasi. Workload management is restricted to the
    tenant's applications, with an image allowlist and managed volumes. Docker remains available
    for single-host installations.
  - **Kubernetes** (M16): one namespace per tenant and environment, NetworkPolicies, resource quotas,
    Deployments with rolling updates; the cluster is connected with a scoped service account.
- **Builds** run on separate builder nodes with rootless BuildKit: repository code is untrusted, so
  builders get no control plane secrets, only the short-lived clone token and push rights to the
  registry. Images go to a configured OCI registry (a built-in registry may follow).
- **Rollout:** rolling updates gated by health checks, rollback to any earlier image digest, deploy
  history per environment in the audit log, build and runtime logs streamed to the console.
- **Console:** "Applications" per tenant – connect a repository, see builds, environments, logs,
  metrics, roll back, manage secrets; routes created from `opngw.yaml` appear in the normal route list
  as managed by the application.

### 6.10 Data services: object storage and SQLite databases (M19)

Hosted applications (§6.9) – and any API behind opngw – need storage. opngw brings two own services
and leaves the choice to the application:

- **Object storage** (an own counterpart of Cloudflare R2), developed in Rust:
  - S3-compatible API subset (buckets, put/get/head/delete, list v2, multipart upload, presigned
    URLs, conditional requests), so existing SDKs work; access keys per tenant and bucket with scopes.
  - Storage nodes (node role `storage`, joined with setup keys) keep objects in content-addressed
    chunks with checksums; every object is replicated to several nodes of a region (erasure coding as
    a later option); metadata per bucket shard in SQLite.
  - Encryption at rest (per-bucket keys sealed by the control plane), object versioning, lifecycle
    rules (expire, abort incomplete uploads), quotas per tenant.
  - Public buckets and custom domains are served through the gateways, so WAF, rate limits and
    caching (M13) apply.
- **Databases** (an own counterpart of Cloudflare D1) on **SQLite**:
  - One SQLite database per application and environment, served by database nodes (role
    `database`); an HTTP/JSON query API (statements with parameters, batches as transactions) and a
    binding in `opngw.yaml` that injects URL and credentials.
  - Durability by continuous WAL shipping to the object storage (point-in-time recovery, restore to a
    new database), read replicas fed from the same WAL stream; a single writer per database.
  - Limits per database (size, statement time, rows returned), migrations from the repository
    (`migrations/`), exports.
- **Choice per application:** `opngw.yaml` declares what a service uses. `provider: opngw` creates and
  binds the built-in database or bucket; `provider: external` binds an outside service – Supabase,
  a self-hosted PostgreSQL or MySQL, any S3 – from a connection string or credentials kept as sealed
  secrets. The application only sees environment variables either way, so it can switch later.

---

## 7. PKI, mTLS & ACME

### 7.1 Own Certificate Authority

```mermaid
flowchart TB
    root["Root CA<br>(offline, long-lived)"] --> int1["Intermediate: Infrastructure<br>(Nodes, Control Plane)"]
    root --> int2["Intermediate: Tenant mTLS<br>(Gateway ↔ Target)"]
    root --> int3["Intermediate: Client certificates"]
    int1 --> n1["Node certificates<br>(Edge, Gateway)"]
    int2 --> t1["Target server &<br>gateway client certificates"]
    int3 --> c1["Client certificates<br>for API consumers"]
```

- **Root CA** offline or in an HSM, intermediates per purpose (optionally per tenant).
- **Certificate types:** TLS server, TLS client, node identity (SPIFFE-like URI SAN), intermediate CA.
- **Formats:** PEM, DER, PKCS#12 (`.p12`/`.pfx`), PEM bundle (chain), optional JKS export.
- **Algorithms:** ECDSA P-256/P-384, Ed25519, RSA 2048/3072/4096 (for legacy systems); post-quantum hybrid
  (ML-KEM in the TLS handshake) once stable in rustls.
- Revocation via **CRL** and **OCSP**; short lifetimes (nodes: days, not years) reduce the need to revoke.
- Key storage: encrypted (envelope encryption), optionally **PKCS#11/HSM** or external KMS (D8).

### 7.2 mTLS Gateway ↔ Target

- The gateway authenticates with a client certificate, the target with a server certificate from the
  tenant CA.
- For targets: download certificate + chain in the desired format, or obtain via the internal ACME server.
- TLS 1.3 only internally; externally TLS 1.3 and (can be disabled) TLS 1.2 with AEAD cipher suites.

### 7.3 ACME & Auto-Renewal

- **ACME client** (RFC 8555) for public domains: HTTP-01, TLS-ALPN-01, DNS-01 (provider plugins).
  The control plane orders, the gateways answer challenges and serve certificates by SNI (ADR-0013).
- **Internal ACME server** of the own CA – targets can obtain and renew certificates with standard tools
  (certbot, Caddy, cert-manager).
- Automatic renewal at 2/3 of the lifetime, ARI (ACME Renewal Information, RFC 9773) when available,
  alerting on failure, expiry overview in the console.

---

## 8. Security, GDPR, ISO 27001 & NIS2

### 8.1 Security Principles

- Encrypted communication only (external TLS, internal mTLS, TLS for DB connections).
- Short-lived credentials, automatic rotation, secrets never in logs.
- Default-deny, least privilege, MFA for admins, break-glass process with audit.
- Encryption of data at rest (secrets, private keys, logs).
- Memory-safe Rust, `#![forbid(unsafe_code)]` where possible, fuzzing of parsers.
- Threat model (STRIDE) per component, regular penetration tests before releases.

### 8.2 GDPR

| Requirement | Implementation |
|---|---|
| Data minimization (Art. 5, 25) | no bodies in logs, IP pseudonymization (IPv4 /24, IPv6 /48 or HMAC with rotating salt) |
| Storage limitation (Art. 5) | configurable retention periods per tenant with upper limits, automatic deletion jobs with evidence |
| Data subject rights (Art. 15, 17) | export and deletion of all data for a user / API key (ADR-0039) |
| Security (Art. 32) | encryption, access control, audit |
| Records (Art. 30) | template for records of processing activities + TOMs in the docs |
| Processing (Art. 28) | DPA (data processing agreement) template for operators offering opngw as a service |
| Data residency | region pinning: logs and traffic stay in the selected region (ADR-0042) |

Proposed default retention periods (adjustable): traffic logs **14 days**, security events **90 days**,
audit log **1 year** (evidence obligations), aggregated metrics **13 months**.
Implemented per tenant for traffic log, security events and usage per version (ADR-0038); each
deletion is recorded in the audit log.

### 8.3 ISO 27001 & NIS2

opngw does not make an organization compliant "automatically", but it provides the technical building
blocks and evidence. The mapping is maintained in `docs/compliance/iso27001-nis2-mapping.md`,
next to the TOMs and a records-of-processing template (examples):

| Topic | ISO 27001:2022 Annex A | NIS2 Art. 21 | opngw |
|---|---|---|---|
| Access control | 5.15, 5.18, 8.5 | (2) i, j | RBAC, MFA, SSO, SCIM |
| Cryptography | 8.24 | (2) h | own PKI, TLS 1.3, rotation |
| Logging & monitoring | 8.15, 8.16 | (2) b | audit/traffic log, SIEM export |
| Configuration/change management | 8.9, 8.32 | (2) e | versioned snapshots, approvals, rollback |
| Incident handling | 5.24–5.28 | (2) b, Art. 23 | alerts, incident export for 24h/72h notifications |
| Business continuity | 5.29, 5.30, 8.13, 8.14 | (2) c | cluster, backups, restore tests |
| Supply chain | 5.19–5.22, 8.28 | (2) d | SBOM, signed images, `cargo deny/audit` |

Also relevant: **EU Cyber Resilience Act (CRA)** – vulnerability handling process (`SECURITY.md`), SBOM,
security updates over the support period.

---

## 9. Additional Features (Proposals)

Features missing from the original list. Priority: **P1** = recommended for 1.0, **P2** = shortly after
1.0, **P3** = later.

### 9.1 Edge platform feature map (reference: Cloudflare)

opngw aims at the feature set that operators know from commercial edge platforms such as Cloudflare,
as a self-hosted product. The table maps each capability to an opngw building block and milestone.
Status: ✅ done, 🟡 in progress, ⚪ planned, ➖ not planned.

| Area | Capability | Cloudflare counterpart | opngw | Prio | Milestone | Status |
|---|---|---|---|---|---|---|
| Proxy | Reverse proxy, TLS termination, HTTP/1.1 + HTTP/2 | Proxy / SSL | `opngw-gateway` | P1 | M1 | ✅ |
| Proxy | HTTP/3 (QUIC) | HTTP/3 | gateway, edge | P3 | M13 | ⚪ |
| Proxy | Load balancing with health checks | Load Balancing | pools, hysteresis (§5.9) | P1 | M1/M6 | 🟡 |
| Proxy | Geo/latency steering between regions | Load Balancing steering | edge | P2 | M13 | ⚪ |
| TLS | Automatic certificates, renewal | Edge Certificates | ACME client (§7.3) | P1 | M4 | 🟡 |
| TLS | Origin certificates, mTLS to origins | Origin CA, Authenticated Origin Pulls | own PKI (§7) | P1 | M4 | ⚪ |
| TLS | Client certificates for API consumers | mTLS / API Shield | §9 Security | P2 | M11 | ⚪ |
| Security | WAF managed rulesets, OWASP CRS | WAF Managed Rules | §5.8 | P1 | M5 / M11 | ⚪ |
| Security | Custom firewall rules with expressions | WAF Custom Rules | §5.8, D14 | P1 | M5 | ⚪ |
| Security | Rate limiting rules | Rate Limiting Rules | §5.6, §5.8 | P1 | M5 | ⚪ |
| Security | IP / ASN / country access rules | IP Access Rules | §9 Security | P1 | M5 | ⚪ |
| Security | Bot detection and verified bots | Bot Management | §5.7 | P1 | M5 / M12 | ⚪ |
| Security | Privacy-friendly challenge (no external CAPTCHA) | Turnstile / Challenges | PoW challenge (§5.7) | P1 | M5 / M12 | ⚪ |
| Security | L7 DDoS protection, adaptive mitigation | DDoS Protection | edge + gateway | P2 | M12 | ⚪ |
| Security | Waiting room for traffic peaks | Waiting Room | gateway | P3 | M12 | ⚪ |
| Security | Leaked-credential checks, sensitive data detection | Leaked Credentials, Sensitive Data Detection | §5.8 response inspection | P2 | M11 | ⚪ |
| Security | Client-side script monitoring | Page Shield | CSP reports + script inventory | P3 | M11 | ⚪ |
| Security | Security headers per host (HSTS, CSP …) | Transform Rules / HSTS | §9 Security | P1 | M7 | ⚪ |
| API | Schema validation from OpenAPI | API Shield Schema Validation | §5.8 positive security | P1 | M5 | ⚪ |
| API | JWT/OAuth validation, API keys | API Shield JWT Validation | §5.4 | P1 | M3 | ⚪ |
| API | API discovery, schema learning, abuse sequences | API Discovery, Sequence Analytics | gateway analytics | P2 | M11 | ⚪ |
| Delivery | Response caching, purge, tiered cache | Cache / CDN | §9 Traffic | P2 | M13 | ⚪ |
| Delivery | Redirect, rewrite, header and origin rules | Rules (Redirect/Transform/Origin) | §5.2, §9 Traffic | P1 | M7 | ⚪ |
| Delivery | Custom error and maintenance pages | Custom Pages | gateway | P2 | M7 | ⚪ |
| Compute | Programmable edge logic | Workers / Snippets | WASM plugins (proxy-wasm) | P3 | M13 | ⚪ |
| Access | Identity-aware access to internal apps | Zero Trust Access | gateway + directories (§5.4) | P2 | M14 | ⚪ |
| Network | Authoritative DNS, DNSSEC, health-based records | DNS | optional `opngw-dns` | P3 | M14 | ⚪ |
| Insight | Analytics, security events, log export | Analytics, Logpush | §5.10, M8 | P1 | M8 | ⚪ |
| Insight | Alerts and notifications | Notifications | §9 Operations | P2 | M8 | ⚪ |
| Platform | Configuration as code, API, Terraform | API / Terraform provider | §9 Developer experience | P1/P2 | M7 / M13 | 🟡 |
| ➖ | Domain registrar, e-mail routing, object storage, static site hosting, global anycast network | Registrar, Email Routing, R2, Pages, global network | out of scope: opngw is software operators run in their own infrastructure | – | – | ➖ |

### Traffic management
- **P1** Timeouts, retries with backoff, circuit breaker
- **P1** Header/path rewriting, prefix stripping
- **P1** CORS policies per route
- **P1** WebSockets, server-sent events, gRPC passthrough, HTTP/2 to targets
- **P2** Weighted routing, canary, blue/green, traffic mirroring
- **P2** Response caching (honoring `Cache-Control`, tenant-isolated)
- **P3** HTTP/3 (QUIC)
- **P3** Request/response transformation (JSON), aggregation

### Security
- **P1** IP allow/deny lists, geo-blocking (local GeoIP database)
- **P1** Body/header size limits, Slowloris protection, connection limits
- **P1** Security headers (HSTS, etc.) per host
- **P2** Client certificate authentication (mTLS for consumers)
- **P2** Secrets management integration (Vault/OpenBao, KMS)
- **P2** JWT issuance for machine-to-machine (OAuth client credentials) by opngw itself
- **P1** Full WAF with managed rulesets, custom rules and rate limiting rules (§5.8)

### Operations & observability
- **P1** Prometheus metrics, OpenTelemetry tracing (W3C Trace Context), health/ready endpoints
- **P1** Configuration versioning with diff, dry run, rollback
- **P1** Backup & restore of the control plane (including CA material), documented RPO/RTO
- **P2** Alerting (email, webhook, Slack/Matrix) on certificate expiry, outages, attacks
- **P2** Four-eyes approval for critical changes (change management)
- **P2** Maintenance mode per route/API
- **P3** Kubernetes operator (Helm chart: M16)

### Developer experience
- **P1** Declarative configuration (YAML) + `opngw config apply` (GitOps) – ADR-0033, management API
  tokens ADR-0034, [guide](https://developers.opngw.com/developers/declarative-configuration)
- **P1** OpenAPI import → routes, versions and validation schema
- **P2** Terraform/OpenTofu provider
- **P2** Developer portal per tenant (API docs, self-service API keys)
- **P2** Usage metering & export (billing, quotas per plan)
- **P3** Plugin system via WebAssembly (proxy-wasm compatible)

### Console
- **P1** Audit log viewer, live traffic view (sampled), certificate overview
- **P1** Command palette, notifications, onboarding wizard ("first API in 5 minutes")
- **P2** SCIM 2.0, domain verification, SSO enforcement
- **P2** Custom roles

---

## 10. Open Decisions

| ID | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Permissive exception for client SDKs? | AGPL for everything / SDKs under Apache-2.0 or MIT | **Decided in part (2026-11-24):** starters and code examples are MIT (ADR-0044). Open for SDKs and the `opngw-identity` crate; recommendation: permissive, so customer code is not subject to the AGPL |
| D2 | Proxy foundation | Own hyper/tower/rustls / Pingora | **Decided (ADR-0007):** hyper + tower + rustls – equal performance in the spike, much smaller dependency tree that passes `cargo deny`, full control |
| D3 | Edge load balancer mode | L7 (TLS termination at the edge, mTLS to the gateway) / L4 (SNI passthrough, TLS only at the gateway) | MVP L7 (simple, early bot/DDoS defense); L4 as a later mode for tenants who don't want keys at the edge |
| D4 | Must every tenant belong to an organization? | yes (personal org created automatically) / no | yes – simplifies permissions, SSO and billing |
| D5 | Regional synchronization | Gossip + CRDT / Raft / external store (Valkey) | Gossip + CRDT (no extra dependency); Valkey optional for strict limits |
| D6 | Identity header format | JWS (Ed25519) / custom Base64 JSON + HMAC | JWS |
| D7 | WAF engine | Own Rust implementation / libinjection via FFI / OWASP CRS compatible | Own Rust engine (linear-time regex, budgets) + OpenAPI validation in M5; SecLang subset import for OWASP CRS in M11 |
| D8 | CA key storage | Encrypted file / PKCS#11 HSM / Vault/KMS | Abstraction, file as default, HSM/KMS as option |
| D9 | Log storage | PostgreSQL / ClickHouse / export only (Loki, OpenSearch) | Export-first; a lean built-in store for the console, ClickHouse for large volumes |
| D10 | Default versioning scheme | Path / header / both | both, path as default |
| D11 | Release builds without CI | locally reproducible builds + signature / external build service | locally via `scripts/release.sh`, reproducible, signed |
| D12 | Contribution model | DCO / CLA | DCO (low barrier, fits the AGPL) |
| D13 | Console sessions | Control plane issues sessions (BFF pattern) / Auth.js in Next.js | **Decided (ADR-0009):** control plane issues sessions; console is a server-first BFF (Server Components + Server Actions) without its own secrets |
| D14 | Expression language for WAF custom rules | Own typed language (wirefilter-like) / CEL (`cel-interpreter`) / Rego | Own small typed language compiled at deploy time (predictable cost, field schema per request phase); evaluate CEL as alternative in a spike in M5 |
| D15 | Node images for provisioned machines | generic cloud image + container via cloud-init / own OS image | cloud-init on a generic image first; own image when boot time or attack surface require it |
| D16 | Where internal DNS is answered | control plane only / every node from the snapshot | both: control plane authoritative, nodes answer from the snapshot (static stability) |
| D17 | Edge tier | always `opngw-edge` / optional, replaceable by an external load balancer | optional: `opngw-edge` for DNS round robin setups, external LBs (Hetzner, cloud, Kubernetes) via PROXY protocol v2 |
| D19 | Builds of hosted applications | Dockerfile only / Dockerfile + buildpacks (Cloud Native Buildpacks, Nixpacks-like detection) | Dockerfile first (explicit, reproducible); buildpack detection later for repositories without one |
| D20 | Image registry for hosted applications | external OCI registry only / built-in registry in the control plane | external registry first (GHCR, Harbor, …); a built-in registry when single-host installations need it |
| D21 | Replication of the object storage | replication (n copies) / erasure coding | replication first (simple repair, small clusters); erasure coding for large installations later |
| D22 | Durability of SQLite databases | WAL shipping to the object storage / consensus replication (Raft per database) | WAL shipping with a single writer (litestream-like); Raft only if automatic failover without data loss becomes a requirement |
| D18 | XML signatures for SAML | own strict verifier in Rust (one profile, fuzzed) / `samael` with xmlsec (C libraries, OpenSSL) | **Decided (ADR-0047):** own strict verifier: no OpenSSL, small accepted subset; fuzzing and test vectors from Entra ID, Okta, Keycloak, ADFS |

---

## 11. Milestones

### 11.1 Overview

```mermaid
flowchart LR
    M0["M0<br>Foundation"] --> M1["M1<br>Gateway MVP"]
    M0 --> M2["M2<br>Control plane &<br>console basics"]
    M1 --> M3["M3<br>Authentication &<br>identity header"]
    M2 --> M3
    M2 --> M4["M4<br>PKI, mTLS & ACME"]
    M1 --> M4
    M3 --> M5["M5<br>Protection features"]
    M4 --> M6["M6<br>Cluster, HA &<br>provisioning"]
    M5 --> M6
    M3 --> M7["M7<br>API versioning &<br>traffic management"]
    M6 --> M8["M8<br>Logging, audit &<br>GDPR"]
    M2 --> M9["M9<br>Enterprise identity<br>(SSO, SCIM)"]
    M7 --> M10["M10<br>Hardening &<br>release 1.0"]
    M8 --> M10
    M9 --> M10
    M10 --> M11["M11<br>Advanced WAF &<br>API protection"]
    M10 --> M12["M12<br>Bot management<br>& DDoS"]
    M10 --> M13["M13<br>Edge delivery &<br>programmability"]
    M11 --> M14["M14<br>Zero Trust access<br>& DNS"]
    M6 --> M15["M15<br>Infrastructure providers<br>& internal DNS"]
    M6 --> M16["M16<br>Kubernetes"]
    M9 --> M17["M17<br>User directory"]
    M15 --> M18["M18<br>Application hosting"]
    M16 -.-> M18
    M18 --> M19["M19<br>Data services<br>(objects, SQLite)"]
    M17 --> M20["M20<br>Enterprise SSO<br>for applications"]
    M15 -.-> M14
```

Progress is tracked in [ROADMAP.md](ROADMAP.md).

### 11.2 Details

#### M0 – Foundation
- Monorepo: Cargo workspace (`crates/`), `console/`, `platform/`, `docs/`, `deploy/`, `scripts/`
- `scripts/check.sh` (fmt, clippy, tests, `cargo deny`, `cargo audit`, console lint/typecheck) and
  `scripts/clean.sh`
- ADR template (`docs/adr/0000-template.md`), first ADRs for §2, spike D2 (proxy foundation), threat
  model v0
- `README.md`, `PLAN.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`
- **Outcome:** buildable skeleton, gates pass locally

#### M1 – Gateway MVP
- HTTP/1.1 + HTTP/2, TLS 1.3 with static certificates
- Routing by host + prefix, target pools, round robin
- Active health checks with hysteresis
- Configuration from file (same schema the control plane will use later)
- Prometheus metrics, structured logs
- **Outcome:** a gateway forwards `/auth` and `/users` to different targets

#### M2 – Control plane & console basics
- `opngw-control` (axum) with SQLite, migrations, OpenAPI specification of the management API
- Organizations, tenants, users, memberships, RBAC
- Local sign-in with passkeys, recovery codes, sessions, invitations
- Console: sidebar, tenant switcher, light/dark, i18n, CRUD for APIs/routes/targets
- Central sync API (§3.5): signed snapshots, deltas, ACK/NACK, resume after disconnect, rollout status
  in the console; audit log for changes (basic)
- **Outcome:** create routes in the console → gateway picks them up live

#### M3 – Authentication & identity header
- API keys (hash, scopes, expiry, rotation)
- OAuth/OIDC token validation (JWKS, introspection) per route
- Public routes, default-deny
- Signed identity header (JWS, JWKS endpoint, key rotation), reference verifier for targets
- **Outcome:** protected and public routes, targets receive a verifiable identity

#### M4 – PKI, mTLS & ACME
- Root/intermediate CAs, certificate types and formats, CRL/OCSP
- mTLS gateway ↔ target, node identities
- ACME client (HTTP-01, TLS-ALPN-01, DNS-01) with auto-renewal
- Internal ACME server for targets
- Console: certificate management, expiry overview
- **Outcome:** end-to-end encrypted path, no manually renewed certificates

#### M5 – Protection features & WAF core
- Rate limiting (local), quotas, `RateLimit` headers, rate limiting rules
- Bot detection (heuristics, JA4, verified bots, PoW challenge)
- Spam heuristics
- WAF engine (§5.8): managed ruleset v1 (SQLi, XSS, command injection, path traversal/LFI, SSRF,
  protocol violations), custom rules with expressions (D14), monitor/block, exceptions, security events
- OpenAPI request validation (positive security)
- IP, ASN and country rules, size and connection limits
- **Outcome:** the gateway fends off typical attacks; false positives can be fixed via exceptions

#### M6 – Cluster, HA & provisioning
- `opngw-edge` (mode per D3), DNS round robin operation, health-based gateway selection
- Regions, regional synchronization (D5) including distributed rate limits
- Setup keys and automatic node join, node certificate rotation
- PostgreSQL as second backend, highly available control plane, SQLite → PostgreSQL migration tool (§3.4)
- Sync API with multiple control plane instances, scoping by region, staged rollout (§3.5)
- Binaries as systemd services (hardened units, deb/rpm), Docker images (distroless, signed, SBOM),
  compose examples for single node and cluster
- PROXY protocol v2 and trusted proxies, so gateways can run behind external load balancers (§6.3)
- **Outcome:** a cluster of 3 edge nodes and 2 regions scales via `docker compose up --scale`

#### M7 – API versioning & traffic management
- Versions with lifecycle, default path → latest stable version, path/header selection
- `Deprecation`/`Sunset` headers, `410 Gone`, usage statistics per version
- Timeouts, retries, circuit breaker, rewrites, CORS, WebSockets/gRPC
- OpenAPI import, declarative configuration (`opngw config apply`)
- **Outcome:** multiple API versions in parallel, plannable retirement of old versions

#### M8 – Logging, audit & GDPR
- Traffic log with IP pseudonymization, audit log with hash chain
- Retention periods per tenant, deletion jobs with evidence, data export/deletion (Art. 15/17)
- Export via OTLP/syslog/webhook, log view in the console
- **Real-time metrics and dashboards** in the console over WebSockets (requests, errors, latency,
  rate limit and WAF hits per tenant/route/node; live, no polling), aggregated by the control plane
  from node metrics
- Region pinning for logs
- **Outcome:** GDPR-compliant operation out of the box, documented TOMs

#### M9 – Enterprise identity
- Console SSO (§4.5): platform IdP and tenant IdPs, SAML 2.0 (preferred) and OIDC, sign-in by email,
  enforcement per user / new members / all members, passkey fallback link for platform admins,
  single transferable super admin who is never forced
- Persistent browser sessions ("stay signed in"), active sessions per user
- Domain verification, group→role mapping, SCIM 2.0
- **Outcome:** organizations connect their directory, users are managed automatically

#### M10 – Hardening & release 1.0
- Final threat model, external penetration test, fuzzing campaign
- ISO 27001/NIS2/CRA mapping in `docs/compliance/`
- Load and chaos tests (node, region and control plane failure)
- Backup/restore tests, upgrade path, reproducible signed releases (D11)
- Complete operations and user documentation
- **Outcome:** release 1.0

#### M11 – Advanced WAF & API protection
- OWASP CRS import (SecLang subset), anomaly scoring, paranoia levels, simulation against sampled traffic
- Response inspection: sensitive data detection/masking, leaked-credential checks
- API discovery and schema learning, abuse sequence detection, client certificates for consumers
- Client-side script monitoring (CSP reports, script inventory)
- **Outcome:** WAF on par with managed WAF services, API-specific protection

#### M12 – Bot management & DDoS
- Bot score from fingerprints and behavior, challenge page (own proof of work, accessible fallback)
- Adaptive L7 DDoS mitigation at edge and gateway, waiting room
- **Outcome:** volumetric and automated abuse is absorbed before it reaches the targets

#### M13 – Edge delivery & programmability
- Response caching (tenant-isolated), purge API, tiered cache
- Geo/latency steering, HTTP/3, WASM plugins (proxy-wasm) for custom edge logic
- Terraform/OpenTofu provider, developer portal, usage metering
- **Outcome:** opngw replaces a CDN/edge proxy for API and web traffic in self-hosted setups

#### M14 – Zero Trust access & DNS (optional)
- Identity-aware access to internal applications (policies on directory groups, device posture later)
- Optional authoritative DNS with DNSSEC and health-based records (`opngw-dns`)
- **Outcome:** internal tools behind the same gateway, DNS without an external provider

#### M15 – Infrastructure providers & internal DNS
- Provider interface with sealed credentials; **Proxmox VE**, **Hetzner Cloud**, **Docker** for a
  single host and **containerd** hosts through the restricted `opngw-agent` (§6.6)
- One-click deployment of gateways and edges from the console: provisioning jobs, single-use setup
  keys, cloud-init, progress view, cleanup on failure, scale down with drain
- Reconciliation of desired vs. actual machines, audit of every provider call
- Internal DNS zone served by the control plane and by every node from the snapshot (§6.7)
- **Outcome:** a new gateway in a Proxmox cluster, at Hetzner or on a Docker host is one click away
  and reachable by its internal name, without touching a host

#### M16 – Kubernetes
- Helm chart (control plane, gateways, optional edges), `LoadBalancer` services with PROXY protocol or
  `externalTrafficPolicy: Local`, PDBs, anti-affinity, probes, secrets (§6.8)
- cert-manager issuer for the internal ACME server; operator later
- **Outcome:** the same setup as with Docker runs on a Kubernetes cluster behind its load balancer

#### M17 – User directory (customer identity)
- Users, groups, attributes per tenant; sign-up/sign-in (passkeys, password, social/enterprise)
- OIDC provider for the tenant's applications; gateway validates its tokens natively
- Management API for applications via mTLS or scoped service tokens; hosted sign-in pages
- Organizations (B2B), roles and permissions in tokens, second factors, external IdPs as upstream
- **Outcome:** an application behind opngw gets user management without implementing it (§5.11)

#### M20 – Enterprise SSO for applications
- SAML 2.0 and OIDC connections per directory organization, setup links for the customer's IT
- Domain verification, home realm discovery, JIT provisioning, group → role mapping
- SCIM 2.0 server per organization, enforcement per organization
- **Outcome:** a tenant's enterprise customer signs in to the tenant's application with Entra ID,
  Okta or Keycloak and is provisioned by SCIM (§5.12)

#### M18 – Application hosting
- "Connect GitHub" (GitHub App, signed webhooks, short-lived clone tokens); other Git hosts later
- Creation wizard: API, Application, Workflow, or import `opngw.yaml`; manifest may mix component
  types and independent build contexts in one monorepo. Presets cover Next.js/Astro/vinext/Angular,
  static sites, Go/FastAPI/Hono/Express APIs and Python/TypeScript workflows.
- Later import `wrangler.jsonc`/`wrangler.json` with a dry-run mapping to `opngw.yaml`, explicit
  diagnostics for unsupported Workers APIs/bindings and a documented direct-compatible subset;
  storage/queue/database bindings depend on M19 or external services.
- `opngw.yaml`: services (build or image, ports, replicas, resources, health checks, volumes, secrets
  references), routes in the normal route model, internal names, environments and PR previews (§6.9)
- Deployment nodes (role `runner`, setup keys) on containerd via `opngw-agent` with explicit runwasi
  support, or on Kubernetes (namespace per tenant and environment). Rootless builds on separate
  builder nodes use an external OCI registry.
- Server-side services and workflows reach each other via internal DNS over HTTP/HTTP2 or gRPC
  with scoped service identity (optionally mTLS); browser traffic uses the public gateway or a
  same-origin proxy. Workflows may be scheduled, event-driven, or explicitly invoked.
- Rolling updates gated by health checks, rollbacks by image digest, build and runtime logs
- **Outcome:** a push to a connected repository with a UI and an API service ends up running behind
  opngw, the UI reaching the API by its internal name

#### M19 – Data services: object storage and SQLite databases
- Own S3-compatible object storage on storage nodes (replication, checksums, encryption at rest,
  versioning, lifecycle, public buckets through the gateways) (§6.10)
- SQLite databases per application and environment on database nodes: HTTP/JSON query API, WAL
  shipping to the object storage, point-in-time recovery, read replicas
- `opngw.yaml` bindings: built-in (`provider: opngw`) or external (Supabase, self-hosted
  PostgreSQL/MySQL, any S3) from sealed secrets
- **Outcome:** a hosted application stores files and data in opngw or in an external service by
  changing one line in `opngw.yaml`

#### Later
- Canary/weighted routing (if not in M7), further items from §9
---

## 12. Repository Structure

```
opngw/
├── crates/
│   ├── opngw-core/        # shared types, configuration schema
│   ├── opngw-proto/       # gRPC/Protobuf between control and nodes
│   ├── opngw-proxy/       # proxy building blocks (pipeline, LB, health checks)
│   ├── opngw-gateway/     # binary: gateway
│   ├── opngw-edge/        # binary: load balancer
│   ├── opngw-control/     # binary: control plane / management API
│   ├── opngw-identity/    # JWS verification, reference verifier for targets
│   ├── opngw-pki/         # CA, ACME client/server
│   ├── opngw-waf/         # SQLi/WAF engine
│   └── (opngw-cli)        # binary: CLI, own repository benouarets-dev/opngw-cli
├── console/               # Next.js tenant console (public)
├── platform/              # Next.js platform console (private network, ADR-0017)
├── fuzz/                  # cargo-fuzz targets (parsers), run by scripts/check.sh
├── spikes/                # throw-away spikes with their own workspace (e.g. D2)
├── deploy/
│   ├── config/            # example configurations
│   ├── docker/            # Dockerfiles
│   └── compose/           # single-node and cluster examples
├── docs/
│   ├── adr/               # Architecture Decision Records (0000-template.md)
│   └── compliance/        # ISO 27001 / NIS2 / GDPR / CRA
├── scripts/
│   ├── check.sh           # all quality and security gates (local)
│   └── clean.sh           # clean build artifacts
├── PLAN.md
├── README.md
├── SECURITY.md
└── LICENSE
```

---

## 13. Quality Gates

No CI in the repository – `scripts/check.sh` is run locally before every push and includes:

- `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` (including integration tests)
- `cargo deny` (licenses, advisories, duplicates), `cargo audit`
- Console: `pnpm lint`, `pnpm typecheck`, `pnpm build`
- Short fuzzing run of the parsers (routing, WAF, headers)
- Secret scan
- finally `scripts/clean.sh`
