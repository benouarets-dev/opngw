# Roadmap

> Progress tracker for the milestones in [PLAN.md §11](PLAN.md#11-milestones).
> Tick an item (`[x]`) in the same commit that completes it. A milestone is done when all items and its
> outcome are ticked and `scripts/check.sh` passes.
>
> Last updated: 2026-12-08

| Milestone | Status |
|---|---|
| [M0 – Foundation](#m0--foundation) | 🟢 done (12/12) |
| [M1 – Gateway MVP](#m1--gateway-mvp) | 🟡 in progress (11/12) |
| [M2 – Control plane & console basics](#m2--control-plane--console-basics) | 🟢 done (18/18) |
| [M3 – Authentication & identity header](#m3--authentication--identity-header) | 🟢 done (9/9) |
| [M4 – PKI, mTLS & ACME](#m4--pki-mtls--acme) | 🟢 done (12/12) |
| [M5 – Protection features & WAF core](#m5--protection-features--waf-core) | 🟢 done (16/16) |
| [M6 – Cluster, HA & provisioning](#m6--cluster-ha--provisioning) | 🟢 done (17/17) |
| [M7 – API versioning & traffic management](#m7--api-versioning--traffic-management) | 🟢 done (13/13) |
| [M8 – Logging, audit & GDPR](#m8--logging-audit--gdpr) | 🟢 done (9/9) |
| [M9 – Enterprise identity](#m9--enterprise-identity) | 🟢 done (10/10) |
| [M10 – Hardening & release 1.0](#m10--hardening--release-10) | 🟡 in progress (10/12) |
| [M11 – Advanced WAF & API protection](#m11--advanced-waf--api-protection) | 🟢 done (8/8) |
| [M12 – Bot management & DDoS](#m12--bot-management--ddos) | 🟢 done (5/5) |
| [M13 – Edge delivery & programmability](#m13--edge-delivery--programmability) | 🟢 done (8/8) |
| [M14 – Zero Trust access & DNS (optional)](#m14--zero-trust-access--dns-optional) | 🟢 done (3/3) |
| [M15 – Infrastructure providers & internal DNS](#m15--infrastructure-providers--internal-dns) | 🟡 in progress (12/15) |
| ~~[M16 – Kubernetes](#m16--kubernetes)~~ | struck (user decision 2026-12-05) |
| [M17 – User directory](#m17--user-directory) | 🟢 done (20/20) |
| [M18 – Application hosting](#m18--application-hosting) | 🟡 in progress (22/26) |
| [M19 – Data services](#m19--data-services) | 🟢 done (12/12) |
| [M20 – Enterprise SSO for applications](#m20--enterprise-sso-for-applications) | 🟢 done (7/7) |
| [M21 – Usage & billing](#m21--usage--billing) | 🟡 in progress (5/7) |
| [M22 – Managed DNS & Email Sending](#m22--managed-dns--email-sending) | 🟡 in progress (13/14) |
| [M23 – Bindings & runtime](#m23--bindings--runtime) | 🟡 in progress (20/23) |
| [M24 – KV & Queues](#m24--kv--queues) | 🟢 done (4/4) |
| [M25 – Durable Objects & Workflows](#m25--durable-objects--workflows) | 🟢 done (6/6) |
| [M26 – Email Routing](#m26--email-routing) | 🟡 in progress (5/6) |
| [M27 – Realtime & TURN](#m27--realtime--turn) | 🟢 done (5/5) |
| [M28 – Browser Run](#m28--browser-run) | 🟢 done (4/4) |
| [M29 – Global network (v0.2.2)](#m29--global-network-v022) | ⚪ not started (0/8) |
| [M30 – More platform products](#m30--more-platform-products) | 🟡 in progress (2/3) |
| [M31 – Database platform (Supabase-style)](#m31--database-platform-supabase-style) | 🟢 done (13/13) |
| [M32 – Vulnerability scanning & SBOM monitoring (v0.2.1)](#m32--vulnerability-scanning--sbom-monitoring-v021) | ⚪ not started (0/9) |
| [M33 – Consoles, design system & developer sites](#m33--consoles-design-system--developer-sites) | 🟡 in progress (8/11) |
| [M34 – Organization security policies (v0.2.1)](#m34--organization-security-policies-v021) | ⚪ not started (0/7) |
| [Later](#later) | ⚪ not started (0/2) |

Legend: ⚪ not started · 🟡 in progress · 🟢 done. Counts are top-level items (outcome included);
struck items (`~~…~~`, superseded or redundant) are left out.

## Scope of v0.2.0

v0.2.0 ships every open item of this roadmap that is not struck through, except the items marked
`(target: 1.0, not 0.2.0)` or `(target: v0.2.1, not 0.2.0)`, milestones M32 and M34, which are the scope of v0.2.1, and milestone M29, which
is the scope of v0.2.2, and the AI features of M30 (AI with bring your own key), which are the
scope of v0.2.3 (user decisions 2026-12-06). On 2026-12-08 the user cut the scope to ship v0.2.0
before the week's usage limit: every item still open that day and not already being merged is marked
`(target: v0.2.1, not 0.2.0)`. Items marked
`(needs: …)` depend on resources outside the code (servers, accounts, a cluster) and are verified
once those are available.

---

## M0 – Foundation

- [x] Monorepo layout: Cargo workspace (`crates/`), `console/`, `docs/`, `deploy/`, `scripts/`
- [x] Console scaffolded (`pnpm dlx shadcn@latest init --name console`, Next.js + shadcn/ui + Tailwind)
- [x] All crates from PLAN §12 created (placeholders, `opngw-core` with first types and tests)
- [x] `scripts/check.sh`: fmt, clippy, tests, `cargo deny`, `cargo audit`, console lint/typecheck/build,
      secret scan
- [x] `scripts/clean.sh`, called at the end of `check.sh`
- [x] ADR template (`docs/adr/0000-template.md`)
- [x] First ADRs for PLAN §2 (ADR-0001 … ADR-0006)
- [x] Spike D2 – proxy foundation, decision recorded in ADR-0007 (hyper + tower + rustls)
- [x] Threat model v0 (`docs/security/threat-model.md`)
- [x] `README.md`, `PLAN.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`
- [x] All docs and code in English
- [x] **Outcome:** buildable skeleton, gates pass locally

## M1 – Gateway MVP

- [x] HTTP/1.1 + HTTP/2 on hyper + tower + rustls (ADR-0007)
- [x] Explicit limits: header/body size, buffers, HTTP/2 windows, concurrent streams, connections,
      timeouts (ADR-0007)
- [x] TLS 1.3 with static certificates (TLS 1.2 opt-in)
- [x] Routing by host + prefix (exact > wildcard > any host, longest prefix, segment boundaries)
- [x] Target pools with round robin
- [x] Active health checks with hysteresis (healthy → unhealthy → probation → healthy)
- [x] Configuration from file (TOML, schema in `opngw-core`, ADR-0008)
- [x] Prometheus metrics (`/metrics` on the admin endpoint)
- [x] Structured logs (JSON access log without IP, path or query)
- [x] Fuzzing gate for config and routing parsers in `scripts/check.sh`
- [ ] Benchmark (throughput, p99, memory under load) on Linux with a separate load generator (target: v0.2.1, not 0.2.0)
      (needs: Linux host plus a separate load-generator machine)
- [x] **Outcome:** a gateway forwards `/auth` and `/users` to different targets
      (`crates/opngw-gateway/tests/gateway.rs`)

## M2 – Control plane & console basics

- [x] `opngw-control` (axum) with SQLite and migrations
- [x] OpenAPI specification of the management API (`/api/v1/openapi.json`, utoipa)
- [x] Organizations, tenants, users, memberships
- [x] RBAC (permissions, roles as bundles); console: organization roles, tenant access per member,
      members page per tenant (2026-11-24)
- [x] Deleting organizations: owners and platform admins, confirmed with the slug; blockers (409) or
      a cascade through the resources' own delete paths; audit entry kept (ADR-0164); tenant console
      danger zone, platform console, `opngw org delete`
- [x] Self-service organizations: `[organizations] self_service` (default off) and `max_per_user`,
      `POST /api/v1/organizations` on the tenant surface for interactive sign-ins, `opngw org create`,
      `install.sh --org-self-service` (ADR-0165)
- [x] Deleting tenants and organizations from the platform console, immediately or on a date
      (requested 2026-12-07): a platform admin deletes a single tenant (not only a whole
      organization), either now or scheduled for a deletion date; until that date the tenant or
      organization is marked "scheduled for deletion" in both consoles, optionally suspended at
      once (deployments stopped, sign-ins refused, data kept), its owners are notified by e-mail,
      and an admin can cancel; on the date the ADR-0164 cascade runs; audit entries for schedule,
      cancel and delete; API and CLI alongside the platform console
      — done (ADR-0164 addendum): API and both consoles; the CLI commands follow with:
  - [x] CLI login with platform scope (`opngw org create`, `opngw platform tenant delete <id>
        [--at <date>|--now]` etc. on the platform surface) — done (ADR-0089 addendum):
        `opngw login --platform` approved at the platform console's `/device` with the opngw
        app, `opngw_pt_` logins (1 h idle, 8 h at most) listed and revoked in the platform
        console, `opngw platform tenant delete` and `opngw platform deletions`
- [x] Local sign-in with passkeys (WebAuthn, user verification = MFA), sessions, invitations (ADR-0009)
- [x] Recovery codes for lost passkeys (instead of TOTP, see ADR-0009)
- [x] Console: sidebar, tenant switcher, light/dark mode (server-first: Server Components + Server Actions)
- [x] Console: i18n (DE/EN)
- [x] Console: CRUD for APIs, routes and targets, deploy and rollback
- [x] Gateway configuration API: APIs, pools, routes (draft), deploy and rollback per tenant
- [x] Sync API: signed snapshots, ACK/NACK, resume after disconnect, live activation in the gateway,
      persisted last snapshot (ADR-0010)
- [x] Sync API: deltas instead of full snapshots (signature over the rebuilt bytes, ADR-0010 addendum)
- [x] Rollout status in the console
- [x] Audit log for changes (hash chain, sign-in history, verification endpoint)
- [x] **Outcome:** create routes in the console → gateway picks them up live
      (`crates/opngw-gateway/tests/sync.rs`; browser walkthrough in Chrome with a virtual passkey
      authenticator on 2026-11-22: setup, node, pool/API/route, deploy, rollout in sync, traffic,
      sign-out/in, DE/EN, dark mode; rendering checked in WebKit/Safari)

## M3 – Authentication & identity header

- [x] API keys (SHA-256 hash, scopes, expiry, rotation with overlap, live revocation)
- [x] OAuth/OIDC JWT validation (JWKS cache, RS256/ES256/EdDSA, iss/aud/exp/scopes) per route
- [x] OAuth token introspection (RFC 7662) for opaque tokens (secret sealed, delivered over the sync API, ADR-0011 addendum)
- [x] Public routes, default-deny (rejected at load/deploy/save, 401 at runtime)
- [x] Signed identity header (JWS EdDSA, per-node keys, JWKS at `/.well-known/opngw/jwks.json`)
- [x] Reference verifier for targets (`opngw-identity` crate, guide for Rust/Node/Python)
- [x] Console: API keys, directories, route access rules
- [x] Fuzzing gate for the JWT parser
- [x] **Outcome:** protected and public routes, targets receive a verifiable identity
      (`crates/opngw-gateway/tests/gateway.rs` with the reference verifier; browser walkthrough:
      default-deny 401, API key created in the console works without redeploy, JWKS served)

## M4 – PKI, mTLS & ACME

- [x] Root/intermediate CAs (root → infrastructure + tenant mTLS), sealed CA keys (ADR-0012)
- [x] Certificate profiles and formats (server, client, node; PEM, DER, bundle, PKCS#12)
- [x] CRL per CA (public endpoint)
- [x] Offline root (PKCS#12 export, long-lived root CRL, verified re-import)
- [x] OCSP responder (signed by the issuing CA, POST and GET binding, ADR-0012 addendum)
- [x] mTLS gateway ↔ target (TLS 1.3, node client certificate via CSR over the sync API, renewal)
- [x] Node identities for edge ↔ gateway (SPIFFE node certificates, edge listener, membership from the snapshot; setup keys in M6)
- [x] ACME client: HTTP-01 ordered by the control plane, SNI selection, auto-renewal (ADR-0013)
- [x] ACME TLS-ALPN-01 and DNS-01 (Cloudflare and webhook providers, wildcards, ADR-0018)
- [x] Internal ACME server for targets (EAB, authorization by pool policy, ADR-0014)
- [x] Console: certificate management, expiry overview, CA setup, mTLS option for pools
- [x] **Outcome:** end-to-end encrypted path, no manually renewed certificates
      (`edge_and_gateway_authenticate_with_node_identities`: edge → gateway → target with node
      identities and the gateway's client certificate; ACME, node and client certificates renew
      automatically)

## M5 – Protection features & WAF core

- [x] Rate limiting (local, sliding window, per IP / credential / route), `RateLimit` headers (ADR-0015)
- [x] Quotas (day/month) with central counting (soft limit, ADR-0015 addendum)
- [x] Rate limiting rules (conditions and keys as WAF expressions, ADR-0015 addendum)
- [x] Bot detection (heuristics, JA4, verified bots, PoW challenge) (ADR-0021)
- [x] Spam heuristics (honeypot, duplicates, bursts, reputation; ADR-0020 addendum)
- [x] Spike D14: expression language for custom rules (own typed language, 115 ns vs. 65 µs with CEL, ADR-0019)
- [x] WAF engine: linear-time matching, CPU/memory budget per request, evaluation phases (ADR-0020)
- [x] Managed ruleset v1: SQLi, XSS, command injection, path traversal/LFI, SSRF, protocol violations
- [x] Custom rules with expressions (block, challenge, log, skip, rate limit, set header), named
      lists, two phases (before/after authentication), part of the draft
- [x] Monitor/block mode, exceptions per route/parameter/rule, security events (log + metric)
- [x] OpenAPI request validation (positive security, ADR-0020 addendum)
- [x] IP, ASN and country rules, size and connection limits (GeoIP `.mmdb`, ADR-0019/0007 addenda)
- [x] Console: WAF rules, exceptions, security events (events reported over the sync API, kept 14 days)
- [x] Console: sticky banner at the bottom while the tenant has undeployed changes – *Deploy* and
  *Discard* (reset the draft to the deployed revision)
- [x] Fuzzing gate for the WAF parsers in `scripts/check.sh` (`expr`, `waf`)
- [x] **Outcome:** the gateway fends off typical attacks; false positives can be fixed via exceptions

## M6 – Cluster, HA & provisioning

- [x] `opngw-edge` (mode per D3), DNS round robin operation
- [x] Trusted proxies for `X-Forwarded-*` (gateway behind edge or an HTTP-mode load balancer)
- [x] PROXY protocol v2 on the listener (external TCP load balancers, e.g. Hetzner LB), edge tier optional (D17)
- [x] Health-based gateway selection
- [x] Regions and regional synchronization (D5) incl. distributed rate limits
- [x] Setup keys and automatic node join
- [x] Guided setup split by surface: platform console handles CA and first node via setup key;
  tenant console guides pool → API → route → deploy → test request without exposing installation details.
- [x] Node certificate rotation
- [x] PostgreSQL as second backend, tests against both backends (ADR-0150: one store over the `Any` driver, mirrored migrations in `migrations/postgres/`, store tests on both engines in `scripts/check.sh`)
- [x] Highly available control plane (ADR-0151: jobs lease in the database, `deploy/compose/ha`; e2e step `ha` of scripts/e2e-devhost.sh)
- [x] SQLite → PostgreSQL migration tool (ADR-0152: `opngw-control --migrate-to <postgres-url> [--dry-run]`, one transaction, row counts and SHA-256 per table)
- [x] Staged rollout by region in the sync API (canary regions, bake time, halt on NACK, ADR-0027)
- [x] Sync API with multiple control plane instances (ADR-0153: NOTIFY opngw_hub + 5 s reconciliation, snapshots and staged rollout followed through the store, node streams per instance, platform API and console list of the instances)
- [x] Binaries as hardened systemd services, deb/rpm packages and tarballs
- [x] Docker images (distroless, signed, SBOM)
- [x] Compose examples for single node and cluster
- [x] **Outcome:** a cluster of 3 edge nodes and 2 regions scales via `docker compose up --scale`
      (`deploy/compose/cluster/smoke.sh`)

## M7 – API versioning & traffic management

- [x] Versions with lifecycle, default path → latest stable version
- [x] Version selection via path and header
- [x] `Deprecation`/`Sunset` headers, `410 Gone`
- [x] Usage statistics per version
- [x] Timeouts, retries, circuit breaker
- [x] Slow start after probation (weighted balancing)
- [x] Rewrites, CORS
- [x] WebSockets, gRPC
- [x] OpenAPI import
- [x] Declarative configuration (`opngw config apply`)
- [x] Gateway clients can select a deployed API version with `?api-version={name}`; opngw strips the selector before forwarding and rejects duplicate or conflicting selectors.
- [x] Management API versions use `?api-version=1` on stable `/api/…` paths; retain `/api/v1/…` for client migration.
- [x] **Outcome:** multiple API versions in parallel, plannable retirement of old versions
      (sunset → 410 without a deployment; test `m7_outcome_versions_run_in_parallel_and_retire_on_plan`)

## M8 – Logging, audit & GDPR

- [x] Traffic log with IP pseudonymization (ADR-0036: /24 and /48 on the gateway, 14 days)
- [x] Audit log with hash chain, signed checkpoints and verifiable export (ADR-0037, `opngw audit verify`)
- [x] Retention periods per tenant, deletion jobs with evidence (ADR-0038: hourly, audit record per deletion)
- [x] Data export/deletion (GDPR Art. 15/17) – accounts and API keys, self-service and on request (ADR-0039)
- [x] Export via OTLP/syslog/webhook (ADR-0040: per tenant, signed webhooks, RFC 5424 over TLS, OTLP/HTTP)
- [x] Log view in the console (traffic log with filters in the URL; security events link to it)
- [x] Real-time metrics and dashboards over WebSockets (per tenant, route, node; ADR-0041)
- [x] Region pinning for logs – data region per tenant: traffic served and logs kept in the region, queried and exported from there (ADR-0042)
- [x] **Outcome:** GDPR-compliant operation out of the box, documented TOMs (`docs/compliance/`)

## M9 – Enterprise identity

- [x] Single super admin (normally the first account), transferable; platform admins beside it
- [x] Platform IdP for platform admins; enforce with passkey fallback link (OIDC, ADR-0016)
- [x] Tenant IdPs; sign-in by email; enforce per user, for new members or for all members (OIDC)
- [x] SAML 2.0 for platform and tenant IdPs (D18: own strict signature verifier, `opngw-saml`, ADR-0047)
- [x] Persistent browser sessions ("stay signed in"), active sessions per user with revoke
- [x] Separate platform console and platform API listener (private network), surface-bound sessions (ADR-0017)
- [x] Domain verification (DNS TXT), just-in-time members (ADR-0043)
- [x] Group → role mapping (ADR-0045)
- [x] SCIM 2.0 (users and groups per tenant identity provider, ADR-0046)
- [x] **Outcome:** organizations connect their directory, users are managed automatically (browser
      walkthrough on 2026-11-24: person provisioned by SCIM, role by group, signed in with SAML, cut off on
      deactivation)

## M10 – Hardening & release 1.0

- [x] Final threat model (`docs/security/threat-model.md`, v1.0 with component DFDs, D13 BFF assessment, M0–M9 & M17 STRIDE matrix)
- [ ] External penetration test (needs: external pentest) (target: 1.0, not 0.2.0)
- [x] Fuzzing campaign (`scripts/fuzz-campaign.sh`, all 9 libFuzzer targets verified with zero crashes; `docs/security/fuzzing-campaign.md`)
- [x] ISO 27001/NIS2/CRA mapping in `docs/compliance/` (`docs/compliance/iso27001-nis2-mapping.md`)
- [x] Load and chaos tests (node, region and control plane failure; `crates/opngw-gateway/tests/sync.rs`)
- [x] Backup/restore tests, upgrade path (`SqliteStore::backup`, `opngw-control --backup`, `crates/opngw-control/tests/backup_restore.rs`)
- [x] Reproducible signed releases (D11; `scripts/release.sh`, deterministic `scripts/package.sh`, CycloneDX SBOM, `scripts/images.sh`)
- [x] Complete operations and user documentation ([self-hosting](https://developers.opngw.com/self-hosting), [get-started](https://developers.opngw.com/get-started))
- [x] Agent skills with starters, checked against the code (ADR-0044; `npx skills`, `pnpm dlx skills`,
      `uvx`); publishing to PyPI comes with the release
- [x] In-dashboard updates with release channels `final` and `beta` (ADR-0079): prereleases
      `vX.Y.Z-beta.N`, `install.sh --version/--channel`, updater container, platform API
      `/platform/updates` and the platform console's Updates page
- [x] Automatic updates (opt-in) with a health gate and rollback incl. the control database, bad
      releases, update history, channel `dev`, lab publishing of `main` without GitHub
      (`scripts/publish-lab.sh`; ADR-0079 addendum 2026-12-05)
- [ ] **Outcome:** release 1.0 (target: 1.0, not 0.2.0)

## M11 – Advanced WAF & API protection

- [x] OWASP CRS import (SecLang subset), anomaly scoring, paranoia levels
  - [x] Inbound anomaly scoring and paranoia levels
  - [x] Bounded phase-one SecLang loader for request metadata
  - [x] Activate compiled rules per route in the gateway
  - [x] Review upstream compatibility and document unsupported rule semantics
  - [x] Import and verify the two-rule protocol subset from OWASP CRS v4.25.2
  - [x] Configure imported rules through the control plane
- [x] Rule simulation against sampled traffic before activation
  - [x] Pure bounded simulation & baseline-diff engine (`opngw-waf::simulate`) for custom rules, managed WAF + exceptions, and route CRS
  - [x] Privacy-minimized in-memory gateway traffic sampler (`opngw-proxy::sampler`) queried over the Sync `Queries` stream (`kind = "traffic_samples"`, respects region pinning)
  - [x] Read-only simulation API (`POST /api/v1/tenants/{tenant}/firewall/simulate`) supporting live gateway samples and caller-supplied samples with deployed-vs-draft impact diff
- [x] Response inspection: sensitive data detection and masking
  - [x] Pure bounded linear-time response detector & masker (`opngw-waf::response`) for Luhn+IIN credit cards, ISO 13616 MOD-97 IBANs, PEM private keys, credentials/DB URI passwords, JWTs, and backend stack traces
  - [x] Gateway response pipeline (`opngw-proxy`) with bounded buffering (`PrefixedBody` streaming overflow fallback), `off`/`monitor`/`mask`/`block` modes, `WafException` support (`response.<detector>`), binary/compressed bypass, and secret-free security events
  - [x] Control-plane persistence (SQLite migration `0051_response_inspection.sql`), `GET/PUT /api/v1/tenants/{tenant}/firewall/waf`, declarative export/apply, and signed snapshot deployment
- [x] Leaked-credential checks (local hash list)
  - [x] Offline compact sorted SHA-1 (HIBP Pwned Passwords) and SHA-256 hash index + form/JSON/HTTP Basic password checker (`opngw-waf::leaked`), never logging plaintext values
  - [x] Gateway local `[leaked_credentials]` hash file store (`opngw-proxy::leaked`) with lock-free `O(log n)` lookup and 60 s hot reload; `off`/`monitor`/`flag` (`X-Opngw-Leaked-Credential: 1`, stripped from client input)/`block` (403) modes on configured sign-in paths
  - [x] Control-plane persistence (SQLite migration `0052_leaked_credentials.sql`), `GET/PUT /api/v1/tenants/{tenant}/firewall/waf`, declarative export/apply, and signed snapshot deployment
- [x] API discovery and schema learning, abuse sequence detection
  - [x] Path templating, query type inference, structural JSON schema learner (types only, no values), and OpenAPI 3.1.0 exporter (`opngw-waf::discovery`) directly compilable by `opngw-waf::openapi`
  - [x] Bounded in-memory gateway discovery store (`opngw-proxy::discovery`) queried via Sync `Queries` (`kind = "api_discovery"`, respects region pinning) and control-plane endpoints `GET /api/v1/tenants/{tenant}/apis/discovery` (with shadow-endpoint detection) & `GET /api/v1/tenants/{tenant}/apis/discovery/schema`
  - [x] Multi-step abuse sequence detection (`opngw-waf::sequence`, `opngw-proxy::sequence::SequenceTracker`, `WafConfig.sequences`, SQLite migration `0053_waf_sequences.sql`) supporting ordered `(method, path_prefix, status)` steps within sliding windows and `log`/`block`/`rate_limit` actions
- [x] Client certificates (mTLS) for API consumers
  - [x] Route access rule `access.mtls = { subjects: [...] }` (`opngw-core::auth::MtlsRule`), standalone or combined with `api_key`/`oauth`, plus static `[listener.tls] client_ca` support
  - [x] Dynamic optional public-listener mTLS verifier (`opngw-proxy::mtls::ConsumerClients`) with per-tenant CA isolation, subject allowlist matching, instant revocation via signed snapshots, and signed `X-Opngw-Identity` (`auth_method = "mtls"`)
  - [x] Control-plane PKI integration (`client_trust` in `RoutingSnapshot`, live snapshot republish on client certificate issue and revoke)
- [x] Client-side script monitoring (CSP reports, script inventory)
  - [x] Pure CSP report parser (legacy `application/csp-report` + Reporting API `application/reports+json`), `Content-Security-Policy-Report-Only` builder, URL query/fragment sanitizer, and passive HTML `<script>` + SRI extractor (`opngw-waf::scripts`)
  - [x] Gateway collector (`POST /.well-known/opngw/csp-report`), automatic HTML `Content-Security-Policy-Report-Only` injection & passive script scanning, bounded in-memory inventory (`opngw-proxy::scripts`), and Sync `Queries` RPC (`kind = "script_inventory"`)
  - [x] Control-plane persistence (`WafConfig.script_monitoring`, SQLite migration `0054_script_monitoring.sql`), declarative export/apply, and `GET /api/v1/tenants/{tenant}/security/scripts` inventory API
- [x] **Outcome:** WAF on par with managed WAF services, API-specific protection

## M12 – Bot management & DDoS

- [x] Bot score from fingerprints and behavior
  - [x] Pure behavioral scoring extension (`opngw-waf::bot::Behavior`, `score_with_behavior`) combining request rate, 4xx error ratio, path enumeration, JA4/UA rotation, robotic cadence regularity, and cookieless bursts with header/TLS fingerprints
  - [x] Bounded privacy-minimized per-client behavioral tracker (`opngw-proxy::bot::BotTracker`) hashing paths, JA4, and User-Agent values over a 60 s sliding window and feeding combined scores into `bot.score` rules and adaptive DDoS evaluation
- [x] Challenge page (own proof of work, accessible fallback, no third-party CAPTCHA)
  - [x] Accessible no-JavaScript / WebCrypto-unavailable fallback inside `opngw-proxy::challenge` (`<details open>` collapsed when JS runs, semantic `<label>` + `aria-live="polite"`, honeypot, minimum dwell time, deterministic signed seed verification, and single-use `UsedChallenges` replay guard)
  - [x] Configurable PoW difficulty (`issue_with_difficulty`, `ELEVATED_DIFFICULTY = 18`) for adaptive surge escalation without third-party CAPTCHAs
- [x] Adaptive L7 DDoS mitigation at edge and gateway
  - [x] Per-scope 10 s sliding window + EWMA baseline tracker (`opngw-proxy::ddos::AdaptiveDdos`, `EdgeDdosPolicies`) with frozen baseline during attacks and hysteresis recovery
  - [x] Enforced at both `opngw-edge` (absorbs non-browser/excess floods with `429` + `Retry-After` before forwarding to gateways, honors cluster `opngw_clearance` cookies) and `opngw-gateway` (`monitor` / `mitigate` with `challenge` or `block`, `ddos:adaptive` security events, `opngw_ddos_mitigations_total` metrics)
  - [x] Control-plane persistence (`WafConfig.ddos`, SQLite migration `0055_ddos.sql`), declarative export/apply, and signed snapshot deployment
- [x] Waiting room for traffic peaks
  - [x] Per-route waiting room engine (`opngw-proxy::waiting_room::WaitingRooms`) enforcing `max_active_users`, `new_users_per_minute`, sliding `session_ttl_seconds`, and strict FIFO ordering via signed Ed25519 `opngw_wr` cookies
  - [x] Accessible auto-refreshing HTML waiting room (`503` + `Retry-After` + `<meta http-equiv="refresh">` + strict CSP) for browsers, JSON status for API clients, and Prometheus gauges (`opngw_waiting_room_active`, `opngw_waiting_room_queued`)
  - [x] Control-plane persistence (`RouteConfig.waiting_room`, SQLite migration `0056_waiting_room.sql`), declarative export/apply, and signed snapshot deployment
- [x] **Outcome:** volumetric and automated abuse is absorbed before it reaches the targets

## M13 – Edge delivery & programmability

- [x] Response caching (tenant-isolated), purge API, tiered cache
  - [x] Strictly tenant-isolated in-memory HTTP response cache (`opngw-proxy::cache::ResponseCache`, 64 MiB bounded LRU) honoring `Cache-Control` (`s-maxage`, `max-age`, `private`, `no-store`, `no-cache`), `Set-Cookie`, `Vary`, `ETag`/`If-None-Match` (`304`), `Cache-Tag`/`Surrogate-Key`, `Age`/`X-Opngw-Cache`, and `stale-while-error` fallback
  - [x] Two-tier caching across `opngw-edge` (L1, `EDGE-HIT`) and `opngw-gateway` (L2, `HIT`) configured per route (`RouteConfig.cache`, SQLite migration `0057_route_cache.sql`, declarative export/apply, signed snapshots)
  - [x] Instant cluster-wide tenant-isolated purge API (`POST /api/v1/tenants/{tenant}/cache/purge`) supporting `all`, exact paths, prefix wildcards, tags, and host filters broadcast to all edge and gateway nodes over the Sync `Queries` stream
- [x] Geo/latency steering between regions
  - [x] Per-gateway EWMA RTT measurement from active health probes and live forwards in `opngw-proxy::edge` with 5 ms tie-breaking bands
  - [x] Configurable edge steering policies (`local_first`, `lowest_latency`, `geo_latency` with local `.mmdb` GeoIP country-to-region mapping in `[steering]`) respecting ADR-0042 pinned-tenant residency and exporting `opngw_edge_steered_requests_total`
- [x] HTTP/3
  - [x] QUIC / HTTP/3 (`ALPN = h3`) public listener in `opngw-proxy::h3_server` (`quinn` + `h3` + `h3-quinn`) enabled via `[listener] http3 = true` on both `opngw-gateway` and `opngw-edge`
  - [x] Shares dynamic SNI certificates (`ListenerCerts`), consumer mTLS verifier (`ConsumerClients`), connection/per-IP/header/body limits, and graceful shutdown with TCP HTTPS, advertising `Alt-Svc: h3=":<port>"; ma=86400` on HTTP/1.1 & HTTP/2 responses
- [x] WASM plugins (proxy-wasm) for custom edge logic
  - [x] Pure-Rust `proxy-wasm` ABI v0.2.1 host (`opngw-proxy::wasm`, `wasmi` 2.0, `unsafe_code = "forbid"`) with deterministic fuel metering, 4 MiB linear memory cap, `PluginConfiguration`, header read/write/remove/pairs, `proxy_send_local_response`, properties, and `fail_open` control
  - [x] Per-route configuration (`RouteConfig.wasm_plugins`, SQLite migration `0059_wasm_plugins.sql`, declarative export/apply, signed snapshots) compiled once on snapshot swap and executed on request and response header phases
- [x] Terraform/OpenTofu provider
  - [x] Protocol v6 Go provider in `terraform-provider-opngw/` (Terraform Plugin Framework) targeting the Management API (`/api/v1`) with Bearer token authentication
  - [x] Full CRUD resources (`opngw_pool`, `opngw_api`, `opngw_route`, `opngw_firewall_rule`, `opngw_portal`, `opngw_deployment`) and `data.opngw_usage` data source with schema/client tests and HCL examples
- [x] Developer portal
  - [x] Per-tenant self-hosted developer portal configuration (`PortalSettings`, SQLite migration `0058_developer_portal.sql`, `GET/PUT /api/v1/tenants/{tenant}/portal`)
  - [x] Authenticated API catalog & OpenAPI specification endpoints (`/api/v1/tenants/{tenant}/portal/catalog`, `/portal/apis/{id}/openapi.json`) plus optional unauthenticated read-only HTML portal & specs at `/portal/{tenant}` with strict CSP
  - [x] Scoped self-service developer API key issuance, owner-only listing, per-user active key cap, TTL enforcement, and owner-only revocation (`/api/v1/tenants/{tenant}/portal/keys`) with instant snapshot republish
- [x] Usage metering
  - [x] End-to-end metering of both versioned and unversioned API routes (`RouteConfig.api`, `opngw-proxy::Gateway::report`, `opngw-control` `version_usage` & `quota_usage`)
  - [x] Tenant-wide usage summary (`GET /api/v1/tenants/{tenant}/usage`) with per-API, per-caller, daily breakdowns and live quota utilization percentages
  - [x] Billing export (`GET /api/v1/tenants/{tenant}/usage/export`) in JSON and formula-safe RFC 4180 CSV formats
- [x] **Outcome:** opngw replaces a CDN/edge proxy for API and web traffic in self-hosted setups

## M14 – Zero Trust access & DNS (optional)

- [x] Identity-aware access to internal applications
  - [x] `RouteAccess.zero_trust` (`ZeroTrustRule`) with directory binding, email / email-domain / group / role / source-CIDR allowlists, optional MFA requirement (`amr`/`mfa`), configurable session TTL, and custom or directory login URL (declarative export/apply & signed snapshots)
  - [x] Gateway IAP engine (`opngw-proxy::zero_trust`): cluster-verifiable Ed25519 `opngw_zt` session cookies (stripped from upstream requests), browser HTML `302` sign-in redirect, `POST /.well-known/opngw/zt/session` token exchange, `GET /.well-known/opngw/zt/logout`, and signed `X-Opngw-Identity` (`auth_method = "zero_trust"`)
  - [x] Sign-in through the user directory and revocation (ADR-0112): per-directory public Zero Trust client, authorization code flow with PKCE, `state`/`nonce` in a signed `opngw_zt_flow` cookie, code exchange and ID token check at `/.well-known/opngw/zt/callback`; disabled, deleted, signed-out and SCIM-deprovisioned people lose their sessions with the next snapshot (`realm_revocations`, migration 0118)
- [x] Optional authoritative DNS with DNSSEC and health-based records
  - [x] Control-plane DNS zone & record management API (`/api/v1/tenants/{tenant}/dns/zones/...`, SQLite migration `0060_dns_zones.sql`), automatic SOA serial bumps, `DNSSEC` (`ECDSAP256SHA256`, RFC 6605) CSK generation with Vault-sealed private keys and registrar-ready `DS` records, and live snapshot republication
  - [x] Pure-Rust authoritative DNS server over UDP & TCP (`opngw-proxy::dns`, `[dns]` on `opngw-gateway` & `opngw-edge`) supporting `A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`, `SRV`, `CAA`, `SOA`, `DNSKEY`, wildcards, live `ECDSAP256SHA256` `RRSIG` + minimal `NSEC` signing (`EDNS0` `DO=1`), and health-based `A`/`AAAA` filtering against pool/gateway health with all-down fallback
- [x] **Outcome:** internal tools behind the same gateway, DNS without an external provider

## M15 – Infrastructure providers & internal DNS

Builds on M6 (setup keys, images, edge); can follow right after it.

- [x] Provider interface (machines, networks, firewall, floating IPs) referencing encrypted write-only platform secrets
  - [x] Normalize provider-neutral machine, private-network, firewall and floating-IP operations behind an async Rust contract.
  - [x] Persist provider settings and vault-sealed credentials; expose platform-only create/list/delete endpoints that never return or log secret data.
  - [x] Update provider settings and switch credential references without exposing values; rotate values through write-only secret replacement.
  - [x] Manage provider records in the platform console using secret metadata; secret values remain write-only.
  - [x] Show adapter readiness in the provider form and explain that containerd belongs to runner nodes, not provider credentials.
  - [x] Read safe Hetzner Cloud choices (locations, server types, system images, private networks) and Proxmox nodes/image storages through a platform-only API; guide provider settings with those choices and field-level help.
  - [x] Guide provider creation and editing through provider, credentials, settings and review steps.
- [ ] Proxmox VE provider (API token, cloud-init template clone, node/storage/bridge placement); (target: v0.2.1, not 0.2.0)
  today only a read-only catalog (`providers/proxmox.rs`) (needs: real Proxmox VE host)
- [x] Hetzner Cloud provider (servers, private networks, firewalls, placement groups, IPs)
  (`crates/opngw-control/src/providers/hetzner.rs`; all parts below)
  - [x] Create, list and delete opngw-labeled Hetzner Cloud servers via the REST API.
  - [x] Reconcile and delete opngw-owned private networks, with location-derived network zones and subnet creation.
  - [x] Create/update owned firewalls with normalized ingress/egress rules; reserve and release owned IPv4 floating IPs.
  - [x] Create/find/delete opngw-owned spread placement groups and optionally assign created servers to them.
- [x] Hetzner Load Balancer managed by the provider (gateways as targets, TCP + PROXY protocol, checks)
  - [x] Create/reconcile/delete opngw-owned Hetzner load balancers with TCP services, PROXY protocol, health checks and gateway server targets.
- [x] Docker provider via local socket (containers on the control plane host)
  (ADR-0119 §1: `providers/docker.rs`, Engine API over the Unix socket, hardened labelled
  containers with a state volume, configuration uploaded before start; opt-in socket mount
  `docker-compose.docker-provider.yml`)
- [ ] `opngw-agent` for remote container hosts: containerd for Linux containers, with an explicit (target: v0.2.1, not 0.2.0)
  runwasi option for Wasm/WASI workloads. Outbound mTLS, setup-key enrollment, restricted operations
  and an image allowlist. Docker remains a separate single-host provider.
  - [x] Agent command checks the local containerd API and selected shim before enrollment.
  - [x] `opngw-agent enroll` joins through the existing TLS Sync API and stores node credentials with mode `0600`.
  - [x] Enrollment generates a private key locally and obtains a node identity certificate from `Certify` for later outbound mTLS.
  - [x] Default-deny workload request validation with exact image allowlisting; reject privileged mode, host networking/mounts, and added Linux capabilities.
  - [x] Restricted `opngw-agent workload` start/stop/delete operations through containerd gRPC for existing opngw-labeled containers.
  - [x] Add a `runner` node role and an authenticated outbound agent connection (setup key,
    `Join`/`Certify`, token-authenticated runner stream; ADR-0053, `opngw-agent run`).
  - [ ] Authenticate the runner connection with its issued mTLS identity instead of the token. (target: v0.2.1, not 0.2.0)
  - [ ] Create workloads with a constrained OCI spec, exact image allowlist, isolated network and volume policy; select runc or runwasi explicitly. (target: v0.2.1, not 0.2.0)
  - [ ] Dispatch and audit idempotent workload commands from the control plane; report status and failures to the platform console. (target: v0.2.1, not 0.2.0)
- [x] Provisioning jobs: single-use setup keys, cloud-init, state machine, cleanup on failure
  (ADR-0119 §3–§4: `provisioning.rs`, migration 0142, platform-only
  `/platform/infrastructure/provisioning-jobs`; requested → creating → enrolling → ready |
  failed → cleaned, decommission drains; every provider call audited as `provider.<operation>`)
- [x] Console: deploy gateways/edges per click (provider, location, size, region, count), progress
  (opngw-platform: Infrastructure → Deployments with each job's state and progress, Deploy nodes
  as a create flow; drain/cancel per node)
  - [x] Keep node administration and gateway bootstrap instructions platform-only; tenant console shows summarized configuration activation without node details.
- [x] Reconciliation desired vs. actual, scale down with drain, audit of provider calls
  (ADR-0119 §5–§6: node pools, migration 0143, `/platform/infrastructure/node-pools`; newest nodes
  drain (unapproved, configuration republished) before removal; leftovers of cleaned jobs deleted,
  unknown machines only reported as `provider.orphan`, ready jobs without machine replaced)
- [x] Internal DNS zone in the control plane (hickory), records from nodes and services
  (ADR-0118: `<component>.<environment>.<application>.internal` and `<component>.<application>.internal`
  per tenant, `smtp.opngw` for every tenant, `<node>.node.opngw` for the platform view;
  `[hosting.internal_dns]` with upstreams, service addresses and TTL; node addresses from the
  runners' connections, migration 0127; each runner's part in its signed assignment from agent 0.1.6 on)
- [x] Nodes answer the internal zone from the snapshot (static stability), upstream forwarding
  (ADR-0118: the resolver container `opngw-dns` (`opngw-agent dns`) on each runner host, attached
  by the runner to every environment network at its `.254` and set as the containers' DNS server;
  answers from the file the runner writes from the persisted signed assignment, a tenant view per
  network with the peer checked against its subnet, forwarding byte for byte (DNSSEC passthrough),
  `.internal`/`.opngw` and single-label names never forwarded, nothing published on the host)
- [x] Internal DNS is the resolver of every runner workload, Cloudflare upstreams by default
  (ADR-0118 addendum 2026-12-06: tenant view at `.254` for app/database/storage containers, class
  hosts and container instances; a shared view (services only) for isolate hosts and container
  jobs on the bridge address, build steps on the build network's `.254` and the browsers' egress;
  upstreams `1.1.1.1`/`1.0.0.1` and their IPv6 addresses unless configured, `["system"]` for the
  host's, UDP with TCP fallback; `install.sh --dns-upstreams`/`--no-internal-dns` kept in `.env`)
- [x] Reuse tenant DNS-provider credentials beyond ACME DNS-01 through a provider-neutral record
  API; start with Cloudflare, then add Hetzner DNS and a portable RFC 2136 or operator-approved
  webhook adapter. List, create and update by stable provider record ID; keep secrets write-only.
  - [x] Read-only Cloudflare preview for an exact tenant route hostname: compare desired A/AAAA/CNAME
    against existing records, report conflicts without exposing record values or changing the zone.
  - [x] Persist pending and active ownership with stable Cloudflare zone/record IDs; create only
    new A/AAAA/CNAME records at exact tenant route hosts, with a recovery marker for retries.
  - [x] Update and delete opngw-owned Cloudflare records by stable provider ID, after checking
    zone, marker and old value; retain durable mutation intent across retries.
  - [x] Preview a caller-supplied DNS declaration against a specific deployed revision and
    Cloudflare's current records; report create/unchanged/update/pending/conflict without writes.
  - [x] Store editable tenant DNS declarations and capture immutable copies with each deployment
    revision, including rollback revisions; include DNS in pending-change and discard handling.
  - [x] Read saved revision declarations into a read-only DNS preview, grouped by provider,
    and compare each route host with Cloudflare records and opngw ownership markers.
  - [x] Derive read-only removal candidates across revisions (new deployments and rollbacks) by
    comparing the target revision against the immediately preceding revision; mark `delete` only
    when opngw owns the provider record ID and the live record still matches ownership.
  - [x] Reconcile DNS with deployment changes and detect externally modified records before
    any automatic mutation (`GET /tenants/{tenant}/managed-dns-records/drift` read-only drift
    report across all owned records, `POST /tenants/{tenant}/managed-dns-records/reconcile` with
    pre-mutation `abort_on_drift` gate, pending-intent recovery, multi-revision orphan cleanup,
    and `managed_dns.reconcile` audit summary).
  - [x] Add a second portable adapter to the same record contract: Technitium DNS Server
    (ADR-0116; operator allowlist `[dns.technitium] allowed_urls`, marker in `comments`, IDs
    derived from it; DNS-01, route records and automatic email DNS; tests against a real server
    via `scripts/technitium-test.sh`).
  - [x] Records of every usual type through the same contract (ADR-0115): A, AAAA, CNAME, TXT,
    MX, SRV, CAA and NS validated per type, record sets next to foreign values; names only where
    the tenant owns them (route/application hosts, verified domains, closest claim wins); domain
    verification records published through the tenant's provider and verified automatically;
    installation trust (`[domains] trusted_suffixes`) for lab installations.
  - [x] Add Hetzner DNS to the same record contract (ADR-0168; kind `hetzner` through the
    Hetzner Cloud API, zones by walking up the name, only opngw's values in a record set added or
    removed, marker in the value's `comment` and IDs derived from it like Technitium, 429/5xx
    retried with backoff, actions polled; tests against a local mock of the API).
- [x] Deployment configuration can reference a DNS provider and zone and declare the public
  A/AAAA/CNAME records for its gateway or application hostnames. Show a diff before apply, verify
  zone ownership, reconcile idempotently and track the exact records opngw created. A conflict
  with an unowned record fails without mutation; rollback removes only opngw-owned records.
  - [x] Tenant draft declarations reference a Cloudflare provider and exact route host;
    deployment revisions retain the declarations without changing provider DNS.
  - [x] Read stored declarations into the deployment DNS plan without a request body, including
    ownership-verified removal candidates from the immediately preceding revision.
  - [x] Apply only conflict-free records with an explicit operator action and auditable status
    before automatic rollout (`POST /tenants/{tenant}/deployments/{revision}/dns/apply`,
    `ConfigDeploy` permission, opt-in `allow_deletes`, per-entry outcomes and `deployment_dns.apply`
    audit summary).
  - Done for gateway route hosts; application hostnames are the M18 item "Optional deployment
    DNS binding" (ADR-0082: the building blocks are kept but not extended).
- [ ] **Outcome:** a new gateway at Proxmox, Hetzner or on a Docker host is one click away and (target: v0.2.1, not 0.2.0)
  reachable by name (needs: real Proxmox VE host and Hetzner Cloud account)

## M16 – Kubernetes

Struck by user decision (2026-12-05): opngw does not ship a Kubernetes deployment; binaries and
Docker are the supported installation paths.

~~Lower priority than binary and standalone Docker; builds on M6.~~

- [ ] ~~Helm chart: control plane, gateways, optional edges; same images, join via setup keys (needs: Kubernetes cluster)~~
- [ ] ~~`LoadBalancer` services with PROXY protocol or `externalTrafficPolicy: Local` (needs: Kubernetes cluster)~~
- [ ] ~~PodDisruptionBudgets, anti-affinity, probes on the admin endpoints, secrets (needs: Kubernetes cluster)~~
- [ ] ~~cert-manager issuer for the internal ACME server (needs: Kubernetes cluster)~~
- [ ] ~~**Outcome:** the same setup as with Docker runs on Kubernetes behind its load balancer (needs: Kubernetes cluster)~~

## M17 – User directory

Built-in directory of application end users (PLAN §5.11) – the primary identity feature for
applications behind opngw, an own IdP; external IdPs remain possible as an upstream. Builds on M9; next
after M9, ahead of M10–M16 (first application: Manduo).

- [x] Console: "Directories" renamed to "Token issuers" (external OAuth/OIDC providers for API clients)
- [x] Local users with passkey and password sign-in and optional sign-up
- [x] Directory groups, membership in the console and management API, optional `groups` claim
- [x] Directory-specific schemas for user attributes (text, integer, Boolean; management API and person exports)
- [x] Organizations in the directory (customers of the tenant, B2B): members, invitations, roles per
  organization (ADR-0050)
- [x] Roles and permissions in the tokens; routes can require them at the gateway
- [x] Second factor for end users: passkeys, TOTP, recovery codes; account lock and recovery (ADR-0049)
- [x] Require MFA for application tokens per directory, including code and refresh exchanges
- [x] External OIDC providers as upstreams of a directory for social and enterprise sign-in
- [x] OIDC provider for the tenant's applications; gateway validates its tokens natively (ADR-0048)
- [x] Management API for applications via scoped tokens; export and deletion of people (ADR-0051)
- [x] Hosted sign-in pages on a domain of their own (e.g. `id.manduo.app`): verified domain, ACME
  certificate, passkey and password, invitations, languages (de/en)
- [x] Mail (SMTP): invitations, password reset, e-mail confirmation, optional sign-up (ADR-0049)
- [x] Branding per directory and application: logo, colors, background, texts, favicon, legal links
- [x] Hosted login uses the console's Kumo design tokens. Application overrides also apply to invitations.
- [x] Token issuer in the identity header
- [x] Agent skills: sign-in with the directory (OIDC client for Next.js, Go), updated starters
- [x] Manduo development OIDC client, Mailpit registration and signed identity through the local gateway
- [x] Bind Manduo tenants to directory organizations. Staff can choose an organization, portal sign-in
      requests its bound organization, and the Go API checks the signed issuer and organization.
- [x] **Outcome:** an application behind opngw gets user management without implementing it
      (Manduo development login, invitations and signed gateway identity verified end to end)

## M18 – Application hosting

Run applications on opngw, similar to Coolify or Dokploy (PLAN §6.9); builds on M15 (agent, internal
DNS).

- [x] "Connect GitHub": GitHub App per installation, repository selection, signed push/PR webhooks,
  short-lived clone tokens (GitLab, Gitea/Forgejo and plain Git later)
  - [x] GitHub App from the manifest flow, installations bound per tenant after OAuth proof,
    repository picker, installation tokens for manifests and builds, signed push webhooks with
    automatic deployment (ADR-0059)
  - [x] Connections per organization (all its tenants) and per person (their tenants), repository
    picker grouped by source, app created under a GitHub organization (ADR-0084)
  - [x] Pull-request webhooks for preview environments (ADR-0100)
- [x] `opngw.yaml` schema (versioned, validated with positions): services, build or image, ports,
  replicas, resources, health checks, volumes, environment, secret references; one file can
  declare several independently built components from one repository, with explicit build
  contexts, dependencies, routes, internal names, and environment-specific settings.
  (`opngw_core::manifest`, ADR-0052, offline `opngw app validate`,
  [guide](https://developers.opngw.com/developers/applications/manifest))
- [x] Application creation asks for **API**, **Application**, **Workflow**, or **Import from
  `opngw.yaml`**. Repository detection may suggest a preset, but a checked-in manifest takes
  precedence; a monorepo can mix all three component types in one application/deployment.
  - [x] Applications per tenant with stored, validated manifests (management API, audit log) and a
    console wizard for API / Application / Workflow starters or `opngw.yaml` import
  - [x] Import from a GitHub repository (reads `opngw.yaml`, connects the source)
  - [x] One-click deployment from a link to a public repository or from a connected GitHub
    repository (`/deploy?repository=…`)
  - [x] Repository detection suggests a preset (`POST …/applications/detect`, console import
    without `opngw.yaml`, ADR-0101)
- [x] Framework presets: Next.js, Astro, vinext, Angular and static sites for frontends;
  Go, Python/FastAPI, Hono and Express for APIs; Python and TypeScript for workflows. Preserve
  Dockerfile/image and custom build-command escape hatches so the model is framework-neutral.
  - [x] Presets in `opngw.yaml` and the starters (`opngw_core::manifest::Preset`), Dockerfile,
    image and build-command escape hatches
  - [x] Builds generate the preset's Dockerfile (`Preset::dockerfile`, `BuildJob.dockerfile_text`;
    runners from agent 0.1.6, ADR-0101)
- [x] Late M18 migration path for `wrangler.jsonc` (and `wrangler.json`): parse JSONC, preview
  a field-by-field mapping to `opngw.yaml`, then import name/entry point, static assets, build,
  routes, environments, non-secret variables, secret references, service bindings and schedules
  where opngw equivalents exist. Support several Wrangler configs in one monorepo. Report every
  unsupported binding/compatibility flag before deployment; never silently drop it, import a
  secret value, or change DNS during import.
  - [x] Field-by-field preview: `mapping` in `POST …/applications/translate` (Wrangler key path →
    `opngw.yaml` path or the diagnostic code), shown by `opngw translate`; an environment's own
    routes/triggers/name are warning `env_key_ignored` instead of dropped silently; tests for
    secret names only and no DNS change; shown in the console's import (ADR-0122 addendum
    2026-12-07)
  - [x] Monorepos: `opngw translate --all` translates every directory with a Wrangler file (one
    application per `path`, duplicate names refused, service bindings to siblings resolved)
- [x] Workers projects deploy without manual steps (user decision 2026-12-04, v0.2.0): a
  repository with `wrangler.jsonc`/`wrangler.json`/`wrangler.toml` and no `opngw.yaml` is
  connected and deployed as it is — opngw translates the Wrangler configuration on every build
  (the import above is the same translator, run implicitly), and the code runs unchanged.
  Bindings expose Cloudflare's APIs exactly (D1 `prepare/bind/all/first/run/batch/exec`, R2,
  KV, Queues producer and consumer, Durable Objects, Workflows, service bindings, `scheduled`,
  `email`, static assets, `vars`/secrets, compatibility dates and flags as workerd supports
  them), verified by running Cloudflare's own Workers examples and templates unchanged in CI.
  Anything without an opngw equivalent fails the build with a precise message instead of a manual
  migration step. Every framework that deploys to Cloudflare Workers deploys the same way to
  opngw isolates, unchanged: vinext, Next.js (OpenNext), Astro, SvelteKit, Nuxt, Remix/React
  Router, TanStack Start, Hono, Qwik, Analog and the others Cloudflare documents, each with its
  own Cloudflare adapter and covered by the CI suite (user, 2026-12-04: "vinext usw soll auch
  funktionieren und alles andere auch").
  Documented exceptions: `ai` (M30, v0.2.3), `vpc_services` (M29, v0.2.2), Angular's C3 template
  (`allowedHosts: ['localhost']`, upstream; docs:
  developers/applications/workers.md#angular-allow-your-hosts)
  - [x] Cloudflare's templates and C3's examples per binding kind (7 + 7) green in the e2e step
    `workers` (ADR-0122 §10)
  - [x] Framework matrix green from each framework's C3 command and Cloudflare adapter, unchanged
    (ADR-0122 addendum 2026-12-05): vinext (`cloudflare.config.ts`, the cf Build Output),
    OpenNext, Astro, SvelteKit, Nuxt, React Router, React, Vue, TanStack Start, RedwoodSDK, Qwik,
    Analog, SolidStart, Vike, Waku, Docusaurus, Gatsby, Hono
  - [ ] ~~Angular: blocked outside opngw. C3's template (create-cloudflare 2.75.4) constructs
    `AngularAppEngine({ allowedHosts: ['localhost'] })`, and `@angular/ssr` 22 answers 400 for
    every other host, on Cloudflare's `workers.dev` as on opngw (the e2e step checks that
    identical 400). It needs a fix in C3's template or the app (`security.allowedHosts`).~~
    Upstream exception (user decision 2026-12-07): the app lists its hosts
    (developers/applications/workers.md#angular-allow-your-hosts)
  - [x] Runtime gaps closed (ADR-0122 addendum A3): R2 multipart uploads, service binding RPC and
    named entrypoints, the Cache API, version metadata, rate limits, Secrets Store, Analytics
    Engine, mTLS certificates, renamed Durable Object classes; D1 `dump()` fails as on Cloudflare
- [x] Treat Wrangler configuration compatibility and Workers runtime compatibility separately:
  validate Cloudflare-specific APIs against available opngw runtimes/bindings (M19 for storage,
  queues and databases); unsupported behavior is reported before deployment.
  - [x] Runtime catalog generated from the shipped workerd (`scripts/workers-runtime.py`, gate
    `--check`); the build refuses imports workerd or opngw cannot run (`unsupported_runtime_module`,
    `node_module_without_compat`, `unsupported_node_module`, from esbuild's metafile) (ADR-0166)
  - [x] Preflight of new deployments and of the translation against the installation's
    capabilities (`binding_unavailable`, `422 runtime_incompatible`); running deployments stay
    (ADR-0166 §4)
  - [ ] Local runtime check: `opngw translate --bundle` (later)
- [ ] ~~Workflow components support scheduled, event/queue and explicit API invocation without a
  mandatory public route; track runs, retries, timeouts and per-run logs separately from services.~~
  Redundant: workflows and cron run on demand (M23) with durable steps, retries and a run history
  (M25), not as permanently running containers (PLATFORM.md §3.6, §4)
- [x] Optional deployment DNS binding: choose a configured provider and zone, publish only the
  application's declared public hostnames, and report DNS sync status alongside deployment status.
  As built (ADR-0168 §3): `environments.<env>.dns: {provider, zone}` in `opngw.yaml` or `PATCH
  /tenants/{tenant}/applications/{id}/environments/{environment}`; CNAME to `[hosting] dns_target`
  or A/AAAA of `dns_addresses` (always at a zone's apex); only owned hosts in the zone, diffed
  against the provider and the ownership table (no writes on an unchanged redeploy); removals only
  of records opngw owns that still hold its value; a background sync after every live deployment
  with a `dns` status (`synced`, `pending`, `conflict`, `error`) on the deployment, retried by
  `POST …/deployments/{id}/dns-sync` and `opngw deployments dns-sync`; `dns.record.write` and
  `dns.record.delete` audit entries; migrations 0198.
- [x] Routes from `opngw.yaml` in the normal route model (WAF, auth, rate limits, identity header)
- [x] Sign-in as a manifest resource (`kind: oidc`): user directory and OpenID Connect client chosen
  or created at deployment, issuer, client ID and secret passed on (ADR-0076)
  - [x] Roles, groups and profile fields of the directory from the manifest, applied and marked
    `managed_by` by every deployment (ADR-0076 addendum "directory schema")
  (pools from reported runner addresses, ADR-0054)
- [ ] Builder nodes: rootless BuildKit, no control plane secrets, push to an external OCI registry (target: v0.2.1, not 0.2.0)
  - [x] Rootless BuildKit on the single host, builds from the application's repository (token as
    a BuildKit secret only), push to the internal registry, deploy by digest (ADR-0057, ADR-0058)
  - [ ] Dedicated builder nodes, external registries (target: v0.2.1, not 0.2.0)
- [ ] Deployment nodes (role `runner`, setup keys); pluggable container runtime via `opngw-agent` (target: v0.2.1, not 0.2.0)
  (restricted operations, no privileged containers, image allowlist): Docker Engine for simple
  single-host setups and native `containerd` (gRPC + CNI, per-tenant namespaces, optional
  gVisor/`runsc` sandboxing and `runwasi` shims) for hardened multi-tenant production runners
  - [x] Role `runner`, runner API with signed assignments and container reports, `opngw-agent run`
    with the Docker Engine backend (ADR-0053, [guide](https://developers.opngw.com/self-hosting/runners))
  - [x] Stage A: gVisor (`runsc`) through the Docker Engine — `isolation: sandboxed`, `[hosting]
    sandbox` policy, runner probe (start, every 6 h) and reporting, verified-runner selection,
    `sandbox_unavailable` preflight, `install.sh --sandbox gvisor` (ADR-0169)
  - [ ] Stage B: containerd backend with `runsc` as runtime class (ADR-0169 §1) (target: v0.2.1, not 0.2.0)
    - [x] Disk watch and report: runners measure their file systems and the space of each volume,
      shown on the node list; a runner low on space is a platform event (`runner.disk_low`,
      `runner.disk_recovered`) and mails the platform admins. Per-volume quotas are not enforced
      (see Later)
    - [x] Follow-up after B2: a fixed numeric `uid:gid` for container jobs and browser containers
      (today their images decide; ADR-0169 notes B2b)
  - [ ] Stage C: runwasi shims for WebAssembly workloads (ADR-0169 §1) (target: v0.2.1, not 0.2.0)
- [x] Image registry per organization: `docker push`/`pull` of `registry.<domain>/<org>/…` with
  token authentication (management tokens with `registry:pull`/`registry:push`, OAuth2 refresh
  tokens, device login via `opngw registry login`), rights from organization and tenant roles,
  console API for repositories, tags and deletion, own images deployable by digest (ADR-0077,
  [guide](https://developers.opngw.com/developers/registry))
- [x] Developer CLI in the style of Vercel's: one `opngw` binary, sign-in through the browser,
  management tokens only for CI/CD (ADR-0089, [guide](https://developers.opngw.com/developers/cli))
  - [x] `opngw login|logout|whoami|switch` (device login approved in the console, login token as
    bearer with the person's rights), `opngw registry setup|repos|tags|delete` and the docker
    credential helper `docker-credential-opngw`
  - [x] `opngw link|unlink`, `deploy`, `logs` and `env ls|add|rm|pull` on the existing
    application endpoints (`.opngw/project.json`, ADR-0089 step 2)
- [ ] Mobile app for iPhone, iPad and Android (`opngw-app`): applications, deployments, traffic (target: v0.2.1, not 0.2.0)
  and security events of all tenants, deploy and redeploy, notifications
  - [x] Sign-in through the console with PKCE (app sessions as bearer tokens, listed and ended in
    the console), push notifications for failed deployments, expiring certificates and security
    events through the Expo push service (ADR-0078, [guide](https://developers.opngw.com/administrators/mobile-app))
  - [x] Applications, deployments, traffic and security events of all tenants, deploy and
    redeploy (`opngw-app`)
  - [x] Operator MFA through the mobile apps (ADR-0163): discovery document and QR/Universal-Link
    pairing of the opngw app and Authenticator (console, `opngw app connect`), content-free
    native push through APNs or the opngw relay with stored notifications, sign-in approval by
    number matching for console and platform console (required for admins, recovery codes as
    fallback)
  - [ ] App published in the App Store and Google Play (needs: App Store and Google Play (target: v0.2.1, not 0.2.0)
    developer accounts)
- [x] Single-host installation (`install.sh`, Ubuntu/Debian amd64+arm64): control plane, consoles,
  sign-in pages, gateway, runner, internal registry and BuildKit on one server, all nodes joined
  automatically, expandable with setup keys
  - [x] Gateway serves the consoles itself (`app.<domain>`, `admin.<domain>`, platform routes,
    certificates from opngw's ACME client; no Caddy/HAProxy, ADR-0056)
  - [x] Runner, internal registry (TLS + login, internal only) and rootless BuildKit (mTLS,
    AppArmor profile on Ubuntu 23.10+) generated and wired by the installer (ADR-0057)
  - [x] Verified end to end on a fresh server: Debian 13 amd64 (lab host TST, wiped, no Docker),
    `install.sh --install-docker` of opngw adbaae0 with images 0.2.0-dev.202612071442 built from main;
    consoles, registry, CLI install page, container/static/isolate deployments with HTTPS, cold start
    and warm requests checked; the PostgreSQL allowlist bug it found fixed in 825a19d and verified
    by an in-place update to 0.2.0-dev.202612071614 (2026-12-07)
- [x] Wildcard hosts in `opngw.yaml` routes (e.g. customer portals on `<slug>.example.com`) with
  DNS-01 certificates; certificates for every host of a live application are requested
  automatically
- [ ] ~~Kubernetes runtime: namespace per tenant and environment, NetworkPolicies, quotas, rolling updates
  (needs: Kubernetes cluster)~~ (struck: no Kubernetes, user decision 2026-12-05)
- [x] Private network per application and environment; APIs, application servers and workflows
  reach each other via internal DNS over HTTP/HTTP2 or gRPC (Worker-style service bindings),
  without the public gateway. Issue scoped service identities, optional mTLS from the internal
  ACME server, and stable service discovery/configuration for SDKs. Browser code uses a public
  route or same-origin proxy; private DNS remains unavailable to the browser.
  - [x] One private network per application environment; components reach each other by
    component name (ADR-0053), data services only through bindings with an environment
    identity (ADR-0083)
  - [x] Scoped service identities per component, optional mTLS from the internal ACME server,
    stable service discovery/configuration for SDKs (ADR-0162: discovery through
    `OPNGW_COMPONENTS`, identities by CSR from the runner with SDK-signed caller tokens and
    `callers`, `mtls` and environment-bound ACME keys for `.internal` names, h2/gRPC over
    service bindings)
- [x] Secrets per application and environment (sealed in the control plane, injected at deploy time)
  - [x] Generated secrets, computed templates and asked inputs/variables in `opngw.yaml`
    (ADR-0055), built-in `${OPNGW_IDENTITY_AUDIENCE}`
  (ADR-0054, `opngw app secret set`)
- [x] Environments: production from the default branch, previews per pull request with own hostnames
  - [x] Environments by branch; a push to the default branch deploys production
    (`api::hosting::deploy_push`, ADR-0054)
  - [x] Previews per pull request with own hostnames: `<env>-pr-<n>` on `pr-<n>-<host>`, deployed
    from the head on pull request events, removed on close; no forks (ADR-0100)
  - [x] Previews for every application: database branches (ADR-0120), own buckets (`branch:
    empty | copy`) and own user directory or client (`branch: empty | shared`), every other
    resource its own; nothing left after removal (ADR-0120 addendum)
  - [x] Runners remove volumes and Durable Object directories of removed workloads, as the
    control plane retires them in the signed assignment (ADR-0120 addendum, agent 0.1.6)
- [x] Rolling updates gated by health checks, rollback by image digest, deploy history in the audit log
  (release step, drain, `opngw app deploy --wait`, [guide](https://developers.opngw.com/developers/applications/deployments))
  - [x] Deployments pinned to one commit (push: the pushed commit; otherwise the branch resolved
    once, GitHub API or Git smart HTTP): manifest, OpenAPI documents and builds read it;
    `commit_sha` per deployment; a rollback deploys the earlier deployment's images, manifest,
    documents and commit, `"source": "current"` the current `opngw.yaml` (ADR-0054 addendum
    2026-12-08)
- [x] Build and runtime logs and metrics streamed to the console
  - [x] Live runtime logs (SSE), deployment progress with build results, health per component
    and cold starts in the console (ADR-0102)
  - [x] Build output while the build runs: control plane and console stream it (ADR-0102
    addendum); the agent sends it from 0.1.6 (in opngw-agent main)
  - [x] Request metrics per application: the gateways count requests, status classes and latency
    buckets per component and minute and report them with their usage; minutes kept 2 days,
    hours 30 days; `GET …/applications/{id}/metrics?environment=&from=&to=&step=`,
    `opngw app metrics`, chart and per-component table on the console's overview (ADR-0158)
- [x] Console: "Applications" (connect repository, builds, environments, logs, secrets, rollback)
  - [x] Deployments with status and containers, deploy with image digests, rollback, secrets
  - [x] Repository connection (import, token), builds with status and log tail
  - [x] Runtime logs on request (from the runner, not stored)
  - [x] Environments view (environments and open previews with URLs and deployments, replicas)
  - [x] Hosting-first console in the spirit of Coolify, Dokploy and Cloudflare Workers:
    applications first (cards with status, domains, last deployment), application tabs
    (overview, deployments, logs, variables & secrets, domains, settings); APIs and routes move
    under Hosting, and routes/APIs of applications are listed there as managed
  - [x] Applications are the only way to expose a service in the console (ADR-0082): the APIs,
    Routes, Targets, Target pools and Rollout pages are gone; firewall changes go live on save,
    no drafts outside applications
  - [x] OpenAPI document per `api` component (validation, versions, portal), route options
    (`timeout`, `retries`, `cors`, `max_body`, `websocket`) and replica overrides from the
    console and the app (ADR-0082)
    - [x] `openapi:` validated at the gateway and served per environment, route options in the
      manifest, replica overrides without a commit in the API and the console (ADR-0082 addendum)
    - [x] API versions and developer-portal entries from `openapi:`: versions per environment
      from `info.version` with revisions, `GET …/apis`, `…/apis/versions`, `?version=` on the
      document, the console's APIs tab with the rendered reference (ADR-0082 addendum 2026-12-06)
    - [x] Replicas in the mobile app (opngw-app 40caf62: manifest, override and running replicas as in the console)
- [x] Management access of an application (ADR-0138): `kind: management_access` with people
  scopes, limited to the user directory of a sign-in resource; the deployment waits for a
  one-time approval (console `/grants`, `opngw deploy` link and code, `opngw grants`) and resumes;
  the token `opngw_mgmt_…` belongs to the environment (issued, rotated at 90 days or on request
  with a redeploy, revoked with resource, environment or application), every write is audited
  under the application
- [x] Placement by memory budget: the sum of budgets ≤ the runner's reported capacity minus a
  reserve, otherwise 409 no_runner_capacity and a preflight diagnosis — done (ADR-0171): runners
  report their memory (opngw-proto 0.2.0-dev.11), new environments spread to the runner with the
  most room, a redeploy that needs no more is only warned about, `GET /api/v1/nodes` shows each
  runner's budget
- [ ] **Outcome:** a push to a connected monorepo with a UI, API and workflow deploys them as one (target: v0.2.1, not 0.2.0)
  application; server-side components call each other by internal name over HTTP or gRPC

## M19 – Data services

Own object storage (R2 counterpart) and managed databases — both SQLite (Cloudflare D1 model) and
managed PostgreSQL instances via `containerd`/Docker — for hosted applications and APIs
(PLAN §6.10); builds on M18.

- [x] Node roles `storage` and `database`, joined with setup keys
  - [x] Role `storage`: `opngw-agent storage`, storage API streaming buckets and access keys; no
    data-plane calls for roles other than edge and gateway (ADR-0061)
  - [x] Role `database`: `opngw-agent database`, database API streaming databases and token
    hashes (ADR-0065)
- [x] Object storage: S3-compatible API subset (buckets, objects, list v2, multipart, presigned URLs),
  access keys per tenant and bucket with scopes
  - [x] Engine and S3 API: objects, listings v1/v2, multipart, copy, batch delete, conditional
    requests, SigV4 (header, presigned, signed/unsigned `aws-chunked` with trailers), checksums;
    verified with boto3 and the AWS CLI (ADR-0060, `crates/opngw-storage`)
  - [x] Buckets and access keys in the control plane (tenant API, audit, data keys and secrets
    sealed with the vault, secret shown once), storage node role (ADR-0061)
  - [x] Single-host installation: storage node, `s3.<domain>` platform route through the gateway
    (signed `Host` preserved, uploads beyond the node body limit) (ADR-0062)
- [x] Object storage engine: content-addressed chunks with checksums, replication within a region,
  repair, metadata per bucket shard in SQLite
  - [x] Replication within a region and repair: a replica set per bucket placed by the control
    plane (`[storage] replication_factor`, default 3), writes acknowledged by a majority, repair
    by anti-entropy, read leases and quorum reads, failover with epoch fencing, replacement of lost
    nodes, replica health in the API; storage nodes need opngw-storage v0.2.0 and an agent built
    with it (ADR-0139)
  - [x] Checksums: every 64 KiB chunk is authenticated (AES-256-GCM, ADR-0060) and checked again
    whenever a replica copies a blob
  - [x] Content-addressed chunks and metadata shards per bucket: FastCDC chunks named by a keyed
    hash and stored once per bucket, a SQLite metadata shard per bucket split lazily from the node
    database, chunk garbage collection, a scrub that repairs from replicas, replication of missing
    chunks only, `chunks` capability per node; storage nodes need opngw-storage v0.3.0 and an
    agent built with it (ADR-0161)
- [x] Encryption at rest, versioning, lifecycle rules, quotas; public buckets and custom domains via
  the gateways
  - [x] Encryption at rest: AES-256-GCM per blob, key from the bucket's data key (ADR-0060)
  - [x] Quotas per tenant (`[hosting] storage_quota_bytes`, `QuotaExceeded`)
  - [x] Versioning and lifecycle rules (S3 API and console; opngw-storage v0.1.1, storage nodes
    need an agent built with it) (ADR-0107)
  - [x] Public buckets and custom domains via the gateways: managed URL
    `https://<bucket id>.<domain>` (off by default, rate limited) and custom domains (TXT record or
    a verified organization domain, ACME certificate, minimum TLS, cache), only `GET`/`HEAD` of
    objects, signed by the gateways with a derived read-only key (ADR-0127)
- [x] SQLite databases (D1 architecture) per application and environment:
  - [x] Single-primary writer per database (WAL mode) with HTTP/JSON query API (bound parameters,
    transactional batches) and strict resource limits (size, statement time, rows)
    - [x] Engine and query API with authorizer, limits and token hashes (ADR-0064,
      `crates/opngw-database`)
    - [x] Database nodes, databases and tokens (ADR-0065); single-host installation on
      `db.<domain>`, console, `resources: { db: { kind: sqlite } }` (ADR-0066)
  - [x] Continuous WAL-frame shipping to the built-in S3 object storage for durability, snapshots,
    and point-in-time recovery ("Time Travel")
    - [x] Generations of snapshot plus checksum-verified WAL segments per commit, uploads to the
      platform bucket `opngw-backups`, automatic restore of missing databases, 7-day retention,
      point-in-time restore through API and console (ADR-0067)
  - [x] Asynchronous read replicas pulling WAL frames with optional session LSN/bookmark tokens
    for read-your-own-writes consistency (writes transparently routed to the primary)
    - [x] Bookmarks `<generation>-<sequence>`, replicas on the other database nodes pulling the
      primary's snapshot and WAL frames (long polling), sessions `first-primary`,
      `first-unconstrained` or a bookmark (`x-opngw-session`), writes and unserved sessions
      forwarded to the primary, lag per replica, `read_replication.mode` per database, sessions in
      the bindings RPC and all four SDKs (ADR-0125)
  - [x] FTS5 full-text search (`fts5`, `fts5vocab`) as on D1; other virtual tables refused
- [x] Managed PostgreSQL instances per application and environment provisioned via `opngw-agent`
  (`containerd` / Docker runtime): isolated volumes, automated base backups + WAL archiving to
  opngw S3 object storage, connection pooling, and rolling minor upgrades
  - [x] `resources: { db: { kind: postgres } }`: instance per environment on the runner (Docker),
    isolated volume, owner role for migrations and application role without `BYPASSRLS`, URLs as
    secrets, images pinned by digest (ADR-0068)
  - [x] WAL archiving and daily base backups to the platform bucket `opngw-postgres-backups`,
    7-day retention; restore verified against a real Docker Engine (ADR-0069)
  - [x] Point-in-time restore through API and console, rebuilt by the runner stop-first
    (ADR-0070)
  - [x] Connection pooling for standalone databases in the bindings proxy (ADR-0083)
  - [ ] ~~Connection pooling of an application's own instance~~ — not pooled by decision; its
    components connect directly inside the environment network (ADR-0083)
  - [x] Minor upgrades: images pinned per instance, planned upgrade with an export first and a
    rollback when the new image does not come up, audited (ADR-0106)
- [x] Strict database network isolation: databases are never exposed publicly; access is allowed
  **only** via the authenticated HTTP/JSON query API or directly inside the application's private
  virtual network (CNI/overlay + internal DNS, e.g. `db.<app>.internal`, with optional mTLS)
  (ADR-0083: public PostgreSQL listener removed, `s3.`/`db.<domain>` only with `--public-…`,
  binding names in the environment network, mTLS beyond it)
- [x] Migrations from the repository (`migrations/`) on deploy (the manifest's `release` step,
  ADR-0054; Strata `migrate`)
- [x] `opngw.yaml` bindings: `provider: opngw` (`engine: sqlite` or `engine: postgres`, plus S3
  buckets) or `provider: external` (Supabase, self-hosted PostgreSQL/MySQL, any S3) with sealed
  credentials, injected as environment variables
  - [x] Buckets: `resources: { files: { kind: bucket } }`, bucket and scoped key per environment,
    `${files-bucket}`, `${files-endpoint}`, `${files-access-key-id}` and a secret (ADR-0063)
  - [x] `provider: external` for buckets, PostgreSQL and MySQL: connection details asked for per
    environment, same variable and secret names (ADR-0073)
- [x] Console: buckets (browse, keys, usage) and databases (SQLite & PostgreSQL provisioning, query
  console, backups, point-in-time restore)
  - [x] Buckets and access keys (create, search, delete; secret shown once)
  - [x] Databases: SQLite and PostgreSQL provisioning, query console (database editor,
    ADR-0083), backups and point-in-time restore (ADR-0067, ADR-0070), PostgreSQL export/import
  - [x] Browse bucket objects, bucket usage: folders, paging, uploads in parts, downloads, metadata,
    presigned links; `opngw storage ls|cp|rm` (ADR-0105)
- [x] Complete tenant export and import between installations (ADR-0071)
  - [x] Encrypted archive (Argon2id, AES-256-GCM), every tenant table by schema with secrets
    resealed, API with `org:manage`, coverage test for new tables
  - [x] Bucket objects and database contents in the archive
  - [x] Console
- [x] **Outcome:** a hosted application gets Cloudflare-style S3 object storage and isolated SQLite
  or PostgreSQL databases (reachable only via API or its private application network), or swaps to
  an external provider by changing one line in `opngw.yaml`

## M20 – Enterprise SSO for applications

Enterprise customers of a tenant sign in to the tenant's application with their own IdP, while
ordinary users keep passkeys or passwords (PLAN §5.12); builds on M17 and on the SAML verifier of M9
(D18).

- [x] SSO connection per directory organization: SAML 2.0 and OIDC, set up by the tenant admin or
  self-service by the customer's IT (setup link)
  - [x] One SAML 2.0 or OIDC connection per organization, management API, certificates with expiry,
    test sign-in, audit trail (ADR-0109)
  - [x] Setup link (1 h–7 d, revocable) and its API on the sign-in listener (`/login/v1/sso-setup`)
  - [x] Page for the setup link in the sign-in application (`/sso-setup?token=…`, opngw-login)
- [x] Domain verification (DNS TXT) and home realm discovery by e-mail domain
- [x] Just-in-time provisioning, attribute and group → role mapping per connection
- [x] SCIM 2.0 server per organization (users and groups created, updated and deactivated by the
  customer's IdP)
- [x] Enforcement per organization (SSO only, or SSO with fallback), sessions ended on deprovisioning
- [x] Console: connections, certificates and their expiry, sign-in test, SCIM tokens, audit
  (organization → Single sign-on, opngw-console 7a42f3b)
- [x] **Outcome:** a customer of the tenant connects Entra ID, Okta or Keycloak and its employees sign
  in to the tenant's application by SSO, provisioned by SCIM (verification against real Entra ID,
  Okta and Keycloak test tenants skipped by user decision 2026-12-06; covered by the M20 tests)

## M21 – Usage & billing

Usage overview and optional billing for tenants (requested 2026-11-23); switched on and configured in
the platform console.

- [x] Platform console: billing on/off for the installation; without it, tenants only see usage
  (ADR-0110: `GET|PUT /platform/billing`, platform console → Billing)
- [x] Plans (subscriptions) with included quotas (requests, bandwidth, routes, nodes, later storage and
  hosting) and prices for usage beyond them; assignment per organization (`/platform/billing/plans`,
  `/platform/billing/accounts/{org}`; routes enforced on creation, nodes reported)
- [x] Usage metering from the gateways (requests, bytes) aggregated per tenant and billing period
  - [x] Requests per tenant, API and caller from the gateways, CSV/JSON export (M13 usage metering)
  - [x] Bytes, aggregation per billing period (`UsageReport.tenants`, `tenant_usage`, calendar months
    in UTC; `GET /tenants/{tenant}/billing`, `…/billing/usage`)
- [ ] (target: 1.0, not 0.2.0; user decision 2026-12-06) Payment provider per installation: Mollie or Stripe (credentials sealed), checkout, customer
  portal, signed webhooks (needs: Mollie/Stripe test accounts)
  - [x] `billing::PaymentProvider` with Stripe and Mollie, credentials sealed with the vault, hosted
    checkout and portal, webhooks at `/api/billing/webhook/{token}` with Stripe signatures and
    Mollie read-back (+ optional signature); tested with recorded payloads against a fake API
  - [ ] Verification with Stripe and Mollie test accounts (sandbox checkout, portal, mandate amount,
    webhook delivery)
- [x] Invoices and payment status from the provider; dunning states (grace period, read-only, suspend)
  without dropping configuration (monthly invoices, collection, `402 billing_read_only`, suspended
  tenants left out of the snapshot, manual paid/void)
- [x] Tenant console: Settings → Usage & billing (current period, quotas used, plan, invoices,
  payment method via the provider's hosted pages)
- [ ] (target: 1.0, not 0.2.0; user decision 2026-12-06) **Outcome:** an operator sells plans; tenants see their usage and pay via Mollie or Stripe
  without card data touching opngw

## M22 – Managed DNS & Email Sending

The sending half of the Email Service, after Cloudflare Email Sending ([PLATFORM.md](PLATFORM.md)):
outbound mail for applications hosted on or connected to opngw. Builds on M15's DNS-provider
record API and internal DNS, M17's existing outbound SMTP client, and M18's application identities.
This milestone adds a mail submission service; the existing SMTP client alone is not that service.

- [x] Verify each tenant's sending domain before enabling it. Bind applications and scoped API keys
  to permitted From addresses/domains; audit sends without storing message bodies in audit events.
  (ADR-0108: `POST …/email/domains/{domain}/verify`, sending keys `opngw_mail_…` with
  `allowed_from` and an optional `application_id`, `email.send` audits From, recipient count and
  size only)
- [x] Provide a tenant-scoped HTTPS send API and official SDK methods for website/backend use, with
  idempotency keys, bounded queues, delivery status, retries, rate limits and abuse controls.
  - [x] HTTPS send API `POST /tenants/{tenant}/email/messages` (ADR-0108): `Idempotency-Key`
    (24 h), bounded queue per tenant, delivery status, retries with backoff, rate limit per tenant,
    recipient, size and header limits
  - [x] SDK methods (`@opngw/sdk`, with the `email` binding below): `send()` (structured, raw,
    Cloudflare's `EmailMessage`), `sendRaw()`, `status()` in TypeScript, Go, Python and Rust with
    a dev-runtime binding (opngw-sdk branch `email-binding`, ADR-0108 §8); raw messages and
    attachments in the send API (§9)
- [x] Offer an authenticated SMTP submission endpoint for applications that need SMTP. Publish its
  private service name (for example `smtp.opngw`) only in opngw's internal DNS and require TLS and
  per-application credentials; the private name is never a public MX destination.
  - [x] Submission listener on the control plane (`[email.submission]`: STARTTLS port, implicit TLS
    port), `AUTH` only over TLS with a sending key created for SMTP (`smtp_username`, bound to an
    application), the send API's checks, limits and audit (ADR-0108 §10)
  - [x] `smtp.opngw` in opngw's internal DNS (ADR-0118: answered for every tenant when
    `[email.submission]` runs, at `[hosting.internal_dns] service_addresses`)
- [ ] Define the outbound delivery path: initially a configured upstream SMTP relay; add direct (target: v0.2.1, not 0.2.0)
  delivery only with dedicated egress IPs, reverse DNS, bounce processing and operational monitoring.
  Reuse the existing outbound SMTP client where appropriate, without implying it is an inbound MTA.
  (needs: dedicated egress IPs with reverse DNS for direct delivery)
  - [x] Upstream relay `[email.relay]` with the M17 client (ADR-0108), checked against Mailpit
  - [ ] Direct delivery with dedicated egress IPs, reverse DNS, bounce processing and monitoring (target: v0.2.1, not 0.2.0)
    (the MTA, bounce processing and monitoring exist: ADR-0123, below; needs: dedicated egress
    IPs with reverse DNS and open outbound port 25 for real Internet delivery)
- [x] Sign outgoing messages with per-domain DKIM keys held in the vault. Generate a DNS plan for a
  new DKIM selector, a dedicated return-path/bounce subdomain and its SPF/DMARC records as needed.
  Validate alignment and DNS propagation before enabling sending. (ADR-0108: RSA 2048,
  `rsa-sha256` relaxed/relaxed signed with ring, plan with DKIM, return-path SPF and MX, DMARC
  only where none exists)
- [x] Let the tenant choose **manual DNS** (copyable records plus verification) or **automatic DNS**
  through a configured provider. Automatic apply is opt-in, previews the exact changes, and uses
  only new names or records already owned by opngw. Do not create a second SPF record at an
  existing name; report conflicts and require a separate manual decision.
  - [x] Manual DNS: copyable records and verification; a foreign SPF record at the return path
    is reported as a conflict, never replaced (ADR-0108)
  - [x] Automatic DNS through a configured provider: opt-in per domain, preview, apply of new
    records only, update and rollback by tracked ids after re-checking (`email::autodns::RecordApi`,
    Cloudflare and Technitium; ADR-0108 §13, ADR-0116)
- [x] Never edit, replace or delete existing apex MX, Exchange/Autodiscover, SPF, DKIM, DMARC or
  other mail-provider records. Do not change inbound routing. Delete/rollback only record IDs
  created and tracked by opngw, after rechecking their contents and ownership. (ADR-0108 and
  ADR-0111 addenda: sending domains are a zone plus an optional subdomain; a survey lists the
  zone's Microsoft 365, Google Workspace, Cloudflare and other mail records as kept, the plan
  holds only opngw's own names, DMARC only where none applies; routing next to foreign MX runs on
  a subdomain, the apex only with `takeover_apex`; automatic DNS may change only records with a
  tracked `managed_id`; tested against a Microsoft 365 + Cloudflare zone)
- [x] Console: sending domains, DNS plan and verification, manual/automatic mode, SMTP/API
  credentials, delivery events and a test-send flow. Distinguish public domain-authentication
  records from the internal `smtp.opngw` service record.
  - [x] Email area in the tenant console: sending domains with DNS plan and verification, sending
    keys, routing (opngw-console f5078de)
  - [x] Messages with filters and delivery events, events, metrics, suppression list, webhooks,
    SMTP credentials with the `smtp.opngw` submission card apart from the DNS records, automatic
    DNS (preview, apply, rollback) and a test send (opngw-console 6d1ee66)
- [x] An `email` binding (`kind: email`, `env.mail.send()` in `@opngw/sdk`), like Cloudflare's
  `send_email` binding: transactional mail to any recipient, or restricted per binding to allowed
  senders and allowed or fixed destination addresses; HTML, text, attachments and custom headers.
  (ADR-0108 §8: `allowed_sender_addresses`, `destination_address`, `allowed_destination_addresses`;
  the bindings proxy's `/v1/email/{name}/messages` with the environment's email token, opngw-agent)
- [x] Suppression list per tenant: hard bounces, complaints and unsubscribes are suppressed
  automatically (with a reason and the time), visible and removable in the console; sends to a
  suppressed address fail fast with a clear status instead of hurting the domain's reputation.
  (ADR-0108 §11: `422 recipient_suppressed`, RFC 8058 one-click unsubscribe, API and audit)
- [x] Delivery events (queued, delivered, deferred, bounced, complained, suppressed) per message,
  as an activity log with search, metrics per domain (sent, delivered, bounce and complaint rates)
  and optional signed webhooks to the application. (ADR-0108 §12: DSN and ARF reports at the
  return path through M26's edges, events API, metrics, signed webhooks with retries)
- [x] The send API and the binding match Cloudflare's Email Service, so code written for its
  `send_email` binding or Email Sending REST API runs unchanged (user decision 2026-12-05: "SMTP
  wie bei Cloudflare Workers"). (ADR-0117: `POST …/email/sending/send` and `…/send_raw` with
  Cloudflare's envelope and numeric codes, binding `send()` → `{messageId}` with `E_…` codes,
  address objects, attachments with `type`/`content_id` (32), 25 MiB, Cloudflare's header rules,
  50 recipients; suppressions with ids, `account`/`sending_domain` scopes, notes, `read_only`,
  `PATCH` and bulk import; per-domain `enabled` and `drop_suppressed_recipients`; bounce notices
  to the sender; ADR-0108's shapes as deprecated aliases until 0.3.0)
- [x] Domain onboarding as one flow, like Cloudflare's: add the domain, the DNS plan (DKIM, SPF,
  DMARC, return path) is applied automatically through a configured provider or shown for manual
  entry, then verified; a domain used for sending and routing shares one verification.
  (ADR-0133: `POST …/email/onboarding {name, purpose: sending|routing|both, dns: auto|manual,
  provider_id?, routing_subdomain?, takeover_apex?, verify?}`, `GET …/onboarding/{domain}`,
  `POST …/onboarding/{domain}/verify`; steps with codes, the whole plan and the tenant's DNS
  providers for a console wizard; idempotent re-runs; routing on a subdomain next to Microsoft 365;
  CLI `opngw email domains enable|verify|status`; console wizard Email → Add domain in four steps
  (name and purpose, DNS, records and plan, verify) with the step and domain in the URL, resumable
  from the domain's page)
- [x] **Outcome:** an application can send authenticated mail through opngw using the binding, the
  SDK/API or private SMTP submission, with bounces and complaints handled, while an existing
  Exchange or other mail setup continues unchanged (the check with a real domain and a real
  Exchange setup is skipped by user decision 2026-12-05; verified against the reference zone in
  tests and Mailpit/a local MX in the lab). Shown on opngw-dev with the real binaries (ADR-0157 §4,
  `scripts/e2e-devhost.sh … mail`): an isolate's `env.mail.send()` reaches Mailpit through the
  relay, its DKIM signature (`d=` the sending domain, aligned) verifies against the key opngw
  holds, and opngw's own inbound check of the same message says `dkim=pass`.
  - [x] Own outbound MTA (relay) instead of an external provider: queue with retries/backoff, MX
    lookup, STARTTLS, MTA-STS/DANE where possible, DKIM, DSN/ARF processing into suppressions and
    events, per-tenant limits, egress IP selection (user decision 2026-12-05); real Internet
    delivery needs: dedicated egress IPs with reverse DNS (ADR-0123: `[email.delivery] mode =
    "direct"` is the default, the relay stays an option; MX with null and implicit MX,
    opportunistic STARTTLS, MTA-STS enforcement with a cache, no DANE without a DNSSEC-validating
    resolver, connection reuse and limits per destination and tenant, exponential retries up to
    5 days, `delivered`/`bounced` per recipient and Cloudflare-like suppressions with
    `soft_bounce` and expiries, source addresses and HELO/PTR, `GET /platform/email/delivery`;
    tests against an in-process MX, lab `scripts/e2e-mta.sh`: a binding's mail through the own MTA
    to a Postfix MX and its DSN back through the edge into the suppression list)

## M23 – Bindings & runtime

The developer platform after Cloudflare Workers ([PLATFORM.md](PLATFORM.md)): data services only
through bindings, a common SDK and more load per node.

- [x] Bindings (ADR-0083): one bindings proxy per runner, native protocols and an RPC endpoint per
  environment, mTLS to the data services, PostgreSQL pooling, standalone PostgreSQL by reference,
  no public data endpoints (checked on a real Docker host with `scripts/e2e-devhost.sh`)
- [x] Isolation of PostgreSQL instances (own network, limits, hardening) and SQLite databases
- [x] Database editor for SQLite and PostgreSQL in the console (read-only by default, audited)
- [x] `@opngw/sdk` for TypeScript (`env.<binding>`), in its own repository `opngw-sdk` with its
  own npm release
- [x] `@opngw/sdk` for Go, then Python, Rust, .NET and Java (Go done; Python done: `opngw-sdk` on
  PyPI from `python/` in opngw-sdk, sync and async API, `Invocations` for ASGI/WSGI, contract
  tests against the bindings RPC test server; Rust done: crate `opngw-sdk` (library `opngw`) on
  crates.io from `rust/`, async on tokio/hyper, `Invocations` with a tower layer, contract tests
  against the bindings RPC test server; feature parity of all SDKs checked by `parity.toml` in
  the gate, strict since every tracked gap is closed: a dev runtime in every language (local
  bindings, queue consumers with retries and DLQ, workflows, cron, a bindings RPC server for
  containers), bucket versions (ADR-0107; proxy route in opngw-agent), the `X-Opngw-Identity`
  verifier (ADR-0011) and an exact `last_row_id` shared with Strata; .NET done:
  `Opngw.Sdk` (net8.0+, Task-based, no dependencies) with `Opngw.Sdk.AspNetCore`,
  `Opngw.Sdk.Objects` and `Opngw.Sdk.Dev`; Java done: `com.opngw:sdk` (Java 21, blocking calls for
  virtual threads, own JSON, no dependencies) with `sdk-servlet`, `sdk-objects` and `sdk-dev`
  (ADR-0132); parity strict in six languages with no known gap, contract tests of both against
  the bindings RPC test server; NuGet and Maven Central publishing later)
- [x] Strata, the opngw ORM (`@opngw/strata`): schema as code for SQLite and PostgreSQL, typed
  queries, generated SQL migrations for the release step (`strata generate`/`strata migrate`),
  tenant context for RLS; in its own repository `opngw-strata` with its own npm release
- [x] Strata: Go code generation from the schema (`strata generate go`; runtime in the Go SDK
  module, package `github.com/benouarets-dev/opngw-sdk/strata`: typed rows, filters, cursor
  pagination and tenancy on the SQLite binding and PostgreSQL; relations with eager loading
  incl. many-to-many, typed joins, upserts on typed conflict targets, atomic batches over the
  bindings RPC, Go types for JSON columns, portable default generators shared with TypeScript;
  opngw-strata 69128d2, opngw-sdk e35448a; docs at strata.opngw.com from opngw-strata `docs/`)
- [x] Scale to zero for containers: idle stop, the gateway holds requests during a cold start
  (ADR-0085)
- [x] SQLite as the default database of new applications (starters declare a SQLite `db`;
  `postgres` or `none` on request; ADR-0083 addendum)
- [x] Isolate runtime: workerd on runners for JS/TS/Wasm components, Workers-compatible `fetch`
  handler with bindings in `env` (ADR-0086; checked on a real Docker host with
  `scripts/e2e-devhost.sh`: deploy, gateway, D1/R2-like bindings, scale to zero)
- [ ] Two isolate generations per tenant and runner (active/warm), switch over on a crash (target: v0.2.1, not 0.2.0)
  (target: v0.2.1, not 0.2.0)
- [ ] Isolation per isolate: an isolate reaching its V8 heap limit stops only itself, not its (target: v0.2.1, not 0.2.0)
  host's other isolates (ADR-0086 addendum 2026-12-08; target: v0.2.1, not 0.2.0)
- [x] Workflows and cron on demand instead of permanently running containers (ADR-0087: cron
  triggers, the durable workflow engine with retries, sleeps and events, on-demand workflow
  components, wakes of sleeping environments, service bindings between applications, SDK
  helpers for `scheduled` and workflows, console pages; checked on a real Docker host with
  `scripts/e2e-devhost.sh` and the console against it)
- [x] Local development without Docker: `opngw dev` like `wrangler dev` (ADR-0124): isolates on
  workerd with the runners' configuration (shared crate `opngw-workerd`), the pinned workerd
  from npm with an offline cache, container components as processes with their presets' steps,
  bindings from the Rust SDK dev runtime, Durable Objects in workerd and class hosts, a local
  gateway on :8787, cron/queue triggers, captured email, live reload, `--remote`
  (binding calls relayed by the control plane over the runners' `BindingCalls` stream to the
  environment's bindings proxy, ADR-0124 §10 addendum)
- [x] Cloudflare Containers (Wrangler `containers`, ADR-0122 addendum; v0.2.0): container
  instances behind Durable Objects (`getContainer`, `Container` class with ports, sleep after
  idle, instance types) from registry images (ADR-0136 §2 addendum: `ctx.container` in the entry
  module, one container per object in the environment's network run by the runner, the bindings
  proxy carries port requests; no outbound interception, no `enableInternet: false`)
- [x] Container images built from a Dockerfile (Wrangler `containers[].image` as a path; v0.2.0):
  a build-only component `container-<class>` per class (`kind: worker`, `replicas: 0`) built with
  the deployment, its image in `OPNGW_CONTAINERS` as `${OPNGW_IMAGE_<component>}`; the runner
  pulls it with its registry logins (ADR-0136 addendum 2026-12-07)
- [x] Workers for Platforms (Wrangler `dispatch_namespaces`; v0.2.0): dispatch namespaces of
  tenant-uploaded Workers, a dispatch Worker that routes to them, outbound Workers and limits
  (ADR-0135 §2 and addendum: a hidden KV namespace per namespace filled through the control
  plane's dispatch API in Cloudflare's upload shape, user Workers run by the runner's Worker
  Loader, fetch and RPC, outbound Workers with parameters, `limits.subRequests`; `cpuMs` not
  enforced, user Workers get variables only)
- [x] Worker Loaders (Wrangler `worker_loaders`; v0.2.0): Workers loaded at run time from code
  given to `env.LOADER.get(id, …)`, isolated like other isolates (workerd's own binding,
  ADR-0135 §1)
- [x] Pipelines (Wrangler `pipelines`, Basin-like; v0.2.0): streams written from Workers,
  batched into a bucket (ADR-0136 §1 and addendum: a hidden queue per pipeline consumed by the
  Worker itself, each batch of up to 100 records or 30 s one gzip NDJSON file under
  `<pipeline>/dt=…/hr=…/` in a hidden bucket, at least once)
- [x] Pipelines as tables (v0.2.0): Parquet files and an Iceberg REST catalog on the same layout,
  SQL over them, Cloudflare's HTTP ingest endpoint and the stream/sink API (ADR-0136 §1
  follow-up; ADR-0159)
  - [x] Streams, sinks and pipelines (`pipelines/v1` API), the HTTP ingest endpoint, SQL per
    batch on SQLite, JSON and Parquet files rolled into the sink's bucket (ADR-0159 §1–§4)
  - [x] An Iceberg REST catalog per bucket (R2 Data Catalog) and `r2_data_catalog` sinks
    (ADR-0159 §5)
  - [x] SQL over the catalog's tables (R2 SQL, ADR-0159 §6)
- [x] Tail Workers (Wrangler `tail_consumers`; v0.2.0): a Worker's `tail()` handler fed with the
  trace events (logs, exceptions, outcome, the event in Cloudflare's shape) of the Workers that
  name it, through a service binding per consumer (ADR-0134 §1)
- [x] Durable Object classes moved between applications (Wrangler `transferred_classes` from
  another Worker; v0.2.0): the objects follow into the target application's storage (renames
  within one application keep their storage already, ADR-0122 addendum): the class keeps the
  source's unique key, the runner copies its objects once from the source's backup taken after
  it stopped running the class (ADR-0134 §2)
- [ ] **Outcome:** an application written for Workers runs on opngw with few changes, and a node (target: v0.2.1, not 0.2.0)
  carries many more idle and small applications

## M24 – KV & Queues

- [x] KV namespaces (`kind: kv`): one SQLite database per namespace on the database node,
  strongly consistent reads, `cacheTtl` cached on the runner's bindings proxy, TTLs, metadata,
  list by prefix with cursors, a management API to browse and change values (ADR-0090; cached
  reads on edges over the sync stream come with the global network, M29)
- [x] Queues (`kind: queue`): durable on the database node, at-least-once, batches with
  `max_wait`, retries with delays, dead-letter queues, concurrency, consumers as components or
  isolates called on demand through the runner's invocations, pull consumers, an API with depth,
  deliveries and failures, paged messages and deliveries, redrive from the dead-letter queue
  (ADR-0090)
- [x] Console pages: KV browser, queues with depth, deliveries and failures, paging and redrive
  (checked against a real Docker host)
- [x] **Outcome:** configuration, sessions and background jobs without running an extra service

## M25 – Durable Objects & Workflows

- [x] Durable Objects (`kind: durable_object`): one instance per id with SQLite storage,
  run by workerd in an isolate host of their environment, the environment pinned to the runner
  that holds the objects, requests through the environment's Worker, WebSockets with hibernation,
  alarms (ADR-0091; checked on a real Docker host with `scripts/e2e-devhost.sh`, step `objects`)
- [x] Backups of Durable Objects to the storage nodes, restore in place and onto another runner,
  its outcome in the API and the console (ADR-0092 and addendum; checked on a real Docker host
  with `scripts/e2e-devhost.sh`, step `restore`)
- [x] Workflows from code: `kind: workflow` bindings with `create`, `get`, status, pause, resume,
  terminate, restart and events through the bindings proxy, in the TypeScript and Go SDKs
  (ADR-0091)
- [x] Workflows with durable steps (`step.do`, `step.sleep`, `waitForEvent`), retries, a run
  history in the console (history, retry, pause, resume and restart checked against a real
  Docker host)
- [x] Durable Objects in every language and every binding in every runtime (ADR-0121): classes
  in Go, Python, Rust and TypeScript on Node in class hosts of container components (workerd's
  storage layout and ids, alarms, hibernating WebSockets, RPC), clients in every runtime through
  the bindings proxy, PostgreSQL from isolates like Hyperdrive, class hosts that stop while their
  environment sleeps and start for alarms and events; binding matrix on a real Docker host
  (`scripts/e2e-devhost.sh`, step `matrix`) green in all 25 cells twice, sleeping class host
  checked (cold start of a class host 335–374 ms)
- [x] **Outcome:** stateful and long-running logic (chat rooms, collaboration, checkouts) without
  an extra database or job system (Durable Objects in every runtime with storage, alarms and
  hibernating WebSockets, workflows with durable steps; both checked on a real Docker host)

## M26 – Email Routing

The receiving half of the Email Service, after Cloudflare Email Routing; builds on M22 (sending,
domain onboarding and verification).

- [ ] Inbound mail on edge nodes for verified domains: MX records applied or shown through the same (target: v0.2.1, not 0.2.0)
  DNS plan as M22, TLS, SPF/DKIM/DMARC checks of incoming mail, spam and size limits (25 MiB)
  (needs: a server reachable on port 25)
  - [x] `[smtp]` listener on `opngw-edge` (ADR-0111): ESMTP with STARTTLS on the listener
    certificates, SPF/DKIM/DMARC with `mail-auth`, 25 MiB, 50 recipients, rate and connections
    per client address, the `opngw.mail.v1.Mail` service to the control plane; `routing_mx` and
    `routing_bounce_mx` in the DNS plan with an MX check (tested with SMTP sessions and fixed DNS)
  - [x] `[smtp]` on the gateway of a single-host installation and DNS blocklists (ADR-0157: the
    `Mail` service accepts edge and gateway nodes; `install.sh --mail-hostname <fqdn>` writes
    `[smtp]` (container port 2525, host port 25 via `SMTP_BIND`) and `[email.routing] mx`,
    `--email-relay`/`--email-relay-tls`/`--email-spf` write `[email]`; `[smtp] dnsbl` refuses
    listed public clients with `554 5.7.1` at the greeting, `127.255.255.x`, timeouts and errors
    count as not listed)
  - [ ] Verified with real senders (Gmail, Outlook) on a server reachable on port 25 (needs: a (target: v0.2.1, not 0.2.0)
    static public IP with port 25 open inbound, an A record for the mail host name and MX records
    of a real domain pointing at it)
- [x] Routing rules per address: custom addresses, a catch-all, subaddressing (`user+tag@`), and per
  rule the action forward, drop or send to an application (ADR-0111:
  `…/email/routing/domains|rules`)
- [x] Destination addresses: forwarding only to addresses that confirmed a verification mail; SRS
  rewriting so forwarded mail passes SPF at the destination (ADR-0111: verification mail through
  M22's queue, confirm page in the console, SRS0 on the return path, bounces back to the sender)
- [x] An `email()` handler in applications (Email Workers): the parsed message, `forward()` to a
  verified destination, `reply()` through M22's sending, `setReject()` with a reason
  - [x] Control plane: `triggers.email: true`, `POST /.opngw/v1/email` through the runner's
    invocations with the parsed message, answers `reject`/`forward`/`reply` (ADR-0111 §6)
  - [x] Runtime: the isolate entry module (opngw-agent 640262b, ships with agent 0.1.6) and
    `email(message, env, ctx)` in `@opngw/sdk` for TypeScript, Go, Python and Rust (opngw-sdk
    af53788, in `parity.toml`); a missing handler is a permanent `550 5.3.5`
- [x] Activity log and metrics of routed mail (received, forwarded, dropped, rejected, handled by an
  application) in the console, without storing message bodies (ADR-0111: `…/routing/activity`,
  `…/routing/metrics`, console Email → Activity)
- [x] Mail always on (user decision 2026-12-08; target: v0.2.1): `install.sh` turns mail on for
  new installations and updates, mail hostname `mail.<domain>` by default, port 25 or the
  loopback when another MTA holds it (ADR-0157 addendum)
- [x] **Outcome:** an application receives and processes mail for its domain without its own MTA,
  and people get mail at the domain forwarded to their own inboxes (ADR-0157 §4 on opngw-dev:
  SMTP with STARTTLS into the gateway's listener reaches an isolate's `email()` handler, which
  stores the message with `spf=pass` and replies (DKIM-signed, in Mailpit); unknown recipients get
  `550 5.1.1`, `setReject()` `550 5.7.1`; a destination confirmed through its verification mail
  gets mail to its address forwarded with an `SRS0=` return path; also sent from a LAN client to
  10.0.0.49:2525; real Internet senders: see the open item above)

## M27 – Realtime & TURN

- [x] TURN/STUN on edge nodes (UDP, TCP, TLS on 443) with short-lived credentials per
  application and usage metering (ADR-0154)
- [x] WebRTC SFU on media nodes: sessions, tracks, simulcast, recording into buckets (ADR-0155)
- [x] Meetings like RealtimeKit: rooms, participants, roles, web and mobile UI kits, tokens through
  the `realtime` binding (ADR-0156)
- [x] Data channels through the SFU like Cloudflare Realtime: `datachannels/new` publishes a
  session's channel and subscribes others to it (negotiated ids), the media node fans every
  message out with the channel's ordered/unordered delivery, subscribers close with the publisher
  (ADR-0155 addendum)
- [x] **Outcome:** video, voice and data channels in an application without a third-party provider
  (data channels on the clients' own peer connections or the meeting chat; SFU data channels
  with the item above)

## M28 – Browser Run

- [x] A pool of headless Chromium on runners, a container per session, scale to zero
  (ADR-0130)
- [x] The `browser` binding: CDP WebSocket for Puppeteer and Playwright, REST quick actions
  (screenshot, PDF, content, scrape), limits per tenant
- [x] Live View for debugging (web + native): watch and drive a session from the console and the
  app, signed Live View URLs like Cloudflare's (ADR-0130 addendum)
- [x] **Outcome:** rendering, PDFs and automation from an application without its own browser
  fleet

## M29 – Global network (v0.2.2)

Moved out of v0.2.0 to v0.2.2 (user decision 2026-12-06).

- [ ] Anycast for edge PoPs (BGP through BIRD or the provider's anycast, DNS geo fallback)
  (needs: own ASN and IP space or a provider's anycast, several locations)
- [ ] A backbone between PoPs, gateways and runners (mTLS mesh, WireGuard where useful) with
  latency-based routing
- [ ] Tunnels: `opngw-agent tunnel` connects origins and runners behind NAT outbound to the
  nearest PoP
- [ ] TCP/UDP proxying through the PoPs (like Spectrum) with DDoS protection
- [ ] Placement near users or data (like Smart Placement), on top of data regions (ADR-0042)
- [ ] A new PoP is a VM with `install.sh --role edge` and a setup key; the control plane adds it
  to anycast, DNS and steering
- [ ] KV reads on the edge: a cache per PoP filled over the sync stream, eventually consistent
  with `cacheTtl` as the bound, like Workers KV (ADR-0090)
- [ ] **Outcome:** a network of PoPs that grows by adding nodes, like Cloudflare's (needs: several
  PoP locations)

## M30 – More platform products

- [x] Images (resizing, formats, caching), Stream (upload, transcoding, HLS) (ADR-0131)
  - [x] Images: one pure-Rust engine (`opngw-images`) with Cloudflare's options, limits and 9xxx
    codes; `/cdn-cgi/image/<options>/<source>` on the hosts of applications with a
    `kind: images` resource (same-host paths, allowed `origins`, `format=auto`, cached by the
    gateways); the `images` binding (`input().transform().draw().output()`, `info()`) in every
    SDK language, run on the control plane's bindings API
  - [x] Stream: Cloudflare's REST API (also under `/client/v4/accounts/<tenant>/stream`), basic,
    tus, direct creator and URL uploads into the tenant's Stream bucket, ffmpeg transcoder
    containers on runners (HLS and DASH over shared fMP4 segments, thumbnail, MP4 downloads),
    playback on the cached Stream host, RS256 signed URLs with signing keys and access rules, the
    webhook, watermarks and captions, the `stream` and `media` bindings in every SDK language,
    Wrangler `stream`/`media`, console pages (ADR-0131 addendum); `/cdn-cgi/media/` URLs open
  - [x] Stream on single-host installations: the Stream host's own listener
    (`[hosting.stream] listen`, the management API stays on loopback), `job_ca` for transcoders
    behind a private CA, `install.sh --stream-host`, `opngw-transcoder` in the lab builds
    (ADR-0131 addendum 2026-12-06)
  - [x] AVIF input in safe Rust (`zenavif` on `rav1d-safe`; ADR-0131 addendum 2026-12-07)
  - [x] Lossy WebP output in pure Rust (`zenwebp`, within 3–7 % of libwebp's size at the same
    SSIM; ADR-0131 addendum 2026-12-07); HEIC input stays 9520 (no HEVC decoder in Rust)
- [ ] AI with bring your own key (user decision 2026-12-05; target: v0.2.3, user decision 2026-12-06): an `ai` binding and an AI gateway that forward to the tenant's own provider keys (Mistral, OpenAI, Anthropic, …) sealed in the vault, with usage, caching and rate limits; Cloudflare's `ai` binding maps onto it. Own GPU inference is not planned (vector search is pgvector, M31)
- [x] Analytics Engine-like event storage, Turnstile-like challenges, ~~Pub/Sub~~
  - [x] Analytics Engine (ADR-0140): `kind: analytics_engine` and Wrangler
    `analytics_engine_datasets`, `writeDataPoint` with Cloudflare's limits and errors in every SDK
    language and in isolates, one SQLite database per tenant on the database nodes
    (migrations 0160/0161), the SQL API in Cloudflare's paths (its documented ClickHouse subset
    translated into bound SQLite SQL; JSON, JSONEachRow, TabSeparated), retention of 92 days by
    default (`[analytics_engine] retention_days`), console datasets and SQL pages
  - [x] Turnstile-like challenges (ADR-0160): widgets per tenant in Cloudflare's API shape
    (`/client/v4/accounts/<tenant>/challenges/widgets`, `rotate_secret`), Cloudflare's `api.js`
    (implicit and explicit rendering, the `turnstile.*` functions) and `siteverify` on
    `[hosting.challenges] host` (`/turnstile/v0/`), a SHA-256 proof of work bound to the widget's
    domains with a difficulty per widget, single-use tokens for 300 s with idempotency keys,
    Cloudflare's test keys, no cookie or fingerprint (migration 0191), console page
  - ~~Pub/Sub~~ — struck: Cloudflare discontinued Pub/Sub (docs removed 2025-12-17,
    cloudflare-docs ceff072); user decision 2026-12-07

## M31 – Database platform (Supabase-style)

Only what opngw doesn't cover elsewhere (comparison in [PLATFORM.md §4.2](PLATFORM.md)). Edge
Functions are workflows (M23, M25), pg_cron and pgmq are cron and Queues (M23, M24), broadcast and
presence are Durable Objects (M25), Supavisor and type generation are M23. PostgREST and
pg_graphql are not adopted.

- [x] Database branching: a branch per preview environment (SQLite copy on the database node;
  PostgreSQL by `pg_dump`/`pg_restore` from the base, `branch: schema` by default, seed in the
  release step), migrations on the branch, merge to the parent through the merged migrations,
  expiry with the environment (ADR-0120)
- [x] Buckets and sign-in resources in previews: own bucket per preview, empty or a server-side
  copy (1 GiB, 10,000 objects), own empty user directory by default; runner volumes of removed
  previews removed (ADR-0120 addendum)
- [x] Manual database branches in the console (a branch without a preview)
  - [x] API: `GET|POST …/databases/{id}/branches`, `GET|POST …/postgres/{instance}/branches`,
    `DELETE …/branches/{name}`; environment `branch-<name>` with `schema|copy|empty`; SQLite as a
    linked database (node copy or schema copy), PostgreSQL as a standalone database filled by
    export and import jobs with the base's roles; driven by the hosting loop, counted in the 10
    branched environments; `opngw db branch` (ADR-0120 addendum 2026-12-06)
  - [x] Console: Branches tab of SQLite databases and application PostgreSQL instances (list,
    create with name and content, open, delete; quota, conflicts and in_use in plain words)
- [x] pgvector: vector columns and HNSW/IVFFlat indexes, typed in Strata (opngw's vector search):
  pgvector 0.8.7 in opngw's PostgreSQL image, Strata's `vectorIndex` (HNSW default, IVFFlat) and
  distance functions in TypeScript and Go (ADR-0126)
  - [x] A Vectorize-compatible binding on pgvector (Wrangler `vectorize`: `insert`, `upsert`,
    `query` with filters, `getByIds`, `deleteByIds`, metadata indexes; ADR-0122 addendum):
    `kind: vectorize` in the app's PostgreSQL resource, run by the bindings proxy (agent 0.1.6),
    Cloudflare's API in TypeScript and the same calls in Go, Python, Rust, C# and Java (ADR-0126)
- [x] Extensions allow-list (PostGIS, pg_trgm, …) through the manifest: `extensions: [...]` on
  PostgreSQL resources run by opngw, 24 extensions created by the superuser at every start;
  opngw's own `postgres:<major>-alpine` image with pgvector and PostGIS per release (ADR-0126)
- [x] Table editor, schema and relation view, RLS policy editor on top of the database editor
  - [x] API: `GET …/editor/schema` (tables, columns, indexes, foreign keys, row level security,
    policies, roles) for SQLite and PostgreSQL; generated statements with `dry_run` for indexes
    (create, rename, drop), foreign keys, row level security and policies (create, alter, drop;
    PostgreSQL), applied with `config:deploy` in one transaction and audited
    (`database.schema`, `postgres.schema`); `GET …/databases/regions` for the replica region
    picker (ADR-0125 addendum); `opngw db schema|index|fk|rls|policy` (ADR-0126 addendum
    2026-12-06)
  - [x] Console: Schema tab (relations, tables with columns, indexes, row level security and
    policies), index/foreign key/RLS/policy dialogs that preview the generated SQL before Apply;
    region pickers fed by `GET …/databases/regions` on create and the Replicas tab
- [x] Database change streams (PostgreSQL logical replication, SQLite triggers instead of update
  hooks): `changes: true | { tables, retention }` on SQLite and opngw-run PostgreSQL resources;
  events with Supabase's names (`type`, `record`, `old_record` with the primary key,
  `primary_key`, a string-ordered `cursor`); SQLite through key-only triggers into
  `opngw_changes` (the row read with the event), PostgreSQL through a `test_decoding` slot read
  over the runner as `<database>_changes` (`wal_level=logical` for every instance); the pump in
  the hosting loop under a lease, retention 1 h–7 d; `GET …/environments/{env}/changes[/{db}/events]`
  (ADR-0128)
  - [x] Change events pushed to browsers over WebSockets with RLS checks per subscriber (v0.2.1):
    `changes.realtime` per stream, Supabase-compatible `/realtime/v1/websocket`, every row read
    again under the subscriber's claims, DELETE defaults by RLS, warnings for tables without row
    security, runner capability `query-claims`; SDK in six languages, CLI, console (ADR-0170)
- [x] Database webhooks into workflows or Queues: `changes.webhooks` with table and event
  filters into a `kind: queue` resource (one JSON message per event, idempotent message ids) or a
  `kind: workflow` component (one instance per event, id from the cursor); own cursor per
  webhook, at least once and in order, retries 1 s–5 min, dropped after the retention, history
  and `…/changes/{db}/webhooks/{w}/deliveries|retry` (ADR-0128 §6, migration 0151)
- [x] Bucket policies by user and path, signed URLs: a policy per bucket (`public_prefixes` served
  by the public hosts, others `404`; `signed_urls` methods, prefixes and longest lifetime; one
  R2-style CORS rule on the public hosts and the S3 endpoint), signed URLs as presigned S3 requests
  with a per-bucket signing key derived from the seed (`…/signed-urls`, up to 7 days, audited),
  revoked all at once by a new key generation (`…/signed-urls/revoke`); per-user paths are signed
  by the application for its user; `opngw storage policy|sign|revoke-signed` (ADR-0127 addendum,
  migration 0153)
- [x] Claims for RLS policies from opngw's user directories (`auth.uid()`-like helpers): schema
  `auth` with `auth.jwt()`, `auth.uid()` (text), `auth.role()` and `auth.has_scope()` in every
  instance opngw runs, reading the transaction's `request.jwt.claims`; the SDKs build the claims
  from the verified identity header and the `set_config` statement (`identityClaims`,
  `claimsStatement` in every language) (ADR-0129)
- [x] Read replicas in other regions: `read_replication.primary_region` (on create, D1's location
  hint: the oldest database node of that region keeps the primary) and `regions` (replica
  regions, empty = all); the gateways send a SQLite binding's queries to the copies in their own
  region first (`BindingRoute.regional`); `GET …/databases/{id}/replicas` with each node's lag;
  `opngw db replication|replicas` (ADR-0125 addendum, migration 0156)
- [x] Advisors (security and performance) and query logs: Supabase's lints on PostgreSQL
  (`rls_disabled_in_public` for tables the application role reaches, `policy_exists_rls_disabled`,
  `rls_enabled_no_policy`, `unindexed_foreign_keys`, `unused_index`, `duplicate_index`,
  `no_primary_key`) and SQLite (foreign keys without an index, duplicate indexes) at
  `…/advisors`; `pg_stat_statements` loaded in every instance, live at `…/query-stats`, sampled
  every five minutes into a slow-query log (mean ≥ 100 ms per window, 7 days) at `…/query-logs`;
  `opngw db advisors|query-stats|query-logs` (ADR-0126 addendum, migration 0157)
- [x] **Outcome:** the database experience of Supabase on opngw's own infrastructure

## M32 – Vulnerability scanning & SBOM monitoring (v0.2.1)

Every deployment is scanned for known vulnerabilities before it goes live, and the SBOMs of
running deployments keep being checked so tenants are warned when a new vulnerability affects
something already deployed (requested 2026-12-04; target: 0.2.1, not 0.2.0). Builds on the image
SBOMs and attestations of the release pipeline (ADR-0004, ADR-0026) and on M18's builds.

- [ ] opngw's own vulnerability database: CVEs and advisories (NVD, OSV, GitHub Security Advisories,
  distribution trackers) replicated into opngw and kept current on a schedule, with source, severity,
  affected versions and fixes per entry; offline installations import it as a signed bundle
- [ ] Scan every image before it is deployed, built ones and external images alike, with a pluggable
  scanner (e.g. Trivy or Grype) matched against opngw's database; the scan runs on the builder or
  runner, never with control plane secrets
- [ ] Policy per tenant and environment: block, warn or allow by severity (and fix availability);
  a blocked deployment says which findings stopped it; exceptions with reason and expiry, audited
- [ ] SBOM (SPDX or CycloneDX) for every deployed image: generated during the build or taken from the
  image's attestation, stored per deployment and downloadable
- [ ] Continuous monitoring: stored SBOMs of running deployments are matched again whenever opngw's
  vulnerability database receives new or changed entries; new findings raise alerts (console, e-mail
  through M22, webhooks)
- [ ] GitHub issues for findings: the opngw GitHub App opens (and updates or closes) an issue in the
  application's repository for each new finding, with the affected package, CVE and fixed version
  (later, after 0.2.1)
- [ ] Vulnerability dashboard in the consoles: the CVEs in opngw's database (search by id, package,
  severity, date) and, for each CVE, the applications, deployments and images it affects; counts by
  severity and trend over time; the tenant console shows the tenant's applications, the platform
  console the whole installation
- [ ] Console: findings per deployment and application, SBOM download, policy and exceptions; API
  and SDK access to the same data
- [ ] **Outcome:** a deployment with a critical vulnerability is stopped or flagged before it goes
  live, and a vulnerability published later in a running application's dependencies alerts its
  tenant without a new deployment

## M33 – Consoles, design system & developer sites

The 0.2.0 redesign and everything developers see around the platform: the consoles, the shared
UI, the documentation sites, the CLI and the demos (decided 2026-12-03/04).

- [x] Tenant console, platform console and sign-in pages rebuilt from scratch on shadcn/ui
  (`base-nova`), Vercel/Supabase style: one fixed sidebar, top bar with ⌘K search and `?`
  shortcuts, create flows as pages of their own, data tables, log explorer
  ([design](docs/design/system.md))
- [x] `@opngw/ui`: own shadcn registry (opngw-ui, MIT) with the complete console UI — shell, page
  blocks, data table, pager incl. cursor paging, create flow, log explorer, charts, application
  diagram, SQL editor and data browser for SQLite and PostgreSQL — installed unedited in both
  consoles; docs site ui.opngw.com with examples and block demos
- [x] Use-case blocks in `@opngw/ui`: shop, document management, realtime chat, help desk
- [x] Developer documentation as Markdown in opngw-docs (CC BY 4.0), built into
  developers.opngw.com by opngw-developers: managed service first, a self-hosting area, diagrams,
  screenshots, code tabs per package manager and per SDK language; strata.opngw.com from the same
  engine and opngw-strata's `docs/`
- [x] Developer CLI `opngw` in its own repo opngw-cli: browser login, registry commands, Docker
  credential helper, link/deploy/logs/env, installer served at `<console>/cli/install` (ADR-0089)
- [x] Demo applications (opngw-demo, MIT): shop, help desk, document management and chat, each
  with its own `opngw.yaml`, staff pages behind Zero Trust and a verified identity header; the
  Demos area on developers.opngw.com
- [x] Reserved domains: the installation's own domains (opngw.com) only for organizations a
  platform admin marks as admin organization in the platform console (ADR-0113)
  (opngw a2af710, platform 394422d)
- [x] GitHub Action `benouarets-dev/opngw-action`: deploys on push, previews on pull requests,
  GitHub OIDC instead of stored secrets (ADR-0113); workflows for every site under opngw.com
  (opngw-ui, opngw-developers with web and strata, opngw-demo per app; opngw-docs and
  opngw-strata's docs/ trigger the developers redeploy)
- [ ] ui.opngw.com, developers.opngw.com, strata.opngw.com and the demos live on the opngw.com (target: v0.2.1, not 0.2.0)
  production server (after its upgrade to v0.2.0)
- [ ] Browser walkthrough of both consoles and the sign-in pages before the tag (target: v0.2.1, not 0.2.0)
- [ ] **Outcome:** everything published under opngw.com deploys itself from its repository, and (target: v0.2.1, not 0.2.0)
  developers find the consoles, the UI kit, the docs and working demos consistent

## M34 – Organization security policies (v0.2.1)

Owners and admins of an organization set its sign-in and security rules themselves, as a policy,
instead of relying only on the installation-wide `[mfa] required_for_admins` (requested
2026-12-07; target: 0.2.1, not 0.2.0). Builds on the operator MFA of ADR-0163 (app approval by
number, Authenticator, recovery codes). An organization's policy can only tighten what the
installation requires, never relax it. Design: ADR-0172 (accepted 2026-12-08; implemented in
v0.2.1, after the open v0.2.0 items).

- [ ] Organization security policy (ADR-0172): stored per organization, versioned, exported and applied
  declaratively like the other settings (ADR-0071); only owners and admins change it, every change
  is audited with old and new value; management tokens cannot weaken it
- [ ] MFA requirement per organization: off, for owners and admins, or for all members; allowed
  methods (opngw app approval, Authenticator TOTP, passkey with user verification) and whether
  recovery codes must be stored before enrollment counts as complete
- [ ] Enforcement: a member who does not meet the policy gets the forced enrollment of ADR-0163 when
  they open the organization (not for other organizations they belong to), with an optional grace
  period; CLI logins and app sessions of non-compliant members are refused for that organization;
  management tokens are unaffected but listed
- [ ] Session rules per organization: maximum session lifetime, idle timeout and re-approval for
  sensitive actions (deleting resources, changing members, roles or the policy itself)
- [ ] Compliance view: which members meet the policy, which are pending enrollment, and their paired
  devices (read-only), with a reminder action; owners and admins remove a lost device of another
  member, never their own (ADR-0163 break-glass rules)
- [ ] Console page Settings → Security policy, API, CLI (`opngw org policy get|set`), SDKs in every
  language, docs and skills
- [ ] **Outcome:** an organization admin turns on "MFA for all members" in the console, and every
  member is asked to enroll on their next visit and cannot use the organization's console, CLI or
  apps until they have, while the installation's own minimum still applies

## Later

- [ ] Canary/weighted routing (if not in M7)
- [ ] ~~Kubernetes operator~~ (struck: no Kubernetes, user decision 2026-12-05)
- [ ] Enforced per-volume quotas on containerd runners (`--volume-quota`: a loop-mounted file per
  volume, or XFS project quotas); until then a separate file system or a ZFS quota per volume path
  (ADR-0169 notes B2b)
- [ ] Skip unchanged builds in a push deployment: a component whose build context and
  Dockerfile did not change since the environment's last deployment reuses its image, and the
  deployment shows per component whether it was rebuilt or reused (today every push builds every
  component; unchanged ones get the same digest; found by the M18 monorepo e2e, check 7)
