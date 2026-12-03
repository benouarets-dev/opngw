# Getting started and user guide

How teams configure and operate APIs, security policies, certificates, and end-user directories
through the opngw console and CLI.

## 1. Tenancy and roles

opngw organizes access in two levels:

- **Organizations** own tenants, verified e-mail domains, SSO identity providers, and billing scope.
  Organization roles: `owner`, `admin`, `compliance`, `member`.
- **Tenants** isolate applications, databases, storage, WAF rules, API keys, certificates, user
  directories, traffic logs, and retention periods.
  Tenant roles: `admin`, `editor`, `operator`, `viewer`, `auditor`.

Every administrator signs in with a **passkey** (WebAuthn with user verification) or their
organization's **OIDC / SAML 2.0** identity provider.

## 2. Publishing your first API

An API is a component of an application (ADR-0082): describe it in `opngw.yaml` with its port,
routes, replicas and health check, and deploy the application. The console's quick start walks
through it (**Overview**): connect GitHub, create the application, deploy, add data. Details:
[deployments.md](deployments.md).

Every route in `opngw.yaml` requires an explicit access rule (default-deny):

- **Public** – explicitly open without authentication.
- **API key** – validates `opngw_live_*` keys (optional required scopes).
- **OAuth / OIDC** – validates JWTs or opaque tokens from a token issuer or built-in user
  directory (optional required scopes, permissions, and organization binding).

Services that run outside opngw are put behind the gateway through the management API, the
Terraform provider or the declarative configuration (target pools, APIs and routes; ADR-0007,
ADR-0033); the console no longer edits these building blocks.

Firewall rules, lists and the managed WAF go live as soon as they are saved; there are no drafts
outside applications (ADR-0082). Applications have their own deployments, history and rollback.

## 3. Protecting APIs

- **Managed WAF rules** (**Security → Firewall**): inspect requests for SQLi, XSS, command
  injection, path traversal/LFI, SSRF, and protocol violations. Start in *Monitor* mode, add
  scoped exceptions per route/parameter/rule if needed, then switch to *Block*.
- **Custom rules & named lists:** Write typed expressions (`http.request.uri.path`, `ip.country`,
  `ip.asn`, `bot.score`, `tls.ja4`, `api.version`, etc.) with actions `block`, `challenge` (PoW),
  `log`, `skip`, `rate_limit`, or `set_header`, before or after authentication.
- **Rate limits & quotas:** Configure sliding-window rate limits per route or custom rule, plus
  daily/monthly quotas counted across all gateways.
- **OpenAPI validation:** Attach an OpenAPI schema to an API to reject unexpected paths, methods,
  content types, or bodies before traffic reaches your upstream.
- **Spam & bot protection:** Enable honeypot, burst/duplicate detection, reputation tracking, and
  proof-of-work challenges without third-party CAPTCHAs.

## 4. Traffic management and versioning

- **API versions:** Run multiple versions in parallel (`/v1/`, `/v2/`, or `Api-Version` header)
  with automatic `Deprecation` and `Sunset` headers and `410 Gone` after sunset. See
  [api-versions.md](api-versions.md).
- **Resilience & transforms:** Configure per-route timeouts, retries, prefix/header rewrites, CORS
  preflights, and WebSocket / gRPC proxying.
- **Verifying caller identity at your upstream:** Every authenticated request carries a signed
  `X-Opngw-Identity` EdDSA JWS header. Verify it with `opngw-identity` (Rust), `jose` (Node.js),
  or `PyJWT` (Python) — see [identity-header.md](identity-header.md).

## 5. GitOps and CLI

Install the `opngw` command line tool (`brew install benouarets-dev/tap/opngw` or
`curl -fsSL https://opngw.com/install | sh`, from
[opngw-cli](https://github.com/benouarets-dev/opngw-cli)) and sign in through the browser
([cli.md](cli.md)); pipelines use a
scoped management token instead (`Settings → Security → API tokens`, `OPNGW_URL` and
`OPNGW_TOKEN`):

```bash
opngw login --server https://console.example.com

opngw config export -o opngw.yaml
opngw config apply -f opngw.yaml --dry-run
opngw config apply -f opngw.yaml --deploy
```

See [declarative-configuration.md](declarative-configuration.md).

For a hosted application, bind its directory once and work from there: `opngw link`,
`opngw env ls|add|pull`, `opngw deploy --wait` and `opngw logs --follow` ([cli.md](cli.md)).

## 6. Observability, audit, and GDPR

- **Live view** (**Overview → Live**): real-time requests/second, latency percentiles, busiest
  routes, and gateway health over WebSockets.
- **Traffic log & Security events** (**Manage → Traffic log**, **Security → Security events**):
  filter by status class, prefix, API key, or request ID with shareable URLs. Client IPs are
  pseudonymized on the gateway (`/24` / `/48`).
- **Audit log** (**Manage → Audit log**): hash-chained record of every change with signed
  checkpoints and offline verification (`opngw audit export` / `opngw audit verify`).
- **Data retention & privacy** (**Manage → Data retention**, **Settings → Your data**): configure
  retention windows per tenant with audited hourly deletions, pin tenants to a data region
  (**Settings → Tenants**), and export or erase account or API-key data.

## 7. Topic guides

| Guide | Topic |
|---|---|
| [operations.md](operations.md) | Production deployment, hardening, monitoring, backup/restore, upgrades, and incident recovery |
| [certificates.md](certificates.md) | Internal PKI, offline root CA, mTLS, ACME client (HTTP-01 / TLS-ALPN-01 / DNS-01), and internal ACME server |
| [internal-acme.md](internal-acme.md) | Issuing automatic certificates to upstream targets with EAB |
| [identity-header.md](identity-header.md) | Verifying `X-Opngw-Identity` in Rust, Node.js, and Python targets |
| [api-versions.md](api-versions.md) | Version lifecycles, deprecation, sunset, and usage tracking |
| [declarative-configuration.md](declarative-configuration.md) | Managing tenant config from Git with `opngw config apply` |
| [application-manifest.md](application-manifest.md) | Describing hosted applications in `opngw.yaml` and checking it with `opngw app validate` |
| [deployments.md](deployments.md) | Secrets, deployments, rollback and routes of hosted applications |
| [runners.md](runners.md) | Joining runner nodes and running hosted applications with `opngw-agent run` |
| [cli.md](cli.md) | The `opngw` command line tool: browser login, tenants, management tokens in pipelines |
| [registry.md](registry.md) | The organizations' image registry: browser sign-in with `opngw registry setup`, push, pull, deploy |
| [log-export.md](log-export.md) | Exporting traffic and security logs to webhooks, syslog/TLS, and OTLP |
| [saml.md](saml.md) | Configuring SAML 2.0 single sign-on for platform and tenant consoles |
| [scim.md](scim.md) | Provisioning users and groups automatically with SCIM 2.0 |
| [user-directories.md](user-directories.md) | Built-in user directories, hosted sign-in pages, MFA, organizations, and external OIDC federation |
| [compliance/](../compliance/README.md) | GDPR TOMs, records of processing, and ISO 27001 / NIS2 / CRA mappings |
| [threat-model.md](../security/threat-model.md) | Full STRIDE threat model and security architecture |
