# opngw

**Open-source API gateway in Rust – multi-tenant, secure by default, GDPR-compliant.**

> ⚠️ **Status: M0–M9 and M17 done; M10 hardening in progress** (see [ROADMAP.md](ROADMAP.md)). Release 1.0 awaits the final external penetration test. The full plan, milestones and
> open decisions are in [PLAN.md](PLAN.md).

---

## What is opngw?

opngw is a self-hostable API gateway for teams and organizations that need full control over their API
traffic. All network components are written in **Rust**; management happens through a modern web
console.

```mermaid
flowchart LR
    c["Clients"] -->|"DNS round robin"| e["opngw-edge<br>(load balancer)"]
    e -->|"mTLS"| g["opngw-gateway<br>(per region)"]
    g -->|"mTLS"| t["Your APIs"]
    cp["opngw-control<br>+ console"] -.->|"Sync API (real time)"| e & g
```

## Features (planned)

### Gateway
- **Routing** by host and path prefix, separate targets per path (`/auth` → target #1, `/users` → target #2)
- **Public routes** must be marked explicitly – everything else is protected by default
- **API versioning:** multiple versions in parallel, the default path points to the latest stable version,
  older ones via `/v2/…` or the `Api-Version` header; deprecated versions send `Deprecation`/`Sunset` headers
  and answer `410 Gone` from their sunset on; usage per version shows which API keys still call them
  ([guide](https://developers.opngw.com/developers/apis/versions))
- **Authentication** via OAuth/OIDC directory or API key
- **Signed identity header** (JWS, EdDSA) for your targets – see
  [the identity header guide](https://developers.opngw.com/developers/identity-header) for verification in Rust, Node.js
  and Python
- **Own PKI and automatic certificates:** own CA (offline root), mTLS to targets, public certificates
  via ACME, internal ACME server for targets – see
  [the certificates guide](https://developers.opngw.com/administrators/certificates) for every request flow
- **Planned: one-click infrastructure** – deploy gateways and edges on Proxmox VE, Hetzner Cloud or
  Docker hosts (local socket or remote agent) from the console, with an internal DNS zone served by the control plane (milestone M15)
- **Two consoles:** a public tenant console and a private platform console for operators (only via
  VPN, e.g. Netbird), each deployable on its own
- **Runs where you run it:** single binary as a system service or standalone Docker (focus);
  Kubernetes via Helm chart later; behind `opngw-edge` or any external load balancer (PROXY protocol)
- **Console SSO** with SAML 2.0 and OpenID Connect (platform and tenant level, enforceable), verified
  domains, roles by group, SCIM 2.0 ([SAML guide](https://developers.opngw.com/administrators/saml), [SCIM guide](https://developers.opngw.com/administrators/scim))
- **Built-in user directories** for applications (organizations, roles, permissions, groups, typed
  profile attributes, passkeys, passwords, TOTP, recovery codes, directory-wide MFA, external OIDC
  federation, hosted branded sign-in pages, real-time dashboards; [user directories guide](https://developers.opngw.com/administrators/user-directories))
- **Planned:** enterprise SSO for your customers' applications (M20)
- **Planned: application hosting** – connect a GitHub repository, describe it in an `opngw.yaml` and
  let opngw build and run it on Docker or Kubernetes deployment nodes, with services reaching each
  other through the internal DNS zone (milestone M18)
- **Image registry per organization:** `docker push registry.<domain>/<organization>/…` with a
  browser login (`opngw registry setup`: opngw becomes the docker credential helper) or a management
  token in pipelines, rights from the organization's
  roles, images deployable by digest ([guide](https://developers.opngw.com/developers/registry))
- **Planned: data services** – own S3-compatible object storage and SQLite databases for your
  applications, or bind Supabase, a self-hosted database or any S3 instead (milestone M19)
- **Web Application Firewall:** managed rulesets (SQLi, XSS, command injection, path traversal, SSRF,
  protocol violations), OWASP CRS compatibility, custom rules with expressions, rate limiting rules,
  OpenAPI schema validation, monitor mode and exceptions
- **Protection:** rate limiting, quotas, bot and spam detection, privacy-friendly challenge without
  third-party CAPTCHAs, L7 DDoS mitigation
- **Health checks** with hysteresis: targets and gateways are removed and re-added automatically
- **Timeouts, retries, circuit breakers and slow start** per route and pool: transient target failures stay invisible to clients
- **Rewrites and CORS** per route: prefix and header rewrites, preflights answered by the gateway
- **WebSockets and gRPC**: WebSocket tunnels per route, HTTP/2 to targets, gRPC status codes for
  gateway rejections
- **OpenAPI import**: one document becomes API, version, route and request validation
- **Declarative configuration**: `opngw config apply` makes a tenant match a YAML file in Git, with
  dry run and deploy; personal API tokens limited to one tenant and to scopes
  ([guide](https://developers.opngw.com/developers/declarative-configuration))
- **Audit and traffic logging** with automatic retention periods

### Edge platform

opngw targets the feature set known from commercial edge platforms such as Cloudflare – self-hosted:
WAF and API protection, bot management and DDoS mitigation, automatic certificates, load balancing with
health checks, caching, redirect/rewrite/header rules, programmable edge logic (WASM), identity-aware
access and optional DNS. The mapping of every capability to a milestone is in
[PLAN.md §9.1](PLAN.md#91-edge-platform-feature-map-reference-cloudflare).

### Operations
- **Central sync API:** one source of truth; all load balancers and gateways are updated in real time via
  push (versioned, signed, atomic, with rollout status)
- **Cluster:** synchronized load balancers behind DNS round robin, regionally synchronized gateways
- **Docker-based:** distroless, signed multi-arch images
- **Setup keys:** new load balancers and gateways join the cluster automatically
- **Own PKI:** root and intermediate CAs, several certificate types and formats (PEM, DER, PKCS#12)
- **ACME:** automatic certificates and renewal – as a client (e.g. Let's Encrypt) and as an internal
  ACME server
- **Encrypted communication only**, mTLS everywhere internally

### Console
- **Organizations → tenants → users**; users can belong to multiple tenants
- **SSO** via SAML 2.0 and OpenID Connect per organization
- Roles and permissions, passkeys/MFA, audit log
- Modern UI with sidebar, tenant switcher and light/dark mode, server-rendered with Server Actions

### Security & compliance
- GDPR: data minimization, IP pseudonymization, automatic deletion, export/deletion on request, data region pinning
- Support for **ISO 27001**, **NIS2**, and **EU Cyber Resilience Act (CRA)** ([compliance docs](docs/compliance/README.md), [threat model](docs/security/threat-model.md))
- Supply chain: CycloneDX/SPDX SBOM, signed reproducible releases (`scripts/release.sh`), signed images, `cargo deny`/`cargo audit`

## Documentation

The documentation is at [developers.opngw.com](https://developers.opngw.com), built from
[opngw-docs](https://github.com/benouarets-dev/opngw-docs) ([docs/README.md](docs/README.md)):

- [Get started](https://developers.opngw.com/get-started) — what opngw is, quick start with the CLI, concepts and architecture
- [Developers](https://developers.opngw.com/developers) — applications and `opngw.yaml`, data services, APIs, CLI, SDK
- [Administrators](https://developers.opngw.com/administrators) — tenants, sign-in, SSO, firewall, certificates, audit
- [Operators](https://developers.opngw.com/operators) — installation, nodes, backups, updates, security
- [Reference](https://developers.opngw.com/reference) — manifest schema, CLI commands, management API, error codes, limits

## Components

| Component | Description |
|---|---|
| `opngw-edge` | Load balancer in front of the gateways |
| `opngw-gateway` | Data plane: routing, auth, protection features |
| `opngw-control` | Control plane: management API and the central sync API that keeps all load balancers and gateways up to date in real time |
| `opngw-pki` | Certificate authority and ACME |
| `opngw` CLI | Command-line tool: `curl -fsSL https://<console>/cli/install \| sh` ([opngw-cli](https://github.com/benouarets-dev/opngw-cli)) |
| `opngw-storage`, `opngw-database` | Object storage and SQLite engines ([opngw-storage](https://github.com/benouarets-dev/opngw-storage), [opngw-database](https://github.com/benouarets-dev/opngw-database)) |
| `opngw-agent` | Node agent: runner for hosted applications, storage and database nodes ([opngw-agent](https://github.com/benouarets-dev/opngw-agent)) |
| Consoles and sign-in pages | Next.js apps ([opngw-console](https://github.com/benouarets-dev/opngw-console), [opngw-platform](https://github.com/benouarets-dev/opngw-platform), [opngw-login](https://github.com/benouarets-dev/opngw-login)) |
| Agent skills | [opngw-skills](https://github.com/benouarets-dev/opngw-skills) |
| Terraform / OpenTofu provider | [terraform-provider-opngw](https://github.com/benouarets-dev/terraform-provider-opngw) |

## Tech stack

- **Rust** (tokio, rustls, axum) for all network components, control plane and CLI
- **Next.js + TypeScript**, shadcn/ui, Tailwind for the console
- **SQLite** to get started, **PostgreSQL** for highly available installations
- **Docker** for deployment and scaling

## Install on a server

One host (Ubuntu or Debian, amd64 or arm64) runs everything: gateway on ports 80 and 443, control
plane, consoles, sign-in pages, object storage, SQLite databases and the runner for hosted
applications. Point `<domain>` and `*.<domain>` at the server, then:

```bash
curl -fsSL https://raw.githubusercontent.com/benouarets-dev/opngw/main/install.sh | bash -s -- \
  --domain example.com --acme-email ops@example.com --install-docker
```

The script fetches the repository into `~/opngw` (`OPNGW_DIR`) and runs from there; in a checkout,
`./install.sh` takes the same options. Later updates keep every setting of the first run:

```bash
curl -fsSL https://raw.githubusercontent.com/benouarets-dev/opngw/main/install.sh | bash -s -- --update
```

Platform administrators can also update from the platform console (an updater container runs the
installer). `--channel beta` offers prereleases as well, `--version v0.1.11` installs exactly one
release.

The consoles are then at `app.<domain>` (tenants) and `admin.<domain>` (operators); the installer
prints the one-time setup token for the first administrator (it stays valid across restarts and
updates until that administrator exists; `docker compose exec control opngw-control setup-token
--rotate` prints a fresh one). The installer fetches the latest
release and pulls its images (`ghcr.io/benouarets-dev/opngw/…`, amd64 and arm64); `--build`
builds them from source instead, which needs several GB of memory. `./install.sh --help` lists
every option,
the [operator documentation](https://developers.opngw.com/operators) covers hardening, backups and upgrades.

## Quick start

Control plane, gateway and both consoles with `docker compose`: see
[deploy/compose/single](deploy/compose/single/compose.yaml) (images are built from source for now).
For development:

```bash
# Start the local Control API with persistent state and a verified pre-start database backup.
scripts/dev-control.sh

# Gateway (M1): validate and run with a TOML configuration
cargo run -p opngw-gateway -- --check --config deploy/config/gateway.example.toml
cargo run -p opngw-gateway -- --config deploy/config/gateway.example.toml --pretty

# Console
cd console
pnpm install
pnpm dev
```

Local Control data (SQLite database, WAL, PKI keys and configuration) lives outside the Git
checkout at `${XDG_DATA_HOME:-$HOME/.local/share}/opngw/dev`. The ignored `.opngw/dev` path is a
symlink to it, so branch switches, new builds and `git clean` do not remove the data. Run
`scripts/dev-data.sh` once in a new worktree to attach the same data. Set `OPNGW_DEV_DATA_DIR`
to an absolute path before the first run to choose another location. Stop the Control API before
moving or reattaching data; only run one Control API against this SQLite database at a time.
`scripts/dev-control.sh` creates and verifies a timestamped backup in `dev/backups/` before this
branch's migrations run. Switching to an older branch does not reverse database migrations; restore
a backup if that older version cannot read the newer schema.

The commented example configuration is [deploy/config/gateway.example.toml](deploy/config/gateway.example.toml);
metrics and probes are served on the admin endpoint (`127.0.0.1:9090/metrics`, `/healthz`, `/readyz`).

## Build applications with coding agents

Skills for Claude Code, Codex, Cursor and other agents cover everything from an empty folder to a
deployed, protected API, with starters for Node.js, Python and Go ([opngw-skills](https://github.com/benouarets-dev/opngw-skills)):

```bash
npx skills add benouarets-dev/opngw-skills
pnpm dlx skills add benouarets-dev/opngw-skills
uvx --from "git+https://github.com/benouarets-dev/opngw-skills" opngw-skills add
```

## Development

There is deliberately **no CI** in the repository. All quality and security gates run locally:

```bash
scripts/check.sh   # formatting, lints, tests, license and advisory checks, console build, secret scan
```

Prerequisites (macOS via Homebrew): `rustup`, `node`, `pnpm`, `cargo-deny`, `cargo-audit`, `gitleaks`,
`docker`, `go`, `uv`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

| Milestone | Content |
|---|---|
| M0 | Foundation: monorepo, gates, ADRs |
| M1 | Gateway MVP: routing, TLS, health checks |
| M2 | Control plane & console basics: orgs, tenants, RBAC |
| M3 | Authentication & signed identity header |
| M4 | PKI, mTLS & ACME |
| M5 | Rate limiting, bot and spam protection, WAF core |
| M6 | Cluster, HA, setup keys, Docker |
| M7 | API versioning & traffic management |
| M8 | Logging, audit & GDPR |
| M9 | SSO (SAML/OIDC) & SCIM |
| M10 | Hardening & release 1.0 |
| M11 | Advanced WAF & API protection |
| M12 | Bot management & DDoS |
| M13 | Edge delivery & programmability (cache, WASM, HTTP/3) |
| M14 | Zero Trust access & DNS (optional) |

Progress per milestone: [ROADMAP.md](ROADMAP.md). Details and dependencies:
[PLAN.md § 11](PLAN.md#11-milestones).

## Security

Please do **not** report security vulnerabilities through public issues; report them confidentially as
described in [SECURITY.md](SECURITY.md).

## License

Starters and code examples for applications (in [opngw-skills](https://github.com/benouarets-dev/opngw-skills) and code blocks in
the documentation) are under the [MIT license](https://github.com/benouarets-dev/opngw-skills/blob/main/opngw-app/assets/LICENSE), so your applications keep
their own license. Everything else:

[AGPL-3.0-only](LICENSE). You may use opngw freely, including commercially. Modifications must be
published under the same license – even if you only provide opngw over a network.
