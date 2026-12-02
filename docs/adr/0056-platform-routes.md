# ADR-0056: The gateway serves the consoles (no extra reverse proxy)

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** single-host installation (`install.sh`), M18 one-click hosting; builds on the
  ACME client (ADR-0018) and the sign-in routes of user directories (ADR-0048)

## Context

The single-host installer put HAProxy in front of the gateway (SNI routing on 80/443, PROXY
protocol to keep client addresses) and Caddy behind it (Let's Encrypt for the console domains).
opngw already terminates TLS, routes by host, obtains certificates and serves the sign-in pages
of user directories through the gateway. Two extra proxies add moving parts, hide client details
(JA4, mTLS) behind an extra hop and duplicate certificate handling.

## Decision

- **Platform routes** in `control.toml`: `[[platform_route]]` with a fully qualified `host`, the
  `upstream` (`host:port` as gateways reach it, e.g. `control:3000`) and optional `upstream_tls`.
  Every snapshot carries one pool and one public route per platform host (WebSockets allowed; the
  consoles authenticate themselves). Tenants cannot route a platform host: a tenant deployment
  that does is refused; application routes on it are left out.
- **Certificates without a tenant:** `public_certificates.tenant_id` may be NULL. When the ACME
  client starts it requests an HTTP-01 certificate for every platform host that has none
  (audit `public_certificate.request` without tenant); renewal is the normal loop. Tenants never
  see these certificates.
- **`install.sh`**: the gateway binds 80 and 443 directly; a console with "Let's Encrypt" becomes
  a platform route, a console without it stays bound to a local address (for example behind
  NetBird). Caddy, HAProxy and the PROXY protocol between them are gone.

## Consequences

- One component terminates every public connection, so client address, TLS fingerprint and mTLS
  are first-hand everywhere.
- Until the first certificate is issued, the gateway answers the console hosts with its fallback
  certificate.
- An external load balancer in front of several gateways stays possible (PROXY protocol
  remains supported by the gateway).
