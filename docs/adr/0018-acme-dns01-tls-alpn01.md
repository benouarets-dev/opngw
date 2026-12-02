# ADR-0018: ACME DNS-01 and TLS-ALPN-01

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** ADR-0013, ADR-0012, M4

## Context

ADR-0013 introduced the ACME client with HTTP-01 only. HTTP-01 needs port 80 on every gateway and
cannot prove control over wildcard names. Some setups expose only port 443; others want
`*.example.com` for many host names. RFC 8737 (TLS-ALPN-01) and DNS-01 (RFC 8555 §8.4) cover both.

## Decision

- **Per certificate a challenge type:** `http-01` (default), `tls-alpn-01` or `dns-01`. Wildcard
  names are only accepted with `dns-01`.
- **TLS-ALPN-01 is answered by every gateway**, distributed like HTTP-01 challenges: host and key
  authorization (not secret) travel in the signed snapshot (`acme_tls_alpn`). The gateway creates a
  self-signed certificate with the critical `acmeIdentifier` extension (SHA-256 of the key
  authorization) per challenge, kept while the challenge is unchanged. A handshake that offers the
  ALPN protocol `acme-tls/1` gets this certificate for its SNI name or no certificate at all – never
  a real one – and the connection is closed after the handshake. `acme-tls/1` is the last entry of
  the server's ALPN list, so normal clients never negotiate it.
- **DNS-01 uses a DNS provider of the tenant.** Providers are tenant objects with sealed
  credentials (vault context `dns-provider:<id>`), never returned by the API. The ACME client opens
  them only while an order runs, writes `_acme-challenge.<name>` TXT records, waits the provider's
  propagation time (default 30 s, at most 600 s), lets the CA validate and removes the records
  afterwards (also after failures).
- **Provider kinds (v1):**
  - `cloudflare` – API token; the zone is found by walking up the name.
  - `webhook` – `POST {url}/present` and `{url}/cleanup` with `{"fqdn", "value"}` (the body of
    lego's `httpreq` provider) and an optional bearer token; adapts any DNS (own servers, other
    APIs). **Tenants choose the URL, so it must start with a prefix the operator allows in
    `[acme] dns_webhooks`** (normalized with a trailing `/`, no credentials, query or fragment).
    Without the list, webhook providers are disabled; otherwise the control plane could be used to
    send requests into internal networks.
  RFC 2136 (dynamic updates with TSIG) and Hetzner follow as further kinds when the DNS integration
  of the provider roadmap is built.
- **Tenant isolation:** names must still be hosts of the tenant's routes; `*.example.com` needs a
  route host directly below `example.com` (or the route host `*.example.com`). A provider in use by
  a certificate cannot be deleted.

## Consequences

- Wildcard certificates are possible; the gateway's SNI selection already handled `*.parent`.
- Deployments with only port 443 can use TLS-ALPN-01 without the HTTP listener.
- DNS credentials live in the control plane (sealed); tenants who do not want that use the webhook
  kind against a service that holds them.
- Tested end to end against Pebble: TLS-ALPN-01 through the gateway's TLS listener, DNS-01 with a
  wildcard through a webhook writing to Pebble's DNS test server; the Cloudflare kind against a mock
  of its API.
