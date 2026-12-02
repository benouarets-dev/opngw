# ADR-0013: ACME client for public listener certificates

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §7.3, ADR-0010, ADR-0012, M4

## Context

Gateways terminate TLS for public host names. Several gateways usually sit behind one DNS name
(round robin, anycast, load balancer), so an ACME validation request for a name may reach any of
them. Certificates must be renewed without operator action.

## Decision

- **The control plane orders, not the gateways.** One ACME account per directory, one order per
  certificate, independent of the number of gateways. Library: `instant-acme` (Apache-2.0, `ring`
  backend, no OpenSSL). Account credentials and certificate keys are sealed with the PKI vault
  (ADR-0012), so `[acme]` requires `[pki]`.
- **HTTP-01 first.** Challenges (token and key authorization – not secret) are written to the
  database and published in the signed snapshot; every gateway answers
  `/.well-known/acme-challenge/<token>` on an optional plain HTTP listener (`listener.http_address`),
  which redirects everything else to HTTPS (host validated, port dropped). The control plane tells the
  CA to validate only after every gateway seen within 90 s reports the snapshot version (at most 30 s).
- **Distribution:** issued chains travel in the snapshot (`listener_certificates`); private keys
  only via the authenticated, TLS-protected sync RPC `ListenerKey`, and only for certificates in the
  snapshot. Gateways keep them in `state_dir/listener/<id>-<chain hash>.key` (mode 0600), so a renewed
  certificate (new key, same id) gets a new file; files of removed certificates are deleted.
- **Selection:** rustls `ResolvesServerCert` by SNI – exact host, then `*.` wildcard of the parent,
  then the certificate from the configuration file. Swapped atomically; no restart.
- **Renewal:** at two thirds of the lifetime; failed orders are retried after 15 minutes, a valid
  certificate stays in use meanwhile. The issuer loop runs every 5 minutes and on new requests.
- **Tenant isolation:** all tenants' names point at the same gateways, so a successful HTTP-01
  validation does not show which tenant owns a name. A tenant may only request names that are the
  host of one of its own routes, and a name can be in one certificate only.
- **Tests:** end to end against Pebble (Let's Encrypt's test CA) with real HTTP-01 validation through
  the gateway (`scripts/pebble.sh`, run by `scripts/check.sh`).

## Consequences

- Wildcards need DNS-01; DNS-01 and TLS-ALPN-01 were added in ADR-0018.
- The HTTP listener must be reachable on port 80 from the internet for public CAs.
- The control plane must reach the ACME directory; gateways never talk to the CA.
- ARI (RFC 9773) is not used yet; renewal is time based.
