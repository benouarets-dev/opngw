# ADR-0014: Internal ACME server for targets

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §7.3, ADR-0012, ADR-0013, M4

## Context

Targets behind pools with `tls` need certificates from the tenant CA (ADR-0012). Copying certificates
out of the console does not scale and leads to expired certificates. Standard ACME clients (certbot,
lego, Caddy, cert-manager) renew on their own if they find an ACME server. Internal targets are often
not reachable from the control plane, so classic HTTP-01 validation does not work there.

## Decision

- **RFC 8555 subset in the control plane**, per tenant under `{pki.public_url}/acme/{tenant}/`:
  directory, nonces, accounts, orders, authorizations, challenges, finalize, certificate download.
  Requests are authenticated by JWS (ES256, ES384, EdDSA, RS256; nonce and URL checked, signature
  before nonce consumption) and live outside the CSRF guard of the management API.
- **External account binding is required** (RFC 8555 §7.3.4). Binding keys are created per tenant in
  the console (HMAC key shown once, sealed at rest); an account belongs to the key's tenant. Deleting
  the key deletes its accounts.
- **Authorization by policy, not by challenge:** an order may only contain DNS names and IP addresses
  that are targets in the tenant's pools; such orders are `ready` at once and their authorizations
  `valid`. The binding key proves who asks, the pool configuration what they may ask for – the same
  trust that lets a tenant admin issue certificates in the console. Wildcards are rejected.
- **Issuance:** tenant CA, profile `server`, 30 days, names from the order, only the public key from
  the CSR. Certificates are recorded and audited like console certificates and can be revoked there.
- **Nonces** are kept in memory of the control plane process (single instance until M6).

## Consequences

- Targets renew automatically with standard tooling; together with ADR-0013 no certificate on the
  client → gateway → target path is renewed by hand.
- A leaked binding key allows certificates for the tenant's target names only; deleting it in the
  console stops further issuance (revoke issued certificates there as well).
- Not implemented: key change, account deactivation, `revokeCert` via ACME, ARI.
- HA control planes need shared nonce storage (M6).
