# ADR-0022: Cluster topology and load balancers

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §6.1, §6.3, D3, D17, M6

## Context

Gateways run as several nodes. Clients reach them either through `opngw-edge` (DNS round robin in
front of the edge tier) or through an external load balancer: a cloud or Hetzner load balancer, a
Kubernetes `Service`. Rate limits, the WAF, bot detection and the per-client connection limit need
the real client address, which a balancer hides behind its own.

## Decision

- **The edge tier is optional (D17).** Gateways work behind `opngw-edge`, behind an external load
  balancer, or exposed directly.
- **TCP-mode balancers: PROXY protocol v2.** The option is `listener.proxy_protocol` (a list of
  networks). Connections from these networks must start with a version 2 header; without one they
  are closed. Connections from other networks are served as usual, so health checks and direct
  clients are unaffected.
  - The gateway reads exactly the header, and TLS stays end to end between client and gateway.
  - `LOCAL` commands (balancer health checks) keep the balancer's address.
  - TLVs are skipped, and address blocks above 1 KiB are rejected.
  - Version 1 (text) is not supported, because every current balancer speaks version 2.
- **HTTP-mode balancers: trusted proxies.** The option is `listener.trusted_proxies`. Only for
  requests from these networks does the client address come from `X-Forwarded-For`: the
  rightmost address outside the trusted networks, or the leftmost one when all are trusted.
  - Entries further left were written by the client and are ignored.
  - A malformed header keeps the balancer's address.
  - Connections of trusted proxies do not count against `max_connections_per_ip`, because they
    carry many clients.
- **Edge nodes** are authenticated by mTLS on the edge listener (ADR-0012). The gateway trusts the
  rightmost `X-Forwarded-For` address they send.
- Towards targets, the gateway always replaces `X-Forwarded-For` with the client address it
  determined.

## Consequences

- A wrong network in `trusted_proxies` lets clients from that network choose their address.
  Configure only the balancer's own networks, ideally private ones.
- With PROXY protocol, the balancer must be the only path from those networks, because direct
  connections from them fail.
