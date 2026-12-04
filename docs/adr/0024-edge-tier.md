# ADR-0024: Edge tier (opngw-edge)

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §6.1, D3, D17, ADR-0012 (node identities), ADR-0022, ADR-0023, M6

## Context

Clusters without an external load balancer need their own entry tier. It has to:

- spread clients over the gateways,
- notice dead gateways faster than DNS can,
- run as a horizontally scaled set of identical nodes behind DNS round robin.

D3 picked L7 for the MVP: TLS is terminated at the edge, and edges talk to gateways over node
mTLS.

## Decision

- **`opngw-edge` is its own binary.** It reuses the gateway's building blocks from
  `opngw-proxy`:
  - the sync client, including joining with a setup key of role `edge`;
  - the listener certificates (ACME, SNI) and the HTTP-01/TLS-ALPN-01 answers;
  - PROXY protocol and trusted proxies;
  - connection limits and graceful shutdown.

  Snapshots only update certificates, node trust and the gateway list on an edge. Routes, pools
  and the WAF stay on the gateways, so edges hold no tenant logic and no per-request state.
- **Gateway discovery:**
  - Gateways with an edge listener report its `host:port` on subscribe. The address comes from
    `listener.edge_advertise`, otherwise from the bound address. An unspecified host such as
    `0.0.0.0` is replaced by the address the gateway connects to the control plane from.
  - The snapshot's node trust carries every approved node with role, region and address
    (`endpoints`). A changed address publishes a new version.
- **Selection:**
  - Round robin over healthy gateways of the edge's own region. The edge learns that region from
    its node id in the snapshot.
  - When none of those is healthy, all healthy gateways are used.
  - Without a healthy gateway the edge answers 503 `no_healthy_gateway`.
- **Health:**
  - Every 2 s each edge calls `/.well-known/opngw/edge-health` on every gateway's edge listener,
    over mTLS. The gateway answers this path itself.
  - The state machine is the one used for targets (PLAN §5.9): out of rotation after 2 failures,
    back after 2 successes plus 4 s of probation.
  - A failed connection during a request counts as a failure too.
  - A gateway reports "not ready" from the moment it receives the shutdown signal, so edges and
    load balancers move away while its connections drain.
  - The metric is `opngw_target_healthy{pool="gateways",target=…}`.
- **Forwarding:**
  - HTTP/1.1 with keep-alive to the gateways. The client's `Host` stays in the request; with
    HTTP/2 the `:authority` would name the gateway instead.
  - Hop-by-hop headers and `Forwarded` are removed. `X-Forwarded-For` is set to the client
    address, which the gateway trusts from authenticated edges (ADR-0022).
  - The edge does not retry, because request bodies are streamed. A dead gateway leaves rotation
    within about 4 s, or immediately on a connection failure.
- **DNS round robin operation:**
  - Publish one A/AAAA record per edge with a short TTL (30–60 s).
  - Point the DNS provider's health checks at `/readyz` on the edge's admin listener. It answers
    200 only while the edge has a configuration, holds its node certificate (mTLS to the
    gateways), has at least one healthy gateway and is not shutting down.
  - Clients that hit a dead edge retry another address, as browsers and most HTTP clients do.
    Removing records automatically through a provider API follows with the providers (M15).

## Consequences

- TLS keys of the listener certificates are present on the edges as well, which is the L7
  trade-off of D3. An L4 mode with SNI passthrough remains possible later.
- WebSocket and other `Upgrade` requests are not forwarded yet; the gateways do not support
  them either (M7).
- Region preference only affects edges. Distributed counters within a region follow separately
  (D5).
