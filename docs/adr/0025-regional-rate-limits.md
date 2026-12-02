# ADR-0025: Regions and shared rate limit counts

- **Status:** accepted
- **Date:** 2026-11-23
- **Context:** PLAN §6.1, §6.4, D5, ADR-0015 (rate limiting), ADR-0024, M6

## Context

Until now every gateway counted rate limits on its own. A client that spreads its requests over
the gateways of a region (DNS round robin, edges, load balancers) got the limit once per gateway.
D5 asks for regional synchronization without an extra dependency: gossip and CRDT counters, with
Valkey as an option for strict limits.

## Decision

- **Regions** are a property of nodes. They are set by the setup key or at manual registration
  (ADR-0023) and published in the snapshot's node endpoints (ADR-0024). Gateways without a
  region form one region together.
- **Counters:**
  - Rate limit windows follow the wall clock (Unix time divided by the window length) instead of
    the process start, so every node counts the same windows. NTP keeps the nodes close enough.
  - Keys are the first 64 bits of SHA-256 over rule and value. They are identical on every node,
    and colliding them on purpose (to throttle someone else) is infeasible.
  - Each counter keeps the local counts of the current and previous window, plus the counts its
    peers reported. The sliding-window estimate (ADR-0015) uses the sum of both.
- **Exchange:** an operation-based grow-only counter.
  - Every 200 ms a gateway sends the increments it counted since its last message to every other
    gateway of its region: a POST to `/.well-known/opngw/counters` on the peer's edge listener,
    over node mTLS, 24 bytes per key and window.
  - The receiver checks that the sender's node certificate belongs to a gateway of its own region
    and adds the increments. A gateway client may only call this path, while edge clients keep
    the traffic paths.
  - Increments for windows that no longer matter, or that lie more than one window ahead, are
    ignored.
  - At most 65 536 entries are accepted per message, and memory stays bounded as before.
- **Membership** comes from the snapshot: approved gateways of the same region that have an edge
  listener. A separate SWIM layer is not needed, because the control plane already knows the
  members. Dead peers only cost a failed send, and their counts age out with the window.
- **Delivery is best effort.** Increments are sent once. Lost messages, for example while a peer
  restarts, make the region's limit somewhat more lenient, never stricter. In the worst case a
  client gets up to 200 ms of requests per gateway beyond the limit.
- Quotas (day/month) stay centrally counted by the control plane (ADR-0015 addendum).

## Consequences

- Gateways that should share counts need an edge listener (`listener.edge_address`), even
  without edges.
- Limits are eventually consistent within about 200 ms plus network latency. Strict limits
  across regions would need the optional external store from D5, which is not built.
- Traffic between gateways grows with the number of distinct keys per 200 ms, times the number
  of peers. Regions are expected to have a handful of gateways.
