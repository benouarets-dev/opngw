# ADR-0042: Data regions (region pinning)

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §8.2 (data residency: logs and traffic stay in the selected region), M8

## Context

Some tenants must keep their traffic and the logs about it inside one region. Nodes already carry a
region (M6), edges prefer the gateways of their own region, but any gateway served any tenant and
every gateway sent its records to the one control plane.

## Decision

- **Data region per tenant.** Organization owners and admins pin a tenant to a region that has at
  least one approved gateway: `PUT /api/v1/organizations/{org}/tenants/{tenant}/region`
  (`GET /api/v1/regions` lists the candidates). The region is set **once**; moving data between
  regions is out of scope. Pinning needs the PKI: gateways learn their region from their node
  identity and the node trust.
- **Stage 1 – traffic stays in the region.**
  - Snapshot routes of a pinned tenant carry `region`. A gateway serves such a route only if it
    knows that it is in that region; otherwise it answers `421 Misdirected Request`
    (`wrong_region`) before anything is recorded (fails closed).
  - Edges build a host → region table from the snapshot's routes and send a pinned host only to
    healthy gateways of its region – never to another region; without one they answer 503
    `no_healthy_gateway_in_region`.
  - Every route of a pinned tenant needs a host (checked when pinning and on every deployment),
    because edges decide by host.
- **Stage 2 – logs stay in the region.**
  - Gateways keep the traffic records and security events of pinned tenants as JSON Lines files,
    one per tenant, kind and UTC day under `<state_dir>/logs` (written every second, at most
    100 000 buffered lines). The snapshot carries the tenants' retention; each gateway deletes
    expired days every hour.
  - The control plane receives only a copy for live metrics, without request id, credential,
    client network and target (`TrafficRecord.regional`), and stores none of it.
  - Every gateway keeps a query stream open (`Queries`, opened by the gateway – no inbound
    connections). The traffic log and security event endpoints ask all connected gateways of the
    region, merge the answers by time with older central records from before the pinning, and
    mark incomplete answers with `x-opngw-partial: <gateways missing>`. Paging uses `before_at`
    (milliseconds), as ids of different gateways are not comparable.
  - Erasure per credential asks the region first and fails with 503 unless every connected
    gateway confirms; changed retention periods are republished to the gateways.
- **Stage 3 – log export.** For pinned tenants the export job reads traffic records and security
  events from each connected gateway of the region (oldest first after that gateway's cursor;
  `Cursors.nodes`). A gateway that does not answer keeps its cursor and is caught up later; one
  that joins later starts at the destination's creation (gateway ids are microsecond times). The
  records pass through the control plane on their way to the destination and are not stored.
- **Stays central:** the audit log (administrative actions, not traffic), usage per version and
  quota counters (counts per credential and day, no addresses), live metrics (aggregates).

## Consequences

- A pinned tenant is unavailable when its region has no healthy gateway; that is the point.
- Records are lost with a gateway that is removed; a regional log export is the durable copy.
- The configuration (routes, keys) still reaches every node, as snapshots are signed once for all;
  scoping snapshots per region is left for later.
