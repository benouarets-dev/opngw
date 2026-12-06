# ADR-0010: Sync API with signed full snapshots

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §3.3, §3.5, M2

## Context

All nodes must receive configuration changes within seconds, apply them atomically, keep working when
the control plane is down, and never run configuration that the control plane did not produce.

## Decision

- **Transport:** gRPC (tonic, `opngw-proto`, `opngw.sync.v1`) over **TLS 1.3**. `Subscribe` is a
  server stream that pushes every newer version; `Report` carries ACK/NACK with the SHA-256 of the
  snapshot and the software version.
- **Node authentication in M2:** a per-node token (256 bit, only its hash stored, shown once on
  registration) in `authorization: Bearer`. Node certificates (mTLS) replace it with the PKI (M4) and
  setup keys (M6). Removed nodes lose their stream before the next update.
- **Payload:** the full `RoutingSnapshot` as JSON, signed with **Ed25519** over exactly the transmitted
  bytes (no canonicalization issues). Nodes pin the public key in their configuration and verify before
  parsing. Version numbers are monotonic; older or equal versions are rejected (replay protection).
- **Deploy model:** tenants edit a draft; a deploy stores an immutable tenant revision, merges the
  newest revision of every tenant into the next global version, rejects host/prefix conflicts between
  tenants, signs and publishes it in one `BEGIN IMMEDIATE` transaction. Rollback deploys an old
  revision again.
- **Node behavior:** activation swaps the router atomically (`ArcSwap`); in-flight requests finish
  with the old router; health state of unchanged targets is carried over. The last valid snapshot and
  signature are written atomically to `state_dir` and restored on start (static stability).
  `/readyz` is 503 until a configuration is active.
- **Resume:** nodes subscribe with their active version and receive only newer versions.

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Full snapshots (chosen) | simple, every message is self-contained and verifiable | larger messages with many tenants |
| Deltas | small messages | ordering and gap handling, harder to sign and verify |
| Polling over REST | no streaming | latency, load, no push |

## Consequences

- Deltas are an optimization for large installations; added on the same stream, see the addendum.
- Scoping per region/tenant (M6) filters the snapshot per node before signing.
- Snapshots on disk are not encrypted yet (PLAN §3.5 asks for it; follows with key management, D8).

## Addendum (2026-11-22): deltas

- **The signature still covers the full snapshot bytes.** A delta is only a recipe to rebuild those
  bytes from the snapshot the node runs: copy ranges of the base and insert new bytes
  (`ConfigUpdate.delta`, `snapshot` empty). The node rebuilds, then verifies the signature over the
  result exactly as for a full snapshot – a wrong or forged delta cannot yield an accepted
  configuration, and there is no canonicalization.
- **Diff:** the compact JSON is split after `,` `{` `}` `[` `]` and diffed with Myers (`similar`,
  200 ms budget per pair, after which the diff only gets coarser). A delta is sent only if it is
  less than half the full size; otherwise the full snapshot.
- **Control plane:** the hub keeps the last 16 versions as bases and computes each delta once per
  (base, version) pair, shared by all nodes. Nodes further behind get the full snapshot.
- **Opt-in and recovery:** nodes set `accept_deltas` in `Subscribe`; older nodes keep getting full
  snapshots. If a delta does not apply (other base, copy outside the base, signature fails), the node
  reconnects with `accept_deltas = false`, applies the full snapshot and then uses deltas again.
  After a rejected (NACKed) version the next delta names a base the node does not run, which
  triggers the same recovery.
- The node persists the rebuilt full bytes, so restore after a restart is unchanged.


## Addendum (2026-12-06): newer control planes, older nodes

Multi-node installations update the control plane first; gateways, edges and runners on other
hosts follow later. The snapshot types rejected unknown fields like the nodes' TOML files
(ADR-0008), so the first snapshot with a new section (`turn`, ADR-0154) was rejected by every
node that had not been updated, and the node kept routing by its previous version until it was
updated (seen on the DEV installation).

- The types that exist only in snapshots (`RoutingSnapshot`, its node, binding, image host,
  certificate, ACME and retention entries, and the TURN section) accept unknown fields: a node
  ignores the sections and fields it does not know.
- The types shared with the TOML files (pools, routes, directories, firewall rules …) keep
  `deny_unknown_fields`, as a typo in a file must fail. Their new fields stay optional and are left
  out of a snapshot while unused (`skip_serializing_if`), so an older node is only affected once
  an operator uses the feature, as before.
- `a_newer_control_planes_snapshot_is_accepted` (opngw-core) parses a snapshot with an unknown
  section and unknown fields in nested snapshot types.
- A new snapshot section that **restricts** traffic (a firewall or access feature an older node
  would silently skip) is still sent only to nodes whose version supports it, as runner
  assignments do: those stay strict on purpose (an ignored workload field could weaken isolation;
  the control plane gates new fields by agent version, ADR-0120 addendum).
