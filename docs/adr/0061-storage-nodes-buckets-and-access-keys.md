# ADR-0061: Storage nodes, buckets and access keys

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 2 of `docs/plans/m19-data-services.md`; engine in ADR-0060

## Context

The storage engine (ADR-0060) serves whatever buckets and access keys it is given. The control
plane owns both as tenant resources and has to hand them to the nodes that store the data, with
the data keys and secrets that must never appear in configuration that gateways, edges or runners
receive.

## Decision

- **Node role `storage`**, joined with a setup key of that role like gateways and runners
  (`Join`, `Rotate` and the node certificate of the sync API). The storage node is the
  subcommand `opngw-agent storage` (enrollment, token rotation and the gRPC client are shared with
  the runner); it serves the S3 API from `opngw-storage` on a private address.
- **Data-plane calls only for edges and gateways:** `Subscribe`, `Queries`, listener keys,
  introspection secrets, events, traffic, usage and reports are refused for every other role, as
  are client certificates for targets. A new role therefore receives nothing of the data plane
  unless it is added explicitly (`NodeRole::is_data_plane`).
- **Buckets** belong to a tenant; names are unique in the installation (3–63 lowercase letters,
  digits and single hyphens, the DNS-safe subset of S3's rules, so virtual-hosted addressing
  works later). Each bucket gets a random 256-bit data key sealed with the vault under
  `storage-bucket:<id>`. Removing a bucket removes its objects on the nodes; a bucket created again
  under the same name has a new id, so a node that missed the removal still starts it empty.
- **Access keys** belong to a tenant: an id like AWS key ids (`OGW` and 17 characters), a 240-bit
  secret shown once in the creation response and sealed under `storage-key:<id>`, read-only or
  read/write, and either every bucket of the tenant (including later ones) or a list of buckets.
  The list references bucket ids, so a removed and recreated bucket is not reached by an old key;
  a restricted key whose buckets are all gone reaches nothing (it is left out of the state, since
  an empty list means every bucket to the engine).
- **Storage API** (`opngw.storage.v1.Storage/Watch`) next to the sync and runner APIs on the same
  TLS listener: the node sends the version it knows and receives the complete state (buckets with
  opened data keys, access keys with secrets) whenever a newer version exists. SQLite triggers
  increase the version on every change of buckets, keys and their links, including the cascades
  of a removed tenant; the tenant API wakes the open streams, and each stream also checks every
  30 seconds (changes from another control-plane instance). An open stream ends when the node is
  removed or its approval withdrawn.
- **Nothing persisted on the node beyond the engine's metadata and encrypted blobs:** data keys
  and secrets stay in memory. A restarted storage node serves nothing until the control plane has
  sent the state again; its data stays untouched until then, and only a received state removes
  buckets.
- **Tenant API** under `/tenants/{tenant}/storage/` (`buckets`, `keys`), paged, `config:write`
  for changes, every change in the audit log (never the secret).

## Consequences

- A storage node depends on the control plane at start; this trades availability during an
  outage of both for keys that are never on the node's disk. Replication (later in M19) will let
  another node serve meanwhile.
- The S3 endpoint is plain HTTP on a private address; public access, TLS and virtual-hosted
  addressing come with the gateway's platform route (step 3).
- Rotating an access key means creating a new one and removing the old one; usage per bucket and
  key, quotas and public buckets are open.
