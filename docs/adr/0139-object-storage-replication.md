# ADR-0139: Object storage replication within a region

- **Status:** accepted
- **Date:** 2026-12-06
- **Context:** M19 item "Object storage engine: … replication within a region, repair";
  ADR-0060 (engine), ADR-0061 (storage nodes), ADR-0062 (installation), ADR-0107 (versioning and
  lifecycle); Garage's per-partition replication with quorum writes and MinIO's write quorum as
  models

## Context

Every bucket lives on exactly one storage node (ADR-0061): losing that node's disk loses the
bucket, and while the node is down nothing can read or write it. Objects must be kept on several
nodes of the same region, written with a quorum, repaired when a node missed writes, and moved
to another node when one is lost for good. The design has to stay small: plain replication of the
existing encrypted blobs, no erasure coding, no consensus library, and the control plane stays
the authority over which node holds what.

Two proven shapes were considered. Garage writes every object to all replicas of a partition and
answers after a quorum, merges replicas with last-writer-wins CRDTs and repairs them with Merkle
trees; it needs no leader but has to replicate unfinished multipart uploads and keep tombstones
for every delete forever. MinIO writes to an erasure set and waits for a write quorum of disks.
opngw already has a coordinator that never splits (the control plane) and S3 semantics that
assume one order of writes per key (conditional writes, versions), so a **primary per bucket**
chosen by the control plane, quorum acknowledgments and fencing by epoch give the same
guarantees with less machinery.

## Decision

### 1. Placement

- The control plane assigns each bucket (tenant buckets and the platform backup buckets) a
  **replica set**: `min(replication_factor, eligible nodes)` approved storage nodes of the
  bucket's region (the tenant's region; buckets of tenants without one and the platform buckets
  use the storage nodes without a region). The first replica is the **primary**. New buckets are
  spread by the number of buckets each node already holds.
- `[storage] replication_factor` (default 3), `failover_after_secs` (default 30) and
  `replace_after_secs` (default 900) in `control.toml` set the defaults.
- Each placement has an **epoch** that increases whenever its primary changes. Replicas are
  `ready` (they hold the bucket's data) or `filling` (added as a replacement and still copying).
  Only ready replicas count for quorums: a majority is `ready / 2 + 1`, so adding a filling
  replica never blocks writes.
- Storage nodes receive every bucket with its placement, every storage node with its S3 and
  replication addresses (so any node can forward to any primary), their own node id and the
  replication secret (derived from the installation seed) on the existing `Watch` stream.
  Placement changes bump the storage version like bucket changes.

### 2. Writes

- A request may reach any storage node (the gateway's platform route balances over them). A node
  that is not the bucket's primary forwards writes to the primary unchanged (the signed `Host`
  stays) and marks them `x-opngw-forwarded`; a forwarded write that does not land on the primary
  is answered `503 ServiceUnavailable`, never served on a follower.
- The primary authenticates and applies the write as before. Every change of a key (object,
  versions, delete markers) gets a **revision** from the bucket's counter, `epoch << 32 | count`,
  in the same transaction, so revisions grow across failovers. Bucket settings (versioning,
  lifecycle) carry a revision the same way. Deleted keys keep a tombstone revision for seven days
  so a late push cannot bring them back.
- The primary then **pushes** the key's complete state (current object, noncurrent versions,
  revision) to every other replica. A follower applies a push only if its revision is newer than
  the one it has, after copying the blobs it lacks from the primary; it verifies every 64 KiB
  chunk's authentication tag while copying (encrypted blobs are copied as they are, so data stays
  encrypted in transit).
- The write is **acknowledged** once a majority of the ready replicas (the primary included) has
  it, and every follower holding a read lease (§4) either has
  it or has lost its lease. Without a quorum within the deadline (10 s plus 50 MB/s of object
  size) the client gets `503 ServiceUnavailable`; the write may still appear later (repair), as a
  timed-out write may on S3.
- **Multipart uploads** in progress live on the primary only; parts are replicated when the
  upload completes. A failover drops unfinished uploads (`NoSuchUpload`; S3 clients restart the
  upload). Lifecycle rules run on the primary only and replicate like other writes.
- `CopyObject` runs on the target bucket's primary and reads the source there; when that node
  cannot read the source bucket consistently (it holds no copy, or its copy is not current) the
  copy fails with `503` instead of copying an older version.

### 3. Repair (anti-entropy)

- Every follower compares each of its buckets with the primary every 30 seconds (every 3 seconds
  while it is not in sync): first a digest (SHA-256 over the live keys' names and revisions and
  the settings revision), and only when it differs, the primary's key list in pages of 1000
  against its own. Keys whose revisions differ are fetched and applied; keys the primary does not
  have are removed if their revision is not newer than the primary's counter at the start of the
  pass (anything newer arrived by push meanwhile).
- After a complete pass the follower reports it to the primary with the failure count the primary
  gave it at the start; the primary marks the follower **in sync** only if no push to it failed
  in between. Any failed push marks it out of sync again.
- This also fills replacement replicas: a `filling` replica is an empty follower that repair
  copies everything into. The primary reports it in sync, and the control plane marks it ready.

### 4. Reads

- The primary serves reads while it is active (§5). A follower serves reads (`GET`/`HEAD` of
  objects, listings, versions, bucket settings) while it holds a **read lease** from the primary
  for that bucket: every 2 seconds it asks the primary, which grants 6-second leases only to
  followers in sync. A primary that fails to push to a leased follower waits until that lease has
  run out before acknowledging the write, so a follower never serves a read older than an
  acknowledged write.
- Without a lease (primary unreachable, follower behind) a follower answers single-object reads by
  **quorum read**: it asks the other ready replicas for the key's revision and serves its own
  copy only if a majority answered and none has a newer revision. Listings and everything else are
  forwarded to the primary, and fail with `503` while it is unreachable.
- Multipart listings (`?uploads`, `?uploadId`) always go to the primary.

### 5. Node loss, failover and replacement

- Storage nodes report replica health every 10 seconds (`Storage/Report`); the report is also
  their liveness signal.
- **Failover:** when a primary has not reported for `failover_after_secs`, the control plane
  makes the first ready replica that reports the primary and raises the epoch. The new primary
  runs **recovery** before it serves anything: it asks every other replica to promise the new
  epoch (from then on they refuse pushes of older epochs, which fences the old primary), needs
  promises from a majority of the set counting itself and only ready replicas, merges every key
  where a promising ready replica has a newer revision, raises its counter to the new epoch and
  waits one lease period. Every acknowledged write was on a majority, and every two majorities
  share a replica, so recovery finds it.
- An old primary that is cut off stops being **active** once it has not heard from a majority of
  its ready followers for a lease period: it then neither serves nor acknowledges anything, and
  its followers' leases run out with it.
- **Replacement:** when a replica has not reported for `replace_after_secs`, or its node is
  removed, the control plane replaces it in every replica set by an eligible node that does not
  hold the bucket yet (fewest buckets first) as `filling`. A node that is no longer in a bucket's
  set deletes its copy. If no other node is eligible the set stays smaller and the bucket shows
  as under-replicated.
- A node that comes back after a failover is a follower: repair brings it back in sync.

### 6. Consistency statement

- **Durability:** an acknowledged write is on a majority of the bucket's ready replicas. With the
  default factor 3, any one storage node can be lost without losing acknowledged writes.
- **Reads after writes:** once a write is acknowledged, every read of that bucket on any storage
  node sees it or something newer: on the primary, on followers through leases, and through
  quorum reads otherwise (strong consistency for single keys, like S3 and R2). Listings are
  consistent with acknowledged writes as well, since they are served only by the primary or a
  leased follower.
- **Availability:** writes need the primary and a majority of the replica set; single-object
  reads need a majority; listings need the primary or a leased follower. Losing the primary
  pauses writes and listings of its buckets until failover (`failover_after_secs` plus one lease
  period).
- **Assumptions:** clocks may differ between nodes, but must run at nearly the same rate (leases
  are measured on each node's monotonic clock with a one-second margin), and the control plane
  must not make two primaries in the same epoch (it changes placements in one store transaction).
- A write answered with an error other than a precondition failure may or may not have taken
  effect, as with S3.

### 7. Replication API and health

- Storage nodes talk to each other on a second private listener (default port 9001, never routed
  through the gateway): JSON for key states, digests, revisions, leases and promises, raw files
  for blobs. Every request is signed with HMAC-SHA256 over method, path, node id, time (±5
  minutes) and the SHA-256 of the body under the replication secret.
- The control plane stores each node's addresses and the latest replica report, and the API shows
  per bucket the placement, epoch, primary and each replica's state (`ready`/`filling`, in sync,
  last report): `GET /storage/nodes` (operators) and `GET /tenants/{tenant}/storage/buckets/{id}`
  (`replication`).

## Consequences

- A single-node installation keeps working unchanged: a set of one is its own majority.
- With two nodes the set is two and both are needed for writes; three is the smallest set that
  survives the loss of a node, which is why the default is three.
- Content-addressed chunks (deduplication) and metadata shards per bucket stay out: with a data key
  per bucket deduplication could only work inside a bucket, and one SQLite database per node is
  fast enough for the key counts expected now. The ROADMAP item keeps them as an open sub-item.
- Storage nodes need an agent built with opngw-storage v0.2.0 and an opngw-proto tag with the
  placement fields. Agents without them (or started without `--advertise-url`) never report
  addresses, so the control plane places no buckets on them and they keep serving every bucket
  alone, as before.
- All storage nodes share one replication secret (derived from the installation's seed),
  so any storage node may call any other; the private network is still the first boundary.
