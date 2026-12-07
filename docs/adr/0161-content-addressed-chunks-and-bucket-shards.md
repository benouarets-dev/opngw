# ADR-0161: Content-addressed chunks and metadata shards per bucket

- **Status:** accepted
- **Date:** 2026-12-07
- **Context:** M19 sub-item "Content-addressed chunks and metadata shards per bucket", deferred by
  ADR-0139; ADR-0060 (engine, blob format), ADR-0061 (storage nodes, data keys), ADR-0107
  (versions and lifecycle), ADR-0139 (replication within a region). FastCDC (Xia et al., USENIX
  ATC 2016) as the chunking algorithm.

## Context

Storage nodes keep the metadata of every bucket in one SQLite database (`meta.db`) and every
object as one or more blobs (ADR-0060): a single upload is one blob, a multipart upload one blob
per part. Three things follow:

- **One writer per node.** SQLite has one writer per database, so a busy bucket slows the writes
  of every other bucket on the node, and removing a large bucket is one long transaction.
- **Copies cost bytes.** `CopyObject`, a new version that differs in a few bytes and an upload of
  a file the bucket already holds all write the whole object again, on every replica.
- **Replication moves whole blobs.** A follower that misses an object copies all of its bytes,
  even when it holds the same data under another key.

## Decision

### 1. A metadata shard per bucket

- Each bucket gets its own SQLite database, `buckets/<bucket id>/meta.db`, with the same schema as
  the node database. It holds the bucket's rows: objects, versions, uploads, parts, revisions,
  bucket settings and the bucket's replica state (ADR-0139), plus the chunk table (§2). The node
  database `meta.db` keeps the bucket list with a `sharded` mark per bucket. Usage totals are
  cached in memory (below).
- Shards open lazily and stay open in an LRU of 256 connections. Removing a bucket closes its
  shard and deletes its directory.
- **Split from the node database lazily, per bucket.** The first time a bucket is opened, its rows
  are copied from `meta.db` into the new shard in one shard transaction, then removed from
  `meta.db`, and the bucket is marked `sharded` in the node database. A crash in between leaves
  the bucket unmarked; the next open removes the half-written shard and copies again. Readiness
  does not wait for the split. A background task splits the remaining buckets one at a time, with a
  pause after each, so a node with many buckets becomes ready at once and converts over time.
- **Quotas across shards.** A tenant's quota covers all its buckets (`[hosting]
  storage_quota_bytes`), which used to be checked in the write transaction. Each shard now keeps
  its own byte total in the same transaction as the write and reports it to the node database
  after commit. The quota check adds the totals of the tenant's other buckets, as last reported,
  to the shard's own. Concurrent writes to *different* buckets of one tenant can therefore
  overshoot the quota by what is in flight at that moment. Writes to one bucket stay exact.

### 2. Content-addressed chunks within a bucket

- **Chunking.** Object data is cut with FastCDC (the `fastcdc` crate, version 2020 algorithm):
  minimum 256 KiB, average 1 MiB, maximum 4 MiB. Objects smaller than the minimum are one chunk.
  Content-defined boundaries make inserted or removed bytes change only the chunks around the
  edit.
- **Chunk ids.** A chunk's id is HMAC-SHA-256 over its plaintext under the bucket's **chunk id
  key**, written as 64 hex digits. Because the key is per bucket, equal data in two buckets gets
  different ids. Nobody can tell from ids, file names or sizes on disk that two tenants store the
  same file, and nobody can confirm a guess about another bucket's content by uploading it.
  Deduplication is deliberately limited to one bucket.
- **The chunk id key is separate from the data key.** The control plane derives it as
  HMAC-SHA-256 over `chunk-key:<bucket id>` under the installation's storage seed. That seed is
  stored sealed in the vault, and the platform's backup credentials are derived from it too. The
  control plane sends the key with the bucket on the storage nodes' `Watch` stream
  (`Bucket.chunk_key`). It is never derived from the bucket's data key. If a data key is ever
  rotated, the chunk id key stays as it is: otherwise chunks written before and after the
  rotation would never share an id, and every replica would ask for every chunk again.
- **Encryption.** A chunk is sealed with a key derived by HKDF from the bucket's data key and the
  chunk id, in the blob format of ADR-0060: 64 KiB frames, each sealed with AES-256-GCM, its index
  as nonce and a flag on the last frame. Equal plaintext in one bucket gives the same key and the
  same file, so it is stored once. A range read decrypts only the frames it touches, and every
  frame's tag is checked on read as before.
- **Layout.** Chunks live in `buckets/<bucket id>/chunks/<2 hex>/<id>`. An object row (and a
  version row) holds its **manifest**: the chunk ids with their plaintext sizes. Readers compute
  offsets from the sizes and use a binary search for ranges. The shard's chunk table holds each
  chunk's size and reference count, updated in the same transaction as the rows that refer to it.
- **Write path.** The node chunks the upload as it streams in. It hashes each chunk, writes the
  chunk file to `tmp/` and renames it into place unless the file already exists. Then it commits
  the object row and the reference counts in one transaction. MD5 (the `ETag`) and SHA-256 are
  still computed over the whole object.
- **What deduplication gives:**
  - `CopyObject` within a bucket copies the manifest and raises the counts, without moving bytes;
  - `CompleteMultipartUpload` joins the parts' manifests instead of keeping one blob per part;
  - versions of an object share their unchanged chunks, and uploading data the bucket already
    holds writes nothing new.
- **Compatibility.** Objects written before stay as they are. Their manifest kind is `blob`, and
  they are read, replicated and deleted as before. A bucket switches to chunk writes only when the
  control plane says so (§4). `opngw-storage convert <bucket>` rewrites a bucket's blob objects
  as chunks, at a low rate, for operators who want the space back. Nothing converts on its own.

### 3. Garbage collection and scrub

- **Collection.** A chunk whose count drops to 0 is deleted after a grace period of one hour,
  checked again under the shard's write lock. The grace period covers a write that found the
  chunk file present and has not committed yet.
- **Orphans.** A crash between "chunk file written" and "transaction committed" leaves a file
  without a row. Collection therefore also walks `chunks/` and deletes files that have no row in
  the chunk table and are older than the grace period, besides rows with count 0. Blobs keep
  their existing collection.
- **Scrub.** A background scrub reads every chunk of every bucket on the node, checks every frame
  tag and recomputes the chunk id over the plaintext. It is rate limited and makes a full pass
  every 30 days by default (`--scrub-days`). A chunk that fails the check is handled like a
  chunk whose file is missing: the node fetches it from another replica of the bucket and
  verifies the copy (its id must match), then replaces its own. Every finding is counted in the
  replica report (`BucketReport.scrub_repaired`, `scrub_failed`). The API shows them with replica
  health. A chunk that no replica can supply stays reported as failed. Reading an object that
  needs it answers `500 InternalError` instead of returning wrong data.

### 4. Replication on chunks (ADR-0139)

- A push carries the key's state with manifests instead of blob ids. The follower asks the
  primary only for the chunk ids it does not have, copies those files as they are (still
  encrypted), checks every frame tag and the chunk id, and then applies the state. Repair and
  filling a replacement replica move missing chunks the same way. A replica that already holds
  most of a bucket's data copies only the difference.
- **Capability.** Storage nodes built with opngw-storage 0.3 report `chunks` in their replica
  report (`ReplicaReport.capabilities`). The control plane sets `Bucket.chunks` once every replica
  in the bucket's set reports it, and clears it when a replica without it joins. Primaries write
  chunks only while it is set. Followers on older versions therefore never receive manifests they
  cannot read. Blob objects replicate as before in either mode. Buckets without a placement (no
  storage node reports addresses yet) keep writing blobs, since the control plane does not know
  which nodes serve them.

## Consequences

- Copies, multipart completion and repeated uploads within a bucket no longer cost space or
  replication traffic. Writes to different buckets of a node no longer wait for each other.
- The tenant quota can be exceeded briefly by concurrent writes to several of its buckets. Usage
  and billing still count logical bytes, what clients stored. The bucket API additionally shows
  the bytes the chunks take on disk (`stored_bytes`).
- Every bucket costs a file descriptor while its shard is open. The LRU bounds them.
- Out of scope:
  - deduplication across buckets, which the per-bucket keys rule out on purpose;
  - erasure coding;
  - compression, which could later be added per chunk.
- **Rejected alternative: fixed 64 KiB chunks** (the existing frame size). They are simpler to
  index, but they deduplicate only data aligned at the same offsets. That covers whole-file copies
  and nothing that shifted by a byte, and they would multiply the rows in the chunk table by 16.
- **Rejected alternative: splitting every bucket at startup.** It would delay readiness by minutes
  on nodes with many buckets.
- Releases: opngw-storage gets development tags (`v0.3.0-dev.N`) and opngw-proto gets a dev tag
  for the new fields. Storage nodes need an agent built with them. The final tags come with the
  release.
