# ADR-0060: Object storage engine and S3 API

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 1 of `docs/plans/m19-data-services.md`

## Context

Hosted applications need object storage (uploads, assets, backups), and opngw's own databases
will keep their backups in it. Clients already speak S3, so the API must work with unchanged AWS
SDKs and tools. Buckets and access keys are tenant resources that the control plane owns; storage
nodes only serve data.

## Decision

- **Crate `opngw-storage`** with the engine and the S3 API; the storage node binary (step 2)
  wraps it. The control plane hands buckets (name, tenant, data key) and access keys (id, secret,
  tenant, allowed buckets, read or read/write) to the node; `Storage::sync` replaces them.
  Buckets cannot be created or removed through the S3 API.
- **S3 API subset, path-style:** `ListBuckets`, `HeadBucket`, `GetBucketLocation`,
  `GetBucketVersioning` (always unversioned), `ListObjects` v1 and v2 (prefix, delimiter,
  markers, continuation tokens, `encoding-type=url`), `PutObject` (`If-Match`,
  `If-None-Match: *`), `GetObject`/`HeadObject` (single ranges, `If-Match`, `If-None-Match`,
  `If-Modified-Since`, `If-Unmodified-Since`, `response-*` overrides), `DeleteObject`,
  `DeleteObjects`, `CopyObject` (`COPY`/`REPLACE` metadata, copy-source conditions), multipart
  upload (create, upload part, complete, abort, list parts; parts of at least 5 MiB but the last,
  up to 10 000). Other subresources answer `NotImplemented`.
- **Authentication:** AWS Signature Version 4 in the `Authorization` header and in presigned URLs
  (up to seven days), with any region in the scope (`auto` as R2 uses it) and the service `s3`.
  Header-signed requests must sign `host` and `x-amz-content-sha256`, so the payload claim cannot
  be swapped. Bodies are accepted as a signed SHA-256 (checked after reading), unsigned, or
  `aws-chunked` with signed chunks (each checked against the chained signature) or unsigned
  chunks, with or without a trailer (the trailer signature is checked when chunks are signed).
  `Content-MD5` and `x-amz-checksum-{crc32,crc32c,crc64nvme,sha1,sha256}` (header or trailer) are verified
  before an object is recorded. The implementation is checked against the AWS documentation's
  test vectors and with boto3 and the AWS CLI.
- **Encryption at rest:** every blob has its own AES-256-GCM key, derived with HKDF-SHA256 from
  the bucket's data key and the blob id, and is sealed in 64 KiB chunks whose nonce is the chunk
  index and whose additional data marks the last chunk. Chunks cannot be reordered, swapped
  between blobs or truncated unnoticed; range reads decrypt only the chunks they touch. A blob
  of another bucket cannot be read with this bucket's key. Data keys live in the control plane
  (sealed by the vault) and in the node's memory, never in the node's metadata.
- **Blobs instead of content addressing (v1):** an object (or each part of a multipart object)
  is one blob file named by a random id; completing an upload keeps the parts' blobs in order
  rather than copying them. Content addressing is deferred: with per-bucket keys it could only
  deduplicate inside a bucket, and it needs reference counting; it returns with replication,
  where chunks move between nodes.
- **Metadata in SQLite** per node (`meta.db`, WAL): buckets, objects (size, `ETag`, stored
  headers, blob list), uploads and parts. `ETag`s are MD5 for single uploads and copies and
  `<md5 of part md5s>-<parts>` for multipart objects, as clients expect.
- **Crash safety:** blobs are written to `tmp/`, synced and renamed into `blobs/` before the
  metadata transaction; replaced and deleted blobs are removed after it. Unreferenced blobs
  (interrupted writes, removed buckets) are collected at start and after bucket removal;
  freshly written blobs are protected until they are recorded.
- **Limits:** 5 GiB per single upload, part and copy; 1 KiB keys; 2 KiB user metadata; 1000 keys
  per listing and batch delete; small request documents capped in size, depth and nodes.

## Consequences

- Any S3 client works against a storage node with the endpoint, an access key and path-style
  addressing; virtual-hosted style and custom domains come with the gateway route (step 3).
- Versioning, lifecycle rules, quotas, public buckets and replication are not part of v1; the
  blob list per object is the seam where replication and repair attach.
- The XML reader, chunk decoder and signature check are fuzzed (`fuzz/fuzz_targets/s3.rs`).
