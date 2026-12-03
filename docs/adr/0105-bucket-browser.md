# ADR-0105: Bucket browser

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** M19 data services, console item "Browse bucket objects, bucket usage"; builds on
  ADR-0060 (engine), ADR-0061 (buckets and keys) and ADR-0062 (storage in the installation)

## Context

Tenants see their buckets and access keys in the console but not what is in them. To look at,
upload, download or remove an object they had to create an access key and use an S3 client.
The console never talks to anything but the management API (ADR-0009), and the S3 endpoint of
the installation is not necessarily public (ADR-0083: `s3.<domain>` only with `--public-…`).

## Decision

- **The control plane browses for the console.** New endpoints below
  `/tenants/{tenant}/storage/buckets/{name}/`: `objects` (listing by folder with `/` as
  delimiter, `prefix`, `token`, `limit` ≤ 1000), `usage` (objects and bytes), `object` (`GET`
  metadata, `PUT` a whole object of up to 32 MiB, `DELETE`), `object/content` (streamed
  download as an attachment), `object/link` (presigned GET), and multipart uploads (`uploads`,
  `uploads/{id}/parts/{n}`, `uploads/{id}/complete`, `DELETE uploads/{id}`). Reading needs the
  tenant scope, changing `config:write`. Uploads, downloads, links and removals are audited
  (`storage.object.put|download|link|delete`, subject `bucket:<name>`, the key in `after`).
- **The tenant's console key.** The control plane speaks S3 to the storage nodes at
  `[hosting] backup_endpoint` (where it already reaches them for backups and tenant transfers)
  with one access key per tenant, derived like the backup keys from the installation's sealed
  seed: id `OGWC` + 16 characters, secret `HMAC(seed, "console-key:<tenant>")`. Storage nodes
  receive it with the state of every tenant that has buckets (all buckets, read and write), so
  it works at once and needs no change to the storage nodes or the agent. It is never shown to
  anyone. The storage node still enforces the tenant boundary (a key only reaches buckets of its
  tenant) and the tenant's quota.
- **Downloads stream through the console** (`/t/<tenant>/storage/<bucket>/download?key=`), as
  PostgreSQL exports do; the console keeps no copy. A **presigned link** for sharing (up to one
  hour, default five minutes) is only offered when the installation has a public S3 endpoint
  (`[hosting] storage_endpoint`); otherwise `409 no_public_endpoint`.
- **Uploads** go part by part through a console route handler: files up to 8 MiB in one request,
  larger ones as a multipart upload with 8 MiB parts (the S3 minimum is 5 MiB), aborted when a
  part fails. No request is larger than one part, so the console's proxy limit (10 MB) holds.
- **Usage** is counted by listing, up to 100 000 objects; beyond that the answer says
  `complete: false` and the numbers are a lower bound. Exact usage reported by the storage nodes
  belongs to the storage engine work of M19 (sharded metadata).

## Consequences

- Browsing needs `[hosting] backup_endpoint`; without it the endpoints answer `503` with the
  setting to add. `install.sh` sets it.
- The console key exists on the storage nodes for every tenant with buckets. Revoking it means
  removing the tenant's buckets; rotating the seed rotates every derived key at once.
- Large listings are paged by the storage node's continuation token: the console offers "next"
  and "first page", not page numbers.
