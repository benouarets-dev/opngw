# ADR-0107: Bucket versioning and lifecycle rules

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M19 data services, "versioning, lifecycle rules, public buckets and custom domains
  via the gateways"; engine in ADR-0060 (which left versioning and lifecycle out of v1), console
  key in ADR-0105

## Context

Applications and people delete or overwrite objects by mistake, and buckets fill with temporary
files nobody removes. S3 clients expect `PutBucketVersioning` and
`PutBucketLifecycleConfiguration` for both; opngw-storage answered `GetBucketVersioning` with
"unversioned" and refused `?lifecycle` and `?versions`.

## Decision

- **In the engine (opngw-storage v0.1.1), through the S3 API.** Both are bucket settings a
  write key sets with the standard calls; the control plane does not hand them to the nodes. So
  any S3 client and the console use the same path, and the storage node needs no new state from
  the control plane. The settings live in the node's metadata (`bucket_settings`) and go with the
  bucket when it is removed.
- **Versioning** (`Enabled`, `Suspended`; never back to unversioned, as in S3). The current
  version stays in `objects` with its version id (`null` without versioning); noncurrent versions
  and delete markers live in `versions`, which garbage collection, quotas and bucket usage count.
  While enabled, a write or delete keeps the current object as a noncurrent version (a delete
  adds a delete marker); while suspended, writes and deletes use the `null` version and replace
  an earlier one. `GetObject`/`HeadObject`/`DeleteObject` take `versionId` (removing a version
  for good; the newest remaining one becomes current unless it is a delete marker), responses
  carry `x-amz-version-id` once a bucket has had versioning, and `ListObjectVersions` lists by key,
  newest first. Deviation: `max-keys` of `ListObjectVersions` counts keys, and a page ends at a key
  boundary (`NextKeyMarker`, no `NextVersionIdMarker`).
- **Lifecycle rules** (up to 1000 per bucket): a prefix (`Filter/Prefix` or `Prefix`),
  `Expiration/Days` (current objects, behind a delete marker with versioning),
  `NoncurrentVersionExpiration/NoncurrentDays` and `AbortIncompleteMultipartUpload/
  DaysAfterInitiation`. Transitions, dates, tag filters and `ExpiredObjectDeleteMarker` are
  refused (`NotImplemented`): there is one storage class. The node applies the rules in the hourly
  pass it already runs for abandoned uploads (`Storage::expire_uploads` calls
  `Storage::apply_lifecycle`), at most 1000 objects, versions and uploads per rule and pass.
- **In the control plane and the console:** `GET|PUT …/storage/buckets/{name}/versioning`
  (`{"status": "Enabled"|"Suspended"}`) and `GET|PUT …/storage/buckets/{name}/lifecycle`
  (`{"rules": […]}`, an empty list removes them), both with the tenant's console key
  (ADR-0105), changes with `config:write`, audited (`storage.bucket.versioning`,
  `storage.bucket.lifecycle`). The bucket page has a settings tab.

## Consequences

- Storage nodes need an agent built with opngw-storage v0.1.1; older nodes answer
  `NotImplemented`, which the API passes on as `422`.
- Versioned buckets grow until lifecycle rules or explicit version deletes remove old versions;
  the tenant quota counts every version.
- Public buckets and custom domains (the rest of the roadmap item) are separate: they need a
  gateway route and are not part of this step.
