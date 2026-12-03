# Plan: M19 data services (object storage, SQLite, PostgreSQL)

Status: in progress, 2026-12-01 (steps 1–4 done: ADR-0060 to ADR-0063; step 5: ADR-0064 to ADR-0067; step 6: ADR-0068 to ADR-0070). Order as in the roadmap, which is also the dependency order: object
storage first (both database kinds keep their backups there), then SQLite databases, then managed
PostgreSQL. Every step runs on the single-host installation first and grows to more nodes later.

## 1. Object storage (R2 counterpart)

- **Node role `storage`**, joined with a setup key like runners; the node is `opngw-agent storage`
  (shares enrollment and token rotation with the runner, ADR-0061). The single-host installation
  starts one.
- **S3-compatible API subset** on the storage node: `PutObject`, `GetObject` (ranges, conditional
  requests), `HeadObject`, `DeleteObject`, `ListObjectsV2`, `CopyObject`, multipart uploads
  (create, upload part, complete, abort, list parts), presigned URLs. Path-style addressing
  (`/<bucket>/<key>`) first; virtual-host style with custom domains later.
- **Authentication:** AWS Signature Version 4 (header and query), so every S3 SDK works unchanged.
  Access keys are created per tenant in the control plane with scopes (buckets, read/write); the
  secret is shown once, sealed with the vault, and handed to storage nodes over their
  authenticated stream (never in a signed, persisted assignment).
- **Engine (v1, one node):** one blob per object or part in the data directory (content
  addressing deferred to replication, ADR-0060), metadata (buckets, objects, multipart uploads,
  parts) in SQLite per node, ETags as S3 expects (MD5 for single uploads, `<md5-of-md5s>-<n>` for
  multipart), every 64 KiB chunk authenticated on read. Encryption at rest with a per-bucket data
  key sealed by the vault.
- **Reachability:** the S3 endpoint is internal (the `opngw` network and the bridge address);
  public access goes through the gateway as a platform route (`s3.<domain>`), so TLS, WAF and rate
  limits apply, and hosted applications reach it internally.
- **Control plane:** buckets (per tenant, name unique per installation), access keys, usage;
  API, console section, audit log.
- Later in M19: replication within a region and repair, versioning, lifecycle rules, quotas,
  public buckets and custom domains.

## 2. SQLite databases (D1 model)

- **Node role `database`**; one primary writer per database (WAL) with an HTTP/JSON query API
  (bound parameters, transactional batches, limits on size, statement time and rows).
- Continuous WAL-frame shipping to the object storage: durability, snapshots, point-in-time
  recovery. Read replicas pulling frames, bookmarks for read-your-own-writes.
- Reachable only through the authenticated query API or inside the application's private network.

## 3. Managed PostgreSQL

- Instances per application environment provisioned by the runner (Docker first): isolated volume,
  generated owner and application roles (the pattern Manduo needs: an owner for migrations and an
  application role without `BYPASSRLS`), base backups and WAL archiving to the object storage,
  connection pooling, rolling minor upgrades.
- Never public; reachable inside the application's network as `<name>` (component-style DNS).

## 4. `opngw.yaml` bindings

```yaml
resources:
  files: { kind: bucket }                 # S3 bucket + scoped access key
  cache: { kind: sqlite }                 # D1-style database
  db: { kind: postgres, version: "18" }   # managed instance, roles and backups by opngw
  legacy: { kind: postgres, provider: external, url: legacy-db-url }  # sealed secret
```

Components receive endpoint and credentials as variables (`${resources.files.endpoint}` and the
like) and secrets; switching to an external provider is one line.

## 5. Order of work (one commit each)

1. ~~ADR and storage engine crate: blob store, metadata, S3 operations, SigV4 (tests with AWS test
   vectors and the official SDK behaviour).~~ Done: ADR-0060, `crates/opngw-storage`, checked
   with boto3 and the AWS CLI (`cargo run -p opngw-storage --example dev_server`).
2. ~~Node role `storage`, control-plane buckets and access keys, stream to the storage node.~~
   Done: ADR-0061, `opngw-agent storage`, guide [developers/storage](https://developers.opngw.com/developers/storage).
3. ~~Installation (storage service, internal endpoint, gateway platform route) and console.~~
   Done: ADR-0062, `install.sh` storage node on `s3.<domain>`, console Storage section.
4. ~~`opngw.yaml` bindings for buckets.~~ Done: ADR-0063, `resources: { <name>: { kind: bucket } }`.
5. SQLite databases (query API, limits), then WAL shipping and recovery.
   - ~~Engine and query API (`crates/opngw-database`, ADR-0064).~~
   - ~~Node role `database` (`opngw-agent database`), databases and tokens in the control plane,
     stream to the node (ADR-0065).~~
   - ~~Installation, console, `opngw.yaml` resource `kind: sqlite` (ADR-0066).~~
   - ~~WAL shipping to the object storage, snapshots, restore of missing databases (ADR-0067).~~
   - ~~Point-in-time restore through the API and console (ADR-0067).~~
6. Managed PostgreSQL (provisioning, roles, backups to the object storage), bindings.
   - ~~`resources: { db: { kind: postgres } }`: generated worker, owner and application roles,
     pinned images (ADR-0068).~~
   - ~~Base backups and WAL archiving to the object storage (ADR-0069).~~
   - ~~Restore through the console, point-in-time recovery (ADR-0070).~~
   - Connection pooling, password rotation.
