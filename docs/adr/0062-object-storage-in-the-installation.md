# ADR-0062: Object storage in the installation

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M19 data services, step 3 of `docs/plans/m19-data-services.md`; ADR-0056
  (platform routes), ADR-0060 (engine), ADR-0061 (storage nodes)

## Context

The storage node speaks plain HTTP on a private address. Clients outside the server need TLS and a
public name; S3 signatures cover the `Host` header, and uploads are far larger than the gateway's
default body limit (10 MiB) and take longer than its default request timeout (30 s).

## Decision

- **Public endpoint through the gateway:** `install.sh` adds a platform route for
  `s3.<domain>` (`--storage-domain`) to `storage:9000`, so TLS (certificate from opngw's ACME
  client), the gateway's protections and its logs apply. The gateway forwards the client's `Host`
  unchanged, so signatures stay valid; it does not compress or cache these responses.
- **Limits per platform route:** `[[platform_route]]` accepts `max_body_bytes` and `timeout_ms`.
  The gateway lets a route **without a tenant** (platform routes, standalone files of the
  operator) allow more than `limits.max_body_bytes`; tenant routes stay capped by the node limit,
  so no tenant can raise it. The storage route allows 5.5 GiB (a 5 GiB part plus the framing of
  signed `aws-chunked` bodies) and 300 s, the longest route timeout.
- **Storage service:** the compose file runs `opngw-agent storage` from the agent image with its
  own setup key (`OPNGW_STORAGE_KEY`, declared `local-storage` in `control.toml`), a named volume
  for metadata and blobs, read-only root and no capabilities; it is reachable as `storage:9000`
  inside the `opngw` network only.
- **Console:** Hosting → Storage lists, searches, creates and deletes buckets and access keys;
  a new key is shown once as `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` lines.

## Consequences

- Single uploads that need more than five minutes fail; S3 SDKs and the AWS CLI use multipart
  uploads above a few MiB, which keeps each request well within the limit.
- Uploaded JSON or form-encoded objects up to the WAF's body limit pass through the managed
  ruleset like any other request; a false positive answers 403 for that upload.
- One storage node per installation until replication; virtual-hosted addressing
  (`<bucket>.s3.<domain>`) needs wildcard certificates and comes later.
