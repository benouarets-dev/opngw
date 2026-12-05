# ADR-0127: Public buckets and custom domains

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M19 item "Public buckets and custom domains via the gateways"; ADR-0061 (buckets,
  access keys, storage state), ADR-0062 (`s3.<domain>` platform route), ADR-0105 (console key
  derived from the installation's seed), ADR-0056 (platform routes and certificates), ADR-0013 and
  ADR-0018 (ACME), ADR-0043 (verified domains), ADR-0113 (reserved domains); Cloudflare R2's
  `r2.dev` development URL and custom domains as the model

## Context

Every request to a bucket needs a SigV4 signature (ADR-0061). Websites, downloads and media need
plain `GET` links without credentials and without presigning each one. Cloudflare R2 offers two
ways: a managed `https://pub-<id>.r2.dev` URL (off by default, rate limited, meant for
development) and custom domains on a zone of the account (TLS, cache settings, minimum TLS
version). Both are read-only: `GET` and `HEAD` of an object, never a listing, never a write.

The storage engine (`opngw-storage`, separately tagged) only knows signed requests, and changing
it needs a new tag. The gateways already terminate TLS for every public host, obtain certificates
through the control plane's ACME client, rate limit, cache and log.

## Decision

### Gateways sign on behalf of the public

- A public host is a **gateway route with a bucket** (`RouteConfig.bucket`: bucket name, access
  key id, secret id, minimum TLS version). The gateway answers it itself unless the request is a
  `GET` or `HEAD` of an object:
  - other methods get `405` with `Allow: GET, HEAD` (CORS preflights only where a route has CORS);
  - `/` (the bucket listing) gets `404`;
  - the query string is dropped before the cache and the upstream request, so no S3 sub-resource
    (`?list-type=2`, `?uploads`, `?acl`, `?versions`, `?versionId`) is reachable;
  - the client's `Authorization`, `x-amz-*` headers and cookies are removed.
- The gateway then signs the request with SigV4 (header form, `UNSIGNED-PAYLOAD`, region `auto`)
  for the path `/<bucket>/<key>`, encoded exactly as the engine canonicalizes it
  (`uri_encode(percent_decode(path))`), and forwards it to the storage nodes. `Range`,
  conditional headers and the object's own headers (`Content-Type`, `Cache-Control`, `ETag`, …)
  pass through, so ranges, `304` and `412` behave as on S3.
- **Public read key:** per public bucket the control plane derives a read-only access key from the
  installation's seed, like the console key (ADR-0105): id `OGWP` + 16 characters derived from the
  bucket id (not secret, it is in the snapshot), secret = HMAC of the seed. Storage nodes receive
  it in the existing storage state as an ordinary read-only key restricted to that bucket, only
  while the bucket is public (managed URL on, or at least one active custom domain); turning
  public access off removes it at once. Nothing in the agent or the engine changes.
- **The secret never travels in the snapshot** (snapshots are signed, not secret; ADR-0013): the
  route names a secret id (the bucket id as 32 hex digits) and the gateway fetches the secret
  through the existing `IntrospectionSecret` call of the sync API, stores it in its state
  directory (mode 0600) and forgets it when no route needs it, exactly like introspection
  secrets. The control plane only answers for buckets that are public at that moment, and only
  to approved data-plane nodes. A gateway without the secret answers `503`.

### Managed public URL

- `[hosting.public_buckets]` in `control.toml` enables the feature: `upstream` (the storage nodes
  as gateways reach them, `storage:9000` in the single-host installation), optional `domain` for
  managed URLs and `rate_limit_per_minute` (per client address, default 1200).
- A bucket's managed URL is `https://<bucket id, 32 hex digits>.<domain>`; it is off by default
  and switched with `PUT …/storage/buckets/{name}/domains/managed` (`{"enabled": true}`),
  audited. It is rate limited per client address and never cached by the gateways (as `r2.dev`,
  it is meant for development and small sites; production traffic belongs on a custom domain).
- The hosts belong to the installation: each gets a platform certificate (no tenant, HTTP-01)
  unless an existing certificate already covers it, for example an operator's wildcard
  certificate for `*.<domain>` (DNS-01, the only way to wildcards; ADR-0018). A wildcard DNS
  record `*.<domain>` must point at the gateways.

### Custom domains

- `POST …/storage/buckets/{name}/domains/custom` with `{"domain", "enabled", "min_tls",
  "cache"}`; at most 50 per bucket, a host is unique in the installation. Refused: wildcards,
  IP addresses, single labels, hosts under the managed domain, platform hosts and reserved
  domains (ADR-0113).
- **Ownership:** a host the organization verified (ADR-0043: the domain itself or a subdomain of
  it) is active at once. Otherwise the answer carries a TXT record
  `_opngw-verification.<host>` = `opngw-verification=<token>` and `POST …/{domain}/verify` looks it
  up (same lookup and record format as ADR-0043). Only verified and enabled domains are routed.
- **TLS:** the gateways' ACME client requests a tenant certificate (HTTP-01) for every active
  domain that no certificate covers; the domain needs a DNS record pointing at the gateways.
  `min_tls` is `1.2` (default) or `1.3`; with `1.3` a request whose TLS client hello does not
  offer TLS 1.3 (read from its JA4 fingerprint) gets `403 tls_version_too_low`. Requests that did
  not reach the gateway over TLS directly (behind an edge) are not checked.
- **Cache:** optional per domain: `{"enabled", "default_ttl_seconds", "max_ttl_seconds"}`, the
  gateways' tenant-isolated cache (edge and gateway tiers) for objects up to 10 MiB. Objects'
  `Cache-Control` is honored up to `max_ttl_seconds`; without it `default_ttl_seconds` applies.
- `PUT …/domains/custom/{domain}` changes `enabled`, `min_tls` and `cache`; `DELETE` removes it.
  Every change is audited and publishes a new configuration.
- A host that another route already serves (a tenant route, an application or sign-in pages)
  keeps that route; the bucket's domain is left out of the snapshot with a warning in the log.

### Storage

- Migration 0137: `storage_buckets.public_url` (0/1) and `storage_bucket_domains` (host unique,
  bucket and tenant cascading, verification token, `verified_at`, `enabled`, `min_tls`, cache
  columns). Triggers bump the storage state version when domains are added, verified, enabled or
  removed, so storage nodes get or lose the public read key with the change.

## Consequences

- Public reads cost one HMAC per request at the gateway and none at the engine beyond its normal
  signature check; caching on custom domains keeps popular objects off the storage nodes.
- A request reaches the object only through the gateways: the S3 endpoint itself
  (`s3.<domain>`) stays SigV4-only, private buckets have no public read key at all.
- Each managed URL host needs its own certificate unless the operator provides a wildcard one;
  Let's Encrypt limits new certificates per registered domain (50 per week), which caps how many
  buckets can turn the managed URL on per week without a wildcard certificate.
- The minimum TLS version is enforced per request, not in the handshake (the gateway shares one
  TLS configuration across hosts); clients below the minimum get a `403`, not a handshake
  failure.
- Not yet: CORS policies per bucket (R2's bucket CORS), WAF and access rules per custom domain,
  `wrangler r2 bucket dev-url` / `domain` commands, console UI.
