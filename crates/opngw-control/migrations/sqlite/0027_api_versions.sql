-- API versions (ADR-0028): stored with their API, routes belong to one version or none.
ALTER TABLE apis ADD COLUMN versions TEXT NOT NULL DEFAULT '[]';

-- Routes of different versions share host and prefix: rebuild with the version in the key.
CREATE TABLE routes_new (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    api_id         TEXT NOT NULL REFERENCES apis (id) ON DELETE CASCADE,
    host           TEXT NOT NULL DEFAULT '',
    prefix         TEXT NOT NULL,
    pool_id        TEXT NOT NULL REFERENCES target_pools (id) ON DELETE RESTRICT,
    strip_prefix   INTEGER NOT NULL DEFAULT 0 CHECK (strip_prefix IN (0, 1)),
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    access         TEXT NOT NULL DEFAULT '{}',
    rate_limits    TEXT NOT NULL DEFAULT '[]',
    quotas         TEXT NOT NULL DEFAULT '[]',
    max_body_bytes INTEGER,
    version        TEXT NOT NULL DEFAULT '',   -- '' = unversioned
    UNIQUE (tenant_id, host, prefix, version)
);
INSERT INTO routes_new (id, tenant_id, api_id, host, prefix, pool_id, strip_prefix, created_at,
                        updated_at, access, rate_limits, quotas, max_body_bytes)
    SELECT id, tenant_id, api_id, host, prefix, pool_id, strip_prefix, created_at, updated_at,
           access, rate_limits, quotas, max_body_bytes FROM routes;
DROP TABLE routes;
ALTER TABLE routes_new RENAME TO routes;
