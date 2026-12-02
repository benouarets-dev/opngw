-- Gateway configuration per tenant (draft), deployments, signed configuration versions, nodes.

CREATE TABLE target_pools (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    health_check TEXT,                       -- HealthCheckConfig as JSON, NULL = no active checks
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE targets (
    pool_id  TEXT NOT NULL REFERENCES target_pools (id) ON DELETE CASCADE,
    address  TEXT NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (pool_id, address)
);

CREATE TABLE apis (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE routes (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    api_id       TEXT NOT NULL REFERENCES apis (id) ON DELETE CASCADE,
    host         TEXT NOT NULL DEFAULT '',   -- '' = any host (NULLs would not be unique)
    prefix       TEXT NOT NULL,
    pool_id      TEXT NOT NULL REFERENCES target_pools (id) ON DELETE RESTRICT,
    strip_prefix INTEGER NOT NULL DEFAULT 0 CHECK (strip_prefix IN (0, 1)),
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE (tenant_id, host, prefix)
);

-- Immutable deployed revisions of a tenant's configuration (rollback = deploy an old revision again).
CREATE TABLE tenant_deployments (
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    revision       INTEGER NOT NULL,
    config         TEXT NOT NULL,            -- pools and routes as JSON
    config_version INTEGER NOT NULL,         -- global version that first contained this revision
    created_at     TEXT NOT NULL,
    created_by     TEXT NOT NULL REFERENCES users (id),
    PRIMARY KEY (tenant_id, revision)
);

-- Signed global snapshots distributed by the sync API.
CREATE TABLE config_versions (
    version    INTEGER PRIMARY KEY,
    snapshot   BLOB NOT NULL,
    sha256     BLOB NOT NULL,
    signature  BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE nodes (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    role             TEXT NOT NULL CHECK (role IN ('edge', 'gateway')),
    token_hash       BLOB NOT NULL UNIQUE,
    created_at       TEXT NOT NULL,
    last_seen_at     TEXT,
    software_version TEXT,
    reported_version INTEGER,
    reported_sha256  BLOB,
    report_ok        INTEGER,
    report_error     TEXT
);
