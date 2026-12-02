-- Self-hosted developer portal configuration per tenant (M13).
CREATE TABLE developer_portals (
    tenant_id             TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled               INTEGER NOT NULL DEFAULT 0,
    title                 TEXT NOT NULL DEFAULT '',
    description           TEXT NOT NULL DEFAULT '',
    public_docs           INTEGER NOT NULL DEFAULT 1,
    self_service_keys     INTEGER NOT NULL DEFAULT 0,
    allowed_scopes        TEXT NOT NULL DEFAULT '[]',
    max_keys_per_user     INTEGER NOT NULL DEFAULT 5,
    default_key_ttl_days  INTEGER NOT NULL DEFAULT 90,
    updated_at            TEXT NOT NULL
);
