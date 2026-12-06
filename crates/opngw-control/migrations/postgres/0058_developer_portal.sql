-- PostgreSQL mirror of sqlite/0058_developer_portal.sql (ADR-0150).
-- Self-hosted developer portal configuration per tenant (M13).
CREATE TABLE developer_portals (
    tenant_id             TEXT COLLATE "C" PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled               BIGINT NOT NULL DEFAULT 0,
    title                 TEXT COLLATE "C" NOT NULL DEFAULT '',
    description           TEXT COLLATE "C" NOT NULL DEFAULT '',
    public_docs           BIGINT NOT NULL DEFAULT 1,
    self_service_keys     BIGINT NOT NULL DEFAULT 0,
    allowed_scopes        TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    max_keys_per_user     BIGINT NOT NULL DEFAULT 5,
    default_key_ttl_days  BIGINT NOT NULL DEFAULT 90,
    updated_at            TEXT COLLATE "C" NOT NULL
);
