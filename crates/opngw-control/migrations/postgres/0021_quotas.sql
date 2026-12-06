-- PostgreSQL mirror of sqlite/0021_quotas.sql (ADR-0150).
-- Quotas (M5): per route like rate limits, counted centrally.
ALTER TABLE routes ADD COLUMN quotas TEXT COLLATE "C" NOT NULL DEFAULT '[]';

-- Usage per quota, key and period, summed from the gateways' reports. Keys are credential ids or
-- hashed client addresses (the gateways hash them; no address reaches the control plane).
CREATE TABLE quota_usage (
    quota_id    TEXT COLLATE "C" NOT NULL,
    key         TEXT COLLATE "C" NOT NULL,
    period      TEXT COLLATE "C" NOT NULL,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    count       BIGINT NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (quota_id, key, period)
);
CREATE INDEX quota_usage_updated ON quota_usage (updated_at);
