-- Quotas (M5): per route like rate limits, counted centrally.
ALTER TABLE routes ADD COLUMN quotas TEXT NOT NULL DEFAULT '[]';

-- Usage per quota, key and period, summed from the gateways' reports. Keys are credential ids or
-- hashed client addresses (the gateways hash them; no address reaches the control plane).
CREATE TABLE quota_usage (
    quota_id    TEXT NOT NULL,
    key         TEXT NOT NULL,
    period      TEXT NOT NULL,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    count       INTEGER NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (quota_id, key, period)
);
CREATE INDEX quota_usage_updated ON quota_usage (updated_at);
