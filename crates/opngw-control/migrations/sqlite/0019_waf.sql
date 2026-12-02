-- Managed ruleset settings per tenant (M5): part of the draft like firewall rules.
CREATE TABLE waf_settings (
    tenant_id   TEXT PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    mode        TEXT NOT NULL CHECK (mode IN ('off', 'monitor', 'block')),
    disabled    TEXT NOT NULL,                -- JSON array of categories
    exceptions  TEXT NOT NULL,                -- JSON array of opngw_core::firewall::WafException
    updated_at  TEXT NOT NULL
);
