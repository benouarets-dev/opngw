-- PostgreSQL mirror of sqlite/0019_waf.sql (ADR-0150).
-- Managed ruleset settings per tenant (M5): part of the draft like firewall rules.
CREATE TABLE waf_settings (
    tenant_id   TEXT COLLATE "C" PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    mode        TEXT COLLATE "C" NOT NULL CHECK (mode IN ('off', 'monitor', 'block')),
    disabled    TEXT COLLATE "C" NOT NULL,                -- JSON array of categories
    exceptions  TEXT COLLATE "C" NOT NULL,                -- JSON array of opngw_core::firewall::WafException
    updated_at  TEXT COLLATE "C" NOT NULL
);
