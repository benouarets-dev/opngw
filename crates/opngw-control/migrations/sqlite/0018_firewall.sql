-- Custom firewall rules and named lists of a tenant (M5, ADR-0019). Part of the draft: they are
-- deployed with routes and pools, versioned and rolled back with them.
CREATE TABLE firewall_rules (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    position    INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    expression  TEXT NOT NULL,
    action      TEXT NOT NULL,                -- JSON, opngw_core::firewall::RuleAction
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX firewall_rules_tenant ON firewall_rules (tenant_id, position);

CREATE TABLE rule_lists (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    items       TEXT NOT NULL,                -- JSON array of strings
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);
