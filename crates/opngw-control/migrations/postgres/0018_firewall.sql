-- PostgreSQL mirror of sqlite/0018_firewall.sql (ADR-0150).
-- Custom firewall rules and named lists of a tenant (M5, ADR-0019). Part of the draft: they are
-- deployed with routes and pools, versioned and rolled back with them.
CREATE TABLE firewall_rules (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    position    BIGINT NOT NULL,
    description TEXT COLLATE "C" NOT NULL DEFAULT '',
    expression  TEXT COLLATE "C" NOT NULL,
    action      TEXT COLLATE "C" NOT NULL,                -- JSON, opngw_core::firewall::RuleAction
    enabled     BIGINT NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL
);
CREATE INDEX firewall_rules_tenant ON firewall_rules (tenant_id, position);

CREATE TABLE rule_lists (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT COLLATE "C" NOT NULL,
    items       TEXT COLLATE "C" NOT NULL,                -- JSON array of strings
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, name)
);
