-- PostgreSQL mirror of sqlite/0140_tenant_browser_limits.sql (ADR-0150).
-- Browser Run (ADR-0130 §4): a tenant's limits for browser sessions, set by the installation's
-- operators; without a row the defaults apply (10 concurrent sessions, 60 new per minute, keep
-- alive up to 10 minutes, 600 quick actions per minute). Runners' agents enforce them for the
-- `browser` bindings, which carry them in their settings.
CREATE TABLE tenant_browser_limits (
    tenant_id                TEXT COLLATE "C" PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    max_concurrent_sessions  BIGINT NOT NULL CHECK (max_concurrent_sessions BETWEEN 1 AND 200),
    new_sessions_per_minute  BIGINT NOT NULL CHECK (new_sessions_per_minute BETWEEN 1 AND 180),
    max_keep_alive_ms        BIGINT NOT NULL CHECK (max_keep_alive_ms BETWEEN 10000 AND 1200000),
    quick_actions_per_minute BIGINT NOT NULL CHECK (quick_actions_per_minute BETWEEN 1 AND 1800),
    updated_at               TEXT COLLATE "C" NOT NULL
);
