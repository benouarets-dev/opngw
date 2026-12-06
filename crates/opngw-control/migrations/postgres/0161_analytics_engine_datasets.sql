-- PostgreSQL mirror of sqlite/0161_analytics_engine_datasets.sql (ADR-0150).
-- Analytics Engine datasets of a tenant (ADR-0140 §1), registered when a deployment binds them, so
-- SHOW TABLES and the console list them without scanning the data.
CREATE TABLE analytics_engine_datasets (
    tenant_id  TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       TEXT COLLATE "C" NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (tenant_id, name)
);
