-- Analytics Engine datasets of a tenant (ADR-0140 §1), registered when a deployment binds them, so
-- SHOW TABLES and the console list them without scanning the data.
CREATE TABLE analytics_engine_datasets (
    tenant_id  TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, name)
);
