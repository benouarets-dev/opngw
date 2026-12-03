-- Standalone managed PostgreSQL (ADR-0081): instances a tenant creates without an application.
-- Each runs as one workload on a runner (`spec` is the JSON of opngw_core::workload::Workload,
-- part of the runner's assignment next to `runner_workloads`); the gateways reach it under
-- `host` through their PostgreSQL listener.
CREATE TABLE postgres_instances (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- DNS label, unique per tenant; also the database name.
    name           TEXT NOT NULL,
    version        TEXT NOT NULL,
    grants         TEXT NOT NULL CHECK (grants IN ('default', 'explicit')),
    owner          TEXT NOT NULL CHECK (owner IN ('default', 'bypass-rls')),
    -- JSON array of client networks (CIDR); empty: any.
    allow          TEXT NOT NULL DEFAULT '[]',
    -- Public host name; NULL without `[hosting] postgres_domain`.
    host           TEXT UNIQUE,
    workload_id    TEXT NOT NULL UNIQUE,
    node_id        TEXT NOT NULL,
    spec           TEXT NOT NULL,
    -- Sealed JSON of the passwords (superuser, owner, application role).
    sealed_secrets BLOB NOT NULL,
    created_by     TEXT,
    created_at     TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);
CREATE INDEX postgres_instances_node ON postgres_instances (node_id);
