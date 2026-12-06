-- PostgreSQL mirror of sqlite/0086_postgres_instances.sql (ADR-0150).
-- Standalone managed PostgreSQL (ADR-0081): instances a tenant creates without an application.
-- Each runs as one workload on a runner (`spec` is the JSON of opngw_core::workload::Workload,
-- part of the runner's assignment next to `runner_workloads`); the gateways reach it under
-- `host` through their PostgreSQL listener.
CREATE TABLE postgres_instances (
    id             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- DNS label, unique per tenant; also the database name.
    name           TEXT COLLATE "C" NOT NULL,
    version        TEXT COLLATE "C" NOT NULL,
    grants         TEXT COLLATE "C" NOT NULL CHECK (grants IN ('default', 'explicit')),
    owner          TEXT COLLATE "C" NOT NULL CHECK (owner IN ('default', 'bypass-rls')),
    -- JSON array of client networks (CIDR); empty: any.
    allow          TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    -- Public host name; NULL without `[hosting] postgres_domain`.
    host           TEXT COLLATE "C" UNIQUE,
    workload_id    TEXT COLLATE "C" NOT NULL UNIQUE,
    node_id        TEXT COLLATE "C" NOT NULL,
    spec           TEXT COLLATE "C" NOT NULL,
    -- Sealed JSON of the passwords (superuser, owner, application role).
    sealed_secrets BYTEA NOT NULL,
    created_by     TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, name)
);
CREATE INDEX postgres_instances_node ON postgres_instances (node_id);
