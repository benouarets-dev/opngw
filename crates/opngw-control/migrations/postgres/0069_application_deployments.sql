-- PostgreSQL mirror of sqlite/0069_application_deployments.sql (ADR-0150).
-- Deployments of hosted applications (M18, ADR-0054).

-- Secret values per application and environment, sealed with the vault; never readable through
-- the management API. The runner fetches them when it creates a container.
CREATE TABLE application_secrets (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    name           TEXT COLLATE "C" NOT NULL,
    sealed_value   BYTEA NOT NULL,
    created_at     TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, name)
);

-- One rollout of an application environment: the manifest as deployed, the image per component
-- and the workloads built from them (JSON of opngw_core::workload::Workload lists).
CREATE TABLE application_deployments (
    id             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    manifest       TEXT COLLATE "C" NOT NULL,
    images         TEXT COLLATE "C" NOT NULL,
    releases       TEXT COLLATE "C" NOT NULL,
    services       TEXT COLLATE "C" NOT NULL,
    node_id        TEXT COLLATE "C" NOT NULL,
    -- pending, releasing, rolling_out, succeeded, failed, superseded
    status         TEXT COLLATE "C" NOT NULL,
    message        TEXT COLLATE "C",
    created_by     TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL
);
CREATE INDEX application_deployments_app ON application_deployments
    (application_id, environment, created_at);
CREATE INDEX application_deployments_active ON application_deployments (status);

-- Workloads of different environments of one application are replaced independently.
ALTER TABLE runner_workloads ADD COLUMN environment TEXT COLLATE "C" NOT NULL DEFAULT '';

-- Pools and routes of live application environments (JSON of gateway::TenantRouting), built from
-- the manifest and the addresses the runner reports; part of every published snapshot.
CREATE TABLE application_routing (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    tenant_id      TEXT COLLATE "C" NOT NULL,
    routing        TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment)
);
