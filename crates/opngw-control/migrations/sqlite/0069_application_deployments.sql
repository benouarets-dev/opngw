-- Deployments of hosted applications (M18, ADR-0054).

-- Secret values per application and environment, sealed with the vault; never readable through
-- the management API. The runner fetches them when it creates a container.
CREATE TABLE application_secrets (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    name           TEXT NOT NULL,
    sealed_value   BLOB NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, name)
);

-- One rollout of an application environment: the manifest as deployed, the image per component
-- and the workloads built from them (JSON of opngw_core::workload::Workload lists).
CREATE TABLE application_deployments (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    manifest       TEXT NOT NULL,
    images         TEXT NOT NULL,
    releases       TEXT NOT NULL,
    services       TEXT NOT NULL,
    node_id        TEXT NOT NULL,
    -- pending, releasing, rolling_out, succeeded, failed, superseded
    status         TEXT NOT NULL,
    message        TEXT,
    created_by     TEXT,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
CREATE INDEX application_deployments_app ON application_deployments
    (application_id, environment, created_at);
CREATE INDEX application_deployments_active ON application_deployments (status);

-- Workloads of different environments of one application are replaced independently.
ALTER TABLE runner_workloads ADD COLUMN environment TEXT NOT NULL DEFAULT '';

-- Pools and routes of live application environments (JSON of gateway::TenantRouting), built from
-- the manifest and the addresses the runner reports; part of every published snapshot.
CREATE TABLE application_routing (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    routing        TEXT NOT NULL,
    PRIMARY KEY (application_id, environment)
);
