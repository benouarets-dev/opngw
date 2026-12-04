-- Workflows started from code (ADR-0091): environment_bindings takes the kind `workflow`, whose
-- target is the workflow component and whose address is the control plane's bindings API as the
-- gateways reach it; instances get the id code gives them (`name`, unique per workflow and
-- environment; the engine's UUID otherwise) and can be paused.
CREATE TABLE environment_bindings_new (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL
        CHECK (kind IN ('bucket', 'sqlite', 'postgres', 'service', 'kv', 'queue', 'workflow')),
    target         TEXT NOT NULL,
    address        TEXT,
    workload       TEXT,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, name)
);
INSERT INTO environment_bindings_new (application_id, environment, tenant_id, name, kind, target,
    address, workload, created_at)
    SELECT application_id, environment, tenant_id, name, kind, target, address, workload,
        created_at
    FROM environment_bindings;
DROP TABLE environment_bindings;
ALTER TABLE environment_bindings_new RENAME TO environment_bindings;
CREATE INDEX environment_bindings_target ON environment_bindings (target);
CREATE INDEX environment_bindings_workload ON environment_bindings (workload);

ALTER TABLE workflow_instances ADD COLUMN name TEXT;
UPDATE workflow_instances SET name = id;
CREATE UNIQUE INDEX workflow_instances_name
    ON workflow_instances (application_id, environment, workflow, name);
-- Set while the instance is paused: the engine does not call it.
ALTER TABLE workflow_instances ADD COLUMN paused_at TEXT;
