-- Service bindings between applications of a tenant (ADR-0087): environment_bindings takes the
-- kind `service`, whose target is `<application id>/<environment>/<component>` and whose
-- `workload` is the target component's workload (the gateways forward to its ready instances).
CREATE TABLE environment_bindings_new (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('bucket', 'sqlite', 'postgres', 'service')),
    target         TEXT NOT NULL,
    address        TEXT,
    workload       TEXT,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, name)
);
INSERT INTO environment_bindings_new (application_id, environment, tenant_id, name, kind, target,
    address, created_at)
    SELECT application_id, environment, tenant_id, name, kind, target, address, created_at
    FROM environment_bindings;
DROP TABLE environment_bindings;
ALTER TABLE environment_bindings_new RENAME TO environment_bindings;
CREATE INDEX environment_bindings_target ON environment_bindings (target);
CREATE INDEX environment_bindings_workload ON environment_bindings (workload);
