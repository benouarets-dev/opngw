-- Binding kinds are Rust's to own (crate::store::BINDING_KINDS): 0133 rebuilt
-- environment_bindings with a CHECK of the kinds of its time, so every later kind (email, images,
-- vectorize, browser) failed the deployment that stored it. The table is rebuilt without it.
CREATE TABLE environment_bindings_new (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL,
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
