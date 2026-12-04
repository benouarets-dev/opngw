-- KV namespaces and queues (ADR-0090): both are SQLite databases on the database nodes, told
-- apart by `kind` (`sqlite` for the databases of ADR-0064/0066, `kv` for a namespace, `queues`
-- for the queues of an environment); environment_bindings takes the kinds `kv` and `queue`, whose
-- target is the database id.
ALTER TABLE databases ADD COLUMN kind TEXT NOT NULL DEFAULT 'sqlite'
    CHECK (kind IN ('sqlite', 'kv', 'queues'));

CREATE TABLE environment_bindings_new (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL
        CHECK (kind IN ('bucket', 'sqlite', 'postgres', 'service', 'kv', 'queue')),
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
