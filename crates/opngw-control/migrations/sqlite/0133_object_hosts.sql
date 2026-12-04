-- The object hosts the runners report (ADR-0121 §16): workerd's host of an environment
-- (component '') and the class host of each container component with Durable Object classes.
-- A runner's report replaces its rows; the rows go with the application.
CREATE TABLE object_hosts (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    component      TEXT NOT NULL,
    node_id        TEXT NOT NULL,
    -- 'isolate' or 'container'.
    runtime        TEXT NOT NULL,
    -- 'starting', 'running', 'asleep', 'stopped' or 'failed'.
    state          TEXT NOT NULL,
    -- 'javascript', 'typescript', 'go', 'python' or 'rust'; NULL while unknown.
    language       TEXT,
    sdk_version    TEXT,
    -- JSON array of class names.
    classes        TEXT NOT NULL,
    message        TEXT,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, component)
);
CREATE INDEX object_hosts_node ON object_hosts (node_id);

-- Durable Object namespaces are bindings of the proxy (ADR-0121 §3): environment_bindings takes
-- the kind `durable_object`, whose target is `<component>/<class>/<runtime>` and whose workload
-- is the isolate that defines the class (the gateways pass calls of containers to it).
CREATE TABLE environment_bindings_new (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL
        CHECK (kind IN ('bucket', 'sqlite', 'postgres', 'service', 'kv', 'queue', 'workflow',
            'durable_object')),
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
