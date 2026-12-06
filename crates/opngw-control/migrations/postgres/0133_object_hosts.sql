-- PostgreSQL mirror of sqlite/0133_object_hosts.sql (ADR-0150).
-- The object hosts the runners report (ADR-0121 §16): workerd's host of an environment
-- (component '') and the class host of each container component with Durable Object classes.
-- A runner's report replaces its rows; the rows go with the application.
CREATE TABLE object_hosts (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    component      TEXT COLLATE "C" NOT NULL,
    node_id        TEXT COLLATE "C" NOT NULL,
    -- 'isolate' or 'container'.
    runtime        TEXT COLLATE "C" NOT NULL,
    -- 'starting', 'running', 'asleep', 'stopped' or 'failed'.
    state          TEXT COLLATE "C" NOT NULL,
    -- 'javascript', 'typescript', 'go', 'python' or 'rust'; NULL while unknown.
    language       TEXT COLLATE "C",
    sdk_version    TEXT COLLATE "C",
    -- JSON array of class names.
    classes        TEXT COLLATE "C" NOT NULL,
    message        TEXT COLLATE "C",
    updated_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, component)
);
CREATE INDEX object_hosts_node ON object_hosts (node_id);

-- Durable Object namespaces are bindings of the proxy (ADR-0121 §3): environment_bindings takes
-- the kind `durable_object`, whose target is `<component>/<class>/<runtime>` and whose workload
-- is the isolate that defines the class (the gateways pass calls of containers to it).
-- SQLite rebuilds the table; here the kind check is replaced in place.
ALTER TABLE environment_bindings DROP CONSTRAINT environment_bindings_kind_check;
ALTER TABLE environment_bindings ADD CONSTRAINT environment_bindings_kind_check
    CHECK (kind IN ('bucket', 'sqlite', 'postgres', 'service', 'kv', 'queue', 'workflow',
        'durable_object'));
