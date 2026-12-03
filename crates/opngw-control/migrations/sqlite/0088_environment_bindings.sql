-- Bindings of application environments (ADR-0083): the buckets, SQLite databases and standalone
-- PostgreSQL databases an environment reaches through the bindings proxy, recorded at every
-- deployment from its manifest. The gateways' bindings listener lets an environment's identity
-- reach exactly these.
CREATE TABLE environment_bindings (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    -- Resource name in the manifest; also the binding's name in the environment's network.
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('bucket', 'sqlite', 'postgres')),
    -- Bucket id, SQLite database id or standalone PostgreSQL instance id.
    target         TEXT NOT NULL,
    -- `host:port` the gateways forward to (storage or database node); NULL for PostgreSQL,
    -- whose address is the instance's published address on its runner.
    address        TEXT,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, name)
);
CREATE INDEX environment_bindings_target ON environment_bindings (target);
