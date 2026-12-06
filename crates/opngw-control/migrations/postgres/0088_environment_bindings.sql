-- PostgreSQL mirror of sqlite/0088_environment_bindings.sql (ADR-0150).
-- Bindings of application environments (ADR-0083): the buckets, SQLite databases and standalone
-- PostgreSQL databases an environment reaches through the bindings proxy, recorded at every
-- deployment from its manifest. The gateways' bindings listener lets an environment's identity
-- reach exactly these.
CREATE TABLE environment_bindings (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    tenant_id      TEXT COLLATE "C" NOT NULL,
    -- Resource name in the manifest; also the binding's name in the environment's network.
    name           TEXT COLLATE "C" NOT NULL,
    kind           TEXT COLLATE "C" NOT NULL CHECK (kind IN ('bucket', 'sqlite', 'postgres')),
    -- Bucket id, SQLite database id or standalone PostgreSQL instance id.
    target         TEXT COLLATE "C" NOT NULL,
    -- `host:port` the gateways forward to (storage or database node); NULL for PostgreSQL,
    -- whose address is the instance's published address on its runner.
    address        TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, name)
);
CREATE INDEX environment_bindings_target ON environment_bindings (target);
