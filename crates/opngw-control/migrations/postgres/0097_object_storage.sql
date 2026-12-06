-- PostgreSQL mirror of sqlite/0097_object_storage.sql (ADR-0150).
-- Durable Objects (ADR-0091): the runner that holds an environment's object storage (local
-- SQLite in its `objects` volume). Every deployment of the environment goes to that runner.
CREATE TABLE object_storage (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    tenant_id      TEXT COLLATE "C" NOT NULL,
    node_id        TEXT COLLATE "C" NOT NULL,
    created_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment)
);
