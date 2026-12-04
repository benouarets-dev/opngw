-- Durable Objects (ADR-0091): the runner that holds an environment's object storage (local
-- SQLite in its `objects` volume). Every deployment of the environment goes to that runner.
CREATE TABLE object_storage (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    node_id        TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment)
);
