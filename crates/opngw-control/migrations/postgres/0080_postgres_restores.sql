-- PostgreSQL mirror of sqlite/0080_postgres_restores.sql (ADR-0150).
-- Point-in-time restores of managed PostgreSQL (M19, ADR-0070): the last requested restore per
-- application, environment and resource; deployments hand it to the runner, which applies each
-- id once.
CREATE TABLE application_postgres_restores (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    resource       TEXT COLLATE "C" NOT NULL,
    restore_id     TEXT COLLATE "C" NOT NULL,
    restore_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
