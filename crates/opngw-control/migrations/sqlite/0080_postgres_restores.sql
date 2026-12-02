-- Point-in-time restores of managed PostgreSQL (M19, ADR-0070): the last requested restore per
-- application, environment and resource; deployments hand it to the runner, which applies each
-- id once.
CREATE TABLE application_postgres_restores (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    resource       TEXT NOT NULL,
    restore_id     TEXT NOT NULL,
    restore_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
