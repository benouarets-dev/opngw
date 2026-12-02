-- SQLite databases of applications (M19, `resources` of kind sqlite in opngw.yaml): one database
-- and one token per application, environment and resource. The database stays a tenant resource:
-- removing the application removes only this link, never data.
CREATE TABLE application_databases (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    resource       TEXT NOT NULL,
    database_id    TEXT NOT NULL,
    token_id       TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
