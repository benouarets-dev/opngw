-- PostgreSQL mirror of sqlite/0077_application_databases.sql (ADR-0150).
-- SQLite databases of applications (M19, `resources` of kind sqlite in opngw.yaml): one database
-- and one token per application, environment and resource. The database stays a tenant resource:
-- removing the application removes only this link, never data.
CREATE TABLE application_databases (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    resource       TEXT COLLATE "C" NOT NULL,
    database_id    TEXT COLLATE "C" NOT NULL,
    token_id       TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
