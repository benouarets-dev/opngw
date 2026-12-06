-- What the last deployment of an environment could not apply of its manifest's directory schema
-- (ADR-0076 addendum "directory schema"): entries another resource manages, entries people made
-- with other settings, and dropped entries people still have. Shown as deployment warnings.
CREATE TABLE directory_schema_warnings (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    warnings       TEXT NOT NULL,              -- JSON array
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment)
);
