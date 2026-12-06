-- PostgreSQL mirror of sqlite/0075_application_buckets.sql (ADR-0150).
-- Buckets of applications (M19, `resources` in opngw.yaml): one bucket and one access key per
-- application, environment and resource. Both stay tenant resources: removing the application
-- removes only this link, never data.
CREATE TABLE application_buckets (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    resource       TEXT COLLATE "C" NOT NULL,
    bucket_id      TEXT COLLATE "C" NOT NULL,
    key_id         TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
