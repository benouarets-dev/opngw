-- Buckets of applications (M19, `resources` in opngw.yaml): one bucket and one access key per
-- application, environment and resource. Both stay tenant resources: removing the application
-- removes only this link, never data.
CREATE TABLE application_buckets (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    resource       TEXT NOT NULL,
    bucket_id      TEXT NOT NULL,
    key_id         TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
