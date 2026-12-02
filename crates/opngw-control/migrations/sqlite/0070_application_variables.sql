-- Values of the variables an application declares, per environment (M18, ADR-0055). Not secret:
-- they are readable through the management API like the manifest.
CREATE TABLE application_variables (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    name           TEXT NOT NULL,
    value          TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, name)
);
