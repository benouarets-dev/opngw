-- PostgreSQL mirror of sqlite/0070_application_variables.sql (ADR-0150).
-- Values of the variables an application declares, per environment (M18, ADR-0055). Not secret:
-- they are readable through the management API like the manifest.
CREATE TABLE application_variables (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    name           TEXT COLLATE "C" NOT NULL,
    value          TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, name)
);
