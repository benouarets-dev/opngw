-- Sources and image builds of hosted applications (M18, ADR-0058).

-- Where an application's code lives. The token (private repositories) is sealed with the vault
-- and never returned.
CREATE TABLE application_sources (
    application_id TEXT PRIMARY KEY REFERENCES applications (id) ON DELETE CASCADE,
    repository     TEXT NOT NULL,
    branch         TEXT NOT NULL,
    path           TEXT NOT NULL DEFAULT '',
    sealed_token   BLOB,
    updated_at     TEXT NOT NULL
);

-- One image build of one component for one deployment, run by the deployment's runner.
CREATE TABLE application_builds (
    id             TEXT PRIMARY KEY,
    deployment_id  TEXT NOT NULL REFERENCES application_deployments (id) ON DELETE CASCADE,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    node_id        TEXT NOT NULL,
    component      TEXT NOT NULL,
    -- JSON: repository, reference, context, dockerfile, args, image
    spec           TEXT NOT NULL,
    -- queued, running, succeeded, failed
    status         TEXT NOT NULL,
    digest         TEXT,
    error          TEXT,
    log            TEXT,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
CREATE INDEX application_builds_node ON application_builds (node_id, status);
CREATE INDEX application_builds_deployment ON application_builds (deployment_id);
