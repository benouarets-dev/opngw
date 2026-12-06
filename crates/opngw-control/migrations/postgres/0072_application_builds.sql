-- PostgreSQL mirror of sqlite/0072_application_builds.sql (ADR-0150).
-- Sources and image builds of hosted applications (M18, ADR-0058).

-- Where an application's code lives. The token (private repositories) is sealed with the vault
-- and never returned.
CREATE TABLE application_sources (
    application_id TEXT COLLATE "C" PRIMARY KEY REFERENCES applications (id) ON DELETE CASCADE,
    repository     TEXT COLLATE "C" NOT NULL,
    branch         TEXT COLLATE "C" NOT NULL,
    path           TEXT COLLATE "C" NOT NULL DEFAULT '',
    sealed_token   BYTEA,
    updated_at     TEXT COLLATE "C" NOT NULL
);

-- One image build of one component for one deployment, run by the deployment's runner.
CREATE TABLE application_builds (
    id             TEXT COLLATE "C" PRIMARY KEY,
    deployment_id  TEXT COLLATE "C" NOT NULL REFERENCES application_deployments (id) ON DELETE CASCADE,
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    node_id        TEXT COLLATE "C" NOT NULL,
    component      TEXT COLLATE "C" NOT NULL,
    -- JSON: repository, reference, context, dockerfile, args, image
    spec           TEXT COLLATE "C" NOT NULL,
    -- queued, running, succeeded, failed
    status         TEXT COLLATE "C" NOT NULL,
    digest         TEXT COLLATE "C",
    error          TEXT COLLATE "C",
    log            TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL
);
CREATE INDEX application_builds_node ON application_builds (node_id, status);
CREATE INDEX application_builds_deployment ON application_builds (deployment_id);
