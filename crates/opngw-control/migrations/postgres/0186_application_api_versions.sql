-- PostgreSQL mirror of sqlite/0186_application_api_versions.sql (ADR-0150).
-- API versions of `api` components (ADR-0082 addendum 2026-12-06): every `info.version` of a
-- component's OpenAPI document that went live in an environment, with the newest deployment that
-- carried it (its document is the reference of that version) and how many different documents
-- were deployed under the same version.
CREATE TABLE application_api_versions (
    application_id    TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment       TEXT COLLATE "C" NOT NULL,
    component         TEXT COLLATE "C" NOT NULL,
    version           TEXT COLLATE "C" NOT NULL,
    title             TEXT COLLATE "C" NOT NULL,
    digest            TEXT COLLATE "C" NOT NULL,
    deployment_id     TEXT COLLATE "C" NOT NULL REFERENCES application_deployments (id) ON DELETE CASCADE,
    revisions         BIGINT NOT NULL DEFAULT 1,
    first_deployed_at TEXT COLLATE "C" NOT NULL,
    last_deployed_at  TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, component, version)
);

CREATE INDEX application_api_versions_deployment ON application_api_versions (deployment_id);
