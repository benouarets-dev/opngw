-- API versions of `api` components (ADR-0082 addendum 2026-12-06): every `info.version` of a
-- component's OpenAPI document that went live in an environment, with the newest deployment that
-- carried it (its document is the reference of that version) and how many different documents
-- were deployed under the same version.
CREATE TABLE application_api_versions (
    application_id    TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment       TEXT NOT NULL,
    component         TEXT NOT NULL,
    version           TEXT NOT NULL,
    title             TEXT NOT NULL,
    digest            TEXT NOT NULL,
    deployment_id     TEXT NOT NULL REFERENCES application_deployments (id) ON DELETE CASCADE,
    revisions         INTEGER NOT NULL DEFAULT 1,
    first_deployed_at TEXT NOT NULL,
    last_deployed_at  TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, component, version)
);

CREATE INDEX application_api_versions_deployment ON application_api_versions (deployment_id);
