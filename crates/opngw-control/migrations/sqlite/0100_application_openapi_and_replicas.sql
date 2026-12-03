-- ADR-0082 part 2: the OpenAPI document of each `api` component as deployed (JSON, read from the
-- repository at deployment), and replicas set per environment without a commit.
CREATE TABLE application_openapi (
    deployment_id TEXT NOT NULL REFERENCES application_deployments (id) ON DELETE CASCADE,
    component     TEXT NOT NULL,
    document      TEXT NOT NULL,
    PRIMARY KEY (deployment_id, component)
);

CREATE TABLE application_replicas (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    component      TEXT NOT NULL,
    replicas       INTEGER NOT NULL CHECK (replicas BETWEEN 0 AND 100),
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, component)
);
