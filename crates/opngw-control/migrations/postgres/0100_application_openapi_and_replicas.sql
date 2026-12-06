-- PostgreSQL mirror of sqlite/0100_application_openapi_and_replicas.sql (ADR-0150).
-- ADR-0082 part 2: the OpenAPI document of each `api` component as deployed (JSON, read from the
-- repository at deployment), and replicas set per environment without a commit.
CREATE TABLE application_openapi (
    deployment_id TEXT COLLATE "C" NOT NULL REFERENCES application_deployments (id) ON DELETE CASCADE,
    component     TEXT COLLATE "C" NOT NULL,
    document      TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (deployment_id, component)
);

CREATE TABLE application_replicas (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    component      TEXT COLLATE "C" NOT NULL,
    replicas       BIGINT NOT NULL CHECK (replicas BETWEEN 0 AND 100),
    updated_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, component)
);
