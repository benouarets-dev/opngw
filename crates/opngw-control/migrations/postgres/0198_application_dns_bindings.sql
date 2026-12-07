-- PostgreSQL mirror of sqlite/0198_application_dns_bindings.sql (ADR-0150).
-- The deployment DNS binding (ADR-0165 §3): an application environment names a DNS provider of
-- its tenant and a zone; after every successful deployment the control plane publishes the
-- environment's route hosts there. The records themselves go into managed_dns_records with the
-- purpose `application:<application id>:<environment>`.
--
-- dns_provider_id is ON DELETE RESTRICT, like managed_dns_records and the DNS declarations: a
-- provider that an environment still publishes through is not deleted from under it (the store
-- refuses with a clear message first); the binding is removed through the API or the manifest,
-- which also removes its records. Deleting the application removes its bindings.
CREATE TABLE application_dns_bindings (
    application_id  TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment     TEXT COLLATE "C" NOT NULL,
    dns_provider_id TEXT COLLATE "C" NOT NULL REFERENCES dns_providers (id) ON DELETE RESTRICT,
    zone            TEXT COLLATE "C" NOT NULL,
    -- `manifest`: set by `environments.<env>.dns` in opngw.yaml at a deployment (removed when
    -- the manifest drops it); `api`: set through PATCH …/environments/{env}.
    source          TEXT COLLATE "C" NOT NULL CHECK (source IN ('manifest', 'api')),
    created_at      TEXT COLLATE "C" NOT NULL,
    modified_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment)
);

CREATE INDEX application_dns_bindings_provider ON application_dns_bindings (dns_provider_id);

-- The DNS status of a deployment: `synced`, `pending`, `conflict` or `error`, and per record
-- `{name, type, action, detail}` as JSON. Written after the deployment succeeded and by every
-- explicit sync; details never hold provider secrets.
CREATE TABLE deployment_dns_status (
    deployment_id TEXT COLLATE "C" PRIMARY KEY REFERENCES application_deployments (id) ON DELETE CASCADE,
    state         TEXT COLLATE "C" NOT NULL CHECK (state IN ('synced', 'pending', 'conflict', 'error')),
    records       TEXT COLLATE "C" NOT NULL,
    synced_at     TEXT COLLATE "C" NOT NULL
);
