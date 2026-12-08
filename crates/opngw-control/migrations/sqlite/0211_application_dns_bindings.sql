-- The deployment DNS binding (ADR-0168 §3): an application environment names a DNS provider of
-- its tenant and a zone; after every successful deployment the control plane publishes the
-- environment's route hosts there. The records themselves go into managed_dns_records with the
-- purpose `application:<application id>:<environment>`.
--
-- dns_provider_id is ON DELETE RESTRICT, like managed_dns_records and the DNS declarations: a
-- provider that an environment still publishes through is not deleted from under it (the store
-- refuses with a clear message first); the binding is removed through the API or the manifest,
-- which also removes its records. Deleting the application removes its bindings.
CREATE TABLE application_dns_bindings (
    application_id  TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment     TEXT NOT NULL,
    dns_provider_id TEXT NOT NULL REFERENCES dns_providers (id) ON DELETE RESTRICT,
    zone            TEXT NOT NULL,
    -- `manifest`: set by `environments.<env>.dns` in opngw.yaml at a deployment (removed when
    -- the manifest drops it); `api`: set through PATCH …/environments/{env}.
    source          TEXT NOT NULL CHECK (source IN ('manifest', 'api')),
    created_at      TEXT NOT NULL,
    modified_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment)
);

CREATE INDEX application_dns_bindings_provider ON application_dns_bindings (dns_provider_id);

-- The DNS status of a deployment: `synced`, `pending`, `conflict` or `error`, and per record
-- `{name, type, action, detail}` as JSON. Written after the deployment succeeded and by every
-- explicit sync; details never hold provider secrets.
CREATE TABLE deployment_dns_status (
    deployment_id TEXT PRIMARY KEY REFERENCES application_deployments (id) ON DELETE CASCADE,
    state         TEXT NOT NULL CHECK (state IN ('synced', 'pending', 'conflict', 'error')),
    records       TEXT NOT NULL,
    synced_at     TEXT NOT NULL
);
