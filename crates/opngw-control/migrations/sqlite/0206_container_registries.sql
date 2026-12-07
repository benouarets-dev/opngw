-- External container registries of a tenant (M18, ADR-0167): builds push to them and runners pull
-- from them. The password is sealed with the vault ("container-registry:<id>") and never read back
-- through the API; it is opened only for one build job or one pull.
CREATE TABLE container_registries (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    host            TEXT NOT NULL,
    username        TEXT NOT NULL,
    sealed_password BLOB NOT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE UNIQUE INDEX container_registries_name ON container_registries (tenant_id, name);
CREATE UNIQUE INDEX container_registries_host ON container_registries (tenant_id, host);
