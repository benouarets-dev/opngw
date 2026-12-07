-- PostgreSQL mirror of sqlite/0206_container_registries.sql (ADR-0150).
-- External container registries of a tenant (M18, ADR-0167): builds push to them and runners pull
-- from them. The password is sealed with the vault ("container-registry:<id>") and never read back
-- through the API; it is opened only for one build job or one pull.
CREATE TABLE container_registries (
    id              TEXT COLLATE "C" PRIMARY KEY,
    tenant_id       TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name            TEXT COLLATE "C" NOT NULL,
    host            TEXT COLLATE "C" NOT NULL,
    username        TEXT COLLATE "C" NOT NULL,
    sealed_password BYTEA NOT NULL,
    created_at      TEXT COLLATE "C" NOT NULL,
    updated_at      TEXT COLLATE "C" NOT NULL
);
CREATE UNIQUE INDEX container_registries_name ON container_registries (tenant_id, name);
CREATE UNIQUE INDEX container_registries_host ON container_registries (tenant_id, host);
