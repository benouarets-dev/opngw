-- PostgreSQL mirror of sqlite/0005_pki.sql (ADR-0150).
-- Own PKI (M4, ADR-0012). CA keys are sealed with the vault master key; leaf keys are never stored.

CREATE TABLE certificate_authorities (
    id          TEXT COLLATE "C" PRIMARY KEY,           -- root | infra | tenant
    parent_id   TEXT COLLATE "C" REFERENCES certificate_authorities (id),
    cert_der    BYTEA NOT NULL,
    sealed_key  BYTEA,                       -- NULL once the key was taken offline
    crl_number  BIGINT NOT NULL DEFAULT 0,
    created_at  TEXT COLLATE "C" NOT NULL
);

CREATE TABLE certificates (
    serial       TEXT COLLATE "C" PRIMARY KEY,          -- hex
    ca_id        TEXT COLLATE "C" NOT NULL REFERENCES certificate_authorities (id),
    tenant_id    TEXT COLLATE "C" REFERENCES tenants (id) ON DELETE CASCADE,
    profile      TEXT COLLATE "C" NOT NULL CHECK (profile IN ('server', 'client', 'node')),
    common_name  TEXT COLLATE "C" NOT NULL,
    names        TEXT COLLATE "C" NOT NULL DEFAULT '[]',  -- JSON array of subject alternative names
    cert_der     BYTEA NOT NULL,
    not_after    TEXT COLLATE "C" NOT NULL,
    created_at   TEXT COLLATE "C" NOT NULL,
    created_by   TEXT COLLATE "C",                       -- user; NULL for node certificates
    revoked_at   TEXT COLLATE "C"
);
CREATE INDEX certificates_tenant ON certificates (tenant_id, not_after);
CREATE INDEX certificates_ca ON certificates (ca_id, revoked_at);
