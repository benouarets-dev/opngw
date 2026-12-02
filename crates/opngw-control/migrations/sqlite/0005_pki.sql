-- Own PKI (M4, ADR-0012). CA keys are sealed with the vault master key; leaf keys are never stored.

CREATE TABLE certificate_authorities (
    id          TEXT PRIMARY KEY,           -- root | infra | tenant
    parent_id   TEXT REFERENCES certificate_authorities (id),
    cert_der    BLOB NOT NULL,
    sealed_key  BLOB,                       -- NULL once the key was taken offline
    crl_number  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);

CREATE TABLE certificates (
    serial       TEXT PRIMARY KEY,          -- hex
    ca_id        TEXT NOT NULL REFERENCES certificate_authorities (id),
    tenant_id    TEXT REFERENCES tenants (id) ON DELETE CASCADE,
    profile      TEXT NOT NULL CHECK (profile IN ('server', 'client', 'node')),
    common_name  TEXT NOT NULL,
    names        TEXT NOT NULL DEFAULT '[]',  -- JSON array of subject alternative names
    cert_der     BLOB NOT NULL,
    not_after    TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    created_by   TEXT,                       -- user; NULL for node certificates
    revoked_at   TEXT
);
CREATE INDEX certificates_tenant ON certificates (tenant_id, not_after);
CREATE INDEX certificates_ca ON certificates (ca_id, revoked_at);
