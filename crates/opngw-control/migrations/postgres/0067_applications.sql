-- PostgreSQL mirror of sqlite/0067_applications.sql (ADR-0150).
-- Hosted applications (M18, ADR-0052). The manifest is kept as submitted so positions in
-- diagnostics match the file; it is validated before every write.
CREATE TABLE applications (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT COLLATE "C" NOT NULL,
    manifest    TEXT COLLATE "C" NOT NULL,
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, name)
);
