-- Hosted applications (M18, ADR-0052). The manifest is kept as submitted so positions in
-- diagnostics match the file; it is validated before every write.
CREATE TABLE applications (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    manifest    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (tenant_id, name)
);
