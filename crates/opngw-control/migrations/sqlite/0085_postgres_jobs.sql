-- Exports and imports of managed PostgreSQL instances (ADR-0080). Keyed by the instance's
-- workload (also the key prefix of its backups); the application columns are set for instances an
-- application declares. The runner of the workload runs `script`; files live in the PostgreSQL
-- backup bucket below `postgres/<workload>/exports/` and `…/imports/`.
CREATE TABLE postgres_jobs (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    workload_id    TEXT NOT NULL,
    application_id TEXT REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT,
    resource       TEXT,
    kind           TEXT NOT NULL CHECK (kind IN ('export', 'import')),
    -- `custom` (pg_dump -Fc) or `sql` (plain SQL, imports only).
    format         TEXT NOT NULL CHECK (format IN ('custom', 'sql')),
    status         TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed')),
    script         TEXT NOT NULL,
    -- Size of the export or of the uploaded import.
    bytes          INTEGER,
    -- Name of the uploaded file (imports).
    file_name      TEXT,
    message        TEXT,
    node_id        TEXT,
    requested_by   TEXT,
    created_at     TEXT NOT NULL,
    started_at     TEXT,
    finished_at    TEXT,
    -- When an export's file is removed (seven days after it finished).
    expires_at     TEXT,
    -- The file in the bucket is gone (expired export, finished import).
    file_removed   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX postgres_jobs_workload ON postgres_jobs (tenant_id, workload_id, created_at);
CREATE INDEX postgres_jobs_status ON postgres_jobs (status);
-- One export or import at a time per instance.
CREATE UNIQUE INDEX postgres_jobs_active ON postgres_jobs (workload_id)
    WHERE status IN ('pending', 'running');
