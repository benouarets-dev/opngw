-- PostgreSQL mirror of sqlite/0085_postgres_jobs.sql (ADR-0150).
-- Exports and imports of managed PostgreSQL instances (ADR-0080). Keyed by the instance's
-- workload (also the key prefix of its backups); the application columns are set for instances an
-- application declares. The runner of the workload runs `script`; files live in the PostgreSQL
-- backup bucket below `postgres/<workload>/exports/` and `…/imports/`.
CREATE TABLE postgres_jobs (
    id             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    workload_id    TEXT COLLATE "C" NOT NULL,
    application_id TEXT COLLATE "C" REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C",
    resource       TEXT COLLATE "C",
    kind           TEXT COLLATE "C" NOT NULL CHECK (kind IN ('export', 'import')),
    -- `custom` (pg_dump -Fc) or `sql` (plain SQL, imports only).
    format         TEXT COLLATE "C" NOT NULL CHECK (format IN ('custom', 'sql')),
    status         TEXT COLLATE "C" NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed')),
    script         TEXT COLLATE "C" NOT NULL,
    -- Size of the export or of the uploaded import.
    bytes          BIGINT,
    -- Name of the uploaded file (imports).
    file_name      TEXT COLLATE "C",
    message        TEXT COLLATE "C",
    node_id        TEXT COLLATE "C",
    requested_by   TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    started_at     TEXT COLLATE "C",
    finished_at    TEXT COLLATE "C",
    -- When an export's file is removed (seven days after it finished).
    expires_at     TEXT COLLATE "C",
    -- The file in the bucket is gone (expired export, finished import).
    file_removed   BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX postgres_jobs_workload ON postgres_jobs (tenant_id, workload_id, created_at);
CREATE INDEX postgres_jobs_status ON postgres_jobs (status);
-- One export or import at a time per instance.
CREATE UNIQUE INDEX postgres_jobs_active ON postgres_jobs (workload_id)
    WHERE status IN ('pending', 'running');
