-- Database branches of preview environments (ADR-0120): one row per database resource of a
-- preview, made at its first deployment from the base environment's database at that moment.
-- `source_id` is the base's SQLite database id or PostgreSQL workload id (none: the base had no
-- database, the branch starts empty). Rows go with the preview.
CREATE TABLE database_branches (
    application_id     TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment        TEXT NOT NULL,
    resource           TEXT NOT NULL,
    kind               TEXT NOT NULL CHECK (kind IN ('sqlite', 'postgres')),
    mode               TEXT NOT NULL CHECK (mode IN ('schema', 'copy', 'empty')),
    source_environment TEXT NOT NULL,
    source_id          TEXT,
    status             TEXT NOT NULL
        CHECK (status IN ('pending', 'copying', 'ready', 'failed', 'removing')),
    message            TEXT,
    -- PostgreSQL: the export on the base, the import into the branch, the drop at removal.
    export_job         TEXT,
    import_job         TEXT,
    drop_job           TEXT,
    -- Size of the copied dump (PostgreSQL).
    bytes              INTEGER,
    created_at         TEXT NOT NULL,
    -- The moment the branch's data shows: the start of `pg_dump`, or when the SQLite branch was
    -- first served.
    branched_at        TEXT,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
CREATE INDEX database_branches_status ON database_branches (status);

-- A job that drops a branch's database before its preview's workloads go (kind `drop`: no
-- input, no output). SQLite cannot widen a CHECK constraint in place.
CREATE TABLE postgres_jobs_new (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    workload_id    TEXT NOT NULL,
    application_id TEXT REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT,
    resource       TEXT,
    kind           TEXT NOT NULL CHECK (kind IN ('export', 'import', 'drop')),
    format         TEXT NOT NULL CHECK (format IN ('custom', 'sql')),
    status         TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed')),
    script         TEXT NOT NULL,
    bytes          INTEGER,
    file_name      TEXT,
    message        TEXT,
    node_id        TEXT,
    requested_by   TEXT,
    created_at     TEXT NOT NULL,
    started_at     TEXT,
    finished_at    TEXT,
    expires_at     TEXT,
    file_removed   INTEGER NOT NULL DEFAULT 0
);
INSERT INTO postgres_jobs_new SELECT id, tenant_id, workload_id, application_id, environment,
    resource, kind, format, status, script, bytes, file_name, message, node_id, requested_by,
    created_at, started_at, finished_at, expires_at, file_removed FROM postgres_jobs;
DROP TABLE postgres_jobs;
ALTER TABLE postgres_jobs_new RENAME TO postgres_jobs;
CREATE INDEX postgres_jobs_workload ON postgres_jobs (tenant_id, workload_id, created_at);
CREATE INDEX postgres_jobs_status ON postgres_jobs (status);
CREATE UNIQUE INDEX postgres_jobs_active ON postgres_jobs (workload_id)
    WHERE status IN ('pending', 'running');
